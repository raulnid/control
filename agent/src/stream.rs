//! Zero-async full-duplex HTTP/1.1 chunked streaming transport using `std::net::TcpStream`,
//! synchronous `rustls`, and `libc::poll()` (~0% idle CPU, sub-2 MiB RAM).

use crate::config::Config;
use crate::json::{
    DeviceKind, LocationInfo, ServerFrame, TelemetryPayload, encode_command_result_into,
    encode_heartbeat_into, encode_telemetry_frame_into, parse_server_frame,
};
use crate::location::{self, parse_simple_url};
use crate::platform;
use crate::tls;
use crate::updater;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MAX_SERVER_FRAME_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

pub struct AgentState {
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub kernel: Option<String>,
    pub model: Option<String>,
    pub binary_sha256: Option<String>,
    pub default_kind: DeviceKind,
    pub cached_location: Option<LocationInfo>,
    pub last_location_fetch: Option<Instant>,
    pub last_network_hash: u64,
    pub tls_config: Option<Arc<ClientConfig>>,
}

impl AgentState {
    pub fn init(cfg: &Config) -> Result<Self, String> {
        let battery = platform::collect_battery();
        let device_id = cfg.device_id.clone().unwrap_or_else(platform::device_id);
        let hostname = platform::hostname();
        let os = platform::os_name();
        let kernel = platform::kernel_release();
        let model = platform::hardware_model();
        let binary_sha256 = updater::current_exe_sha256();
        let default_kind = platform::detect_device_kind(battery.is_some());

        let tls_config = if cfg.server_url.starts_with("https://") {
            Some(tls::build_client_config(cfg)?)
        } else {
            None
        };

        Ok(Self {
            device_id,
            hostname,
            os,
            kernel,
            model,
            binary_sha256,
            default_kind,
            cached_location: None,
            last_location_fetch: None,
            last_network_hash: 0,
            tls_config,
        })
    }

    pub fn collect_telemetry(&mut self, cfg: &Config, force_location: bool) -> TelemetryPayload {
        let network = platform::collect_network();
        let battery = platform::collect_battery();
        let footprint = platform::collect_footprint();

        let mut nh = Fnv1a::new();
        if let Some(ref n) = network {
            nh.str(&n.interface);
            nh.str(&n.local_ip);
            nh.opt_str(n.ssid.as_deref());
        }
        let net_hash = nh.finish();
        let network_changed = net_hash != self.last_network_hash;
        self.last_network_hash = net_hash;

        let location_stale = self
            .last_location_fetch
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(cfg.location_interval_secs));

        if force_location || network_changed || location_stale {
            if let Some(loc) = location::resolve_location(cfg) {
                self.cached_location = Some(loc);
            }
            self.last_location_fetch = Some(Instant::now());
        }

        TelemetryPayload {
            device_id: self.device_id.clone(),
            hostname: self.hostname.clone(),
            os: self.os.clone(),
            arch: std::env::consts::ARCH,
            agent_version: env!("CARGO_PKG_VERSION"),
            binary_sha256: self.binary_sha256.clone(),
            kernel: self.kernel.clone(),
            model: self.model.clone(),
            default_kind: self.default_kind,
            network,
            battery,
            location: self.cached_location.clone(),
            footprint,
            timestamp: platform::now_unix_secs(),
        }
    }
}

/// Reusable scratch buffers to send HTTP/1.1 chunks in a single syscall with zero per-tick allocations.
struct TxScratch {
    frame_buf: String,
    chunk_buf: String,
}

impl TxScratch {
    fn new() -> Self {
        Self {
            frame_buf: String::with_capacity(1024),
            chunk_buf: String::with_capacity(1088),
        }
    }

    fn send_frame(&mut self, transport: &mut Transport) -> Result<(), String> {
        if self.frame_buf.is_empty() {
            return Ok(());
        }
        self.chunk_buf.clear();
        let _ = write!(self.chunk_buf, "{:x}\r\n", self.frame_buf.len());
        self.chunk_buf.push_str(&self.frame_buf);
        self.chunk_buf.push_str("\r\n");
        transport
            .write_all_blocking(self.chunk_buf.as_bytes())
            .map_err(|e| format!("write chunk: {e}"))
    }
}

/// Thin wrapper over plain `TcpStream` or synchronous `rustls::ClientConnection` + `TcpStream`.
enum Transport {
    Plain(TcpStream),
    Tls {
        sock: TcpStream,
        conn: Box<ClientConnection>,
    },
}

impl Transport {
    fn raw_fd(&self) -> i32 {
        match self {
            Self::Plain(s) => s.as_raw_fd(),
            Self::Tls { sock, .. } => sock.as_raw_fd(),
        }
    }

    fn set_nonblocking(&self, nb: bool) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_nonblocking(nb),
            Self::Tls { sock, .. } => sock.set_nonblocking(nb),
        }
    }

    fn write_all_blocking(&mut self, mut buf: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(s) => {
                while !buf.is_empty() {
                    match s.write(buf) {
                        Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "eof")),
                        Ok(n) => buf = &buf[n..],
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            poll_fd(s.as_raw_fd(), libc::POLLOUT, 5000)?;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
            Self::Tls { sock, conn } => {
                conn.writer().write_all(buf)?;
                flush_tls_writes(sock, conn)
            }
        }
    }

    /// Read any immediately available plaintext bytes without blocking forever.
    /// Returns `Ok(0)` on clean EOF, `Err(WouldBlock)` if no more bytes ready right now.
    fn read_available(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(out),
            Self::Tls { sock, conn } => {
                match conn.reader().read(out) {
                    Ok(n) if n > 0 => return Ok(n),
                    Ok(0) => return Ok(0),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                    _ => {}
                }

                match conn.read_tls(sock) {
                    Ok(0) => Ok(0),
                    Ok(_) => {
                        let io_state = conn
                            .process_new_packets()
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        if conn.wants_write() {
                            let _ = flush_tls_writes(sock, conn);
                        }
                        if io_state.plaintext_bytes_to_read() > 0 {
                            conn.reader().read(out)
                        } else if io_state.peer_has_closed() {
                            Ok(0)
                        } else {
                            Err(io::Error::from(io::ErrorKind::WouldBlock))
                        }
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    fn has_buffered_plaintext(&mut self) -> bool {
        match self {
            Self::Plain(_) => false,
            Self::Tls { conn, .. } => conn
                .process_new_packets()
                .map(|s| s.plaintext_bytes_to_read() > 0)
                .unwrap_or(false),
        }
    }
}

fn flush_tls_writes(sock: &mut TcpStream, conn: &mut ClientConnection) -> io::Result<()> {
    while conn.wants_write() {
        match conn.write_tls(sock) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "tls write eof")),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_fd(sock.as_raw_fd(), libc::POLLOUT, 5000)?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Enable OS-level TCP keepalive so silent NAT/Wi-Fi drops are detected quickly.
#[cfg(target_os = "linux")]
fn configure_tcp_keepalive(sock: &TcpStream) {
    let fd = sock.as_raw_fd();
    let one: libc::c_int = 1;
    let idle: libc::c_int = 30;
    let intvl: libc::c_int = 10;
    let cnt: libc::c_int = 3;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            (&idle as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            (&intvl as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            (&cnt as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn configure_tcp_keepalive(_sock: &TcpStream) {}

/// Cursor-based incremental HTTP/1.1 chunked response decoder producing complete NDJSON lines.
/// Enforces `MAX_SERVER_FRAME_BYTES` before appending to prevent unbounded memory growth.
struct ChunkLineReader {
    raw: Vec<u8>,
    raw_pos: usize,
    line_buf: Vec<u8>,
    line_pos: usize,
    chunked: bool,
    chunk_remaining: usize,
    expect_crlf: bool,
    eof: bool,
}

impl ChunkLineReader {
    fn new(chunked: bool, initial_body: &[u8]) -> Result<Self, String> {
        let mut r = Self {
            raw: Vec::with_capacity(512),
            raw_pos: 0,
            line_buf: Vec::with_capacity(512),
            line_pos: 0,
            chunked,
            chunk_remaining: 0,
            expect_crlf: false,
            eof: false,
        };
        r.push_raw(initial_body)?;
        Ok(r)
    }

    fn push_raw(&mut self, data: &[u8]) -> Result<(), String> {
        if self.chunked {
            self.compact_raw();
            if self.raw.len() - self.raw_pos + data.len() > MAX_SERVER_FRAME_BYTES {
                return Err("chunked transport buffer exceeded 64 KiB".to_string());
            }
            self.raw.extend_from_slice(data);
            self.decode_chunks()?;
        } else {
            self.compact_lines();
            if self.line_buf.len() - self.line_pos + data.len() > MAX_SERVER_FRAME_BYTES {
                return Err("server frame exceeded 64 KiB".to_string());
            }
            self.line_buf.extend_from_slice(data);
        }
        Ok(())
    }

    fn decode_chunks(&mut self) -> Result<(), String> {
        loop {
            let unread = &self.raw[self.raw_pos..];
            if self.expect_crlf {
                if unread.len() < 2 {
                    return Ok(());
                }
                if &unread[..2] == b"\r\n" {
                    self.raw_pos += 2;
                }
                self.expect_crlf = false;
                continue;
            }

            if self.chunk_remaining > 0 {
                let take = self.chunk_remaining.min(unread.len());
                if take == 0 {
                    return Ok(());
                }
                self.compact_lines();
                if self.line_buf.len() - self.line_pos + take > MAX_SERVER_FRAME_BYTES {
                    return Err("server frame exceeded 64 KiB".to_string());
                }
                self.line_buf
                    .extend_from_slice(&self.raw[self.raw_pos..self.raw_pos + take]);
                self.raw_pos += take;
                self.chunk_remaining -= take;
                if self.chunk_remaining == 0 {
                    self.expect_crlf = true;
                }
                continue;
            }

            let Some(pos) = find_crlf(unread) else {
                if unread.len() > 128 {
                    return Err("malformed chunk header exceeded 128 bytes".to_string());
                }
                return Ok(());
            };
            let size_line = std::str::from_utf8(&unread[..pos]).unwrap_or("").trim();
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| "malformed HTTP chunk size".to_string())?;
            self.raw_pos += pos + 2;
            if size == 0 {
                self.eof = true;
                return Ok(());
            }
            self.chunk_remaining = size;
        }
    }

    fn next_line(&mut self) -> Option<String> {
        let unread = &self.line_buf[self.line_pos..];
        let rel = unread.iter().position(|&b| b == b'\n')?;
        let line = String::from_utf8_lossy(&unread[..rel]).trim().to_string();
        self.line_pos += rel + 1;
        if self.line_pos >= self.line_buf.len() {
            self.line_buf.clear();
            self.line_pos = 0;
        }
        Some(line)
    }

    fn compact_raw(&mut self) {
        if self.raw_pos == 0 {
            return;
        }
        if self.raw_pos >= self.raw.len() {
            self.raw.clear();
            self.raw_pos = 0;
        } else if self.raw_pos >= 1024 {
            self.raw.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
    }

    fn compact_lines(&mut self) {
        if self.line_pos == 0 {
            return;
        }
        if self.line_pos >= self.line_buf.len() {
            self.line_buf.clear();
            self.line_pos = 0;
        } else if self.line_pos >= 1024 {
            self.line_buf.drain(..self.line_pos);
            self.line_pos = 0;
        }
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Run one persistent full-duplex HTTP/1.1 chunked streaming session until disconnect or shutdown.
pub fn run_session(
    cfg: &Config,
    state: &mut AgentState,
    shutdown: &AtomicBool,
    ota_pending: &mut bool,
) -> Result<(), String> {
    let full_url = format!("{}/api/v1/agent/stream", cfg.server_url);
    let (is_https, host, port, path) =
        parse_simple_url(&full_url).ok_or_else(|| format!("invalid server URL: {full_url}"))?;

    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let addrs: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no IP addresses for {host}:{port}"));
    }

    let mut tcp_res = None;
    let mut last_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
            Ok(s) => {
                tcp_res = Some(s);
                break;
            }
            Err(e) => last_err = format!("tcp connect {addr}: {e}"),
        }
    }
    let tcp = tcp_res.ok_or(last_err)?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    configure_tcp_keepalive(&tcp);

    let mut transport = if is_https {
        let tls_cfg = state
            .tls_config
            .as_ref()
            .ok_or_else(|| "TLS config not initialized".to_string())?
            .clone();
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid TLS server name: {host}"))?;
        let mut conn =
            ClientConnection::new(tls_cfg, server_name).map_err(|e| format!("tls init: {e}"))?;
        let mut sock = tcp;
        while conn.is_handshaking() {
            conn.complete_io(&mut sock)
                .map_err(|e| format!("TLS/mTLS handshake failed: {e}"))?;
        }
        Transport::Tls {
            sock,
            conn: Box::new(conn),
        }
    } else {
        Transport::Plain(tcp)
    };

    let mut tx = TxScratch::new();

    // Send HTTP/1.1 streaming request headers + initial Hello chunk immediately
    let req_headers = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Content-Type: application/x-ndjson\r\n\
         Accept: application/x-ndjson\r\n\
         Transfer-Encoding: chunked\r\n\
         X-Device-Id: {}\r\n\
         Cache-Control: no-cache\r\n\
         Connection: keep-alive\r\n\
         User-Agent: control-agent/{}\r\n\r\n",
        state.device_id,
        env!("CARGO_PKG_VERSION")
    );
    transport
        .write_all_blocking(req_headers.as_bytes())
        .map_err(|e| format!("send headers: {e}"))?;

    let initial_payload = state.collect_telemetry(cfg, false);
    let mut last_sent_sig = snapshot_hash(&initial_payload);
    encode_telemetry_frame_into(&mut tx.frame_buf, "hello", &initial_payload);
    tx.send_frame(&mut transport)?;

    // Read HTTP response headers (blocking with 15s timeout set on socket)
    let mut header_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = match transport.read_available(&mut tmp) {
            Ok(0) => return Err("server closed connection before response headers".to_string()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_fd(transport.raw_fd(), libc::POLLIN, 15_000)
                    .map_err(|e| format!("wait headers: {e}"))?;
                continue;
            }
            Err(e) => return Err(format!("read response headers: {e}")),
        };
        if header_buf.len() + n > MAX_RESPONSE_HEADER_BYTES {
            return Err("HTTP response headers exceeded 16 KiB".to_string());
        }
        header_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
    };

    let head_str = std::str::from_utf8(&header_buf[..header_end])
        .map_err(|_| "non-UTF8 HTTP response headers".to_string())?;
    let status_line = head_str.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(format!("server rejected stream: {status_line}"));
    }
    let is_chunked = head_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let mut reader = ChunkLineReader::new(is_chunked, &header_buf[header_end + 4..])?;

    // Switch socket to non-blocking for zero-CPU poll() event loop
    transport
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;

    eprintln!(
        "[control-agent] connected HTTP stream to {} (device_id={}, tls={})",
        full_url, state.device_id, is_https
    );

    let interval = Duration::from_secs(cfg.interval_secs);
    let heartbeat = Duration::from_secs(cfg.heartbeat_secs);
    let mut next_sensor_at = Instant::now() + interval;
    let mut last_tx_at = Instant::now();

    loop {
        if shutdown.load(Ordering::Relaxed) {
            let _ = transport.write_all_blocking(b"0\r\n\r\n");
            eprintln!("[control-agent] shutting down stream gracefully");
            return Ok(());
        }

        while let Some(line) = reader.next_line() {
            if line.is_empty() {
                continue;
            }
            if let Some(frame) = parse_server_frame(&line) {
                handle_server_frame(
                    frame,
                    cfg,
                    state,
                    &mut transport,
                    &mut tx,
                    &mut last_sent_sig,
                    shutdown,
                    ota_pending,
                )?;
                last_tx_at = Instant::now();
            }
        }
        if reader.eof {
            return Err("server ended stream cleanly".to_string());
        }

        let now = Instant::now();
        if now >= next_sensor_at {
            next_sensor_at = now + interval;
            let payload = state.collect_telemetry(cfg, false);
            let sig = snapshot_hash(&payload);
            if sig != last_sent_sig {
                last_sent_sig = sig;
                encode_telemetry_frame_into(&mut tx.frame_buf, "telemetry", &payload);
                tx.send_frame(&mut transport)?;
                last_tx_at = Instant::now();
            } else if last_tx_at.elapsed() >= heartbeat {
                encode_heartbeat_into(
                    &mut tx.frame_buf,
                    platform::now_unix_secs(),
                    payload.footprint.rss_kib,
                );
                tx.send_frame(&mut transport)?;
                last_tx_at = Instant::now();
            }
            continue;
        }

        let wait_ms = next_sensor_at
            .saturating_duration_since(now)
            .min(Duration::from_secs(1))
            .as_millis()
            .max(10) as i32;

        if !transport.has_buffered_plaintext() {
            match poll_fd(transport.raw_fd(), libc::POLLIN, wait_ms) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("poll error: {e}")),
            }
        }

        loop {
            match transport.read_available(&mut tmp) {
                Ok(0) => return Err("server closed stream".to_string()),
                Ok(n) => reader.push_raw(&tmp[..n])?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("stream read error: {e}")),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_server_frame(
    frame: ServerFrame,
    cfg: &Config,
    state: &mut AgentState,
    transport: &mut Transport,
    tx: &mut TxScratch,
    last_sent_sig: &mut u64,
    shutdown: &AtomicBool,
    ota_pending: &mut bool,
) -> Result<(), String> {
    match frame {
        ServerFrame::Ack => {
            if *ota_pending {
                updater::confirm_ota_healthy();
                *ota_pending = false;
            }
        }
        ServerFrame::Ping => {
            let fp = platform::collect_footprint();
            encode_heartbeat_into(&mut tx.frame_buf, platform::now_unix_secs(), fp.rss_kib);
            tx.send_frame(transport)?;
        }
        ServerFrame::RefreshNow {
            command_id,
            include_location,
        } => {
            let payload = state.collect_telemetry(cfg, include_location);
            *last_sent_sig = snapshot_hash(&payload);
            encode_telemetry_frame_into(&mut tx.frame_buf, "telemetry", &payload);
            tx.send_frame(transport)?;
            encode_command_result_into(&mut tx.frame_buf, &command_id, true, "refreshed telemetry");
            tx.send_frame(transport)?;
        }
        ServerFrame::PowerCommand { command_id, action } => {
            eprintln!("[control-agent] received power command: {action:?} (id={command_id})");
            let (ok, msg) = match platform::trigger_power_action(action, cfg.dry_run_power) {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            encode_command_result_into(&mut tx.frame_buf, &command_id, ok, &msg);
            tx.send_frame(transport)?;
        }
        ServerFrame::WakeOnLan {
            command_id,
            mac_address,
            broadcast_ip,
        } => {
            eprintln!("[control-agent] relaying WoL for {mac_address} (bcast={broadcast_ip:?})");
            let (ok, msg) = match platform::send_wol(&mac_address, broadcast_ip.as_deref()) {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            encode_command_result_into(&mut tx.frame_buf, &command_id, ok, &msg);
            tx.send_frame(transport)?;
        }
        ServerFrame::SelfUpdate {
            command_id,
            path,
            sha256,
            signature,
        } => {
            if cfg.disable_auto_update {
                encode_command_result_into(
                    &mut tx.frame_buf,
                    &command_id,
                    false,
                    "auto-update disabled by flag",
                );
                tx.send_frame(transport)?;
                return Ok(());
            }
            if state.binary_sha256.as_deref() == Some(sha256.as_str()) {
                encode_command_result_into(
                    &mut tx.frame_buf,
                    &command_id,
                    true,
                    "already up to date",
                );
                tx.send_frame(transport)?;
                return Ok(());
            }
            eprintln!(
                "[control-agent] starting signed mTLS self-update from {path} (sha256={}..)",
                &sha256[..sha256.len().min(8)]
            );
            match updater::perform_self_update(
                &cfg.server_url,
                &path,
                &sha256,
                signature.as_deref(),
                cfg.ota_pubkey.as_ref(),
                state.tls_config.clone(),
            ) {
                Ok(msg) => {
                    eprintln!("[control-agent] self-update succeeded: {msg}");
                    encode_command_result_into(&mut tx.frame_buf, &command_id, true, &msg);
                    tx.send_frame(transport)?;
                    // Exit cleanly so systemd (Restart=always, RestartSec=2) launches the new binary!
                    shutdown.store(true, Ordering::Relaxed);
                }
                Err(err) => {
                    eprintln!("[control-agent] self-update failed: {err}");
                    encode_command_result_into(&mut tx.frame_buf, &command_id, false, &err);
                    tx.send_frame(transport)?;
                }
            }
        }
    }
    Ok(())
}

fn poll_fd(fd: i32, events: i16, timeout_ms: i32) -> io::Result<i32> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Zero-allocation streaming FNV-1a 64-bit hash used to suppress duplicate telemetry sends.
struct Fnv1a(u64);

impl Fnv1a {
    const fn new() -> Self {
        Self(0xcbf29ce484222325)
    }

    fn bytes(&mut self, data: &[u8]) {
        for &b in data {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
        self.0 ^= 0xff;
        self.0 = self.0.wrapping_mul(0x100000001b3);
    }

    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    fn opt_str(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.bytes(&[1]);
                self.str(v);
            }
            None => self.bytes(&[0]),
        }
    }

    fn i64(&mut self, v: i64) {
        self.bytes(&v.to_le_bytes());
    }

    fn finish(self) -> u64 {
        self.0
    }
}

/// Zero-allocation quantized snapshot fingerprint (avoids sending full frames on tiny jitter).
fn snapshot_hash(p: &TelemetryPayload) -> u64 {
    let mut h = Fnv1a::new();
    if let Some(ref n) = p.network {
        h.str(&n.local_ip);
        h.str(&n.interface);
        h.str(n.connection_kind.as_str());
        h.opt_str(n.ssid.as_deref());
        h.opt_str(n.mac_address.as_deref());
        h.opt_str(n.vpn_ip.as_deref());
    }
    if let Some(ref b) = p.battery {
        h.i64(b.percent as i64);
        h.str(b.status.as_str());
    }
    if let Some(ref l) = p.location {
        h.i64((l.lat * 10_000.0).round() as i64);
        h.i64((l.lng * 10_000.0).round() as i64);
        h.str(l.source.as_str());
    }
    h.i64(
        p.footprint
            .cpu_percent
            .map(|c| (c / 5.0).round() as i64)
            .unwrap_or(-1),
    );
    h.i64(
        p.footprint
            .temp_celsius
            .map(|t| (t / 2.0).round() as i64)
            .unwrap_or(-1),
    );
    h.i64(
        p.footprint
            .mem_used_mib
            .map(|m| (m / 128) as i64)
            .unwrap_or(-1),
    );
    h.i64(
        p.footprint
            .disk_used_gib
            .map(|d| d.round() as i64)
            .unwrap_or(-1),
    );
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_line_reader_handles_split_chunks_and_eof() {
        // "{\"type\":\"ack\"}\n" = 15 bytes (0xf); "{\"type\":\"ping\"}\n" = 16 bytes (0x10)
        let mut r = ChunkLineReader::new(true, b"f\r\n{\"type\":\"ack\"}\n").unwrap();
        assert_eq!(r.next_line().as_deref(), Some("{\"type\":\"ack\"}"));
        r.push_raw(b"\r\n10\r\n{\"type\":\"ping\"}\n\r\n0\r\n\r\n")
            .unwrap();
        assert_eq!(r.next_line().as_deref(), Some("{\"type\":\"ping\"}"));
        assert!(r.eof);
    }

    #[test]
    fn chunk_line_reader_rejects_oversized_frame() {
        let mut r = ChunkLineReader::new(false, b"").unwrap();
        let huge = vec![b'a'; MAX_SERVER_FRAME_BYTES + 1];
        assert!(r.push_raw(&huge).is_err());
    }
}
