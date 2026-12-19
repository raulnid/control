//! Zero-async full-duplex HTTP/1.1 chunked streaming transport using `std::net::TcpStream`,
//! synchronous `rustls`, and `libc::poll()` (~0% idle CPU, sub-MB RAM).

use crate::config::Config;
use crate::json::{
    DeviceKind, LocationInfo, ServerFrame, TelemetryPayload, encode_command_result,
    encode_heartbeat, encode_telemetry_frame, parse_server_frame,
};
use crate::location::{self, parse_simple_url};
use crate::platform;
use crate::tls;
use crate::updater;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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
    pub last_network_key: Option<String>,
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
            last_network_key: None,
            tls_config,
        })
    }

    pub fn collect_telemetry(&mut self, cfg: &Config, force_location: bool) -> TelemetryPayload {
        let network = platform::collect_network();
        let battery = platform::collect_battery();
        let footprint = platform::collect_footprint();

        let net_key = network.as_ref().map(|n| {
            format!(
                "{}:{}:{}",
                n.interface,
                n.local_ip,
                n.ssid.as_deref().unwrap_or("")
            )
        });
        let network_changed = net_key != self.last_network_key;
        self.last_network_key = net_key;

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

/// Thin wrapper over plain `TcpStream` or synchronous `rustls::ClientConnection` + `TcpStream`.
enum Transport {
    Plain(TcpStream),
    Tls {
        sock: TcpStream,
        conn: ClientConnection,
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
                // First drain any plaintext already decrypted inside rustls
                match conn.reader().read(out) {
                    Ok(n) if n > 0 => return Ok(n),
                    Ok(0) => return Ok(0),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                    _ => {}
                }

                // Pull fresh ciphertext from socket
                match conn.read_tls(sock) {
                    Ok(0) => return Ok(0),
                    Ok(_) => {
                        let io_state = conn
                            .process_new_packets()
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        // Flush any TLS alerts/key-updates if rustls queued writes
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

fn write_http_chunk(t: &mut Transport, payload: &str) -> Result<(), String> {
    if payload.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", payload.len());
    t.write_all_blocking(header.as_bytes())
        .map_err(|e| format!("write chunk header: {e}"))?;
    t.write_all_blocking(payload.as_bytes())
        .map_err(|e| format!("write chunk payload: {e}"))?;
    t.write_all_blocking(b"\r\n")
        .map_err(|e| format!("write chunk trailer: {e}"))
}

/// Incremental HTTP/1.1 chunked response decoder producing complete NDJSON lines.
struct ChunkLineReader {
    raw: Vec<u8>,
    line_buf: Vec<u8>,
    chunked: bool,
    chunk_remaining: usize,
    expect_crlf: bool,
    eof: bool,
}

impl ChunkLineReader {
    fn new(chunked: bool, initial_body: &[u8]) -> Self {
        let mut r = Self {
            raw: Vec::with_capacity(512),
            line_buf: Vec::with_capacity(512),
            chunked,
            chunk_remaining: 0,
            expect_crlf: false,
            eof: false,
        };
        r.push_raw(initial_body);
        r
    }

    fn push_raw(&mut self, data: &[u8]) {
        if self.chunked {
            self.raw.extend_from_slice(data);
            self.decode_chunks();
        } else {
            self.line_buf.extend_from_slice(data);
        }
    }

    fn decode_chunks(&mut self) {
        loop {
            if self.expect_crlf {
                if self.raw.len() < 2 {
                    return;
                }
                if &self.raw[..2] == b"\r\n" {
                    self.raw.drain(..2);
                }
                self.expect_crlf = false;
            }

            if self.chunk_remaining > 0 {
                let take = self.chunk_remaining.min(self.raw.len());
                if take == 0 {
                    return;
                }
                self.line_buf.extend_from_slice(&self.raw[..take]);
                self.raw.drain(..take);
                self.chunk_remaining -= take;
                if self.chunk_remaining == 0 {
                    self.expect_crlf = true;
                }
                continue;
            }

            let Some(pos) = find_crlf(&self.raw) else {
                return;
            };
            let size_line = std::str::from_utf8(&self.raw[..pos]).unwrap_or("").trim();
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_hex, 16).unwrap_or(0);
            self.raw.drain(..pos + 2);
            if size == 0 {
                self.eof = true;
                return;
            }
            self.chunk_remaining = size;
        }
    }

    fn next_line(&mut self) -> Option<String> {
        let pos = self.line_buf.iter().position(|&b| b == b'\n')?;
        let line: Vec<u8> = self.line_buf.drain(..=pos).collect();
        Some(String::from_utf8_lossy(&line).trim().to_string())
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
        Transport::Tls { sock, conn }
    } else {
        Transport::Plain(tcp)
    };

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
    let mut last_sent_sig = snapshot_key(&initial_payload);
    let hello_json = encode_telemetry_frame("hello", &initial_payload);
    write_http_chunk(&mut transport, &hello_json)?;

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
        header_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
        if header_buf.len() > 16 * 1024 {
            return Err("HTTP response headers exceeded 16 KiB".to_string());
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
    let mut reader = ChunkLineReader::new(is_chunked, &header_buf[header_end + 4..]);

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

        // Drain any complete NDJSON lines already buffered
        while let Some(line) = reader.next_line() {
            if line.is_empty() {
                continue;
            }
            if let Some(frame) = parse_server_frame(&line) {
                handle_server_frame(frame, cfg, state, &mut transport, &mut last_sent_sig, shutdown)?;
                last_tx_at = Instant::now();
            }
        }
        if reader.eof {
            return Err("server ended stream cleanly".to_string());
        }
        if reader.line_buf.len() > 64 * 1024 {
            return Err("server frame exceeded 64 KiB".to_string());
        }

        // Compute exact sleep timeout until next sensor check (max 1s so SIGTERM wakes quickly)
        let now = Instant::now();
        if now >= next_sensor_at {
            next_sensor_at = now + interval;
            let payload = state.collect_telemetry(cfg, false);
            let sig = snapshot_key(&payload);
            if sig != last_sent_sig {
                last_sent_sig = sig;
                let frame = encode_telemetry_frame("telemetry", &payload);
                write_http_chunk(&mut transport, &frame)?;
                last_tx_at = Instant::now();
            } else if last_tx_at.elapsed() >= heartbeat {
                let hb = encode_heartbeat(platform::now_unix_secs(), payload.footprint.rss_kib);
                write_http_chunk(&mut transport, &hb)?;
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
                Ok(0) => continue, // timeout — check shutdown / sensor timer
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("poll error: {e}")),
            }
        }

        // Read all ready bytes without blocking
        loop {
            match transport.read_available(&mut tmp) {
                Ok(0) => return Err("server closed stream".to_string()),
                Ok(n) => reader.push_raw(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("stream read error: {e}")),
            }
        }
    }
}

fn handle_server_frame(
    frame: ServerFrame,
    cfg: &Config,
    state: &mut AgentState,
    transport: &mut Transport,
    last_sent_sig: &mut String,
    shutdown: &AtomicBool,
) -> Result<(), String> {
    match frame {
        ServerFrame::Ack => {}
        ServerFrame::Ping => {
            let fp = platform::collect_footprint();
            let hb = encode_heartbeat(platform::now_unix_secs(), fp.rss_kib);
            write_http_chunk(transport, &hb)?;
        }
        ServerFrame::RefreshNow {
            command_id,
            include_location,
        } => {
            let payload = state.collect_telemetry(cfg, include_location);
            *last_sent_sig = snapshot_key(&payload);
            let tel = encode_telemetry_frame("telemetry", &payload);
            write_http_chunk(transport, &tel)?;
            let res = encode_command_result(&command_id, true, "refreshed telemetry");
            write_http_chunk(transport, &res)?;
        }
        ServerFrame::PowerCommand { command_id, action } => {
            eprintln!("[control-agent] received power command: {action:?} (id={command_id})");
            let (ok, msg) = match platform::trigger_power_action(action, cfg.dry_run_power) {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            let res = encode_command_result(&command_id, ok, &msg);
            write_http_chunk(transport, &res)?;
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
            let res = encode_command_result(&command_id, ok, &msg);
            write_http_chunk(transport, &res)?;
        }
        ServerFrame::SelfUpdate {
            command_id,
            path,
            sha256,
        } => {
            if cfg.disable_auto_update {
                let res = encode_command_result(&command_id, false, "auto-update disabled by flag");
                write_http_chunk(transport, &res)?;
                return Ok(());
            }
            if state.binary_sha256.as_deref() == Some(sha256.as_str()) {
                let res = encode_command_result(&command_id, true, "already up to date");
                write_http_chunk(transport, &res)?;
                return Ok(());
            }
            eprintln!("[control-agent] starting mTLS self-update from {path} (sha256={}..)", &sha256[..sha256.len().min(8)]);
            match updater::perform_self_update(&cfg.server_url, &path, &sha256, state.tls_config.clone()) {
                Ok(msg) => {
                    eprintln!("[control-agent] self-update succeeded: {msg}");
                    let res = encode_command_result(&command_id, true, &msg);
                    write_http_chunk(transport, &res)?;
                    // Exit cleanly so systemd (Restart=always, RestartSec=2) launches the new binary!
                    shutdown.store(true, Ordering::Relaxed);
                }
                Err(err) => {
                    eprintln!("[control-agent] self-update failed: {err}");
                    let res = encode_command_result(&command_id, false, &err);
                    write_http_chunk(transport, &res)?;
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

fn snapshot_key(p: &TelemetryPayload) -> String {
    let net = p
        .network
        .as_ref()
        .map(|n| {
            format!(
                "{}|{}|{}|{}|{}",
                n.local_ip,
                n.interface,
                n.connection_kind.as_str(),
                n.ssid.as_deref().unwrap_or(""),
                n.mac_address.as_deref().unwrap_or("")
            )
        })
        .unwrap_or_default();
    let bat = p
        .battery
        .as_ref()
        .map(|b| format!("{}|{}", b.percent, b.status.as_str()))
        .unwrap_or_default();
    let loc = p
        .location
        .as_ref()
        .map(|l| format!("{:.4},{:.4},{}", l.lat, l.lng, l.source.as_str()))
        .unwrap_or_default();
    let res = format!(
        "{}|{}|{}|{}",
        p.footprint.cpu_percent.map(|c| (c / 5.0).round() as i32).unwrap_or(-1),
        p.footprint.temp_celsius.map(|t| (t / 2.0).round() as i32).unwrap_or(-1),
        p.footprint.mem_used_mib.map(|m| m / 128).unwrap_or(0),
        p.footprint.disk_used_gib.map(|d| d.round() as i32).unwrap_or(-1),
    );
    format!("{net}#{bat}#{loc}#{res}")
}
