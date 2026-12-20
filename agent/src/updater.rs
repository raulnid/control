//! Streaming SHA-256 + Ed25519-authenticated atomic mTLS binary self-updater with automatic rollback.
//! Downloads new binary over the existing `step-ca` mTLS trust config in 8 KiB chunks,
//! verifies ELF magic, constant-time SHA-256 digest, pinned Ed25519 signature (`ring`),
//! pre-flight `--self-check`, backs up the previous binary to `.prev`, and rolls back
//! automatically if the new binary crash-loops or fails to connect & receive `Ack`.

use crate::location::{is_loopback_host, parse_simple_url};
use ring::signature::{ED25519, UnparsedPublicKey};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

const MAX_UPDATE_BINARY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CHUNK_HEADER_LEN: usize = 128;
const MAX_PENDING_ATTEMPTS: u32 = 2;
pub const OTA_SIG_DOMAIN: &[u8] = b"control-agent-ota-v1:";

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        let (chunks, rem) = data.as_chunks::<64>();
        for block in chunks {
            self.compress(block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize_hex(mut self) -> String {
        let total_bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(out, "{word:08x}");
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &wi) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn is_valid_update_path(path: &str) -> bool {
    let Some(arch) = path.strip_prefix("/api/v1/agent/binary/") else {
        return false;
    };
    !arch.is_empty()
        && arch.len() <= 32
        && arch
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Verify an Ed25519 signature (128 hex chars) over `OTA_SIG_DOMAIN || sha256_bytes(32)`
/// against the agent's pinned 32-byte Ed25519 public key.
pub fn verify_ota_signature(
    pubkey: &[u8; 32],
    sha256_hex: &str,
    signature_hex: &str,
) -> Result<(), String> {
    let digest = decode_hex::<32>(sha256_hex)
        .ok_or_else(|| "invalid SHA-256 hex digest for signature verification".to_string())?;
    let sig = decode_hex::<64>(signature_hex)
        .ok_or_else(|| "malformed Ed25519 signature (expected 128 hex characters)".to_string())?;
    let mut msg = Vec::with_capacity(OTA_SIG_DOMAIN.len() + 32);
    msg.extend_from_slice(OTA_SIG_DOMAIN);
    msg.extend_from_slice(&digest);
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&msg, &sig)
        .map_err(|_| "Ed25519 OTA signature verification failed".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtaBootState {
    Normal,
    PendingConfirmation,
    RolledBack,
}

fn ota_sidecar_paths(exe_path: &Path) -> Option<(PathBuf, PathBuf)> {
    let parent = exe_path.parent()?;
    let name = exe_path.file_name()?.to_str()?;
    Some((
        parent.join(format!("{name}.prev")),
        parent.join(format!(".{name}.ota-pending")),
    ))
}

fn check_pending_ota_at(exe_path: &Path) -> OtaBootState {
    let Some((prev_path, pending_path)) = ota_sidecar_paths(exe_path) else {
        return OtaBootState::Normal;
    };
    let Ok(raw) = fs::read_to_string(&pending_path) else {
        return OtaBootState::Normal;
    };
    let attempts: u32 = raw.trim().parse().unwrap_or(0);
    if attempts >= MAX_PENDING_ATTEMPTS {
        if rollback_at(exe_path, &prev_path, &pending_path).is_ok() {
            return OtaBootState::RolledBack;
        }
        return OtaBootState::PendingConfirmation;
    }
    let _ = fs::write(&pending_path, format!("{}\n", attempts + 1));
    OtaBootState::PendingConfirmation
}

fn rollback_at(exe_path: &Path, prev_path: &Path, pending_path: &Path) -> Result<(), String> {
    if !prev_path.is_file() {
        let _ = fs::remove_file(pending_path);
        return Err("no previous backup binary available for rollback".to_string());
    }
    fs::rename(prev_path, exe_path).map_err(|e| {
        format!(
            "rollback rename {} -> {}: {e}",
            prev_path.display(),
            exe_path.display()
        )
    })?;
    let _ = fs::remove_file(pending_path);
    Ok(())
}

/// Inspect pending OTA marker on startup. If a newly updated binary crashed repeatedly
/// before confirming health, atomically restore `.prev` so systemd launches the prior version.
pub fn check_pending_ota_on_startup() -> OtaBootState {
    let Ok(exe) = std::env::current_exe() else {
        return OtaBootState::Normal;
    };
    check_pending_ota_at(&exe)
}

/// Mark the running updated binary healthy (called after mTLS stream receives `ServerFrame::Ack`).
pub fn confirm_ota_healthy() {
    if let Ok(exe) = std::env::current_exe()
        && let Some((_, pending_path)) = ota_sidecar_paths(&exe)
        && pending_path.exists()
    {
        let _ = fs::remove_file(&pending_path);
        eprintln!("[control-agent] OTA update confirmed healthy (committed)");
    }
}

/// Trigger immediate rollback to `.prev` (called if pending update fails to receive `Ack` in time).
pub fn rollback_to_previous() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let (prev_path, pending_path) =
        ota_sidecar_paths(&exe).ok_or_else(|| "cannot determine OTA backup paths".to_string())?;
    rollback_at(&exe, &prev_path, &pending_path)
}

fn constant_time_eq_ascii_ignore_case(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
}

/// Compute SHA-256 hex digest of the currently running executable (streaming 8 KiB buffer).
pub fn current_exe_sha256() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let mut f = File::open(exe).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize_hex())
}

/// Download a new binary from `server_url + path` over the agent's mTLS connection,
/// verify ELF magic, constant-time SHA-256 digest, pinned Ed25519 signature, and pre-flight
/// `--self-check`, back up the current binary to `.prev`, and atomically swap over the executable.
pub fn perform_self_update(
    server_url: &str,
    path: &str,
    expected_sha256: &str,
    signature_hex: Option<&str>,
    pinned_pubkey: Option<&[u8; 32]>,
    tls_config: Option<Arc<ClientConfig>>,
) -> Result<String, String> {
    let pubkey = pinned_pubkey.ok_or_else(|| {
        "refusing self-update: no pinned Ed25519 public key configured (--ota-pubkey / CONTROL_OTA_PUBKEY)".to_string()
    })?;
    let sig = signature_hex
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "refusing unsigned self-update: missing Ed25519 signature".to_string())?;
    if !is_valid_update_path(path) {
        return Err(format!("refusing untrusted update path: {path}"));
    }
    if !is_valid_sha256_hex(expected_sha256) {
        return Err("refusing self-update with malformed SHA-256 digest".to_string());
    }
    // Fail fast before even downloading if the server's announced signature does not verify.
    verify_ota_signature(pubkey, expected_sha256, sig)?;

    let exe_path: PathBuf =
        std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let parent = exe_path
        .parent()
        .ok_or_else(|| "cannot determine executable directory".to_string())?;
    let tmp_path = parent.join(format!(".control-agent.update.{}", std::process::id()));

    let full_url = format!("{}{}", server_url.trim_end_matches('/'), path);
    let (is_https, host, port, req_path) =
        parse_simple_url(&full_url).ok_or_else(|| format!("invalid update URL: {full_url}"))?;

    // Never download an executable over unencrypted HTTP from a remote host
    if !is_https && !is_loopback_host(&host) {
        return Err("refusing insecure plaintext HTTP self-update from remote host".to_string());
    }

    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let addrs: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port}: {e}"))?
        .collect();
    let mut tcp_opt = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            tcp_opt = Some(s);
            break;
        }
    }
    let tcp = tcp_opt.ok_or_else(|| format!("connect {host}:{port} failed"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

    let req = format!(
        "GET {req_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: control-agent/{}\r\n\
         Connection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );

    let mut reader: Box<dyn Read> = if is_https {
        let cfg = tls_config.ok_or_else(|| "missing TLS config for HTTPS update".to_string())?;
        let server_name =
            ServerName::try_from(host).map_err(|_| "invalid TLS server name".to_string())?;
        let conn = ClientConnection::new(cfg, server_name).map_err(|e| format!("tls init: {e}"))?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        tls_stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("send update GET: {e}"))?;
        tls_stream
            .flush()
            .map_err(|e| format!("flush update GET: {e}"))?;
        Box::new(tls_stream)
    } else {
        let mut s = tcp;
        s.write_all(req.as_bytes())
            .map_err(|e| format!("send update GET: {e}"))?;
        s.flush().map_err(|e| format!("flush update GET: {e}"))?;
        Box::new(s)
    };

    // Read HTTP response headers
    let mut head_buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("read update headers: {e}"))?;
        if n == 0 {
            return Err("EOF before update HTTP headers".to_string());
        }
        if head_buf.len() + n > 16 * 1024 {
            return Err("update HTTP headers too large".to_string());
        }
        head_buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let head_str = std::str::from_utf8(&head_buf[..header_end])
        .map_err(|_| "non-UTF8 update response headers".to_string())?;
    let status = head_str.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("server returned {status} for binary update"));
    }
    let is_chunked = head_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");

    // Create exclusive temp file (O_CREAT | O_EXCL, mode 0700) to eliminate symlink races
    let _ = fs::remove_file(&tmp_path);
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    open_opts.mode(0o700);
    let mut out_file = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("create {}: {e}", tmp_path.display()))?;

    let mut hasher = Sha256::new();
    let mut magic = [0u8; 4];
    let mut magic_len = 0usize;
    let mut total_bytes = 0u64;

    let write_piece = |data: &[u8],
                       out_file: &mut File,
                       hasher: &mut Sha256,
                       magic: &mut [u8; 4],
                       magic_len: &mut usize,
                       total_bytes: &mut u64|
     -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        if *magic_len < 4 {
            let take = (4 - *magic_len).min(data.len());
            magic[*magic_len..*magic_len + take].copy_from_slice(&data[..take]);
            *magic_len += take;
        }
        *total_bytes = total_bytes.saturating_add(data.len() as u64);
        if *total_bytes > MAX_UPDATE_BINARY_BYTES {
            return Err("update binary exceeded 32 MiB safety cap".to_string());
        }
        hasher.update(data);
        out_file
            .write_all(data)
            .map_err(|e| format!("write update file: {e}"))?;
        Ok(())
    };

    let initial_body = &head_buf[header_end + 4..];
    let stream_result: Result<(), String> = if is_chunked {
        stream_chunked_body(initial_body, &mut *reader, &mut |piece| {
            write_piece(
                piece,
                &mut out_file,
                &mut hasher,
                &mut magic,
                &mut magic_len,
                &mut total_bytes,
            )
        })
    } else {
        let mut r = write_piece(
            initial_body,
            &mut out_file,
            &mut hasher,
            &mut magic,
            &mut magic_len,
            &mut total_bytes,
        );
        while r.is_ok() {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    r = write_piece(
                        &chunk[..n],
                        &mut out_file,
                        &mut hasher,
                        &mut magic,
                        &mut magic_len,
                        &mut total_bytes,
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    r = Err(format!("read update body: {e}"));
                    break;
                }
            }
        }
        r
    };

    if let Err(e) = stream_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = out_file.sync_all() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("sync update file: {e}"));
    }
    drop(out_file);

    #[cfg(target_os = "linux")]
    if magic_len < 4 || &magic != b"\x7fELF" {
        let _ = fs::remove_file(&tmp_path);
        return Err("downloaded update is not a valid ELF binary".to_string());
    }

    let actual_sha = hasher.finalize_hex();
    if !constant_time_eq_ascii_ignore_case(&actual_sha, expected_sha256) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "SHA-256 mismatch (expected {}, got {})",
            &expected_sha256[..12],
            &actual_sha[..12]
        ));
    }

    // Re-verify Ed25519 signature over the actually downloaded binary's computed SHA-256 digest.
    if let Err(e) = verify_ota_signature(pubkey, &actual_sha, sig) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    #[cfg(unix)]
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod update binary: {e}"))?;

    // Pre-flight check: confirm the staged binary executes cleanly on this host before swapping!
    match Command::new(&tmp_path).arg("--self-check").status() {
        Ok(st) if st.success() => {}
        Ok(st) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "staged update failed --self-check (exit {:?}); keeping current binary",
                st.code()
            ));
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "staged update could not execute --self-check ({e}); keeping current binary"
            ));
        }
    }

    // Back up current known-good binary to `.prev` and write pending-confirmation marker for rollback.
    if let Some((prev_path, pending_path)) = ota_sidecar_paths(&exe_path) {
        let prev_tmp = parent.join(format!(".control-agent.prev.{}", std::process::id()));
        if fs::copy(&exe_path, &prev_tmp).is_ok() {
            #[cfg(unix)]
            let _ = fs::set_permissions(&prev_tmp, fs::Permissions::from_mode(0o755));
            let _ = fs::rename(&prev_tmp, &prev_path);
        } else {
            let _ = fs::remove_file(&prev_tmp);
        }
        let _ = fs::write(&pending_path, b"0\n");
    }

    // Atomic POSIX rename over the running executable (kernel keeps old inode mapped until exit)
    fs::rename(&tmp_path, &exe_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("atomic rename to {}: {e}", exe_path.display())
    })?;

    Ok(format!(
        "verified & staged signed binary {} ({} KiB), restarting",
        &actual_sha[..8],
        total_bytes / 1024
    ))
}

fn stream_chunked_body<F: FnMut(&[u8]) -> Result<(), String>>(
    initial: &[u8],
    reader: &mut dyn Read,
    on_data: &mut F,
) -> Result<(), String> {
    let mut raw = initial.to_vec();
    let mut cursor = 0usize;
    let mut buf = [0u8; 8192];
    let mut remaining = 0usize;
    let mut expect_crlf = false;

    loop {
        loop {
            let unread = &raw[cursor..];
            if expect_crlf {
                if unread.len() < 2 {
                    break;
                }
                if &unread[..2] == b"\r\n" {
                    cursor += 2;
                }
                expect_crlf = false;
                continue;
            }
            if remaining > 0 {
                let take = remaining.min(unread.len());
                if take == 0 {
                    break;
                }
                on_data(&unread[..take])?;
                cursor += take;
                remaining -= take;
                if remaining == 0 {
                    expect_crlf = true;
                }
                continue;
            }
            let Some(pos) = unread.windows(2).position(|w| w == b"\r\n") else {
                if unread.len() > MAX_CHUNK_HEADER_LEN {
                    return Err("chunked size line exceeded safety cap".to_string());
                }
                break;
            };
            let size_line = std::str::from_utf8(&unread[..pos]).unwrap_or("").trim();
            let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| "malformed chunked size in update body".to_string())?;
            cursor += pos + 2;
            if size == 0 {
                return Ok(());
            }
            remaining = size;
        }

        // Compact consumed bytes without shifting on every chunk
        if cursor > 0 {
            if cursor >= raw.len() {
                raw.clear();
            } else {
                raw.drain(..cursor);
            }
            cursor = 0;
        }

        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("read chunked update body: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF in chunked update body".to_string());
        }
        raw.extend_from_slice(&buf[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_update_paths_strictly() {
        assert!(is_valid_update_path("/api/v1/agent/binary/x86_64"));
        assert!(is_valid_update_path("/api/v1/agent/binary/aarch64"));
        assert!(!is_valid_update_path(
            "/api/v1/agent/binary/../../etc/passwd"
        ));
        assert!(!is_valid_update_path(
            "/api/v1/agent/binary/x86_64\r\nHost: evil"
        ));
        assert!(!is_valid_update_path("/api/v1/agent/binary/x86_64?foo=bar"));
        assert!(!is_valid_update_path("/downloads/control-agent"));
    }

    #[test]
    fn sha256_matches_nist_vector() {
        let mut h = Sha256::new();
        h.update(b"abc");
        assert_eq!(
            h.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn constant_time_hex_comparison() {
        let a = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let b = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        let c = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae";
        assert!(constant_time_eq_ascii_ignore_case(a, b));
        assert!(!constant_time_eq_ascii_ignore_case(a, c));
    }

    #[test]
    fn ed25519_ota_signature_verification() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pubkey: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();

        let digest_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let digest = decode_hex::<32>(digest_hex).unwrap();
        let mut msg = Vec::new();
        msg.extend_from_slice(OTA_SIG_DOMAIN);
        msg.extend_from_slice(&digest);
        let sig = kp.sign(&msg);
        let sig_hex: String = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();

        assert!(verify_ota_signature(&pubkey, digest_hex, &sig_hex).is_ok());

        // Tampered digest must fail
        let bad_digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ae";
        assert!(verify_ota_signature(&pubkey, bad_digest, &sig_hex).is_err());

        // Wrong public key must fail
        let mut other_pub = pubkey;
        other_pub[0] ^= 0xff;
        assert!(verify_ota_signature(&other_pub, digest_hex, &sig_hex).is_err());
    }

    #[test]
    fn pending_ota_rolls_back_after_failed_boots() {
        let dir = std::env::temp_dir().join(format!("control-ota-rb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("control-agent");
        let (prev, pending) = ota_sidecar_paths(&exe).unwrap();

        fs::write(&exe, b"broken-new-binary").unwrap();
        fs::write(&prev, b"known-good-old-binary").unwrap();
        fs::write(&pending, b"0\n").unwrap();

        assert_eq!(
            check_pending_ota_at(&exe),
            OtaBootState::PendingConfirmation
        );
        assert_eq!(
            check_pending_ota_at(&exe),
            OtaBootState::PendingConfirmation
        );
        assert_eq!(check_pending_ota_at(&exe), OtaBootState::RolledBack);

        assert_eq!(fs::read(&exe).unwrap(), b"known-good-old-binary");
        assert!(!pending.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
