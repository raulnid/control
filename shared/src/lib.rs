use serde::{Deserialize, Serialize};

/// Device category used for map pin & sidebar icons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    #[default]
    Desktop,
    Laptop,
    Server,
    Sbc,
    Phone,
    Tablet,
    Router,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionKind {
    Wifi,
    Ethernet,
    Cellular,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub local_ip: String,
    pub interface: String,
    pub connection_kind: ConnectionKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broadcast_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subnet_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vpn_ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatteryStatus {
    Charging,
    Discharging,
    Full,
    NotCharging,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryInfo {
    pub percent: u8,
    pub status: BatteryStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_watts: Option<f32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationSource {
    Gps,
    WifiWps,
    OsLocation,
    IpGeo,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocationInfo {
    pub lat: f64,
    pub lng: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accuracy_m: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub source: LocationSource,
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentFootprint {
    /// Agent process resident set size in KiB.
    pub rss_kib: u64,
    /// System uptime in seconds.
    pub uptime_secs: u64,
    /// 1-minute load average if available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_avg_1m: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_celsius: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_total_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_used_gib: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_total_gib: Option<f32>,
}

/// Telemetry snapshot sent by an agent over the HTTP stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryPayload {
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub agent_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub default_kind: DeviceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub battery: Option<BatteryInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<LocationInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footprint: Option<AgentFootprint>,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Wake,
    Shutdown,
    Reboot,
    Suspend,
    ForceShutdown,
    ForceReboot,
}

/// Frames sent from Agent -> API over the persistent HTTP stream (NDJSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentFrame {
    Hello(TelemetryPayload),
    Telemetry(TelemetryPayload),
    Heartbeat {
        timestamp: u64,
        rss_kib: u64,
    },
    CommandResult {
        command_id: String,
        ok: bool,
        message: String,
    },
}

/// Frames sent from API -> Agent over the persistent HTTP stream (NDJSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Ack {
        server_time: u64,
    },
    Ping {
        timestamp: u64,
    },
    PowerCommand {
        command_id: String,
        action: PowerAction,
    },
    WakeOnLan {
        command_id: String,
        mac_address: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        broadcast_ip: Option<String>,
    },
    RefreshNow {
        command_id: String,
        include_location: bool,
    },
    SelfUpdate {
        command_id: String,
        path: String,
        sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
}

/// Full device record exposed to the Web UI and persisted on the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub canary: bool,
    pub name: String,
    pub hostname: String,
    pub kind: DeviceKind,
    pub os: String,
    pub arch: String,
    pub agent_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(default)]
    pub update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub online: bool,
    pub last_seen: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub battery: Option<BatteryInfo>,
    /// Automatic location reported by the agent (GPS / OS / IP).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_location: Option<LocationInfo>,
    /// Optional user-pinned location override set from the UI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_location: Option<LocationInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub footprint: Option<AgentFootprint>,
}

/// Time-series telemetry sample stored for 24h/7d sparklines and location trails.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySample {
    pub ts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_celsius: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_used_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_total_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub battery_percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rss_kib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lng: Option<f64>,
}

/// Immutable audit log entry for power actions, WoL, OTA updates, revocations, and deletes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: u64,
    pub ts: u64,
    pub actor: String,
    pub device_id: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,
    pub message: String,
}

/// Persisted certificate revocation entry checked before accepting any mTLS stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokedCert {
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    pub revoked_by: String,
    pub revoked_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl DeviceRecord {
    /// Effective location shown on the map: manual pin takes priority over auto location.
    pub fn effective_location(&self) -> Option<&LocationInfo> {
        self.pinned_location
            .as_ref()
            .or(self.auto_location.as_ref())
    }
}

/// Events streamed from API -> Web UI via SSE (`GET /api/v1/events`).
/// Borrows its data so events serialize straight from server state without cloning records.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent<'a> {
    Snapshot {
        devices: &'a [&'a DeviceRecord],
    },
    DeviceUpdated {
        device: &'a DeviceRecord,
    },
    /// Liveness-only update: nothing else in the record changed since the last `DeviceUpdated`.
    DeviceHeartbeat {
        device_id: &'a str,
        last_seen: u64,
        rss_kib: u64,
    },
    DeviceRemoved {
        device_id: &'a str,
    },
    CommandAck {
        device_id: &'a str,
        command_id: &'a str,
        ok: bool,
        message: &'a str,
    },
}

/// Validate a device identifier: 1..=64 safe ASCII characters (`A-Z`, `a-z`, `0-9`, `.`, `_`, `-`).
pub fn is_valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate a 64-character hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validate WGS84 latitude & longitude are finite and within valid geographic bounds.
pub fn is_valid_coords(lat: f64, lng: f64) -> bool {
    lat.is_finite()
        && lng.is_finite()
        && (-90.0..=90.0).contains(&lat)
        && (-180.0..=180.0).contains(&lng)
}

/// Constant-time byte slice equality check (avoids timing side channels on digest/token checks).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parse a unicast MAC address in `AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF` format.
/// Rejects malformed octets, all-zero (`00:00:00:00:00:00`), and broadcast (`FF:FF:FF:FF:FF:FF`).
pub fn parse_mac(mac: &str) -> Result<[u8; 6], &'static str> {
    let mut bytes = [0u8; 6];
    let mut count = 0usize;
    for part in mac.split([':', '-']) {
        if count >= 6 || part.len() != 2 {
            return Err("MAC address must have 6 two-digit hex octets");
        }
        bytes[count] =
            u8::from_str_radix(part, 16).map_err(|_| "invalid hex octet in MAC address")?;
        count += 1;
    }
    if count != 6 {
        return Err("MAC address must have 6 two-digit hex octets");
    }
    if bytes == [0; 6] || bytes == [0xFF; 6] {
        return Err("MAC address cannot be all-zero or broadcast");
    }
    Ok(bytes)
}

/// Build the standard 102-byte Wake-on-LAN magic packet.
pub fn build_wol_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0u8; 102];
    pkt[..6].fill(0xFF);
    for i in 0..16 {
        let offset = 6 + i * 6;
        pkt[offset..offset + 6].copy_from_slice(&mac);
    }
    pkt
}

/// Tiny zero-dependency streaming SHA-256 (FIPS 180-4) used for binary verification.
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

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_device(
        auto_loc: Option<LocationInfo>,
        pin_loc: Option<LocationInfo>,
    ) -> DeviceRecord {
        DeviceRecord {
            id: "dev-1".into(),
            cert_subject: None,
            cert_serial: None,
            cert_issuer: None,
            cert_not_after: None,
            revoked: false,
            canary: false,
            name: "Node 1".into(),
            hostname: "node1".into(),
            kind: DeviceKind::Server,
            os: "Linux".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.0".into(),
            binary_sha256: None,
            update_available: false,
            kernel: None,
            model: None,
            online: true,
            last_seen: 100,
            network: None,
            battery: None,
            auto_location: auto_loc,
            pinned_location: pin_loc,
            footprint: None,
        }
    }

    fn mk_loc(lat: f64, lng: f64, source: LocationSource) -> LocationInfo {
        LocationInfo {
            lat,
            lng,
            accuracy_m: Some(10.0),
            label: None,
            source,
            updated_at: 100,
        }
    }

    // --- DeviceRecord::effective_location (3 tests) ---
    #[test]
    fn effective_location_prefers_pinned_over_auto() {
        let dev = sample_device(
            Some(mk_loc(10.0, 20.0, LocationSource::IpGeo)),
            Some(mk_loc(40.4, -3.7, LocationSource::Manual)),
        );
        let eff = dev.effective_location().unwrap();
        assert_eq!(eff.source, LocationSource::Manual);
        assert!((eff.lat - 40.4).abs() < 1e-6);
    }

    #[test]
    fn effective_location_falls_back_to_auto() {
        let dev = sample_device(Some(mk_loc(10.0, 20.0, LocationSource::Gps)), None);
        let eff = dev.effective_location().unwrap();
        assert_eq!(eff.source, LocationSource::Gps);
    }

    #[test]
    fn effective_location_returns_none_when_both_missing() {
        let dev = sample_device(None, None);
        assert!(dev.effective_location().is_none());
    }

    // --- is_valid_device_id (3 tests) ---
    #[test]
    fn device_id_accepts_valid_ascii_and_max_length() {
        assert!(is_valid_device_id("dev-abe6540547e4"));
        assert!(is_valid_device_id("node_01.rack-a"));
        assert!(is_valid_device_id(&"a".repeat(64)));
    }

    #[test]
    fn device_id_rejects_empty_overlong_and_traversal() {
        assert!(!is_valid_device_id(""));
        assert!(!is_valid_device_id(&"a".repeat(65)));
        assert!(!is_valid_device_id(".hidden"));
        assert!(!is_valid_device_id("a..b"));
        assert!(!is_valid_device_id("../etc/passwd"));
    }

    #[test]
    fn device_id_rejects_control_and_header_injection() {
        assert!(!is_valid_device_id("dev\r\nEvil: 1"));
        assert!(!is_valid_device_id("dev with spaces"));
        assert!(!is_valid_device_id("dev/slash"));
        assert!(!is_valid_device_id("dev\0nul"));
    }

    // --- is_valid_sha256_hex (2 tests) ---
    #[test]
    fn sha256_hex_accepts_upper_and_lower_64_hex() {
        assert!(is_valid_sha256_hex(&"a".repeat(64)));
        assert!(is_valid_sha256_hex(
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        ));
    }

    #[test]
    fn sha256_hex_rejects_bad_length_and_non_hex() {
        assert!(!is_valid_sha256_hex(&"a".repeat(63)));
        assert!(!is_valid_sha256_hex(&"a".repeat(65)));
        assert!(!is_valid_sha256_hex(&format!("{}g", "a".repeat(63))));
        assert!(!is_valid_sha256_hex(""));
    }

    // --- is_valid_coords (2 tests) ---
    #[test]
    fn coords_accepts_valid_and_boundary_values() {
        assert!(is_valid_coords(40.4168, -3.7038));
        assert!(is_valid_coords(-90.0, -180.0));
        assert!(is_valid_coords(90.0, 180.0));
        assert!(is_valid_coords(0.0, 0.0));
    }

    #[test]
    fn coords_rejects_out_of_range_and_non_finite() {
        assert!(!is_valid_coords(f64::NAN, 0.0));
        assert!(!is_valid_coords(0.0, f64::INFINITY));
        assert!(!is_valid_coords(f64::NEG_INFINITY, 0.0));
        assert!(!is_valid_coords(90.0001, 0.0));
        assert!(!is_valid_coords(-91.0, 0.0));
        assert!(!is_valid_coords(0.0, 180.1));
        assert!(!is_valid_coords(0.0, -181.0));
    }

    // --- constant_time_eq (2 tests) ---
    #[test]
    fn constant_time_eq_matches_equal_and_empty_slices() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
    }

    #[test]
    fn constant_time_eq_rejects_diff_bytes_and_lengths() {
        assert!(!constant_time_eq(b"abcdef", b"xbcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    // --- parse_mac (3 tests) ---
    #[test]
    fn parse_mac_accepts_colon_and_dash_formats() {
        let expected = [0xD8, 0xBB, 0xC1, 0x4A, 0x90, 0x12];
        assert_eq!(parse_mac("D8:BB:C1:4A:90:12").unwrap(), expected);
        assert_eq!(parse_mac("d8-bb-c1-4a-90-12").unwrap(), expected);
    }

    #[test]
    fn parse_mac_rejects_zero_and_broadcast() {
        assert!(parse_mac("00:00:00:00:00:00").is_err());
        assert!(parse_mac("FF:FF:FF:FF:FF:FF").is_err());
        assert!(parse_mac("ff-ff-ff-ff-ff-ff").is_err());
    }

    #[test]
    fn parse_mac_rejects_malformed_inputs() {
        assert!(parse_mac("D8:BB:C1:4A:90").is_err());
        assert!(parse_mac("D8:BB:C1:4A:90:12:34").is_err());
        assert!(parse_mac("D8:B:C1:4A:90:12").is_err());
        assert!(parse_mac("ZZ:BB:C1:4A:90:12").is_err());
        assert!(parse_mac("").is_err());
    }

    // --- build_wol_packet (2 tests) ---
    #[test]
    fn build_wol_packet_contains_sync_header_and_16_macs() {
        let mac = [0xD8, 0xBB, 0xC1, 0x4A, 0x90, 0x12];
        let pkt = build_wol_packet(mac);
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for i in 0..16 {
            assert_eq!(&pkt[6 + i * 6..6 + (i + 1) * 6], &mac);
        }
    }

    #[test]
    fn build_wol_packet_differs_for_different_macs() {
        let p1 = build_wol_packet([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        let p2 = build_wol_packet([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_ne!(p1, p2);
        assert_eq!(&p1[..6], &p2[..6]);
        assert_eq!(&p2[96..102], &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
    }

    // --- Sha256::new, default, update, compress, finalize_hex (4 tests) ---
    #[test]
    fn sha256_new_and_default_match_empty_nist_vector() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(Sha256::new().finalize_hex(), empty);
        assert_eq!(Sha256::default().finalize_hex(), empty);
    }

    #[test]
    fn sha256_short_vector_and_single_byte_streaming() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let mut h1 = Sha256::new();
        h1.update(b"abc");
        assert_eq!(h1.finalize_hex(), expected);

        let mut h2 = Sha256::new();
        for b in b"abc" {
            h2.update(&[*b]);
        }
        assert_eq!(h2.finalize_hex(), expected);
    }

    #[test]
    fn sha256_padding_boundary_55_56_64_bytes() {
        // 56-byte NIST vector crosses the 56-byte length padding threshold (triggers extra compress)
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(msg.len(), 56);
        let mut h = Sha256::new();
        h.update(&msg[..13]);
        h.update(&msg[13..]);
        assert_eq!(
            h.finalize_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        // Exact 64-byte block triggers full block compression + empty padded block
        let mut h64 = Sha256::new();
        h64.update(&[b'a'; 64]);
        assert_eq!(
            h64.finalize_hex(),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
    }

    #[test]
    fn sha256_large_multi_block_update_matches_one_shot() {
        let data: Vec<u8> = (0..1000u16).map(|i| (i & 0xff) as u8).collect();
        let mut one = Sha256::new();
        one.update(&data);
        let mut chunked = Sha256::new();
        for part in data.chunks(37) {
            chunked.update(part);
        }
        assert_eq!(one.finalize_hex(), chunked.finalize_hex());
    }
}
