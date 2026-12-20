//! Zero-dependency JSON encoder & tiny field extractor for `control-agent`.
//! Eliminates `serde` + `serde_json` (~250 KB binary + monomorphization bloat) while
//! staying 100% wire-compatible with `control-shared`.

use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    Desktop,
    Laptop,
    Server,
    Sbc,
    Tablet,
}

impl DeviceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Desktop => "desktop",
            Self::Laptop => "laptop",
            Self::Server => "server",
            Self::Sbc => "sbc",
            Self::Tablet => "tablet",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionKind {
    Wifi,
    Ethernet,
    Cellular,
}

impl ConnectionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wifi => "wifi",
            Self::Ethernet => "ethernet",
            Self::Cellular => "cellular",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NetworkInfo {
    pub local_ip: String,
    pub interface: String,
    pub connection_kind: ConnectionKind,
    pub ssid: Option<String>,
    pub mac_address: Option<String>,
    pub broadcast_ip: Option<String>,
    pub subnet_prefix: Option<String>,
    pub vpn_ip: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatteryStatus {
    Charging,
    Discharging,
    Full,
    NotCharging,
    Unknown,
}

impl BatteryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Charging => "charging",
            Self::Discharging => "discharging",
            Self::Full => "full",
            Self::NotCharging => "not_charging",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BatteryInfo {
    pub percent: u8,
    pub status: BatteryStatus,
    pub power_watts: Option<f32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationSource {
    Gps,
    WifiWps,
    OsLocation,
    IpGeo,
    Manual,
}

impl LocationSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gps => "gps",
            Self::WifiWps => "wifi_wps",
            Self::OsLocation => "os_location",
            Self::IpGeo => "ip_geo",
            Self::Manual => "manual",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LocationInfo {
    pub lat: f64,
    pub lng: f64,
    pub accuracy_m: Option<f32>,
    pub label: Option<String>,
    pub source: LocationSource,
    pub updated_at: u64,
}

#[derive(Debug, Clone)]
pub struct AgentFootprint {
    pub rss_kib: u64,
    pub uptime_secs: u64,
    pub load_avg_1m: Option<f32>,
    pub cpu_percent: Option<f32>,
    pub temp_celsius: Option<f32>,
    pub mem_used_mib: Option<u64>,
    pub mem_total_mib: Option<u64>,
    pub disk_used_gib: Option<f32>,
    pub disk_total_gib: Option<f32>,
}

#[derive(Debug, Clone)]
pub struct TelemetryPayload {
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: &'static str,
    pub agent_version: &'static str,
    pub binary_sha256: Option<String>,
    pub kernel: Option<String>,
    pub model: Option<String>,
    pub default_kind: DeviceKind,
    pub network: Option<NetworkInfo>,
    pub battery: Option<BatteryInfo>,
    pub location: Option<LocationInfo>,
    pub footprint: AgentFootprint,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    Shutdown,
    Reboot,
    Suspend,
    ForceShutdown,
    ForceReboot,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ServerFrame {
    Ack,
    Ping,
    PowerCommand {
        command_id: String,
        action: PowerAction,
    },
    WakeOnLan {
        command_id: String,
        mac_address: String,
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
        signature: Option<String>,
    },
}

pub fn push_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Write a telemetry or hello NDJSON frame directly into a reusable caller-owned buffer.
pub fn encode_telemetry_frame_into(s: &mut String, kind: &str, p: &TelemetryPayload) {
    s.clear();
    s.push_str("{\"type\":\"");
    s.push_str(kind);
    s.push_str("\",\"device_id\":");
    push_escaped(s, &p.device_id);
    s.push_str(",\"hostname\":");
    push_escaped(s, &p.hostname);
    s.push_str(",\"os\":");
    push_escaped(s, &p.os);
    s.push_str(",\"arch\":");
    push_escaped(s, p.arch);
    s.push_str(",\"agent_version\":");
    push_escaped(s, p.agent_version);
    if let Some(sha) = &p.binary_sha256 {
        s.push_str(",\"binary_sha256\":");
        push_escaped(s, sha);
    }
    if let Some(k) = &p.kernel {
        s.push_str(",\"kernel\":");
        push_escaped(s, k);
    }
    if let Some(m) = &p.model {
        s.push_str(",\"model\":");
        push_escaped(s, m);
    }
    s.push_str(",\"default_kind\":\"");
    s.push_str(p.default_kind.as_str());
    s.push('"');

    if let Some(n) = &p.network {
        s.push_str(",\"network\":{\"local_ip\":");
        push_escaped(s, &n.local_ip);
        s.push_str(",\"interface\":");
        push_escaped(s, &n.interface);
        s.push_str(",\"connection_kind\":\"");
        s.push_str(n.connection_kind.as_str());
        s.push('"');
        if let Some(ssid) = &n.ssid {
            s.push_str(",\"ssid\":");
            push_escaped(s, ssid);
        }
        if let Some(mac) = &n.mac_address {
            s.push_str(",\"mac_address\":");
            push_escaped(s, mac);
        }
        if let Some(bcast) = &n.broadcast_ip {
            s.push_str(",\"broadcast_ip\":");
            push_escaped(s, bcast);
        }
        if let Some(sub) = &n.subnet_prefix {
            s.push_str(",\"subnet_prefix\":");
            push_escaped(s, sub);
        }
        if let Some(vpn) = &n.vpn_ip {
            s.push_str(",\"vpn_ip\":");
            push_escaped(s, vpn);
        }
        s.push('}');
    }

    if let Some(b) = &p.battery {
        let _ = write!(
            s,
            ",\"battery\":{{\"percent\":{},\"status\":\"{}\"",
            b.percent,
            b.status.as_str()
        );
        if let Some(w) = b.power_watts.filter(|v| v.is_finite()) {
            let _ = write!(s, ",\"power_watts\":{w:.1}");
        }
        s.push('}');
    }

    if let Some(l) = &p.location
        && l.lat.is_finite()
        && l.lng.is_finite()
    {
        let _ = write!(
            s,
            ",\"location\":{{\"lat\":{:.6},\"lng\":{:.6}",
            l.lat, l.lng
        );
        if let Some(acc) = l.accuracy_m.filter(|v| v.is_finite()) {
            let _ = write!(s, ",\"accuracy_m\":{acc:.1}");
        }
        if let Some(lbl) = &l.label {
            s.push_str(",\"label\":");
            push_escaped(s, lbl);
        }
        let _ = write!(
            s,
            ",\"source\":\"{}\",\"updated_at\":{}}}",
            l.source.as_str(),
            l.updated_at
        );
    }

    let _ = write!(
        s,
        ",\"footprint\":{{\"rss_kib\":{},\"uptime_secs\":{}",
        p.footprint.rss_kib, p.footprint.uptime_secs
    );
    if let Some(load) = p.footprint.load_avg_1m.filter(|v| v.is_finite()) {
        let _ = write!(s, ",\"load_avg_1m\":{load:.2}");
    }
    if let Some(cpu) = p.footprint.cpu_percent.filter(|v| v.is_finite()) {
        let _ = write!(s, ",\"cpu_percent\":{cpu:.1}");
    }
    if let Some(temp) = p.footprint.temp_celsius.filter(|v| v.is_finite()) {
        let _ = write!(s, ",\"temp_celsius\":{temp:.1}");
    }
    if let Some(mu) = p.footprint.mem_used_mib {
        let _ = write!(s, ",\"mem_used_mib\":{mu}");
    }
    if let Some(mt) = p.footprint.mem_total_mib {
        let _ = write!(s, ",\"mem_total_mib\":{mt}");
    }
    if let Some(du) = p.footprint.disk_used_gib.filter(|v| v.is_finite()) {
        let _ = write!(s, ",\"disk_used_gib\":{du:.1}");
    }
    if let Some(dt) = p.footprint.disk_total_gib.filter(|v| v.is_finite()) {
        let _ = write!(s, ",\"disk_total_gib\":{dt:.1}");
    }
    let _ = writeln!(s, "}},\"timestamp\":{}}}", p.timestamp);
}

pub fn encode_heartbeat_into(s: &mut String, timestamp: u64, rss_kib: u64) {
    s.clear();
    let _ = writeln!(
        s,
        "{{\"type\":\"heartbeat\",\"timestamp\":{timestamp},\"rss_kib\":{rss_kib}}}"
    );
}

pub fn encode_command_result_into(s: &mut String, command_id: &str, ok: bool, message: &str) {
    s.clear();
    s.push_str("{\"type\":\"command_result\",\"command_id\":");
    push_escaped(s, command_id);
    let _ = write!(s, ",\"ok\":{ok},\"message\":");
    push_escaped(s, message);
    s.push_str("}\n");
}

/// Find the value slice immediately following `"key" :` (ensuring key boundary precedes `"`).
fn find_json_value<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let kbytes = key.as_bytes();
    let mut pos = 0usize;

    while pos + kbytes.len() + 2 < bytes.len() {
        let rel = json[pos..].find('"')?;
        let q = pos + rel;
        let key_start = q + 1;
        let key_end = key_start + kbytes.len();
        if key_end < bytes.len() && &bytes[key_start..key_end] == kbytes && bytes[key_end] == b'"' {
            // Ensure this `"` is a key delimiter (preceded by `{`, `,`, or whitespace), not inside a value
            let prev = bytes[..q]
                .iter()
                .rev()
                .find(|&&b| !b.is_ascii_whitespace())
                .copied();
            if matches!(prev, Some(b'{') | Some(b',')) {
                let rest = json[key_end + 1..].trim_start();
                if let Some(after_colon) = rest.strip_prefix(':') {
                    return Some(after_colon.trim_start());
                }
            }
        }
        pos = key_start;
    }
    None
}

/// Minimal flat/nested JSON string field reader (handles escapes including `\uXXXX`).
pub fn json_str(json: &str, key: &str) -> Option<String> {
    let val = find_json_value(json, key)?;
    let mut chars = val.strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = [0u8; 4];
                    for slot in &mut hex {
                        let ch = chars.next()?;
                        if !ch.is_ascii_hexdigit() {
                            return None;
                        }
                        *slot = ch as u8;
                    }
                    let hex_str = std::str::from_utf8(&hex).ok()?;
                    let code = u32::from_str_radix(hex_str, 16).ok()?;
                    if let Some(decoded) = char::from_u32(code) {
                        out.push(decoded);
                    }
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

/// Read a finite JSON float field (accepts both JSON numbers like `39.46` and quoted floats `"39.46"`).
pub fn json_f64(json: &str, key: &str) -> Option<f64> {
    let val = find_json_value(json, key)?;
    if let Some(quoted) = val.strip_prefix('"') {
        let end = quoted.find('"')?;
        let num = quoted[..end].trim().parse::<f64>().ok()?;
        return num.is_finite().then_some(num);
    }
    let end = val
        .find(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.' | 'e' | 'E'))
        .unwrap_or(val.len());
    if end == 0 {
        return None;
    }
    let num = val[..end].parse::<f64>().ok()?;
    num.is_finite().then_some(num)
}

pub fn json_bool(json: &str, key: &str) -> Option<bool> {
    let rest = find_json_value(json, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub fn parse_server_frame(line: &str) -> Option<ServerFrame> {
    match json_str(line, "type")?.as_str() {
        "ack" => Some(ServerFrame::Ack),
        "ping" => Some(ServerFrame::Ping),
        "refresh_now" => Some(ServerFrame::RefreshNow {
            command_id: json_str(line, "command_id")?,
            include_location: json_bool(line, "include_location").unwrap_or(true),
        }),
        "wake_on_lan" => Some(ServerFrame::WakeOnLan {
            command_id: json_str(line, "command_id")?,
            mac_address: json_str(line, "mac_address")?,
            broadcast_ip: json_str(line, "broadcast_ip"),
        }),
        "self_update" => Some(ServerFrame::SelfUpdate {
            command_id: json_str(line, "command_id")?,
            path: json_str(line, "path")?,
            sha256: json_str(line, "sha256")?,
            signature: json_str(line, "signature"),
        }),
        "power_command" => {
            let command_id = json_str(line, "command_id")?;
            let action = match json_str(line, "action")?.as_str() {
                "shutdown" => PowerAction::Shutdown,
                "reboot" => PowerAction::Reboot,
                "suspend" => PowerAction::Suspend,
                "force_shutdown" => PowerAction::ForceShutdown,
                "force_reboot" => PowerAction::ForceReboot,
                _ => return None,
            };
            Some(ServerFrame::PowerCommand { command_id, action })
        }
        _ => None,
    }
}

pub fn parse_mac(mac: &str) -> Result<[u8; 6], &'static str> {
    let mut bytes = [0u8; 6];
    let mut count = 0;
    for part in mac.split([':', '-']) {
        if count >= 6 || part.len() != 2 {
            return Err("MAC address must have 6 two-digit hex octets");
        }
        bytes[count] = u8::from_str_radix(part, 16).map_err(|_| "invalid hex in MAC")?;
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

pub fn build_wol_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut pkt = [0u8; 102];
    pkt[..6].fill(0xFF);
    for i in 0..16 {
        let off = 6 + i * 6;
        pkt[off..off + 6].copy_from_slice(&mac);
    }
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_server_frames() {
        assert_eq!(
            parse_server_frame(r#"{"type":"ack","server_time":123}"#),
            Some(ServerFrame::Ack)
        );
        assert_eq!(
            parse_server_frame(r#"{"type":"ping","timestamp":123}"#),
            Some(ServerFrame::Ping)
        );
        assert_eq!(
            parse_server_frame(
                r#"{"type":"power_command","command_id":"cmd-1","action":"force_reboot"}"#
            ),
            Some(ServerFrame::PowerCommand {
                command_id: "cmd-1".into(),
                action: PowerAction::ForceReboot,
            })
        );
        assert_eq!(
            parse_server_frame(
                r#"{"type":"self_update","command_id":"cmd-2","path":"/api/v1/agent/binary/x86_64","sha256":"abc","signature":"deadbeef"}"#
            ),
            Some(ServerFrame::SelfUpdate {
                command_id: "cmd-2".into(),
                path: "/api/v1/agent/binary/x86_64".into(),
                sha256: "abc".into(),
                signature: Some("deadbeef".into()),
            })
        );
    }

    #[test]
    fn json_extractors_handle_quotes_escapes_and_boundaries() {
        let doc = r#"{"note":"fake \"type\":\"ack\"","type":"ping","lat":"39.4676","lon":-0.3771,"city":"Val\u00e8ncia"}"#;
        assert_eq!(json_str(doc, "type").as_deref(), Some("ping"));
        assert_eq!(json_str(doc, "city").as_deref(), Some("València"));
        assert!((json_f64(doc, "lat").unwrap() - 39.4676).abs() < 1e-6);
        assert!((json_f64(doc, "lon").unwrap() - -0.3771).abs() < 1e-6);
    }

    #[test]
    fn encodes_command_result_safely() {
        let mut buf = String::new();
        encode_command_result_into(&mut buf, "cmd-9", false, "err \"quoted\"\nline2");
        assert_eq!(
            buf,
            "{\"type\":\"command_result\",\"command_id\":\"cmd-9\",\"ok\":false,\"message\":\"err \\\"quoted\\\"\\nline2\"}\n"
        );
    }
}
