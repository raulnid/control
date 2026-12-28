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

    // --- DeviceKind::as_str (2 tests) ---
    #[test]
    fn device_kind_as_str_primary_variants() {
        assert_eq!(DeviceKind::Desktop.as_str(), "desktop");
        assert_eq!(DeviceKind::Laptop.as_str(), "laptop");
        assert_eq!(DeviceKind::Server.as_str(), "server");
    }

    #[test]
    fn device_kind_as_str_compact_variants() {
        assert_eq!(DeviceKind::Sbc.as_str(), "sbc");
        assert_eq!(DeviceKind::Tablet.as_str(), "tablet");
    }

    // --- ConnectionKind::as_str (2 tests) ---
    #[test]
    fn connection_kind_as_str_wired_and_wifi() {
        assert_eq!(ConnectionKind::Wifi.as_str(), "wifi");
        assert_eq!(ConnectionKind::Ethernet.as_str(), "ethernet");
    }

    #[test]
    fn connection_kind_as_str_cellular() {
        assert_eq!(ConnectionKind::Cellular.as_str(), "cellular");
    }

    // --- BatteryStatus::as_str (2 tests) ---
    #[test]
    fn battery_status_as_str_active_states() {
        assert_eq!(BatteryStatus::Charging.as_str(), "charging");
        assert_eq!(BatteryStatus::Discharging.as_str(), "discharging");
        assert_eq!(BatteryStatus::Full.as_str(), "full");
    }

    #[test]
    fn battery_status_as_str_idle_states() {
        assert_eq!(BatteryStatus::NotCharging.as_str(), "not_charging");
        assert_eq!(BatteryStatus::Unknown.as_str(), "unknown");
    }

    // --- LocationSource::as_str (2 tests) ---
    #[test]
    fn location_source_as_str_hardware_and_network() {
        assert_eq!(LocationSource::Gps.as_str(), "gps");
        assert_eq!(LocationSource::WifiWps.as_str(), "wifi_wps");
        assert_eq!(LocationSource::OsLocation.as_str(), "os_location");
    }

    #[test]
    fn location_source_as_str_fallback_and_manual() {
        assert_eq!(LocationSource::IpGeo.as_str(), "ip_geo");
        assert_eq!(LocationSource::Manual.as_str(), "manual");
    }

    // --- push_escaped (2 tests) ---
    #[test]
    fn push_escaped_handles_plain_and_special_chars() {
        let mut s = String::new();
        push_escaped(&mut s, "a\"b\\c\nd\re\tf");
        assert_eq!(s, "\"a\\\"b\\\\c\\nd\\re\\tf\"");
    }

    #[test]
    fn push_escaped_encodes_control_chars_as_unicode_escapes() {
        let mut s = String::new();
        push_escaped(&mut s, "\x00\x1fhi");
        assert_eq!(s, "\"\\u0000\\u001fhi\"");
    }

    // --- encode_telemetry_frame_into (2 tests) ---
    #[test]
    fn encode_telemetry_minimal_payload_omits_optional_fields() {
        let p = TelemetryPayload {
            device_id: "dev-1".into(),
            hostname: "host1".into(),
            os: "Linux".into(),
            arch: "x86_64",
            agent_version: "0.1.0",
            binary_sha256: None,
            kernel: None,
            model: None,
            default_kind: DeviceKind::Server,
            network: None,
            battery: None,
            location: None,
            footprint: AgentFootprint {
                rss_kib: 1800,
                uptime_secs: 42,
                load_avg_1m: None,
                cpu_percent: Some(f32::NAN), // non-finite omitted
                temp_celsius: Some(f32::INFINITY),
                mem_used_mib: None,
                mem_total_mib: None,
                disk_used_gib: None,
                disk_total_gib: None,
            },
            timestamp: 1000,
        };
        let mut buf = String::from("stale");
        encode_telemetry_frame_into(&mut buf, "hello", &p);
        assert!(buf.starts_with("{\"type\":\"hello\""));
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains("cpu_percent"));
        assert!(!buf.contains("temp_celsius"));
        assert!(!buf.contains("\"network\""));
        assert_eq!(json_str(&buf, "device_id").as_deref(), Some("dev-1"));
    }

    #[test]
    fn encode_telemetry_full_payload_includes_all_nested_sections() {
        let p = TelemetryPayload {
            device_id: "dev-2".into(),
            hostname: "laptop".into(),
            os: "Arch Linux".into(),
            arch: "x86_64",
            agent_version: "0.1.0",
            binary_sha256: Some("aa".repeat(32)),
            kernel: Some("6.12".into()),
            model: Some("ThinkPad".into()),
            default_kind: DeviceKind::Laptop,
            network: Some(NetworkInfo {
                local_ip: "192.168.1.5".into(),
                interface: "wlan0".into(),
                connection_kind: ConnectionKind::Wifi,
                ssid: Some("Home \"5G\"".into()),
                mac_address: Some("AA:BB:CC:DD:EE:FF".into()),
                broadcast_ip: Some("192.168.1.255".into()),
                subnet_prefix: Some("192.168.1.0/24".into()),
                vpn_ip: Some("10.0.0.2 (wg0)".into()),
            }),
            battery: Some(BatteryInfo {
                percent: 85,
                status: BatteryStatus::Charging,
                power_watts: Some(15.2),
            }),
            location: Some(LocationInfo {
                lat: 40.4168,
                lng: -3.7038,
                accuracy_m: Some(20.0),
                label: Some("Madrid".into()),
                source: LocationSource::WifiWps,
                updated_at: 999,
            }),
            footprint: AgentFootprint {
                rss_kib: 1500,
                uptime_secs: 3600,
                load_avg_1m: Some(0.5),
                cpu_percent: Some(12.3),
                temp_celsius: Some(45.6),
                mem_used_mib: Some(2048),
                mem_total_mib: Some(16384),
                disk_used_gib: Some(50.5),
                disk_total_gib: Some(500.0),
            },
            timestamp: 12345,
        };
        let mut buf = String::new();
        encode_telemetry_frame_into(&mut buf, "telemetry", &p);
        assert_eq!(json_str(&buf, "type").as_deref(), Some("telemetry"));
        assert_eq!(json_str(&buf, "ssid").as_deref(), Some("Home \"5G\""));
        assert_eq!(json_str(&buf, "label").as_deref(), Some("Madrid"));
        assert!(buf.contains("\"power_watts\":15.2"));
        assert!(buf.contains("\"mem_used_mib\":2048"));
        assert!(buf.contains("\"disk_total_gib\":500.0"));
    }

    // --- encode_heartbeat_into (2 tests) ---
    #[test]
    fn encode_heartbeat_produces_valid_ndjson() {
        let mut buf = String::new();
        encode_heartbeat_into(&mut buf, 1700000000, 1650);
        assert_eq!(
            buf,
            "{\"type\":\"heartbeat\",\"timestamp\":1700000000,\"rss_kib\":1650}\n"
        );
    }

    #[test]
    fn encode_heartbeat_clears_previous_buffer_contents() {
        let mut buf = String::from("leftover data");
        encode_heartbeat_into(&mut buf, 0, 0);
        assert_eq!(
            buf,
            "{\"type\":\"heartbeat\",\"timestamp\":0,\"rss_kib\":0}\n"
        );
    }

    // --- encode_command_result_into (2 tests) ---
    #[test]
    fn encodes_command_result_safely() {
        let mut buf = String::new();
        encode_command_result_into(&mut buf, "cmd-9", false, "err \"quoted\"\nline2");
        assert_eq!(
            buf,
            "{\"type\":\"command_result\",\"command_id\":\"cmd-9\",\"ok\":false,\"message\":\"err \\\"quoted\\\"\\nline2\"}\n"
        );
    }

    #[test]
    fn encodes_command_result_success_clears_buffer() {
        let mut buf = String::from("garbage");
        encode_command_result_into(&mut buf, "cmd-ok", true, "done");
        assert_eq!(
            buf,
            "{\"type\":\"command_result\",\"command_id\":\"cmd-ok\",\"ok\":true,\"message\":\"done\"}\n"
        );
    }

    // --- find_json_value (2 tests) ---
    #[test]
    fn find_json_value_locates_top_and_nested_keys() {
        let doc = r#"{"outer": {"inner": 42}, "flag": true}"#;
        assert!(find_json_value(doc, "inner").unwrap().starts_with("42"));
        assert!(find_json_value(doc, "flag").unwrap().starts_with("true"));
    }

    #[test]
    fn find_json_value_ignores_keys_inside_string_values() {
        let doc = r#"{"msg":"\"type\":\"evil\"","type":"real"}"#;
        assert!(
            find_json_value(doc, "type")
                .unwrap()
                .starts_with("\"real\"")
        );
        assert!(find_json_value(doc, "missing").is_none());
    }

    // --- json_str (2 tests) ---
    #[test]
    fn json_extractors_handle_quotes_escapes_and_boundaries() {
        let doc = r#"{"note":"fake \"type\":\"ack\"","type":"ping","city":"Val\u00e8ncia","path":"a\\b\/c\t\r\n"}"#;
        assert_eq!(json_str(doc, "type").as_deref(), Some("ping"));
        assert_eq!(json_str(doc, "city").as_deref(), Some("València"));
        assert_eq!(json_str(doc, "path").as_deref(), Some("a\\b/c\t\r\n"));
    }

    #[test]
    fn json_str_rejects_non_string_and_truncated_escapes() {
        assert!(json_str(r#"{"n":123}"#, "n").is_none());
        assert!(json_str(r#"{"bad":"\u12"}"#, "bad").is_none());
        assert!(json_str(r#"{"unterminated":"abc}"#, "unterminated").is_none());
    }

    // --- json_f64 (2 tests) ---
    #[test]
    fn json_f64_parses_numbers_and_quoted_floats() {
        let doc = r#"{"lat":"39.4676","lon":-0.3771,"sci":1.5e2}"#;
        assert!((json_f64(doc, "lat").unwrap() - 39.4676).abs() < 1e-6);
        assert!((json_f64(doc, "lon").unwrap() - -0.3771).abs() < 1e-6);
        assert!((json_f64(doc, "sci").unwrap() - 150.0).abs() < 1e-6);
    }

    #[test]
    fn json_f64_rejects_non_numeric_and_nan() {
        assert!(json_f64(r#"{"lat":"NaN"}"#, "lat").is_none());
        assert!(json_f64(r#"{"lat":"abc"}"#, "lat").is_none());
        assert!(json_f64(r#"{"lat":true}"#, "lat").is_none());
        assert!(json_f64(r#"{}"#, "lat").is_none());
    }

    // --- json_bool (2 tests) ---
    #[test]
    fn json_bool_parses_true_and_false() {
        assert_eq!(json_bool(r#"{"a":true,"b":false}"#, "a"), Some(true));
        assert_eq!(json_bool(r#"{"a":true,"b":false}"#, "b"), Some(false));
    }

    #[test]
    fn json_bool_rejects_strings_and_numbers() {
        assert_eq!(json_bool(r#"{"a":"true","b":1}"#, "a"), None);
        assert_eq!(json_bool(r#"{"a":"true","b":1}"#, "b"), None);
        assert_eq!(json_bool(r#"{}"#, "missing"), None);
    }

    // --- parse_server_frame (3 tests) ---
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
                r#"{"type":"refresh_now","command_id":"c1","include_location":false}"#
            ),
            Some(ServerFrame::RefreshNow {
                command_id: "c1".into(),
                include_location: false,
            })
        );
        assert_eq!(
            parse_server_frame(
                r#"{"type":"wake_on_lan","command_id":"c2","mac_address":"AA:BB:CC:DD:EE:FF","broadcast_ip":"192.168.1.255"}"#
            ),
            Some(ServerFrame::WakeOnLan {
                command_id: "c2".into(),
                mac_address: "AA:BB:CC:DD:EE:FF".into(),
                broadcast_ip: Some("192.168.1.255".into()),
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
    fn parses_all_five_power_actions() {
        for (wire, expected) in [
            ("shutdown", PowerAction::Shutdown),
            ("reboot", PowerAction::Reboot),
            ("suspend", PowerAction::Suspend),
            ("force_shutdown", PowerAction::ForceShutdown),
            ("force_reboot", PowerAction::ForceReboot),
        ] {
            let line = format!(r#"{{"type":"power_command","command_id":"c","action":"{wire}"}}"#);
            assert_eq!(
                parse_server_frame(&line),
                Some(ServerFrame::PowerCommand {
                    command_id: "c".into(),
                    action: expected,
                })
            );
        }
    }

    #[test]
    fn parse_server_frame_rejects_unknown_and_incomplete_frames() {
        assert!(parse_server_frame(r#"{"type":"unknown"}"#).is_none());
        assert!(
            parse_server_frame(r#"{"type":"power_command","command_id":"c","action":"nuke"}"#)
                .is_none()
        );
        assert!(parse_server_frame(r#"{"type":"self_update","command_id":"c"}"#).is_none());
        assert!(parse_server_frame("not json").is_none());
    }

    // --- parse_mac (2 tests) ---
    #[test]
    fn agent_parse_mac_accepts_valid_formats() {
        assert_eq!(
            parse_mac("11:22:33:44:55:66").unwrap(),
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
        );
        assert_eq!(
            parse_mac("aa-bb-cc-dd-ee-ff").unwrap(),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
        );
    }

    #[test]
    fn agent_parse_mac_rejects_invalid_zero_and_broadcast() {
        assert!(parse_mac("00:00:00:00:00:00").is_err());
        assert!(parse_mac("ff:ff:ff:ff:ff:ff").is_err());
        assert!(parse_mac("11:22:33").is_err());
        assert!(parse_mac("11:22:33:44:55:GG").is_err());
    }

    // --- build_wol_packet (2 tests) ---
    #[test]
    fn agent_build_wol_packet_layout() {
        let mac = [1, 2, 3, 4, 5, 6];
        let pkt = build_wol_packet(mac);
        assert_eq!(&pkt[..6], &[0xff; 6]);
        assert_eq!(&pkt[6..12], &mac);
        assert_eq!(&pkt[96..102], &mac);
    }

    #[test]
    fn agent_build_wol_packet_repeats_exact_mac() {
        let mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let pkt = build_wol_packet(mac);
        for chunk in pkt[6..].as_chunks::<6>().0 {
            assert_eq!(chunk, &mac);
        }
    }
}
