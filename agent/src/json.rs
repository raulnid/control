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

#[derive(Debug)]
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

pub fn encode_telemetry_frame(kind: &str, p: &TelemetryPayload) -> String {
    let mut s = String::with_capacity(512);
    s.push_str("{\"type\":\"");
    s.push_str(kind);
    s.push_str("\",\"device_id\":");
    push_escaped(&mut s, &p.device_id);
    s.push_str(",\"hostname\":");
    push_escaped(&mut s, &p.hostname);
    s.push_str(",\"os\":");
    push_escaped(&mut s, &p.os);
    s.push_str(",\"arch\":");
    push_escaped(&mut s, p.arch);
    s.push_str(",\"agent_version\":");
    push_escaped(&mut s, p.agent_version);
    if let Some(sha) = &p.binary_sha256 {
        s.push_str(",\"binary_sha256\":");
        push_escaped(&mut s, sha);
    }
    if let Some(k) = &p.kernel {
        s.push_str(",\"kernel\":");
        push_escaped(&mut s, k);
    }
    if let Some(m) = &p.model {
        s.push_str(",\"model\":");
        push_escaped(&mut s, m);
    }
    s.push_str(",\"default_kind\":\"");
    s.push_str(p.default_kind.as_str());
    s.push('"');

    if let Some(n) = &p.network {
        s.push_str(",\"network\":{\"local_ip\":");
        push_escaped(&mut s, &n.local_ip);
        s.push_str(",\"interface\":");
        push_escaped(&mut s, &n.interface);
        s.push_str(",\"connection_kind\":\"");
        s.push_str(n.connection_kind.as_str());
        s.push('"');
        if let Some(ssid) = &n.ssid {
            s.push_str(",\"ssid\":");
            push_escaped(&mut s, ssid);
        }
        if let Some(mac) = &n.mac_address {
            s.push_str(",\"mac_address\":");
            push_escaped(&mut s, mac);
        }
        if let Some(bcast) = &n.broadcast_ip {
            s.push_str(",\"broadcast_ip\":");
            push_escaped(&mut s, bcast);
        }
        if let Some(sub) = &n.subnet_prefix {
            s.push_str(",\"subnet_prefix\":");
            push_escaped(&mut s, sub);
        }
        if let Some(vpn) = &n.vpn_ip {
            s.push_str(",\"vpn_ip\":");
            push_escaped(&mut s, vpn);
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
        if let Some(w) = b.power_watts {
            let _ = write!(s, ",\"power_watts\":{w:.1}");
        }
        s.push('}');
    }

    if let Some(l) = &p.location {
        let _ = write!(s, ",\"location\":{{\"lat\":{:.6},\"lng\":{:.6}", l.lat, l.lng);
        if let Some(acc) = l.accuracy_m {
            let _ = write!(s, ",\"accuracy_m\":{acc:.1}");
        }
        if let Some(lbl) = &l.label {
            s.push_str(",\"label\":");
            push_escaped(&mut s, lbl);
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
    if let Some(load) = p.footprint.load_avg_1m {
        let _ = write!(s, ",\"load_avg_1m\":{load:.2}");
    }
    if let Some(cpu) = p.footprint.cpu_percent {
        let _ = write!(s, ",\"cpu_percent\":{cpu:.1}");
    }
    if let Some(temp) = p.footprint.temp_celsius {
        let _ = write!(s, ",\"temp_celsius\":{temp:.1}");
    }
    if let Some(mu) = p.footprint.mem_used_mib {
        let _ = write!(s, ",\"mem_used_mib\":{mu}");
    }
    if let Some(mt) = p.footprint.mem_total_mib {
        let _ = write!(s, ",\"mem_total_mib\":{mt}");
    }
    if let Some(du) = p.footprint.disk_used_gib {
        let _ = write!(s, ",\"disk_used_gib\":{du:.1}");
    }
    if let Some(dt) = p.footprint.disk_total_gib {
        let _ = write!(s, ",\"disk_total_gib\":{dt:.1}");
    }
    let _ = write!(s, "}},\"timestamp\":{}}}\n", p.timestamp);
    s
}

pub fn encode_heartbeat(timestamp: u64, rss_kib: u64) -> String {
    format!("{{\"type\":\"heartbeat\",\"timestamp\":{timestamp},\"rss_kib\":{rss_kib}}}\n")
}

pub fn encode_command_result(command_id: &str, ok: bool, message: &str) -> String {
    let mut s = String::with_capacity(128);
    s.push_str("{\"type\":\"command_result\",\"command_id\":");
    push_escaped(&mut s, command_id);
    let _ = write!(s, ",\"ok\":{ok},\"message\":");
    push_escaped(&mut s, message);
    s.push_str("}\n");
    s
}

/// Minimal flat/nested JSON string field reader (handles escapes).
pub fn json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let mut search = json;
    while let Some(idx) = search.find(&pat) {
        let rest = search[idx + pat.len()..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val = after_colon.trim_start();
            if let Some(mut chars) = val.strip_prefix('"').map(str::chars) {
                let mut out = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => return Some(out),
                        '\\' => {
                            if let Some(esc) = chars.next() {
                                match esc {
                                    '"' => out.push('"'),
                                    '\\' => out.push('\\'),
                                    'n' => out.push('\n'),
                                    'r' => out.push('\r'),
                                    't' => out.push('\t'),
                                    other => out.push(other),
                                }
                            }
                        }
                        c => out.push(c),
                    }
                }
            }
        }
        search = &search[idx + pat.len()..];
    }
    None
}

pub fn json_f64(json: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{key}\"");
    let mut search = json;
    while let Some(idx) = search.find(&pat) {
        let rest = search[idx + pat.len()..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            let val = after_colon.trim_start();
            let end = val
                .find(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.' | 'e' | 'E'))
                .unwrap_or(val.len());
            if end > 0 {
                if let Ok(num) = val[..end].parse::<f64>() {
                    return Some(num);
                }
            }
        }
        search = &search[idx + pat.len()..];
    }
    None
}

pub fn json_bool(json: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\"");
    let idx = json.find(&pat)?;
    let rest = json[idx + pat.len()..].trim_start().strip_prefix(':')?.trim_start();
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
    for part in mac.split(|c| c == ':' || c == '-') {
        if count >= 6 {
            return Err("MAC address must have 6 octets");
        }
        bytes[count] = u8::from_str_radix(part, 16).map_err(|_| "invalid hex in MAC")?;
        count += 1;
    }
    if count != 6 {
        return Err("MAC address must have 6 octets");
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
