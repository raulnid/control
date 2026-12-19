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
}

/// Telemetry snapshot sent by an agent over the HTTP stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryPayload {
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub agent_version: String,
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
}

/// Full device record exposed to the Web UI and persisted on the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub kind: DeviceKind,
    pub os: String,
    pub arch: String,
    pub agent_version: String,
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

impl DeviceRecord {
    /// Effective location shown on the map: manual pin takes priority over auto location.
    pub fn effective_location(&self) -> Option<&LocationInfo> {
        self.pinned_location.as_ref().or(self.auto_location.as_ref())
    }
}

/// Events streamed from API -> Web UI via SSE (`GET /api/v1/events`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent {
    Snapshot {
        devices: Vec<DeviceRecord>,
    },
    DeviceUpdated {
        device: DeviceRecord,
    },
    DeviceRemoved {
        device_id: String,
    },
    CommandAck {
        device_id: String,
        command_id: String,
        ok: bool,
        message: String,
    },
}

/// Parse a MAC address in `AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF` format.
pub fn parse_mac(mac: &str) -> Result<[u8; 6], &'static str> {
    let parts: Vec<&str> = mac.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 {
        return Err("MAC address must have 6 octets");
    }
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        bytes[i] = u8::from_str_radix(part, 16).map_err(|_| "invalid hex octet in MAC address")?;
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
