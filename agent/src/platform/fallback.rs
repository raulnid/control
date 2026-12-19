//! Cross-platform fallback stub (ready for future macOS CoreLocation / Windows WinRT adapters).

use control_shared::{
    AgentFootprint, BatteryInfo, DeviceKind, LocationInfo, NetworkInfo, PowerAction,
};

pub fn device_id() -> String {
    format!("dev-{}", hostname())
}

pub fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "device".to_string())
}

pub fn os_name() -> String {
    std::env::consts::OS.to_string()
}

pub fn detect_device_kind(has_battery: bool) -> DeviceKind {
    if has_battery {
        DeviceKind::Laptop
    } else {
        DeviceKind::Desktop
    }
}

pub fn collect_network() -> Option<NetworkInfo> {
    None
}

pub fn collect_battery() -> Option<BatteryInfo> {
    None
}

pub fn collect_footprint() -> AgentFootprint {
    AgentFootprint {
        rss_kib: 0,
        uptime_secs: 0,
        load_avg_1m: None,
    }
}

use super::WifiAccessPoint;

pub async fn collect_os_location() -> Option<LocationInfo> {
    None
}

pub async fn scan_wifi_aps() -> Vec<WifiAccessPoint> {
    Vec::new()
}

pub fn lock_memory_for_crash_resilience() {}

pub fn trigger_power_action(action: PowerAction) -> Result<String, String> {
    Err(format!(
        "power action {action:?} is not yet implemented for {}",
        std::env::consts::OS
    ))
}
