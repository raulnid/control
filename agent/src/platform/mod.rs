use crate::json::{
    AgentFootprint, BatteryInfo, DeviceKind, LocationInfo, NetworkInfo, PowerAction,
    build_wol_packet, parse_mac,
};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(not(target_os = "linux"))]
mod fallback;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(not(target_os = "linux"))]
use fallback as imp;
#[cfg(target_os = "linux")]
use linux as imp;

#[derive(Debug, Clone)]
pub struct WifiAccessPoint {
    pub mac_address: String,
    pub signal_strength: Option<i32>,
    pub frequency: Option<u32>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn device_id() -> String {
    imp::device_id()
}

pub fn hostname() -> String {
    imp::hostname()
}

pub fn os_name() -> String {
    imp::os_name()
}

pub fn kernel_release() -> Option<String> {
    imp::kernel_release()
}

pub fn hardware_model() -> Option<String> {
    imp::hardware_model()
}

pub fn detect_device_kind(has_battery: bool) -> DeviceKind {
    imp::detect_device_kind(has_battery)
}

pub fn collect_network() -> Option<NetworkInfo> {
    imp::collect_network()
}

pub fn collect_battery() -> Option<BatteryInfo> {
    imp::collect_battery()
}

pub fn collect_footprint() -> AgentFootprint {
    imp::collect_footprint()
}

pub fn collect_os_location() -> Option<LocationInfo> {
    imp::collect_os_location()
}

pub fn scan_wifi_aps() -> Vec<WifiAccessPoint> {
    imp::scan_wifi_aps()
}

pub fn lock_memory_for_crash_resilience() {
    imp::lock_memory_for_crash_resilience();
}

pub fn trigger_power_action(action: PowerAction, dry_run: bool) -> Result<String, String> {
    if dry_run {
        return Ok(format!("[dry-run] would execute power action: {action:?}"));
    }
    imp::trigger_power_action(action)
}

/// Only allow LAN-scoped IPv4 broadcast targets (reject loopback, unspecified, multicast, public unicast).
fn is_safe_wol_target(ip: Ipv4Addr) -> bool {
    ip == Ipv4Addr::BROADCAST || ip.is_private() || ip.is_link_local()
}

pub fn send_wol(mac_str: &str, broadcast_ip: Option<&str>) -> Result<String, String> {
    let mac = parse_mac(mac_str).map_err(|e| e.to_string())?;
    let packet = build_wol_packet(mac);

    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("bind udp failed: {e}"))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("SO_BROADCAST failed: {e}"))?;

    let mut targets = Vec::with_capacity(2);
    if let Some(bcast) = broadcast_ip
        && let Ok(ip) = bcast.parse::<Ipv4Addr>()
        && is_safe_wol_target(ip)
    {
        targets.push(ip);
    }
    if !targets.contains(&Ipv4Addr::BROADCAST) {
        targets.push(Ipv4Addr::BROADCAST);
    }

    let mut sent_to = Vec::new();
    for ip in targets {
        for port in [9u16, 7u16] {
            let addr = SocketAddrV4::new(ip, port);
            if sock.send_to(&packet, addr).is_ok() && port == 9 {
                sent_to.push(ip.to_string());
            }
        }
    }

    if sent_to.is_empty() {
        return Err("failed to send WoL magic packet to any broadcast target".to_string());
    }
    Ok(format!(
        "sent WoL magic packet for {mac_str} via {}",
        sent_to.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn now_unix_secs_returns_modern_monotonic_timestamp() {
        let t1 = now_unix_secs();
        let t2 = now_unix_secs();
        assert!(t1 > 1_700_000_000);
        assert!(t2 >= t1);
    }

    #[test]
    fn host_identity_wrappers_return_non_empty_consistent_values() {
        assert!(!device_id().is_empty());
        assert_eq!(device_id(), device_id());
        assert!(!hostname().is_empty());
        assert_eq!(hostname(), hostname());
        assert!(!os_name().is_empty());
        assert_eq!(os_name(), os_name());
        assert_eq!(kernel_release(), kernel_release());
        assert_eq!(hardware_model(), hardware_model());
    }

    #[test]
    fn detect_device_kind_wrapper_handles_battery_flag() {
        let k_true = detect_device_kind(true);
        let k_false = detect_device_kind(false);
        assert_eq!(k_true, detect_device_kind(true));
        assert_eq!(k_false, detect_device_kind(false));
    }

    #[test]
    fn collectors_and_memory_lock_run_safely() {
        let _ = collect_network();
        let _ = collect_network();
        let _ = collect_battery();
        let _ = collect_battery();
        let f1 = collect_footprint();
        let f2 = collect_footprint();
        assert!(f2.uptime_secs >= f1.uptime_secs);
        let _ = collect_os_location();
        let _ = collect_os_location();
        let _ = scan_wifi_aps();
        let _ = scan_wifi_aps();
        lock_memory_for_crash_resilience();
        lock_memory_for_crash_resilience();
    }

    #[test]
    fn trigger_power_action_dry_run_covers_all_actions_safely() {
        for action in [
            PowerAction::Shutdown,
            PowerAction::Reboot,
            PowerAction::Suspend,
            PowerAction::ForceShutdown,
            PowerAction::ForceReboot,
        ] {
            let msg = trigger_power_action(action, true).unwrap();
            assert!(msg.contains("[dry-run]"));
        }
    }

    #[test]
    fn is_safe_wol_target_allows_lan_and_rejects_public_or_loopback() {
        assert!(is_safe_wol_target(Ipv4Addr::BROADCAST));
        assert!(is_safe_wol_target(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(is_safe_wol_target(Ipv4Addr::new(10, 0, 0, 255)));
        assert!(is_safe_wol_target(Ipv4Addr::new(169, 254, 1, 255)));

        assert!(!is_safe_wol_target(Ipv4Addr::LOCALHOST));
        assert!(!is_safe_wol_target(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_safe_wol_target(Ipv4Addr::new(224, 0, 0, 1)));
    }

    #[test]
    fn send_wol_rejects_invalid_macs_and_handles_valid_mac() {
        assert!(send_wol("00:00:00:00:00:00", None).is_err());
        assert!(send_wol("FF:FF:FF:FF:FF:FF", Some("192.168.1.255")).is_err());
        assert!(send_wol("bad-mac", None).is_err());
        // Valid unicast MAC: may succeed or fail with EACCES/ENETUNREACH in networkless sandbox, must not panic
        let _ = send_wol("D8:BB:C1:4A:90:12", Some("192.168.1.255"));
        let _ = send_wol("D8:BB:C1:4A:90:12", Some("8.8.8.8"));
    }
}
