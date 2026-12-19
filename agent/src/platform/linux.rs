use crate::json::{
    AgentFootprint, BatteryInfo, BatteryStatus, ConnectionKind, DeviceKind, LocationInfo,
    LocationSource, NetworkInfo, PowerAction, json_f64,
};
use std::ffi::CStr;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use super::{WifiAccessPoint, now_unix_secs};

pub fn device_id() -> String {
    let raw = fs::read_to_string("/etc/machine-id")
        .or_else(|_| fs::read_to_string("/var/lib/dbus/machine-id"))
        .unwrap_or_else(|_| hostname());
    let trimmed = raw.trim();
    if trimmed.len() >= 16 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return format!("dev-{}", &trimmed[..12]);
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in trimmed.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("dev-{hash:012x}")
}

pub fn hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "linux-host".to_string())
}

pub fn os_name() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
                return val.trim_matches('"').trim().to_string();
            }
        }
    }
    "Linux".to_string()
}

pub fn kernel_release() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn hardware_model() -> Option<String> {
    if let Ok(m) = fs::read_to_string("/proc/device-tree/model") {
        let trimmed = m.trim_matches('\0').trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    let name = fs::read_to_string("/sys/class/dmi/id/product_name")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| {
            !s.is_empty()
                && !s.eq_ignore_ascii_case("System Product Name")
                && !s.eq_ignore_ascii_case("To be filled by O.E.M.")
                && !s.eq_ignore_ascii_case("Default string")
        });
    if name.is_some() {
        return name;
    }
    fs::read_to_string("/sys/class/dmi/id/board_name")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("Default string"))
}

pub fn detect_device_kind(has_battery: bool) -> DeviceKind {
    if let Ok(model) = fs::read_to_string("/proc/device-tree/model") {
        let lower = model.to_ascii_lowercase();
        if lower.contains("raspberry")
            || lower.contains("orange pi")
            || lower.contains("jetson")
            || lower.contains("radxa")
            || lower.contains("beagle")
        {
            return DeviceKind::Sbc;
        }
    }

    if let Ok(chassis) = fs::read_to_string("/sys/class/dmi/id/chassis_type") {
        if let Ok(code) = chassis.trim().parse::<u16>() {
            return match code {
                8 | 9 | 10 | 11 | 14 | 31 | 32 => DeviceKind::Laptop,
                17 | 23 | 25 | 28 | 29 => DeviceKind::Server,
                30 => DeviceKind::Tablet,
                3 | 4 | 5 | 6 | 7 | 13 | 15 | 16 | 35 => DeviceKind::Desktop,
                _ => {
                    if has_battery {
                        DeviceKind::Laptop
                    } else {
                        DeviceKind::Desktop
                    }
                }
            };
        }
    }

    if has_battery {
        DeviceKind::Laptop
    } else {
        DeviceKind::Desktop
    }
}

pub fn collect_network() -> Option<NetworkInfo> {
    let iface = default_route_interface()?;
    let (local_ip, broadcast_ip, subnet_prefix) = interface_ipv4_details(&iface)
        .or_else(|| {
            udp_local_ip().map(|ip| {
                let octets = ip.octets();
                (
                    ip.to_string(),
                    Some(format!("{}.{}.{}.255", octets[0], octets[1], octets[2])),
                    Some(format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2])),
                )
            })
        })?;

    let mac_address = fs::read_to_string(format!("/sys/class/net/{iface}/address"))
        .ok()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s != "00:00:00:00:00:00" && !s.is_empty());

    let is_wifi = Path::new(&format!("/sys/class/net/{iface}/wireless")).exists()
        || Path::new(&format!("/sys/class/net/{iface}/phy80211")).exists();

    let (connection_kind, ssid) = if is_wifi {
        (ConnectionKind::Wifi, read_wifi_ssid(&iface))
    } else if iface.starts_with("ww") || iface.starts_with("rmnet") {
        (ConnectionKind::Cellular, None)
    } else {
        (ConnectionKind::Ethernet, None)
    };

    let vpn_ip = find_vpn_ipv4(&iface);

    Some(NetworkInfo {
        local_ip,
        interface: iface,
        connection_kind,
        ssid,
        mac_address,
        broadcast_ip,
        subnet_prefix,
        vpn_ip,
    })
}

fn find_vpn_ipv4(primary_iface: &str) -> Option<String> {
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return None;
        }
        let mut cur = ifap;
        let mut found = None;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                if (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                    let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                    if name != primary_iface
                        && (name.starts_with("wg")
                            || name.starts_with("tailscale")
                            || name.starts_with("tun")
                            || name.starts_with("zt"))
                    {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        found = Some(format!("{ip} ({name})"));
                        break;
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
        found
    }
}

fn default_route_interface() -> Option<String> {
    let content = fs::read_to_string("/proc/net/route").ok()?;
    let mut best: Option<(u32, String)> = None;

    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let iface = cols.next()?;
        let dest = cols.next()?;
        let _gw = cols.next()?;
        let flags_hex = cols.next()?;
        let _refcnt = cols.next()?;
        let _use = cols.next()?;
        let metric_str = cols.next()?;

        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);

        if dest == "00000000" && (flags & 0x1) != 0 {
            if best.as_ref().is_none_or(|(m, _)| metric < *m) {
                best = Some((metric, iface.to_string()));
            }
        }
    }

    best.map(|(_, iface)| iface)
}

fn interface_ipv4_details(target_iface: &str) -> Option<(String, Option<String>, Option<String>)> {
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return None;
        }

        let mut cur = ifap;
        let mut result = None;

        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                if (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET {
                    let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                    if name == target_iface {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));

                        let mask = if !ifa.ifa_netmask.is_null() {
                            let msin = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                            Some(Ipv4Addr::from(u32::from_be(msin.sin_addr.s_addr)))
                        } else {
                            None
                        };

                        let (bcast, prefix) = if let Some(m) = mask {
                            let ip_u32 = u32::from(ip);
                            let mask_u32 = u32::from(m);
                            let net = Ipv4Addr::from(ip_u32 & mask_u32);
                            let bcast_ip = Ipv4Addr::from(ip_u32 | !mask_u32);
                            let cidr = mask_u32.count_ones();
                            (Some(bcast_ip.to_string()), Some(format!("{net}/{cidr}")))
                        } else {
                            (None, None)
                        };

                        result = Some((ip.to_string(), bcast, prefix));
                        break;
                    }
                }
            }
            cur = ifa.ifa_next;
        }

        libc::freeifaddrs(ifap);
        result
    }
}

fn udp_local_ip() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()? {
        SocketAddr::V4(v4) => Some(*v4.ip()),
        _ => None,
    }
}

fn read_wifi_ssid(iface: &str) -> Option<String> {
    if let Ok(out) = Command::new("iw").args(["dev", iface, "link"]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(ssid) = line.trim().strip_prefix("SSID:") {
                    let s = ssid.trim();
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
        }
    }

    if let Ok(out) = Command::new("iwgetid").args(["-r", iface]).output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }

    if let Ok(out) = Command::new("nmcli")
        .args(["-t", "-f", "ACTIVE,SSID", "dev", "wifi"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(ssid) = line.strip_prefix("yes:") {
                    let s = ssid.trim();
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
        }
    }

    None
}

pub fn collect_battery() -> Option<BatteryInfo> {
    let entries = fs::read_dir("/sys/class/power_supply").ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let kind = fs::read_to_string(path.join("type")).ok()?;
        if kind.trim() != "Battery" {
            continue;
        }
        if let Ok(scope) = fs::read_to_string(path.join("scope")) {
            if scope.trim().eq_ignore_ascii_case("Device") {
                continue;
            }
        }

        let capacity: u8 = fs::read_to_string(path.join("capacity"))
            .ok()
            .and_then(|s| s.trim().parse().ok())?;

        let status = match fs::read_to_string(path.join("status"))
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some("Charging") => BatteryStatus::Charging,
            Some("Discharging") => BatteryStatus::Discharging,
            Some("Full") => BatteryStatus::Full,
            Some("Not charging") => BatteryStatus::NotCharging,
            _ => BatteryStatus::Unknown,
        };

        let power_watts = fs::read_to_string(path.join("power_now"))
            .ok()
            .and_then(|s| s.trim().parse::<f64>().ok())
            .map(|uw| ((uw / 1_000_000.0) * 10.0).round() as f32 / 10.0)
            .or_else(|| {
                let current_ua: f64 = fs::read_to_string(path.join("current_now"))
                    .ok()?
                    .trim()
                    .parse()
                    .ok()?;
                let voltage_uv: f64 = fs::read_to_string(path.join("voltage_now"))
                    .ok()?
                    .trim()
                    .parse()
                    .ok()?;
                let watts = (current_ua * voltage_uv) / 1e12;
                Some((watts * 10.0).round() as f32 / 10.0)
            });

        return Some(BatteryInfo {
            percent: capacity.min(100),
            status,
            power_watts,
        });
    }
    None
}

pub fn collect_footprint() -> AgentFootprint {
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let rss_kib = fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map(|pages| (pages * page_size) / 1024)
        .unwrap_or(0);

    let uptime_secs = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0);

    let load_avg_1m = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f32>().ok());

    let cpu_percent = read_cpu_percent();
    let temp_celsius = read_cpu_temp_celsius();
    let (mem_used_mib, mem_total_mib) = read_mem_mib();
    let (disk_used_gib, disk_total_gib) = read_root_disk_gib();

    AgentFootprint {
        rss_kib,
        uptime_secs,
        load_avg_1m,
        cpu_percent,
        temp_celsius,
        mem_used_mib,
        mem_total_mib,
        disk_used_gib,
        disk_total_gib,
    }
}

fn read_cpu_percent() -> Option<f32> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static PREV_IDLE: AtomicU64 = AtomicU64::new(0);
    static PREV_TOTAL: AtomicU64 = AtomicU64::new(0);

    let stat = fs::read_to_string("/proc/stat").ok()?;
    let line = stat.lines().next()?;
    let mut vals = line.split_whitespace().skip(1).filter_map(|s| s.parse::<u64>().ok());
    let user = vals.next()?;
    let nice = vals.next()?;
    let system = vals.next()?;
    let idle = vals.next()?;
    let iowait = vals.next().unwrap_or(0);
    let irq = vals.next().unwrap_or(0);
    let softirq = vals.next().unwrap_or(0);
    let steal = vals.next().unwrap_or(0);

    let idle_all = idle + iowait;
    let total = user + nice + system + idle_all + irq + softirq + steal;

    let prev_idle = PREV_IDLE.swap(idle_all, Ordering::Relaxed);
    let prev_total = PREV_TOTAL.swap(total, Ordering::Relaxed);
    if prev_total == 0 || total <= prev_total {
        return None;
    }

    let dt = (total - prev_total) as f64;
    let di = idle_all.saturating_sub(prev_idle) as f64;
    let pct = ((dt - di) / dt * 100.0).clamp(0.0, 100.0);
    Some((pct * 10.0).round() as f32 / 10.0)
}

fn read_cpu_temp_celsius() -> Option<f32> {
    let entries = fs::read_dir("/sys/class/thermal").ok()?;
    let mut best: Option<(u8, f32)> = None;

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else { continue };
        if !name_str.starts_with("thermal_zone") {
            continue;
        }
        let path = entry.path();
        let Ok(raw_temp) = fs::read_to_string(path.join("temp")) else { continue };
        let Ok(milli_c) = raw_temp.trim().parse::<i64>() else { continue };
        if !(10_000..=125_000).contains(&milli_c) {
            continue;
        }
        let c = ((milli_c as f32 / 1000.0) * 10.0).round() / 10.0;
        let kind = fs::read_to_string(path.join("type"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let prio = if kind.contains("x86_pkg_temp") || kind.contains("tctl") || kind.contains("cpu") {
            3
        } else if kind.contains("core") || kind.contains("soc") || kind.contains("acpitz") {
            2
        } else {
            1
        };
        if best.is_none_or(|(p, _)| prio > p) {
            best = Some((prio, c));
        }
    }
    best.map(|(_, c)| c)
}

fn read_mem_mib() -> (Option<u64>, Option<u64>) {
    let Ok(content) = fs::read_to_string("/proc/meminfo") else {
        return (None, None);
    };
    let mut total_kib = None;
    let mut avail_kib = None;
    for line in content.lines().take(10) {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        }
    }
    match (total_kib, avail_kib) {
        (Some(t), Some(a)) => (Some(t.saturating_sub(a) / 1024), Some(t / 1024)),
        _ => (None, None),
    }
}

fn read_root_disk_gib() -> (Option<f32>, Option<f32>) {
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c"/".as_ptr(), &mut st) != 0 {
            return (None, None);
        }
        let frsize = st.f_frsize as f64;
        let total = (st.f_blocks as f64) * frsize;
        let avail = (st.f_bavail as f64) * frsize;
        if total <= 0.0 {
            return (None, None);
        }
        let used = (total - avail).max(0.0);
        let gib = 1024.0 * 1024.0 * 1024.0;
        let used_g = ((used / gib) * 10.0).round() as f32 / 10.0;
        let total_g = ((total / gib) * 10.0).round() as f32 / 10.0;
        (Some(used_g), Some(total_g))
    }
}

pub fn collect_os_location() -> Option<LocationInfo> {
    if let Some(gps) = read_gpsd_location() {
        return Some(gps);
    }
    read_geoclue_location()
}

fn read_gpsd_location() -> Option<LocationInfo> {
    let addr: SocketAddr = "127.0.0.1:2947".parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(200)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    stream
        .write_all(b"?WATCH={\"enable\":true,\"json\":true};\n")
        .ok()?;

    let mut reader = BufReader::new(stream);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut line = String::new();

    while Instant::now() < deadline {
        line.clear();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        if !line.contains("\"TPV\"") {
            continue;
        }
        if let (Some(lat), Some(lng)) = (json_f64(&line, "lat"), json_f64(&line, "lon")) {
            let acc = json_f64(&line, "epx").map(|v| v as f32);
            return Some(LocationInfo {
                lat,
                lng,
                accuracy_m: acc,
                label: Some("Hardware GPS".to_string()),
                source: LocationSource::Gps,
                updated_at: now_unix_secs(),
            });
        }
    }
    None
}

fn read_geoclue_location() -> Option<LocationInfo> {
    let candidates = [
        "/usr/lib/geoclue-2.0/demos/where-am-i",
        "/usr/libexec/geoclue-2.0/demos/where-am-i",
    ];
    let bin = candidates.iter().find(|p| Path::new(p).exists())?;
    let output = Command::new(bin).args(["-t", "3"]).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lat = None;
    let mut lng = None;
    let mut acc = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("Latitude:") {
            lat = v.trim().trim_end_matches('°').trim().parse::<f64>().ok();
        } else if let Some(v) = trimmed.strip_prefix("Longitude:") {
            lng = v.trim().trim_end_matches('°').trim().parse::<f64>().ok();
        } else if let Some(v) = trimmed.strip_prefix("Accuracy:") {
            acc = v.split_whitespace().next().and_then(|n| n.parse::<f32>().ok());
        }
    }

    Some(LocationInfo {
        lat: lat?,
        lng: lng?,
        accuracy_m: acc,
        label: Some("GeoClue2".to_string()),
        source: LocationSource::OsLocation,
        updated_at: now_unix_secs(),
    })
}

pub fn scan_wifi_aps() -> Vec<WifiAccessPoint> {
    let mut aps = scan_via_nmcli(false);
    if aps.len() < 2 {
        let rescanned = scan_via_nmcli(true);
        if rescanned.len() > aps.len() {
            aps = rescanned;
        }
    }

    if aps.len() < 2 {
        if let Some(wlan) = find_wifi_interface() {
            let dump = scan_via_iw(&wlan, true);
            if dump.len() > aps.len() {
                aps = dump;
            }
            if aps.len() < 2 {
                let active = scan_via_iw(&wlan, false);
                if active.len() > aps.len() {
                    aps = active;
                }
            }
        }
    }

    aps.retain(|ap| !is_locally_administered_mac(&ap.mac_address));
    aps.sort_by(|a, b| b.signal_strength.cmp(&a.signal_strength));
    aps.dedup_by(|a, b| a.mac_address.eq_ignore_ascii_case(&b.mac_address));
    aps.truncate(25);
    aps
}

fn find_wifi_interface() -> Option<String> {
    let entries = fs::read_dir("/sys/class/net").ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.join("wireless").exists() || path.join("phy80211").exists() {
            if let Some(name) = entry.file_name().to_str() {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn scan_via_nmcli(rescan: bool) -> Vec<WifiAccessPoint> {
    let args: &[&str] = if rescan {
        &["-t", "-e", "no", "-f", "BSSID,SIGNAL,FREQ", "dev", "wifi", "list", "--rescan", "yes"]
    } else {
        &["-t", "-e", "no", "-f", "BSSID,SIGNAL,FREQ", "dev", "wifi", "list", "--rescan", "no"]
    };

    let Ok(out) = Command::new("nmcli").args(args).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut aps = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 8 {
            continue;
        }
        let bssid = parts[..6].join(":").to_ascii_lowercase();
        if bssid.len() != 17 {
            continue;
        }
        let signal_dbm = parts[6]
            .trim()
            .parse::<i32>()
            .ok()
            .map(|pct| (pct.clamp(0, 100) / 2) - 100);
        let freq = parts[7]
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u32>().ok());
        aps.push(WifiAccessPoint {
            mac_address: bssid,
            signal_strength: signal_dbm,
            frequency: freq,
        });
    }
    aps
}

fn scan_via_iw(iface: &str, dump_only: bool) -> Vec<WifiAccessPoint> {
    let args: &[&str] = if dump_only {
        &["dev", iface, "scan", "dump"]
    } else {
        &["dev", iface, "scan"]
    };

    let Ok(out) = Command::new("iw").args(args).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut aps = Vec::new();
    let mut cur_mac: Option<String> = None;
    let mut cur_sig: Option<i32> = None;
    let mut cur_freq: Option<u32> = None;

    let flush = |aps: &mut Vec<WifiAccessPoint>,
                 mac: &mut Option<String>,
                 sig: &mut Option<i32>,
                 freq: &mut Option<u32>| {
        if let Some(m) = mac.take() {
            aps.push(WifiAccessPoint {
                mac_address: m,
                signal_strength: sig.take(),
                frequency: freq.take(),
            });
        }
    };

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("BSS ") {
            flush(&mut aps, &mut cur_mac, &mut cur_sig, &mut cur_freq);
            let bssid = rest
                .split(|c: char| !c.is_ascii_hexdigit() && c != ':')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if bssid.len() == 17 {
                cur_mac = Some(bssid);
            }
        } else {
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("signal:") {
                cur_sig = val
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<f32>().ok())
                    .map(|f| f.round() as i32);
            } else if let Some(val) = trimmed.strip_prefix("freq:") {
                cur_freq = val
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<f32>().ok())
                    .map(|f| f.round() as u32);
            }
        }
    }
    flush(&mut aps, &mut cur_mac, &mut cur_sig, &mut cur_freq);
    aps
}

fn is_locally_administered_mac(mac: &str) -> bool {
    let Some(first_hex) = mac.split(':').next() else {
        return true;
    };
    let Ok(first_byte) = u8::from_str_radix(first_hex, 16) else {
        return true;
    };
    (first_byte & 0x03) != 0
}

pub fn lock_memory_for_crash_resilience() {
    unsafe {
        if libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) == 0 {
            eprintln!("[control-agent] locked process memory in RAM (mlockall)");
        }
    }
}

pub fn trigger_power_action(action: PowerAction) -> Result<String, String> {
    match action {
        PowerAction::ForceShutdown | PowerAction::ForceReboot => {
            let is_reboot = matches!(action, PowerAction::ForceReboot);
            let _ = std::thread::Builder::new()
                .name("force-power".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_millis(250));
                    force_kernel_power(is_reboot);
                });
            Ok(format!(
                "scheduled zero-fork kernel {action:?} (SysRq + reboot syscall)"
            ))
        }
        PowerAction::Shutdown | PowerAction::Reboot | PowerAction::Suspend => {
            let (cmd, arg) = match action {
                PowerAction::Shutdown => ("systemctl", "poweroff"),
                PowerAction::Reboot => ("systemctl", "reboot"),
                PowerAction::Suspend => ("systemctl", "suspend"),
                _ => unreachable!(),
            };
            let _ = std::thread::Builder::new()
                .name("power".into())
                .spawn(move || {
                    std::thread::sleep(Duration::from_millis(350));
                    if Command::new(cmd).arg(arg).status().is_err() {
                        let _ = match action {
                            PowerAction::Shutdown => Command::new("shutdown").args(["-h", "now"]).status(),
                            PowerAction::Reboot => Command::new("reboot").status(),
                            _ => Ok(std::process::ExitStatus::default()),
                        };
                    }
                });
            Ok(format!("scheduled {action:?} via {cmd}"))
        }
    }
}

fn force_kernel_power(is_reboot: bool) {
    let _ = fs::write("/proc/sys/kernel/sysrq", b"1\n");
    let _ = fs::write("/proc/sysrq-trigger", b"s");
    std::thread::sleep(Duration::from_millis(300));
    let _ = fs::write("/proc/sysrq-trigger", b"u");
    std::thread::sleep(Duration::from_millis(300));
    let _ = fs::write("/proc/sysrq-trigger", if is_reboot { b"b" } else { b"o" });

    unsafe {
        libc::sync();
        let cmd = if is_reboot {
            libc::LINUX_REBOOT_CMD_RESTART
        } else {
            libc::LINUX_REBOOT_CMD_POWER_OFF
        };
        libc::reboot(cmd);
    }
}
