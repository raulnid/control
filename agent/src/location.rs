use crate::config::Config;
use crate::json::{LocationInfo, LocationSource, json_f64, json_str, push_escaped};
use crate::platform;
use crate::tls;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub fn resolve_location(cfg: &Config) -> Option<LocationInfo> {
    if let Some((lat, lng, label)) = &cfg.static_location {
        return Some(LocationInfo {
            lat: *lat,
            lng: *lng,
            accuracy_m: Some(5.0),
            label: label
                .clone()
                .or_else(|| Some("Configured Location".to_string())),
            source: LocationSource::Manual,
            updated_at: platform::now_unix_secs(),
        });
    }

    if let Some(os_loc) = platform::collect_os_location() {
        return Some(os_loc);
    }

    if !cfg.disable_wps {
        if let Some(wps_loc) = fetch_wps_location(&cfg.wps_url) {
            return Some(wps_loc);
        }
    }

    if cfg.disable_ip_geo {
        return None;
    }
    fetch_ip_geolocation()
}

fn fetch_wps_location(wps_url: &str) -> Option<LocationInfo> {
    let aps = platform::scan_wifi_aps();
    if aps.len() < 2 {
        return None;
    }
    let ap_count = aps.len();

    let mut body = String::with_capacity(64 + ap_count * 64);
    body.push_str("{\"considerIp\":false,\"wifiAccessPoints\":[");
    for (i, ap) in aps.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push_str("{\"macAddress\":");
        push_escaped(&mut body, &ap.mac_address);
        if let Some(sig) = ap.signal_strength {
            let _ = write!(body, ",\"signalStrength\":{sig}");
        }
        if let Some(freq) = ap.frequency {
            let _ = write!(body, ",\"frequency\":{freq}");
        }
        body.push('}');
    }
    body.push_str("]}");

    let (is_https, host, port, path) = parse_simple_url(wps_url)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: control-agent/{} (homelab-wps)\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        env!("CARGO_PKG_VERSION"),
        body.len()
    );

    let resp_body = http_oneshot(is_https, &host, port, req.as_bytes())?;
    let lat = json_f64(&resp_body, "lat")?;
    let lng = json_f64(&resp_body, "lng")?;
    let acc = json_f64(&resp_body, "accuracy").map(|v| v as f32);
    if acc.is_some_and(|a| a > 5000.0) {
        return None;
    }

    let label = match acc {
        Some(a) => format!("Wi-Fi Positioning ({ap_count} APs · ±{}m)", a.round() as u32),
        None => format!("Wi-Fi Positioning ({ap_count} APs)"),
    };

    Some(LocationInfo {
        lat,
        lng,
        accuracy_m: acc,
        label: Some(label),
        source: LocationSource::WifiWps,
        updated_at: platform::now_unix_secs(),
    })
}

fn fetch_ip_geolocation() -> Option<LocationInfo> {
    let req = concat!(
        "GET /json/?fields=status,lat,lon,city,regionName,country HTTP/1.1\r\n",
        "Host: ip-api.com\r\n",
        "User-Agent: control-agent/0.1\r\n",
        "Connection: close\r\n\r\n"
    );
    let body = http_oneshot(false, "ip-api.com", 80, req.as_bytes())?;
    if json_str(&body, "status").as_deref() != Some("success") {
        return None;
    }
    let lat = json_f64(&body, "lat")?;
    let lng = json_f64(&body, "lon")?;
    let label = [
        json_str(&body, "city"),
        json_str(&body, "regionName"),
        json_str(&body, "country"),
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join(", ");

    Some(LocationInfo {
        lat,
        lng,
        accuracy_m: Some(5000.0),
        label: if label.is_empty() { None } else { Some(label) },
        source: LocationSource::IpGeo,
        updated_at: platform::now_unix_secs(),
    })
}

fn http_oneshot(is_https: bool, host: &str, port: u16, req: &[u8]) -> Option<String> {
    let addr = (host, port).to_socket_addrs().ok()?.next()?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(4)).ok()?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

    let mut raw = Vec::with_capacity(1024);
    if is_https {
        let tls_cfg = tls::build_public_tls_config()?;
        let server_name = ServerName::try_from(host.to_string()).ok()?;
        let conn = ClientConnection::new(tls_cfg, server_name).ok()?;
        let mut tls_stream = StreamOwned::new(conn, tcp);
        tls_stream.write_all(req).ok()?;
        tls_stream.flush().ok()?;
        let _ = tls_stream.read_to_end(&mut raw);
    } else {
        let mut tcp = tcp;
        tcp.write_all(req).ok()?;
        tcp.flush().ok()?;
        let _ = tcp.read_to_end(&mut raw);
    }

    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.lines().next()?;
    if !status.contains(" 200 ") {
        return None;
    }

    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        decode_chunked_body(body)
    } else {
        Some(body.to_string())
    }
}

fn decode_chunked_body(mut s: &str) -> Option<String> {
    let mut out = String::new();
    loop {
        let (size_line, rest) = s.split_once("\r\n")?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            break;
        }
        if rest.len() < size {
            return None;
        }
        out.push_str(&rest[..size]);
        s = rest[size..].strip_prefix("\r\n").unwrap_or(&rest[size..]);
    }
    Some(out)
}

pub fn parse_simple_url(url: &str) -> Option<(bool, String, u16, String)> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };

    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (authority.to_string(), if is_https { 443 } else { 80 }),
    };

    if host.is_empty() {
        return None;
    }
    Some((is_https, host, port, path))
}
