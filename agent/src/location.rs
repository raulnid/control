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

/// Maximum response body size accepted from external geolocation endpoints (32 KiB).
const MAX_GEO_RESPONSE_BYTES: u64 = 32 * 1024;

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

    if !cfg.disable_wps
        && let Some(wps_loc) = fetch_wps_location(&cfg.wps_url)
    {
        return Some(wps_loc);
    }

    if cfg.disable_ip_geo {
        return None;
    }
    fetch_ip_geolocation()
}

fn fetch_wps_location(wps_url: &str) -> Option<LocationInfo> {
    let (is_https, host, port, path) = parse_simple_url(wps_url)?;
    // Never transmit nearby Wi-Fi BSSIDs over plaintext HTTP to non-loopback hosts
    if !is_https && !is_loopback_host(&host) {
        return None;
    }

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

    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: control-agent/{} (wps)\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        env!("CARGO_PKG_VERSION"),
        body.len()
    );

    let resp_body = http_oneshot(is_https, &host, port, req.as_bytes())?;
    let lat = json_f64(&resp_body, "lat")?;
    let lng = json_f64(&resp_body, "lng")?;
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lng) {
        return None;
    }
    let acc = json_f64(&resp_body, "accuracy").map(|v| v as f32);
    if acc.is_some_and(|a| a > 5000.0 || a < 0.0) {
        return None;
    }

    let label = match acc {
        Some(a) => format!(
            "Wi-Fi Positioning ({ap_count} APs · ±{}m)",
            a.round() as u32
        ),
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

/// HTTPS-only IP geolocation fallback (`get.geojs.io`, ~260-byte JSON, zero API key).
fn fetch_ip_geolocation() -> Option<LocationInfo> {
    let req = concat!(
        "GET /v1/ip/geo.json HTTP/1.1\r\n",
        "Host: get.geojs.io\r\n",
        "User-Agent: control-agent/",
        env!("CARGO_PKG_VERSION"),
        "\r\n",
        "Accept: application/json\r\n",
        "Connection: close\r\n\r\n"
    );
    let body = http_oneshot(true, "get.geojs.io", 443, req.as_bytes())?;
    let lat = json_f64(&body, "latitude")?;
    let lng = json_f64(&body, "longitude")?;
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lng) {
        return None;
    }
    let label = [
        json_str(&body, "city"),
        json_str(&body, "region"),
        json_str(&body, "country"),
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.is_empty())
    .fold(String::new(), |mut acc, part| {
        if !acc.is_empty() && !acc.eq_ignore_ascii_case(&part) {
            acc.push_str(", ");
            acc.push_str(&part);
        } else if acc.is_empty() {
            acc.push_str(&part);
        }
        acc
    });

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
        let _ = tls_stream
            .take(MAX_GEO_RESPONSE_BYTES)
            .read_to_end(&mut raw);
    } else {
        let mut tcp = tcp;
        tcp.write_all(req).ok()?;
        tcp.flush().ok()?;
        let _ = tcp.take(MAX_GEO_RESPONSE_BYTES).read_to_end(&mut raw);
    }

    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.lines().next()?;
    if !status.contains(" 200 ") {
        return None;
    }

    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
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
        if rest.len() < size || out.len().saturating_add(size) > MAX_GEO_RESPONSE_BYTES as usize {
            return None;
        }
        out.push_str(&rest[..size]);
        s = rest[size..].strip_prefix("\r\n").unwrap_or(&rest[size..]);
    }
    Some(out)
}

pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Parse an `http://` or `https://` URL into `(is_https, host, port, path)`.
/// Supports bracketed IPv6 hosts (`[::1]:8080`) and rejects control characters / CRLF.
pub fn parse_simple_url(url: &str) -> Option<(bool, String, u16, String)> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        let r = url.strip_prefix("http://")?;
        (false, r)
    };

    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        let rem = &after_open[close + 1..];
        let port = if rem.is_empty() {
            default_port
        } else {
            rem.strip_prefix(':')?.parse::<u16>().ok()?
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
            None => (authority.to_string(), default_port),
        }
    };

    if host.is_empty() || host.contains('@') {
        return None;
    }
    Some((is_https, host, port, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls_and_rejects_crlf() {
        assert_eq!(
            parse_simple_url("https://agent.control.example.com/api/v1/agent/stream"),
            Some((
                true,
                "agent.control.example.com".into(),
                443,
                "/api/v1/agent/stream".into()
            ))
        );
        assert_eq!(
            parse_simple_url("http://[::1]:8080/health"),
            Some((false, "::1".into(), 8080, "/health".into()))
        );
        assert_eq!(
            parse_simple_url("https://evil.com/path\r\nX-Header: 1"),
            None
        );
        assert_eq!(parse_simple_url("ftp://example.com/file"), None);
    }

    #[test]
    fn decodes_chunked_body() {
        let body = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(body).as_deref(), Some("hello world"));
    }
}
