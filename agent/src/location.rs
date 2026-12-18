use crate::config::Config;
use crate::platform;
use bytes::Bytes;
use control_shared::{LocationInfo, LocationSource};
use http::{Request, Uri};
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Resolve device location in accuracy order:
/// 1. Static `--location` override (for fixed wired servers)
/// 2. Hardware GPS (`gpsd`) / OS Location (`GeoClue2`)
/// 3. Wi-Fi Positioning (BeaconDB / MLS BSSID trilateration, ~20–100m accuracy)
/// 4. IP Geolocation fallback (city-level last resort)
pub async fn resolve_location(cfg: &Config) -> Option<LocationInfo> {
    if let Some((lat, lng, label)) = &cfg.static_location {
        return Some(LocationInfo {
            lat: *lat,
            lng: *lng,
            accuracy_m: Some(5.0),
            label: label.clone().or_else(|| Some("Configured Location".to_string())),
            source: LocationSource::Manual,
            updated_at: platform::now_unix_secs(),
        });
    }

    if let Some(os_loc) = platform::collect_os_location().await {
        return Some(os_loc);
    }

    if !cfg.disable_wps {
        if let Some(wps_loc) = fetch_wps_location(&cfg.wps_url).await {
            return Some(wps_loc);
        }
    }

    if cfg.disable_ip_geo {
        return None;
    }
    fetch_ip_geolocation().await
}

#[derive(Serialize)]
struct WpsRequest {
    #[serde(rename = "wifiAccessPoints")]
    wifi_access_points: Vec<WpsAccessPoint>,
    consider_ip: bool,
}

#[derive(Serialize)]
struct WpsAccessPoint {
    #[serde(rename = "macAddress")]
    mac_address: String,
    #[serde(rename = "signalStrength", skip_serializing_if = "Option::is_none")]
    signal_strength: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    frequency: Option<u32>,
}

#[derive(Deserialize)]
struct WpsResponse {
    location: Option<WpsCoords>,
    accuracy: Option<f32>,
}

#[derive(Deserialize)]
struct WpsCoords {
    lat: f64,
    lng: f64,
}

/// Query BeaconDB (or any MLS/Google-compatible WPS endpoint) using visible Wi-Fi BSSIDs.
async fn fetch_wps_location(wps_url: &str) -> Option<LocationInfo> {
    let aps = platform::scan_wifi_aps().await;
    if aps.len() < 2 {
        return None;
    }

    let payload = WpsRequest {
        wifi_access_points: aps
            .into_iter()
            .map(|ap| WpsAccessPoint {
                mac_address: ap.mac_address,
                signal_strength: ap.signal_strength,
                frequency: ap.frequency,
            })
            .collect(),
        consider_ip: false,
    };
    let ap_count = payload.wifi_access_points.len();
    let body_bytes = serde_json::to_vec(&payload).ok()?;

    let uri: Uri = wps_url.parse().ok()?;
    let is_https = uri.scheme_str() == Some("https");
    let host = uri.host()?.to_string();
    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/v1/geolocate")
        .to_string();

    let tcp = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect((host.as_str(), port)))
        .await
        .ok()?
        .ok()?;

    let req = Request::builder()
        .method("POST")
        .uri(&path_and_query)
        .header("Host", &host)
        .header("Content-Type", "application/json")
        .header(
            "User-Agent",
            concat!("control-agent/", env!("CARGO_PKG_VERSION"), " (homelab-wps)"),
        )
        .header("Connection", "close")
        .body(Full::new(Bytes::from(body_bytes)))
        .ok()?;

    let resp = if is_https {
        let mut roots = RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(host).ok()?;
        let tls_stream =
            tokio::time::timeout(Duration::from_secs(4), connector.connect(server_name, tcp))
                .await
                .ok()?
                .ok()?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.ok()?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .ok()?
            .ok()?
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.ok()?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(5), sender.send_request(req))
            .await
            .ok()?
            .ok()?
    };

    if !resp.status().is_success() {
        return None;
    }

    let body = tokio::time::timeout(Duration::from_secs(4), resp.into_body().collect())
        .await
        .ok()?
        .ok()?
        .to_bytes();

    let parsed: WpsResponse = serde_json::from_slice(&body).ok()?;
    let coords = parsed.location?;
    // Ignore overly coarse fallback fixes (> 5km)
    if let Some(acc) = parsed.accuracy {
        if acc > 5000.0 {
            return None;
        }
    }

    let label = match parsed.accuracy {
        Some(acc) => format!("Wi-Fi Positioning ({ap_count} APs · ±{}m)", acc.round() as u32),
        None => format!("Wi-Fi Positioning ({ap_count} APs)"),
    };

    Some(LocationInfo {
        lat: coords.lat,
        lng: coords.lng,
        accuracy_m: parsed.accuracy,
        label: Some(label),
        source: LocationSource::WifiWps,
        updated_at: platform::now_unix_secs(),
    })
}

#[derive(Deserialize)]
struct IpApiResponse {
    status: String,
    lat: Option<f64>,
    lon: Option<f64>,
    city: Option<String>,
    #[serde(rename = "regionName")]
    region_name: Option<String>,
    country: Option<String>,
}

/// Ultra-lightweight IP geolocation lookup reusing hyper directly (zero extra crates).
async fn fetch_ip_geolocation() -> Option<LocationInfo> {
    let host = "ip-api.com";
    let stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect((host, 80)))
        .await
        .ok()?
        .ok()?;

    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.ok()?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method("GET")
        .uri("/json/?fields=status,lat,lon,city,regionName,country")
        .header("Host", host)
        .header("User-Agent", "control-agent/0.1")
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .ok()?;

    let resp = tokio::time::timeout(Duration::from_secs(4), sender.send_request(req))
        .await
        .ok()?
        .ok()?;

    if !resp.status().is_success() {
        return None;
    }

    let body = tokio::time::timeout(Duration::from_secs(3), resp.into_body().collect())
        .await
        .ok()?
        .ok()?
        .to_bytes();

    let parsed: IpApiResponse = serde_json::from_slice(&body).ok()?;
    if parsed.status != "success" {
        return None;
    }

    let label = [parsed.city, parsed.region_name, parsed.country]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ");

    Some(LocationInfo {
        lat: parsed.lat?,
        lng: parsed.lon?,
        accuracy_m: Some(5000.0),
        label: if label.is_empty() { None } else { Some(label) },
        source: LocationSource::IpGeo,
        updated_at: platform::now_unix_secs(),
    })
}
