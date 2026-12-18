use crate::platform;
use control_shared::{LocationInfo, LocationSource};
use http::Request;
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::time::Duration;
use tokio::net::TcpStream;

/// Resolve device location: hardware GPS / OS location first, then optional IP geolocation fallback.
pub async fn resolve_location(disable_ip_geo: bool) -> Option<LocationInfo> {
    if let Some(os_loc) = platform::collect_os_location().await {
        return Some(os_loc);
    }
    if disable_ip_geo {
        return None;
    }
    fetch_ip_geolocation().await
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
    let stream = tokio::time::timeout(
        Duration::from_secs(3),
        TcpStream::connect((host, 80)),
    )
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
