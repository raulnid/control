use crate::state::{AppState, encode_sse_frame, now_unix_secs, server_rss_kib};
use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use control_shared::{
    DeviceKind, LocationInfo, LocationSource, PowerAction, ServerFrame, UiEvent, is_valid_coords,
};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::mpsc;

const INSTALL_AGENT_SCRIPT: &str = include_str!("../../scripts/install-agent.sh");

/// Strict allowlist for HTTP `Host` / `X-Forwarded-Host` values before injecting into `install.sh`.
/// Prevents shell injection via crafted headers (e.g. `evil.com"; id; #`).
pub fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

pub fn is_safe_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://"))
        && url.len() <= 256
        && url.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'-' | b'_' | b'[' | b']')
        })
}

pub fn is_safe_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 128
        && !domain.starts_with('.')
        && !domain.contains("..")
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// Serve `GET /install.sh` pre-filled with validated server URLs so devices install in one line.
pub async fn install_script(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ui_url = state
        .public_url
        .as_deref()
        .filter(|u| is_safe_url(u))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            let proto = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| *s == "http" || *s == "https")
                .unwrap_or(if state.tls_enabled { "https" } else { "http" });

            let host = headers
                .get("x-forwarded-host")
                .or_else(|| headers.get(header::HOST))
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|h| is_valid_host(h))
                .unwrap_or("127.0.0.1:8080");

            format!("{proto}://{host}")
        });

    let agent_url = state
        .agent_url
        .as_deref()
        .filter(|u| is_safe_url(u))
        .unwrap_or(&ui_url);

    let mut rendered = INSTALL_AGENT_SCRIPT
        .replacen("__CONTROL_DEFAULT_SERVER__", agent_url, 1)
        .replacen("__CONTROL_DOWNLOAD_SERVER__", &ui_url, 1);

    if let Some(ca) = state.step_ca_url.as_deref().filter(|u| is_safe_url(u)) {
        rendered = rendered.replacen("__CONTROL_DEFAULT_STEP_CA__", ca, 1);
    }
    if let Some(dom) = state.device_domain.as_deref().filter(|d| is_safe_domain(d)) {
        rendered = rendered.replacen("__CONTROL_DEFAULT_DEVICE_DOMAIN__", dom, 1);
    }

    let mut resp = (StatusCode::OK, rendered).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Zero-buffering 16 KiB streaming file reader (keeps API RAM at ~2 MiB even under concurrent downloads).
struct FileChunkStream {
    file: tokio::fs::File,
    buf: Vec<u8>,
}

impl FileChunkStream {
    fn new(file: tokio::fs::File) -> Self {
        Self {
            file,
            buf: vec![0u8; 16 * 1024],
        }
    }
}

impl Stream for FileChunkStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let mut read_buf = ReadBuf::new(&mut this.buf);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if filled.is_empty() {
                    Poll::Ready(None)
                } else {
                    Poll::Ready(Some(Ok(Bytes::copy_from_slice(filled))))
                }
            }
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

async fn stream_binary_response(
    path: &std::path::Path,
    sha256: Option<&str>,
    req_headers: &HeaderMap,
) -> Response {
    if let Some(sha) = sha256 {
        let etag = format!("\"{sha}\"");
        if req_headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == etag)
        {
            return StatusCode::NOT_MODIFIED.into_response();
        }
    }

    let Ok(file) = tokio::fs::File::open(path).await else {
        return (StatusCode::NOT_FOUND, "binary unavailable").into_response();
    };
    let len = file.metadata().await.ok().map(|m| m.len());

    let mut resp = (
        StatusCode::OK,
        Body::from_stream(FileChunkStream::new(file)),
    )
        .into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Some(size) = len
        && let Ok(val) = HeaderValue::from_str(&size.to_string())
    {
        headers.insert(header::CONTENT_LENGTH, val);
    }
    if let Some(sha) = sha256 {
        if let Ok(val) = HeaderValue::from_str(sha) {
            headers.insert(header::HeaderName::from_static("x-binary-sha256"), val);
        }
        if let Ok(val) = HeaderValue::from_str(&format!("\"{sha}\"")) {
            headers.insert(header::ETAG, val);
        }
    }
    resp
}

/// Serve pre-built `control-agent` binaries at `GET /downloads/control-agent-linux-<arch>`.
pub async fn download_agent_binary(
    State(state): State<Arc<AppState>>,
    Path(filename): Path<String>,
    req_headers: HeaderMap,
) -> Response {
    if filename.len() > 64
        || !filename.starts_with("control-agent-")
        || !filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || filename.contains("..")
    {
        return (StatusCode::BAD_REQUEST, "invalid binary name").into_response();
    }

    let Some(dir) = &state.binaries_dir else {
        return (
            StatusCode::NOT_FOUND,
            "no binaries directory configured (--binaries-dir)",
        )
            .into_response();
    };

    let exact = dir.join(&filename);
    let host_fallback_name = format!("control-agent-linux-{}", std::env::consts::ARCH);
    let target_path = if exact.is_file() {
        exact
    } else if filename == host_fallback_name && dir.join("control-agent").is_file() {
        dir.join("control-agent")
    } else {
        return (
            StatusCode::NOT_FOUND,
            format!("binary '{filename}' not found on this server"),
        )
            .into_response();
    };

    let sha = filename
        .strip_prefix("control-agent-linux-")
        .and_then(|arch| state.agent_binaries.get(arch))
        .map(|info| info.sha256.as_str());

    stream_binary_response(&target_path, sha, &req_headers).await
}

#[derive(Serialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub version: &'static str,
    pub uptime_secs: u64,
    pub devices_total: usize,
    pub agents_connected: usize,
    pub server_rss_kib: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_ca_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_domain: Option<String>,
}

pub async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs: state.started_at.elapsed().as_secs(),
        devices_total: state.device_count(),
        agents_connected: state.connected_count(),
        server_rss_kib: server_rss_kib(),
        step_ca_url: state.step_ca_url.clone(),
        device_domain: state.device_domain.clone(),
    })
}

pub async fn list_devices(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.list_devices())
}

#[derive(Deserialize)]
pub struct PatchDeviceRequest {
    pub name: Option<String>,
    pub kind: Option<DeviceKind>,
    pub pin_lat: Option<f64>,
    pub pin_lng: Option<f64>,
    pub pin_label: Option<String>,
    #[serde(default)]
    pub clear_pin: bool,
    pub canary: Option<bool>,
}

fn extract_actor(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(ref hdr) = state.auth_header_name
        && let Some(val) = headers
            .get(hdr.as_str())
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return val.to_string();
    }
    headers
        .get("x-authentik-username")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_string()
}

pub async fn patch_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<PatchDeviceRequest>,
) -> Response {
    let pinned_update = if body.clear_pin {
        Some(None)
    } else if let (Some(lat), Some(lng)) = (body.pin_lat, body.pin_lng) {
        if !is_valid_coords(lat, lng) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": "invalid latitude/longitude" })),
            )
                .into_response();
        }
        let label = body
            .pin_label
            .map(|s| {
                s.trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(128)
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty());
        Some(Some(LocationInfo {
            lat,
            lng,
            accuracy_m: Some(5.0),
            label,
            source: LocationSource::Manual,
            updated_at: now_unix_secs(),
        }))
    } else {
        None
    };

    match state.update_device_metadata(&id, body.name, body.kind, pinned_update, body.canary) {
        Some(dev) => (StatusCode::OK, Json(dev)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "device not found" })),
        )
            .into_response(),
    }
}

pub async fn delete_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = extract_actor(&state, &headers);
    if state.delete_device(&id, &actor) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "device not found" })),
        )
            .into_response()
    }
}

fn query_param<'a>(uri: &'a Uri, key: &str) -> Option<&'a str> {
    uri.query()?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key && !v.is_empty()).then_some(v)
    })
}

pub async fn device_history(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    uri: Uri,
) -> impl IntoResponse {
    let hours = query_param(&uri, "hours")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(24);
    let samples = state.get_history(&id, hours).await;
    Json(samples)
}

pub async fn list_audit(State(state): State<Arc<AppState>>, uri: Uri) -> impl IntoResponse {
    let device_id = query_param(&uri, "device_id");
    let limit = query_param(&uri, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50);
    let entries = state.get_audit(device_id, limit).await;
    Json(entries)
}

#[derive(Deserialize, Default)]
pub struct RevokeRequest {
    pub reason: Option<String>,
}

pub async fn revoke_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Option<Json<RevokeRequest>>,
) -> Response {
    let actor = extract_actor(&state, &headers);
    let reason = body.and_then(|Json(b)| b.reason);
    match state.revoke_device(&id, &actor, reason) {
        Ok(dev) => (StatusCode::OK, Json(dev)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

pub async fn unrevoke_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = extract_actor(&state, &headers);
    match state.unrevoke_device(&id, &actor) {
        Ok(dev) => (StatusCode::OK, Json(dev)).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct PowerRequest {
    pub action: PowerAction,
    pub relay_device_id: Option<String>,
}

#[derive(Serialize)]
pub struct CommandResponse {
    pub ok: bool,
    pub command_id: String,
    pub message: String,
}

pub async fn power_command(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<PowerRequest>,
) -> Response {
    let actor = extract_actor(&state, &headers);
    match body.action {
        PowerAction::Wake => {
            match state
                .dispatch_wol(&id, body.relay_device_id.as_deref())
                .await
            {
                Ok((command_id, message)) => {
                    state.record_audit(
                        actor,
                        id,
                        "wake".to_string(),
                        Some(command_id.clone()),
                        None,
                        message.clone(),
                    );
                    (
                        StatusCode::ACCEPTED,
                        Json(CommandResponse {
                            ok: true,
                            command_id,
                            message,
                        }),
                    )
                        .into_response()
                }
                Err(err) => {
                    state.record_audit(
                        actor,
                        id,
                        "wake".to_string(),
                        None,
                        Some(false),
                        err.clone(),
                    );
                    (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "ok": false, "error": err })),
                    )
                        .into_response()
                }
            }
        }
        action => {
            let command_id = state.next_command_id();
            let action_label = format!("{action:?}").to_ascii_lowercase();
            let frame = ServerFrame::PowerCommand {
                command_id: command_id.clone(),
                action,
            };
            match state.send_frame(&id, &frame).await {
                Ok(()) => {
                    let msg = format!("dispatched {action:?} to {id}");
                    state.record_audit(
                        actor,
                        id,
                        action_label,
                        Some(command_id.clone()),
                        None,
                        msg.clone(),
                    );
                    (
                        StatusCode::ACCEPTED,
                        Json(CommandResponse {
                            ok: true,
                            command_id,
                            message: msg,
                        }),
                    )
                        .into_response()
                }
                Err(err) => {
                    state.record_audit(actor, id, action_label, None, Some(false), err.clone());
                    (
                        StatusCode::CONFLICT,
                        Json(serde_json::json!({ "ok": false, "error": err })),
                    )
                        .into_response()
                }
            }
        }
    }
}

/// Serve the latest agent binary by architecture for mTLS self-updates (`GET /api/v1/agent/binary/{arch}`).
pub async fn download_agent_by_arch(
    State(state): State<Arc<AppState>>,
    Path(arch): Path<String>,
    req_headers: HeaderMap,
) -> Response {
    let Some(info) = state.agent_binaries.get(&arch) else {
        return (StatusCode::NOT_FOUND, "binary for arch not found").into_response();
    };
    stream_binary_response(&info.path, Some(info.sha256.as_str()), &req_headers).await
}

pub async fn trigger_update(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = extract_actor(&state, &headers);
    match state.dispatch_manual_update(&id).await {
        Ok((command_id, message)) => {
            state.record_audit(
                actor,
                id,
                "self_update".to_string(),
                Some(command_id.clone()),
                None,
                message.clone(),
            );
            (
                StatusCode::ACCEPTED,
                Json(CommandResponse {
                    ok: true,
                    command_id,
                    message,
                }),
            )
                .into_response()
        }
        Err(err) => {
            state.record_audit(
                actor,
                id,
                "self_update".to_string(),
                None,
                Some(false),
                err.clone(),
            );
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "ok": false, "error": err })),
            )
                .into_response()
        }
    }
}

pub async fn locate_device(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let command_id = state.next_command_id();
    let frame = ServerFrame::RefreshNow {
        command_id: command_id.clone(),
        include_location: true,
    };
    match state.send_frame(&id, &frame).await {
        Ok(()) => (
            StatusCode::ACCEPTED,
            Json(CommandResponse {
                ok: true,
                command_id,
                message: "location & telemetry refresh requested".to_string(),
            }),
        )
            .into_response(),
        Err(err) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "ok": false, "error": err })),
        )
            .into_response(),
    }
}

struct SseStream {
    rx: mpsc::Receiver<Bytes>,
}

impl Stream for SseStream {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(b)) => Poll::Ready(Some(Ok(b))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Real-time Server-Sent Events stream (`GET /api/v1/events`) for the Web UI.
/// Fans out pre-serialized `Bytes` zero-copy to every connected browser.
pub async fn ui_events(State(state): State<Arc<AppState>>) -> Response {
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    let mut bcast = state.ui_tx.subscribe();
    let initial_devices = state.list_devices();

    tokio::spawn(async move {
        let snapshot = UiEvent::Snapshot {
            devices: initial_devices,
        };
        if let Ok(line) = encode_sse_frame(&snapshot)
            && tx.send(line).await.is_err()
        {
            return;
        }

        let mut keepalive = tokio::time::interval(Duration::from_secs(25));
        keepalive.tick().await;

        loop {
            tokio::select! {
                evt = bcast.recv() => {
                    match evt {
                        Ok(pre_encoded) => {
                            if tx.send(pre_encoded).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = keepalive.tick() => {
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut resp = (StatusCode::OK, Body::from_stream(SseStream { rx })).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-transform"),
    );
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppConfigMeta;
    use axum::http::HeaderName;
    use control_shared::{AgentFootprint, TelemetryPayload};

    fn test_state() -> Arc<AppState> {
        let dir = std::env::temp_dir().join(format!(
            "control-api-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        AppState::new(AppConfigMeta {
            data_dir: dir,
            binaries_dir: None,
            agent_url: Some("https://agent.control.example.com".to_string()),
            public_url: None,
            step_ca_url: Some("https://ca.example.com".to_string()),
            device_domain: Some("devices.example.com".to_string()),
            allowed_issuer: None,
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: true,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        })
    }

    #[test]
    fn host_validator_blocks_shell_injection() {
        assert!(is_valid_host("control.example.com"));
        assert!(is_valid_host("127.0.0.1:8080"));
        assert!(is_valid_host("[::1]:8080"));
        assert!(!is_valid_host("evil.com\"; id; #"));
        assert!(!is_valid_host("evil.com$(whoami)"));
        assert!(!is_valid_host("evil.com/path"));
        assert!(!is_valid_host(""));
    }

    #[test]
    fn url_and_domain_validators() {
        assert!(is_safe_url("https://agent.control.example.com"));
        assert!(!is_safe_url("https://evil.com\";rm -rf /"));
        assert!(!is_safe_url("javascript:alert(1)"));
        assert!(is_safe_domain("devices.example.com"));
        assert!(!is_safe_domain("../etc"));
        assert!(!is_safe_domain("bad domain"));
    }

    #[tokio::test]
    async fn install_script_rejects_malicious_forwarded_host() {
        let state = test_state();
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-forwarded-host"),
            HeaderValue::from_static("evil.com\"; id; #"),
        );
        let resp = install_script(State(state), headers).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let script = std::str::from_utf8(&body).unwrap();
        assert!(!script.contains("evil.com"));
        assert!(script.contains("https://127.0.0.1:8080"));
        assert!(script.contains("https://agent.control.example.com"));
        assert!(script.contains("https://ca.example.com"));
        assert!(script.contains("devices.example.com"));
    }

    #[tokio::test]
    async fn download_blocks_path_traversal() {
        let state = test_state();
        let resp = download_agent_binary(
            State(state),
            Path("control-agent-../../etc/passwd".to_string()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn patch_device_validates_coords_and_updates_metadata() {
        let state = test_state();
        state
            .upsert_telemetry(
                TelemetryPayload {
                    device_id: "dev-test01".into(),
                    hostname: "node-test".into(),
                    os: "Arch Linux".into(),
                    arch: "x86_64".into(),
                    agent_version: "0.1.0".into(),
                    binary_sha256: None,
                    kernel: None,
                    model: None,
                    default_kind: DeviceKind::Server,
                    network: None,
                    battery: None,
                    location: None,
                    footprint: Some(AgentFootprint {
                        rss_kib: 1500,
                        uptime_secs: 60,
                        load_avg_1m: None,
                        cpu_percent: None,
                        temp_celsius: None,
                        mem_used_mib: None,
                        mem_total_mib: None,
                        disk_used_gib: None,
                        disk_total_gib: None,
                    }),
                    timestamp: now_unix_secs(),
                },
                Some(&crate::tls::PeerIdentity {
                    cn: Some("node-test.devices.example.com".into()),
                    subject: "node-test.devices.example.com".into(),
                    serial_hex: Some("aa:bb".into()),
                    issuer: Some("Test CA".into()),
                    not_after: None,
                    dns_sans: vec![],
                    client_auth_eku: true,
                }),
            )
            .unwrap();

        // Reject out-of-range coordinates
        let bad = patch_device(
            State(Arc::clone(&state)),
            Path("dev-test01".into()),
            Json(PatchDeviceRequest {
                name: None,
                kind: None,
                pin_lat: Some(95.0),
                pin_lng: Some(0.0),
                pin_label: None,
                clear_pin: false,
                canary: None,
            }),
        )
        .await;
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // Accept valid rename + pin
        let ok = patch_device(
            State(Arc::clone(&state)),
            Path("dev-test01".into()),
            Json(PatchDeviceRequest {
                name: Some("Rack Server".into()),
                kind: Some(DeviceKind::Server),
                pin_lat: Some(40.4168),
                pin_lng: Some(-3.7038),
                pin_label: Some("Home".into()),
                clear_pin: false,
                canary: Some(true),
            }),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
        let dev = state.get_device("dev-test01").unwrap();
        assert_eq!(dev.name, "Rack Server");
        assert!(dev.pinned_location.is_some());
        assert!(dev.canary);

        // mTLS ownership binding blocks cross-device hijacking while allowing same-subject renewal
        assert!(
            state
                .claim_device_ownership("dev-test01", "node-test.devices.example.com")
                .is_ok()
        );
        assert!(
            state
                .claim_device_ownership("dev-test01", "node-test.devices.example.com")
                .is_ok()
        );
        assert!(
            state
                .claim_device_ownership("dev-test01", "rogue.devices.example.com")
                .is_err()
        );
    }
}
