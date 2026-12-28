use crate::state::{AppState, StateError, now_unix_secs, server_rss_kib};
use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use control_shared::{
    DeviceKind, LocationInfo, LocationSource, PowerAction, ServerFrame, is_valid_coords,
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
    if let Some(pk) = state
        .ota_pubkey
        .as_deref()
        .filter(|p| control_shared::is_valid_sha256_hex(p))
    {
        rendered = rendered.replacen("__CONTROL_DEFAULT_OTA_PUBKEY__", pk, 1);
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

pub async fn list_devices(State(state): State<Arc<AppState>>) -> Response {
    state.with_devices(|devices| Json(devices).into_response())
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

fn state_error_response(err: StateError) -> Response {
    let status = match err {
        StateError::NotFound(_) => StatusCode::NOT_FOUND,
        StateError::BadRequest(_) => StatusCode::BAD_REQUEST,
        StateError::Persistence(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": err.to_string() })),
    )
        .into_response()
}

pub async fn revoke_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Option<Json<RevokeRequest>>,
) -> Response {
    let actor = extract_actor(&state, &headers);
    let reason = body.and_then(|Json(b)| b.reason);
    match state.revoke_device(&id, &actor, reason).await {
        Ok(dev) => (StatusCode::OK, Json(dev)).into_response(),
        Err(err) => state_error_response(err),
    }
}

pub async fn unrevoke_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let actor = extract_actor(&state, &headers);
    match state.unrevoke_device(&id, &actor).await {
        Ok(dev) => (StatusCode::OK, Json(dev)).into_response(),
        Err(err) => state_error_response(err),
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
            state.register_pending_command(&command_id, &id, &id);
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
    state.register_pending_command(&command_id, &id, &id);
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
    let snapshot = state.snapshot_frame();

    tokio::spawn(async move {
        if let Ok(line) = snapshot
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
                        // This browser missed updates (e.g. a device going offline): resync it.
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if let Ok(line) = state.snapshot_frame()
                                && tx.send(line).await.is_err()
                            {
                                break;
                            }
                        }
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
        use std::sync::atomic::{AtomicU64, Ordering};
        static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "control-api-test-{}-{}-{seq}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        AppState::new(AppConfigMeta {
            data_dir: dir,
            binaries_dir: None,
            agent_url: Some("https://agent.control.example.com".to_string()),
            public_url: None,
            step_ca_url: Some("https://ca.example.com".to_string()),
            device_domain: Some("devices.example.com".to_string()),
            allowed_issuer: None,
            ota_pubkey: None,
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: true,
            require_mtls: true,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        })
        .unwrap()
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

    // --- install_script C6 ota_pubkey injection + public_url (2 tests) ---
    #[tokio::test]
    async fn install_script_injects_ota_pubkey_and_public_url_c6() {
        let data_dir =
            std::env::temp_dir().join(format!("control-routes-ota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data_dir);
        let st = AppState::new(AppConfigMeta {
            data_dir: data_dir.clone(),
            binaries_dir: None,
            agent_url: Some("https://agent.example.com".into()),
            public_url: Some("https://ui.example.com".into()),
            step_ca_url: Some("https://ca.example.com".into()),
            device_domain: Some("devices.example.com".into()),
            allowed_issuer: None,
            ota_pubkey: Some("ab".repeat(32)),
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: true,
            require_mtls: true,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        })
        .unwrap();
        let resp = install_script(State(st), HeaderMap::new()).await;
        let bytes = axum::body::to_bytes(resp.into_body(), 128 * 1024)
            .await
            .unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains(&"ab".repeat(32)));
        assert!(text.contains("https://ui.example.com"));
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    // --- health, list_devices, extract_actor, query_param, state_error_response (2+ tests each) ---
    #[tokio::test]
    async fn health_and_list_devices_return_expected_json() {
        let st = test_state();
        let Json(h) = health(State(Arc::clone(&st))).await;
        assert!(h.ok);
        assert_eq!(h.devices_total, 0);
        assert_eq!(h.device_domain.as_deref(), Some("devices.example.com"));

        let resp = list_devices(State(st)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"[]");
    }

    #[test]
    fn extract_actor_query_param_and_state_error_response() {
        let st = test_state();
        let mut h = HeaderMap::new();
        assert_eq!(extract_actor(&st, &h), "local");
        h.insert(
            HeaderName::from_static("x-authentik-username"),
            HeaderValue::from_static("raulnid"),
        );
        assert_eq!(extract_actor(&st, &h), "raulnid");

        let uri: Uri = "/api/v1/audit?device_id=node1&limit=25".parse().unwrap();
        assert_eq!(query_param(&uri, "device_id"), Some("node1"));
        assert_eq!(query_param(&uri, "limit"), Some("25"));
        assert_eq!(query_param(&uri, "missing"), None);

        assert_eq!(
            state_error_response(StateError::NotFound("x".into())).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            state_error_response(StateError::BadRequest("x".into())).status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            state_error_response(StateError::Persistence("x".into())).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    // --- stream_binary_response, download_agent_binary, download_agent_by_arch, FileChunkStream (3 tests) ---
    #[tokio::test]
    async fn binary_downloads_stream_bytes_and_support_etag_304() {
        let dir = std::env::temp_dir().join(format!("control-dl-test-{}", std::process::id()));
        let bin_dir = dir.join("bins");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::write(
            bin_dir.join("control-agent-linux-x86_64"),
            b"\x7fELFtest-bin",
        )
        .unwrap();

        let st = AppState::new(AppConfigMeta {
            data_dir: dir.clone(),
            binaries_dir: Some(bin_dir),
            agent_url: None,
            public_url: None,
            step_ca_url: None,
            device_domain: None,
            allowed_issuer: None,
            ota_pubkey: None,
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: false,
            require_mtls: false,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        })
        .unwrap();

        let resp = download_agent_binary(
            State(Arc::clone(&st)),
            Path("control-agent-linux-x86_64".into()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let etag = resp.headers().get(header::ETAG).unwrap().clone();
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"\x7fELFtest-bin");

        // ETag conditional GET -> 304 Not Modified
        let mut cond = HeaderMap::new();
        cond.insert(header::IF_NONE_MATCH, etag);
        let resp304 =
            download_agent_by_arch(State(Arc::clone(&st)), Path("x86_64".into()), cond).await;
        assert_eq!(resp304.status(), StatusCode::NOT_MODIFIED);

        // Missing arch -> 404
        let resp404 =
            download_agent_by_arch(State(st), Path("riscv64".into()), HeaderMap::new()).await;
        assert_eq!(resp404.status(), StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- delete_device, device_history, list_audit, revoke_device, unrevoke_device, power_command, trigger_update, locate_device, ui_events (4 tests) ---
    #[tokio::test]
    async fn device_action_routes_enforce_statuses_and_record_audit() {
        let st = test_state();
        let peer = crate::tls::PeerIdentity {
            cn: Some("n1.devices.example.com".into()),
            subject: "n1.devices.example.com".into(),
            serial_hex: Some("aa".into()),
            issuer: Some("CA".into()),
            not_after: None,
            dns_sans: vec![],
            client_auth_eku: true,
        };
        st.upsert_telemetry(
            TelemetryPayload {
                device_id: "n1".into(),
                hostname: "n1".into(),
                os: "Linux".into(),
                arch: "x86_64".into(),
                agent_version: "0.1.0".into(),
                binary_sha256: None,
                kernel: None,
                model: None,
                default_kind: DeviceKind::Server,
                network: None,
                battery: None,
                location: None,
                footprint: None,
                timestamp: now_unix_secs(),
            },
            Some(&peer),
        )
        .unwrap();

        // Offline device -> power/locate/update return 409 Conflict; wake without MAC returns 400
        let r_pwr_off = power_command(
            State(Arc::clone(&st)),
            Path("n1".into()),
            HeaderMap::new(),
            Json(PowerRequest {
                action: PowerAction::Reboot,
                relay_device_id: None,
            }),
        )
        .await;
        assert_eq!(r_pwr_off.status(), StatusCode::CONFLICT);

        let r_wake_nomac = power_command(
            State(Arc::clone(&st)),
            Path("n1".into()),
            HeaderMap::new(),
            Json(PowerRequest {
                action: PowerAction::Wake,
                relay_device_id: None,
            }),
        )
        .await;
        assert_eq!(r_wake_nomac.status(), StatusCode::BAD_REQUEST);

        let r_loc_off = locate_device(State(Arc::clone(&st)), Path("n1".into())).await;
        assert_eq!(r_loc_off.status(), StatusCode::CONFLICT);

        let r_upd_off =
            trigger_update(State(Arc::clone(&st)), Path("n1".into()), HeaderMap::new()).await;
        assert_eq!(r_upd_off.status(), StatusCode::CONFLICT);

        // Online connection -> power & locate return 202 Accepted
        let (tx, mut rx) = mpsc::channel(8);
        let (ktx, _krx) = tokio::sync::oneshot::channel();
        st.register_connection("n1", 1, tx, ktx);

        let r_pwr_on = power_command(
            State(Arc::clone(&st)),
            Path("n1".into()),
            HeaderMap::new(),
            Json(PowerRequest {
                action: PowerAction::Reboot,
                relay_device_id: None,
            }),
        )
        .await;
        assert_eq!(r_pwr_on.status(), StatusCode::ACCEPTED);
        assert!(rx.recv().await.is_some());

        let r_loc_on = locate_device(State(Arc::clone(&st)), Path("n1".into())).await;
        assert_eq!(r_loc_on.status(), StatusCode::ACCEPTED);
        assert!(rx.recv().await.is_some());

        // Revoke -> 200, Unrevoke -> 200, missing -> 404
        assert_eq!(
            revoke_device(
                State(Arc::clone(&st)),
                Path("n1".into()),
                HeaderMap::new(),
                Some(Json(RevokeRequest {
                    reason: Some("test".into())
                }))
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(
            unrevoke_device(State(Arc::clone(&st)), Path("n1".into()), HeaderMap::new())
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            revoke_device(
                State(Arc::clone(&st)),
                Path("missing".into()),
                HeaderMap::new(),
                None
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );

        // History & Audit endpoints return JSON arrays
        let hist_resp = device_history(
            State(Arc::clone(&st)),
            Path("n1".into()),
            "/api/v1/devices/n1/history?hours=24".parse().unwrap(),
        )
        .await
        .into_response();
        assert_eq!(hist_resp.status(), StatusCode::OK);
        let audit_resp = list_audit(
            State(Arc::clone(&st)),
            "/api/v1/audit?device_id=n1&limit=10".parse().unwrap(),
        )
        .await
        .into_response();
        assert_eq!(audit_resp.status(), StatusCode::OK);

        // Delete -> 204 then 404
        assert_eq!(
            delete_device(State(Arc::clone(&st)), Path("n1".into()), HeaderMap::new())
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            delete_device(State(st), Path("n1".into()), HeaderMap::new())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn ui_events_streams_initial_snapshot_and_live_updates() {
        use futures_util::StreamExt;
        let st = test_state();
        let resp = ui_events(State(Arc::clone(&st))).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/event-stream"
        );
        let mut stream = resp.into_body().into_data_stream();
        let snap = stream.next().await.unwrap().unwrap();
        assert!(
            std::str::from_utf8(&snap)
                .unwrap()
                .contains("\"type\":\"snapshot\"")
        );

        st.upsert_telemetry(
            TelemetryPayload {
                device_id: "sse1".into(),
                hostname: "sse1".into(),
                os: "Linux".into(),
                arch: "x86_64".into(),
                agent_version: "0.1.0".into(),
                binary_sha256: None,
                kernel: None,
                model: None,
                default_kind: DeviceKind::Server,
                network: None,
                battery: None,
                location: None,
                footprint: None,
                timestamp: now_unix_secs(),
            },
            None,
        )
        .unwrap();
        let upd = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            std::str::from_utf8(&upd)
                .unwrap()
                .contains("\"type\":\"device_updated\"")
        );
    }

    #[tokio::test]
    async fn patch_clear_pin_and_404_plus_manual_update_and_wol_202() {
        let dir = std::env::temp_dir().join(format!("control-routes-ext-{}", std::process::id()));
        let bin_dir = dir.join("bins");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&bin_dir).unwrap();
        let bin_path = bin_dir.join("control-agent-linux-x86_64");
        std::fs::write(&bin_path, b"\x7fELFbin").unwrap();
        std::fs::write(format!("{}.sig", bin_path.display()), "d".repeat(128)).unwrap();

        let st = AppState::new(AppConfigMeta {
            data_dir: dir.clone(),
            binaries_dir: Some(bin_dir),
            agent_url: None,
            public_url: None,
            step_ca_url: None,
            device_domain: None,
            allowed_issuer: None,
            ota_pubkey: None,
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: false,
            require_mtls: false,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        })
        .unwrap();

        // Missing device patch -> 404
        assert_eq!(
            patch_device(
                State(Arc::clone(&st)),
                Path("missing".into()),
                Json(PatchDeviceRequest {
                    name: Some("X".into()),
                    kind: None,
                    pin_lat: None,
                    pin_lng: None,
                    pin_label: None,
                    clear_pin: false,
                    canary: None,
                })
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );

        // Upsert target & relay
        for id in ["target", "relay"] {
            st.upsert_telemetry(
                TelemetryPayload {
                    device_id: id.into(),
                    hostname: id.into(),
                    os: "Linux".into(),
                    arch: "x86_64".into(),
                    agent_version: "0.1.0".into(),
                    binary_sha256: Some("old".into()),
                    kernel: None,
                    model: None,
                    default_kind: DeviceKind::Server,
                    network: Some(control_shared::NetworkInfo {
                        local_ip: "192.168.1.5".into(),
                        interface: "eth0".into(),
                        connection_kind: control_shared::ConnectionKind::Ethernet,
                        ssid: None,
                        mac_address: Some("D8:BB:C1:4A:90:12".into()),
                        broadcast_ip: Some("192.168.1.255".into()),
                        subnet_prefix: Some("192.168.1.0/24".into()),
                        vpn_ip: None,
                    }),
                    battery: None,
                    location: None,
                    footprint: None,
                    timestamp: now_unix_secs(),
                },
                None,
            )
            .unwrap();
        }

        // Clear pin succeeds
        assert_eq!(
            patch_device(
                State(Arc::clone(&st)),
                Path("target".into()),
                Json(PatchDeviceRequest {
                    name: None,
                    kind: None,
                    pin_lat: None,
                    pin_lng: None,
                    pin_label: None,
                    clear_pin: true,
                    canary: None,
                })
            )
            .await
            .status(),
            StatusCode::OK
        );

        let (tx, mut rx) = mpsc::channel(8);
        let (ktx, _krx) = tokio::sync::oneshot::channel();
        st.register_connection("relay", 1, tx, ktx);

        // WoL relayed via online peer -> 202
        let r_wol = power_command(
            State(Arc::clone(&st)),
            Path("target".into()),
            HeaderMap::new(),
            Json(PowerRequest {
                action: PowerAction::Wake,
                relay_device_id: Some("relay".into()),
            }),
        )
        .await;
        assert_eq!(r_wol.status(), StatusCode::ACCEPTED);
        assert!(rx.recv().await.is_some());

        // Trigger signed update on online relay -> 202
        let r_upd = trigger_update(
            State(Arc::clone(&st)),
            Path("relay".into()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(r_upd.status(), StatusCode::ACCEPTED);
        assert!(rx.recv().await.is_some());

        // Missing file in stream_binary_response -> 404
        let r_missing =
            stream_binary_response(&dir.join("nonexistent"), None, &HeaderMap::new()).await;
        assert_eq!(r_missing.status(), StatusCode::NOT_FOUND);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
