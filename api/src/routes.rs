use crate::state::{AppState, now_unix_secs, server_rss_kib};
use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use control_shared::{DeviceKind, LocationInfo, LocationSource, PowerAction, ServerFrame, UiEvent};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

const INSTALL_AGENT_SCRIPT: &str = include_str!("../../scripts/install-agent.sh");

/// Serve `GET /install.sh` pre-filled with this server's URL so devices install in one line:
/// `curl -fsSL http://your-server:8080/install.sh | sudo bash`
pub async fn install_script(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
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
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1:8080");

    let ui_url = format!("{proto}://{host}");
    let agent_url = state.agent_url.as_deref().unwrap_or(&ui_url);
    let rendered = INSTALL_AGENT_SCRIPT
        .replacen("__CONTROL_DEFAULT_SERVER__", agent_url, 1)
        .replacen("__CONTROL_DOWNLOAD_SERVER__", &ui_url, 1);

    let mut resp = (StatusCode::OK, rendered).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    resp
}

/// Serve pre-built `control-agent` binaries at `GET /downloads/control-agent-linux-<arch>`.
pub async fn download_agent_binary(
    State(state): State<Arc<AppState>>,
    Path(filename): Path<String>,
) -> Response {
    // Strictly allow only safe control-agent binary filenames (no path traversal).
    if filename.contains('/')
        || filename.contains("..")
        || !filename.starts_with("control-agent-")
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

    // Prefer exact arch-named binary (`control-agent-linux-x86_64`), fallback to host `control-agent`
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

    match tokio::fs::read(&target_path).await {
        Ok(bytes) => {
            let mut resp = (StatusCode::OK, bytes).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            resp
        }
        Err(_) => (StatusCode::NOT_FOUND, "binary unavailable").into_response(),
    }
}

#[derive(Serialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub version: &'static str,
    pub uptime_secs: u64,
    pub devices_total: usize,
    pub agents_connected: usize,
    pub server_rss_kib: u64,
}

pub async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION"),
        uptime_secs: state.started_at.elapsed().as_secs(),
        devices_total: state.list_devices().len(),
        agents_connected: state.connected_count(),
        server_rss_kib: server_rss_kib(),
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
}

pub async fn patch_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<PatchDeviceRequest>,
) -> Response {
    let pinned_update = if body.clear_pin {
        Some(None)
    } else if let (Some(lat), Some(lng)) = (body.pin_lat, body.pin_lng) {
        Some(Some(LocationInfo {
            lat,
            lng,
            accuracy_m: Some(5.0),
            label: body.pin_label.filter(|s| !s.trim().is_empty()),
            source: LocationSource::Manual,
            updated_at: now_unix_secs(),
        }))
    } else {
        None
    };

    match state.update_device_metadata(&id, body.name, body.kind, pinned_update) {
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
) -> Response {
    if state.delete_device(&id) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "device not found" })),
        )
            .into_response()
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
    Json(body): Json<PowerRequest>,
) -> Response {
    match body.action {
        PowerAction::Wake => {
            match state
                .dispatch_wol(&id, body.relay_device_id.as_deref())
                .await
            {
                Ok((command_id, message)) => (
                    StatusCode::ACCEPTED,
                    Json(CommandResponse {
                        ok: true,
                        command_id,
                        message,
                    }),
                )
                    .into_response(),
                Err(err) => (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": err })),
                )
                    .into_response(),
            }
        }
        action => {
            let command_id = state.next_command_id();
            let frame = ServerFrame::PowerCommand {
                command_id: command_id.clone(),
                action,
            };
            match state.send_frame(&id, &frame).await {
                Ok(()) => (
                    StatusCode::ACCEPTED,
                    Json(CommandResponse {
                        ok: true,
                        command_id,
                        message: format!("dispatched {action:?} to {id}"),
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
    }
}

/// Serve the latest agent binary by architecture for mTLS self-updates (`GET /api/v1/agent/binary/{arch}`).
pub async fn download_agent_by_arch(
    State(state): State<Arc<AppState>>,
    Path(arch): Path<String>,
) -> Response {
    let Some((path, sha256)) = state.agent_binaries.get(&arch) else {
        return (StatusCode::NOT_FOUND, "binary for arch not found").into_response();
    };
    match tokio::fs::read(path).await {
        Ok(bytes) => {
            let mut resp = (StatusCode::OK, bytes).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(val) = HeaderValue::from_str(sha256) {
                resp.headers_mut()
                    .insert(header::HeaderName::from_static("x-binary-sha256"), val);
            }
            resp
        }
        Err(_) => (StatusCode::NOT_FOUND, "binary unavailable").into_response(),
    }
}

pub async fn trigger_update(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    match state.dispatch_manual_update(&id).await {
        Ok((command_id, message)) => (
            StatusCode::ACCEPTED,
            Json(CommandResponse {
                ok: true,
                command_id,
                message,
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

pub async fn locate_device(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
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
pub async fn ui_events(State(state): State<Arc<AppState>>) -> Response {
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    let mut bcast = state.ui_tx.subscribe();
    let initial_devices = state.list_devices();

    tokio::spawn(async move {
        // Send initial full device snapshot immediately
        let snapshot = UiEvent::Snapshot {
            devices: initial_devices,
        };
        if let Ok(line) = encode_sse(&snapshot) {
            if tx.send(line).await.is_err() {
                return;
            }
        }

        let mut keepalive = tokio::time::interval(Duration::from_secs(25));
        keepalive.tick().await;

        loop {
            tokio::select! {
                evt = bcast.recv() => {
                    match evt {
                        Ok(ev) => {
                            if let Ok(line) = encode_sse(&ev) {
                                if tx.send(line).await.is_err() {
                                    break;
                                }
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

fn encode_sse(event: &UiEvent) -> Result<Bytes, serde_json::Error> {
    let json = serde_json::to_string(event)?;
    Ok(Bytes::from(format!("data: {json}\n\n")))
}
