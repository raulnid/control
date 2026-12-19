use crate::state::{AppState, now_unix_secs};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use control_shared::{AgentFrame, ServerFrame};
use futures_util::{Stream, StreamExt};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

struct ReceiverStream {
    rx: mpsc::Receiver<Bytes>,
}

impl Stream for ReceiverStream {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(b)) => Poll::Ready(Some(Ok(b))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Persistent full-duplex NDJSON HTTP streaming endpoint for Rust device agents.
/// Works over HTTP/1.1 chunked streaming AND HTTP/2 (h2 / h2c) with 1 connection per device.
pub async fn handle_agent_stream(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> Response {
    let header_device_id = req
        .headers()
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let conn_id = state.next_seq_id();
    let (out_tx, out_rx) = mpsc::channel::<Bytes>(32);

    // Send immediate Ack frame so HTTP response headers + first chunk flush right away.
    if let Ok(mut ack) = serde_json::to_vec(&ServerFrame::Ack {
        server_time: now_unix_secs(),
    }) {
        ack.push(b'\n');
        let _ = out_tx.try_send(Bytes::from(ack));
    }

    if let Some(ref dev_id) = header_device_id {
        state.register_connection(dev_id, conn_id, out_tx.clone());
    }

    let mut body_stream = req.into_body().into_data_stream();
    let state_reader = Arc::clone(&state);
    let out_tx_reader = out_tx.clone();

    tokio::spawn(async move {
        let mut active_device_id = header_device_id;
        let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
        let mut ping_interval = tokio::time::interval(Duration::from_secs(45));
        ping_interval.tick().await;
        let mut update_check_interval = tokio::time::interval(Duration::from_secs(12 * 3600));
        update_check_interval.tick().await;

        loop {
            tokio::select! {
                maybe_chunk = body_stream.next() => {
                    match maybe_chunk {
                        Some(Ok(chunk)) => {
                            line_buf.extend_from_slice(&chunk);
                            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                                let line: Vec<u8> = line_buf.drain(..=pos).collect();
                                let trimmed = std::str::from_utf8(&line).unwrap_or("").trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                match serde_json::from_str::<AgentFrame>(trimmed) {
                                    Ok(frame) => {
                                        process_agent_frame(
                                            frame,
                                            &state_reader,
                                            conn_id,
                                            &out_tx_reader,
                                            &mut active_device_id,
                                        );
                                    }
                                    Err(e) => {
                                        eprintln!("[control-api] malformed agent frame: {e}");
                                    }
                                }
                            }
                            if line_buf.len() > 256 * 1024 {
                                eprintln!("[control-api] agent frame too large; closing stream");
                                break;
                            }
                        }
                        Some(Err(e)) => {
                            eprintln!("[control-api] agent stream error (dev={active_device_id:?}): {e}");
                            break;
                        }
                        None => {
                            break;
                        }
                    }
                }
                _ = ping_interval.tick() => {
                    if let Ok(mut ping) = serde_json::to_vec(&ServerFrame::Ping {
                        timestamp: now_unix_secs(),
                    }) {
                        ping.push(b'\n');
                        if out_tx_reader.try_send(Bytes::from(ping)).is_err() {
                            break;
                        }
                    }
                }
                _ = update_check_interval.tick() => {
                    if let Some(dev_id) = active_device_id.as_deref() {
                        if let Some(dev) = state_reader.get_device(dev_id) {
                            if let Some(upd) = state_reader.maybe_build_auto_update(
                                dev_id,
                                &dev.arch,
                                dev.binary_sha256.as_deref(),
                            ) {
                                if let Ok(mut buf) = serde_json::to_vec(&upd) {
                                    buf.push(b'\n');
                                    let _ = out_tx_reader.try_send(Bytes::from(buf));
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(dev_id) = active_device_id {
            eprintln!("[control-api] agent disconnected: {dev_id}");
            state_reader.mark_offline(&dev_id, conn_id);
        }
    });

    let mut resp = (StatusCode::OK, Body::from_stream(ReceiverStream { rx: out_rx })).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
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

fn process_agent_frame(
    frame: AgentFrame,
    state: &Arc<AppState>,
    conn_id: u64,
    out_tx: &mpsc::Sender<Bytes>,
    active_device_id: &mut Option<String>,
) {
    match frame {
        AgentFrame::Hello(payload) => {
            let dev_id = payload.device_id.clone();
            if active_device_id.as_deref() != Some(dev_id.as_str()) {
                state.register_connection(&dev_id, conn_id, out_tx.clone());
                *active_device_id = Some(dev_id.clone());
            }
            eprintln!(
                "[control-api] agent online: {} ({}, ip={})",
                dev_id,
                payload.hostname,
                payload
                    .network
                    .as_ref()
                    .map(|n| n.local_ip.as_str())
                    .unwrap_or("unknown")
            );
            let arch = payload.arch.clone();
            let agent_sha = payload.binary_sha256.clone();
            state.upsert_telemetry(payload);

            // Auto-push self-update over the live mTLS stream if this agent is behind the server binary
            if let Some(upd) = state.maybe_build_auto_update(&dev_id, &arch, agent_sha.as_deref()) {
                eprintln!("[control-api] pushing auto-update to {dev_id} (arch={arch})");
                if let Ok(mut buf) = serde_json::to_vec(&upd) {
                    buf.push(b'\n');
                    let _ = out_tx.try_send(Bytes::from(buf));
                }
            }
        }
        AgentFrame::Telemetry(payload) => {
            let dev_id = payload.device_id.clone();
            if active_device_id.as_deref() != Some(dev_id.as_str()) {
                state.register_connection(&dev_id, conn_id, out_tx.clone());
                *active_device_id = Some(dev_id);
            }
            state.upsert_telemetry(payload);
        }
        AgentFrame::Heartbeat { rss_kib, .. } => {
            if let Some(dev_id) = active_device_id.as_deref() {
                state.record_heartbeat(dev_id, rss_kib);
            }
        }
        AgentFrame::CommandResult {
            command_id,
            ok,
            message,
        } => {
            let dev_id = active_device_id
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            eprintln!(
                "[control-api] command result dev={dev_id} id={command_id} ok={ok} msg={message}"
            );
            state.emit_command_ack(dev_id, command_id, ok, message);
        }
    }
}
