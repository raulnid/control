use crate::state::{AppState, now_unix_secs};
use crate::tls::PeerIdentity;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use control_shared::{AgentFrame, ServerFrame, is_valid_device_id};
use futures_util::{Stream, StreamExt};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// Strict per-frame NDJSON line cap (64 KiB) checked before extending buffers.
const MAX_AGENT_FRAME_BYTES: usize = 64 * 1024;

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
pub async fn handle_agent_stream(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let peer_identity = req.extensions().get::<PeerIdentity>().cloned();

    // When mTLS is active, derive the authoritative device_id directly from the verified
    // client certificate CN (and enforce device_domain, allowed_issuer, and revocation).
    let initial_device_id = if let Some(ref peer) = peer_identity {
        if state.is_peer_revoked(peer) {
            eprintln!(
                "[control-api] rejected revoked mTLS certificate '{}'",
                peer.subject
            );
            return (StatusCode::FORBIDDEN, "client certificate revoked").into_response();
        }
        let dev_id = match crate::tls::authorize_peer_device_id(
            peer,
            state.device_domain.as_deref(),
            state.allowed_issuer.as_deref(),
        ) {
            Ok(id) => id,
            Err(msg) => {
                eprintln!("[control-api] rejected mTLS stream: {msg}");
                return (StatusCode::FORBIDDEN, "client certificate not authorized")
                    .into_response();
            }
        };
        if let Err(msg) = state.claim_device_ownership(&dev_id, &peer.subject) {
            eprintln!("[control-api] rejected stream: {msg}");
            return (StatusCode::FORBIDDEN, "certificate subject mismatch").into_response();
        }
        Some(dev_id)
    } else {
        match req
            .headers()
            .get("x-device-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(id) => {
                if !is_valid_device_id(id) {
                    return (StatusCode::BAD_REQUEST, "invalid x-device-id header").into_response();
                }
                Some(id.to_string())
            }
            None => None,
        }
    };

    let conn_id = state.next_seq_id();
    let (out_tx, out_rx) = mpsc::channel::<Bytes>(32);
    let (kick_tx, mut kick_rx) = oneshot::channel::<()>();
    let mut kick_tx_opt = Some(kick_tx);

    // Send immediate Ack frame so HTTP response headers + first chunk flush right away.
    if let Ok(mut ack) = serde_json::to_vec(&ServerFrame::Ack {
        server_time: now_unix_secs(),
    }) {
        ack.push(b'\n');
        let _ = out_tx.try_send(Bytes::from(ack));
    }

    if let Some(ref dev_id) = initial_device_id
        && let Some(ktx) = kick_tx_opt.take()
    {
        state.register_connection(dev_id, conn_id, out_tx.clone(), ktx);
    }

    let mut body_stream = req.into_body().into_data_stream();
    let state_reader = Arc::clone(&state);
    let out_tx_reader = out_tx.clone();

    tokio::spawn(async move {
        let mut active_device_id = initial_device_id;
        let mut line_buf: Vec<u8> = Vec::with_capacity(1024);
        let mut line_pos: usize = 0;
        let mut ping_interval = tokio::time::interval(Duration::from_secs(45));
        ping_interval.tick().await;
        let mut update_check_interval = tokio::time::interval(Duration::from_secs(12 * 3600));
        update_check_interval.tick().await;

        'stream: loop {
            tokio::select! {
                _ = &mut kick_rx => {
                    eprintln!("[control-api] kicking stream (dev={active_device_id:?}): superseded or revoked");
                    break 'stream;
                }
                maybe_chunk = body_stream.next() => {
                    match maybe_chunk {
                        Some(Ok(chunk)) => {
                            if line_pos > 0 && (line_pos >= line_buf.len() || line_pos >= 1024) {
                                line_buf.drain(..line_pos);
                                line_pos = 0;
                            }
                            if (line_buf.len() - line_pos) + chunk.len() > MAX_AGENT_FRAME_BYTES {
                                eprintln!("[control-api] agent frame exceeded {MAX_AGENT_FRAME_BYTES}B; closing stream");
                                break 'stream;
                            }
                            line_buf.extend_from_slice(&chunk);

                            while let Some(rel) = line_buf[line_pos..].iter().position(|&b| b == b'\n') {
                                let line_end = line_pos + rel;
                                let trimmed = std::str::from_utf8(&line_buf[line_pos..line_end])
                                    .unwrap_or("")
                                    .trim();
                                if !trimmed.is_empty() {
                                    match serde_json::from_str::<AgentFrame>(trimmed) {
                                        Ok(frame) => {
                                            if !process_agent_frame(
                                                frame,
                                                &state_reader,
                                                conn_id,
                                                &out_tx_reader,
                                                &mut kick_tx_opt,
                                                &mut active_device_id,
                                                peer_identity.as_ref(),
                                            ) {
                                                break 'stream;
                                            }
                                        }
                                        Err(e) => {
                                            eprintln!("[control-api] malformed agent frame: {e}");
                                        }
                                    }
                                }
                                line_pos = line_end + 1;
                            }
                            if line_pos >= line_buf.len() {
                                line_buf.clear();
                                line_pos = 0;
                            }
                        }
                        Some(Err(e)) => {
                            eprintln!("[control-api] agent stream error (dev={active_device_id:?}): {e}");
                            break 'stream;
                        }
                        None => break 'stream,
                    }
                }
                _ = ping_interval.tick() => {
                    if let Ok(mut ping) = serde_json::to_vec(&ServerFrame::Ping {
                        timestamp: now_unix_secs(),
                    }) {
                        ping.push(b'\n');
                        if out_tx_reader.try_send(Bytes::from(ping)).is_err() {
                            break 'stream;
                        }
                    }
                }
                _ = update_check_interval.tick() => {
                    if let Some(dev_id) = active_device_id.as_deref()
                        && let Some(dev) = state_reader.get_device(dev_id)
                        && let Some(upd) = state_reader.maybe_build_auto_update(
                            dev_id,
                            &dev.arch,
                            dev.binary_sha256.as_deref(),
                        )
                        && let Ok(mut buf) = serde_json::to_vec(&upd)
                    {
                        buf.push(b'\n');
                        let _ = out_tx_reader.try_send(Bytes::from(buf));
                    }
                }
            }
        }

        if let Some(dev_id) = active_device_id {
            eprintln!("[control-api] agent disconnected: {dev_id}");
            state_reader.mark_offline(&dev_id, conn_id);
        }
    });

    let mut resp = (
        StatusCode::OK,
        Body::from_stream(ReceiverStream { rx: out_rx }),
    )
        .into_response();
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

/// Bind this stream immutably to a single validated `device_id`. Returns `false` if the stream
/// must be terminated due to spoofing or certificate subject mismatch.
fn bind_or_verify_device_id(
    claimed_id: &str,
    state: &Arc<AppState>,
    conn_id: u64,
    out_tx: &mpsc::Sender<Bytes>,
    kick_tx_opt: &mut Option<oneshot::Sender<()>>,
    active_device_id: &mut Option<String>,
    peer_identity: Option<&PeerIdentity>,
) -> bool {
    if !is_valid_device_id(claimed_id) {
        eprintln!("[control-api] closing stream: invalid device_id '{claimed_id}'");
        return false;
    }

    if let Some(bound) = active_device_id.as_deref() {
        if bound != claimed_id {
            eprintln!(
                "[control-api] closing stream: device '{bound}' attempted mid-stream spoof of '{claimed_id}'"
            );
            return false;
        }
        return true;
    }

    if let Some(peer) = peer_identity
        && let Err(msg) = state.claim_device_ownership(claimed_id, &peer.subject)
    {
        eprintln!("[control-api] closing stream: {msg}");
        return false;
    }

    if let Some(ktx) = kick_tx_opt.take() {
        state.register_connection(claimed_id, conn_id, out_tx.clone(), ktx);
    }
    *active_device_id = Some(claimed_id.to_string());
    true
}

fn process_agent_frame(
    frame: AgentFrame,
    state: &Arc<AppState>,
    conn_id: u64,
    out_tx: &mpsc::Sender<Bytes>,
    kick_tx_opt: &mut Option<oneshot::Sender<()>>,
    active_device_id: &mut Option<String>,
    peer_identity: Option<&PeerIdentity>,
) -> bool {
    match frame {
        AgentFrame::Hello(mut payload) => {
            // On mTLS streams, the verified certificate CN is authoritative for device_id.
            let dev_id = if peer_identity.is_some() {
                let Some(bound) = active_device_id.clone() else {
                    return false;
                };
                payload.device_id = bound.clone();
                bound
            } else {
                let id = payload.device_id.clone();
                if !bind_or_verify_device_id(
                    &id,
                    state,
                    conn_id,
                    out_tx,
                    kick_tx_opt,
                    active_device_id,
                    peer_identity,
                ) {
                    return false;
                }
                id
            };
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
            if let Err(e) = state.upsert_telemetry(payload, peer_identity) {
                eprintln!("[control-api] rejected hello from {dev_id}: {e}");
                return false;
            }

            if let Some(upd) = state.maybe_build_auto_update(&dev_id, &arch, agent_sha.as_deref()) {
                eprintln!("[control-api] pushing auto-update to {dev_id} (arch={arch})");
                if let Ok(mut buf) = serde_json::to_vec(&upd) {
                    buf.push(b'\n');
                    let _ = out_tx.try_send(Bytes::from(buf));
                }
            }
        }
        AgentFrame::Telemetry(mut payload) => {
            let dev_id = if peer_identity.is_some() {
                let Some(bound) = active_device_id.clone() else {
                    return false;
                };
                payload.device_id = bound.clone();
                bound
            } else {
                let id = payload.device_id.clone();
                if !bind_or_verify_device_id(
                    &id,
                    state,
                    conn_id,
                    out_tx,
                    kick_tx_opt,
                    active_device_id,
                    peer_identity,
                ) {
                    return false;
                }
                id
            };
            if let Err(e) = state.upsert_telemetry(payload, peer_identity) {
                eprintln!("[control-api] rejected telemetry from {dev_id}: {e}");
                return false;
            }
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
    true
}
