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

    // Defense in depth: when mTLS is required, NEVER fall back to untrusted X-Device-Id headers.
    if state.require_mtls && peer_identity.is_none() {
        eprintln!("[control-api] rejected non-mTLS agent stream (client certificate required)");
        return (StatusCode::FORBIDDEN, "client certificate required").into_response();
    }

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
            let Some(dev_id) = active_device_id.clone() else {
                eprintln!("[control-api] ignored command result before device identification");
                return true;
            };
            eprintln!(
                "[control-api] command result dev={dev_id} id={command_id} ok={ok} msg={message}"
            );
            state.emit_command_ack(dev_id, command_id, ok, message);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppConfigMeta;
    use control_shared::{DeviceKind, TelemetryPayload};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn mk_state(require_mtls: bool) -> Arc<AppState> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "control-astream-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        AppState::new(AppConfigMeta {
            data_dir: dir,
            binaries_dir: None,
            agent_url: None,
            public_url: None,
            step_ca_url: None,
            device_domain: Some("devices.example.com".into()),
            allowed_issuer: None,
            ota_pubkey: None,
            auth_header_name: None,
            canary_soak_secs: 300,
            tls_enabled: require_mtls,
            require_mtls,
            seed_demo: false,
            db: None,
            initial_devices: None,
            initial_revoked: None,
        })
        .unwrap()
    }

    fn mk_payload(id: &str) -> TelemetryPayload {
        TelemetryPayload {
            device_id: id.into(),
            hostname: id.into(),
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
        }
    }

    fn mk_peer(cn: &str) -> PeerIdentity {
        PeerIdentity {
            cn: Some(cn.into()),
            subject: cn.into(),
            serial_hex: Some("aa:bb".into()),
            issuer: Some("Homelab CA".into()),
            not_after: Some(now_unix_secs() + 86400),
            dns_sans: vec![cn.into()],
            client_auth_eku: true,
        }
    }

    // --- ReceiverStream::poll_next (2 tests) ---
    #[tokio::test]
    async fn receiver_stream_yields_messages_and_ends_on_close() {
        let (tx, rx) = mpsc::channel(4);
        tx.send(Bytes::from_static(b"one\n")).await.unwrap();
        tx.send(Bytes::from_static(b"two\n")).await.unwrap();
        drop(tx);
        let mut s = ReceiverStream { rx };
        assert_eq!(
            s.next().await.unwrap().unwrap(),
            Bytes::from_static(b"one\n")
        );
        assert_eq!(
            s.next().await.unwrap().unwrap(),
            Bytes::from_static(b"two\n")
        );
        assert!(s.next().await.is_none());
    }

    #[tokio::test]
    async fn receiver_stream_returns_none_immediately_when_empty_closed() {
        let (tx, rx) = mpsc::channel(1);
        drop(tx);
        let mut s = ReceiverStream { rx };
        assert!(s.next().await.is_none());
    }

    // --- handle_agent_stream (C3 + revoked + valid: 4 tests) ---
    #[tokio::test]
    async fn handle_agent_stream_rejects_missing_peer_when_mtls_required_c3() {
        let st = mk_state(true);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/agent/stream")
            .header("x-device-id", "spoofed")
            .body(Body::empty())
            .unwrap();
        let resp = handle_agent_stream(State(st), req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn handle_agent_stream_rejects_revoked_and_wrong_domain_certs() {
        let st = mk_state(true);
        let peer = mk_peer("node1.devices.example.com");
        st.upsert_telemetry(mk_payload("node1"), Some(&peer))
            .unwrap();
        st.revoke_device("node1", "admin", None).await.unwrap();

        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/agent/stream")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(peer);
        let resp = handle_agent_stream(State(Arc::clone(&st)), req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let mut req_bad_dom = Request::builder()
            .method("POST")
            .uri("/api/v1/agent/stream")
            .body(Body::empty())
            .unwrap();
        req_bad_dom
            .extensions_mut()
            .insert(mk_peer("postgres.db.example.com"));
        let resp2 = handle_agent_stream(State(st), req_bad_dom).await;
        assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn handle_agent_stream_accepts_authorized_mtls_and_streams_ack() {
        let st = mk_state(true);
        let hello = serde_json::to_string(&AgentFrame::Hello(mk_payload("ignored-spoof"))).unwrap();
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/v1/agent/stream")
            .body(Body::from(format!("{hello}\n")))
            .unwrap();
        req.extensions_mut()
            .insert(mk_peer("node1.devices.example.com"));

        let resp = handle_agent_stream(State(Arc::clone(&st)), req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body().into_data_stream();
        let first = body.next().await.unwrap().unwrap();
        assert!(
            std::str::from_utf8(&first)
                .unwrap()
                .contains("\"type\":\"ack\"")
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
        // Authoritative ID came from cert CN ("node1"), NOT from payload ("ignored-spoof")
        assert!(st.get_device("node1").is_some());
        assert!(st.get_device("ignored-spoof").is_none());
    }

    #[tokio::test]
    async fn handle_agent_stream_rejects_bad_header_in_non_mtls_mode() {
        let st = mk_state(false);
        let req = Request::builder()
            .method("POST")
            .uri("/api/v1/agent/stream")
            .header("x-device-id", "../evil")
            .body(Body::empty())
            .unwrap();
        let resp = handle_agent_stream(State(st), req).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // --- bind_or_verify_device_id (3 tests) ---
    #[test]
    fn bind_or_verify_device_id_binds_once_and_blocks_mid_stream_spoof() {
        let st = mk_state(false);
        let (tx, _rx) = mpsc::channel(4);
        let (ktx, _krx) = oneshot::channel();
        let mut ktx_opt = Some(ktx);
        let mut active = None;

        assert!(bind_or_verify_device_id(
            "node1",
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None
        ));
        assert_eq!(active.as_deref(), Some("node1"));
        assert!(bind_or_verify_device_id(
            "node1",
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None
        ));
        // Mid-stream switch to another device_id MUST fail
        assert!(!bind_or_verify_device_id(
            "node2",
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None
        ));
    }

    #[test]
    fn bind_or_verify_device_id_rejects_invalid_id_and_wrong_cert_owner() {
        let st = mk_state(true);
        st.claim_device_ownership("node1", "node1.devices.example.com")
            .unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let (ktx, _krx) = oneshot::channel();
        let mut ktx_opt = Some(ktx);
        let mut active = None;

        assert!(!bind_or_verify_device_id(
            "../bad",
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None
        ));
        let rogue = mk_peer("rogue.devices.example.com");
        assert!(!bind_or_verify_device_id(
            "node1",
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            Some(&rogue)
        ));
    }

    // --- process_agent_frame (3 tests) ---
    #[tokio::test]
    async fn process_agent_frame_handles_hello_telemetry_heartbeat_and_command_result() {
        let st = mk_state(false);
        let (tx, _rx) = mpsc::channel(8);
        let (ktx, _krx) = oneshot::channel();
        let mut ktx_opt = Some(ktx);
        let mut active = None;

        // CommandResult before identification is safely ignored (C9)
        assert!(process_agent_frame(
            AgentFrame::CommandResult {
                command_id: "cmd-x".into(),
                ok: true,
                message: "nope".into(),
            },
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None,
        ));

        // Hello binds device and inserts telemetry
        assert!(process_agent_frame(
            AgentFrame::Hello(mk_payload("dev1")),
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None,
        ));
        assert_eq!(active.as_deref(), Some("dev1"));
        assert!(st.get_device("dev1").is_some());

        // Telemetry & Heartbeat update state
        assert!(process_agent_frame(
            AgentFrame::Telemetry(mk_payload("dev1")),
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None,
        ));
        assert!(process_agent_frame(
            AgentFrame::Heartbeat {
                timestamp: 100,
                rss_kib: 1400
            },
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None,
        ));

        // Authorized CommandResult updates audit entry
        let cid = st.next_command_id();
        st.register_pending_command(&cid, "dev1", "dev1");
        st.record_audit(
            "admin".into(),
            "dev1".into(),
            "reboot".into(),
            Some(cid.clone()),
            None,
            "sent".into(),
        );
        assert!(process_agent_frame(
            AgentFrame::CommandResult {
                command_id: cid,
                ok: true,
                message: "ok".into(),
            },
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut active,
            None,
        ));
        assert_eq!(st.get_audit(Some("dev1"), 5).await[0].ok, Some(true));
    }

    #[test]
    fn process_agent_frame_mtls_overrides_payload_device_id_and_rejects_unbound() {
        let st = mk_state(true);
        let peer = mk_peer("node1.devices.example.com");
        let (tx, _rx) = mpsc::channel(4);
        let mut ktx_opt = None;
        let mut unbound: Option<String> = None;

        // Unbound mTLS stream fails closed
        assert!(!process_agent_frame(
            AgentFrame::Hello(mk_payload("evil")),
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut unbound,
            Some(&peer),
        ));

        let mut bound = Some("node1".to_string());
        assert!(process_agent_frame(
            AgentFrame::Telemetry(mk_payload("spoofed-in-body")),
            &st,
            1,
            &tx,
            &mut ktx_opt,
            &mut bound,
            Some(&peer),
        ));
        assert!(st.get_device("node1").is_some());
        assert!(st.get_device("spoofed-in-body").is_none());
    }
}
