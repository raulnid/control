use crate::config::Config;
use crate::location;
use crate::platform;
use crate::tls;
use bytes::Bytes;
use control_shared::{AgentFrame, DeviceKind, LocationInfo, ServerFrame, TelemetryPayload};
use futures_util::Stream;
use http::{Request, Uri};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// Tiny stream adapter wrapping an mpsc::Receiver<Bytes> into a Hyper request body.
struct ChannelBodyStream {
    rx: mpsc::Receiver<Bytes>,
}

impl Stream for ChannelBodyStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Persistent state carried across reconnects so location isn't re-fetched unnecessarily.
pub struct AgentState {
    pub device_id: String,
    pub hostname: String,
    pub os: String,
    pub default_kind: DeviceKind,
    pub cached_location: Option<LocationInfo>,
    pub last_location_fetch: Option<Instant>,
    pub last_network_key: Option<String>,
}

impl AgentState {
    pub fn init(cfg: &Config) -> Self {
        let battery = platform::collect_battery();
        let device_id = cfg
            .device_id
            .clone()
            .unwrap_or_else(platform::device_id);
        let hostname = platform::hostname();
        let os = platform::os_name();
        let default_kind = platform::detect_device_kind(battery.is_some());

        Self {
            device_id,
            hostname,
            os,
            default_kind,
            cached_location: None,
            last_location_fetch: None,
            last_network_key: None,
        }
    }

    pub async fn collect_telemetry(&mut self, cfg: &Config, force_location: bool) -> TelemetryPayload {
        let network = platform::collect_network();
        let battery = platform::collect_battery();
        let footprint = platform::collect_footprint();

        let net_key = network
            .as_ref()
            .map(|n| format!("{}:{}:{}", n.interface, n.local_ip, n.ssid.as_deref().unwrap_or("")));

        let network_changed = net_key != self.last_network_key;
        self.last_network_key = net_key;

        let location_stale = self
            .last_location_fetch
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(cfg.location_interval_secs));

        if force_location || network_changed || location_stale {
            if let Some(loc) = location::resolve_location(cfg.disable_ip_geo).await {
                self.cached_location = Some(loc);
            }
            self.last_location_fetch = Some(Instant::now());
        }

        TelemetryPayload {
            device_id: self.device_id.clone(),
            hostname: self.hostname.clone(),
            os: self.os.clone(),
            arch: std::env::consts::ARCH.to_string(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            default_kind: self.default_kind,
            network,
            battery,
            location: self.cached_location.clone(),
            footprint: Some(footprint),
            timestamp: platform::now_unix_secs(),
        }
    }
}

/// Run one full-duplex HTTP streaming session until disconnected or shutdown requested.
pub async fn run_session(
    cfg: &Config,
    state: &mut AgentState,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let full_url = format!("{}/api/v1/agent/stream", cfg.server_url);
    let uri: Uri = full_url
        .parse()
        .map_err(|e| format!("invalid server URL {full_url}: {e}"))?;

    let is_https = uri.scheme_str() == Some("https");
    let host = uri
        .host()
        .ok_or_else(|| "server URL missing host".to_string())?
        .to_string();
    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/api/v1/agent/stream")
        .to_string();

    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| format!("connect timeout to {host}:{port}"))?
        .map_err(|e| format!("tcp connect {host}:{port}: {e}"))?;
    let _ = tcp.set_nodelay(true);

    // Bounded channel for outgoing NDJSON frames — keeps memory tiny and bounded.
    let (tx, rx) = mpsc::channel::<Bytes>(16);
    let body = StreamBody::new(ChannelBodyStream { rx });

    // Collect initial telemetry and queue Hello BEFORE awaiting response headers
    // so the server immediately reads Hello and responds with 200 OK stream.
    let initial_payload = state.collect_telemetry(cfg, false).await;
    let mut last_sent_snapshot = snapshot_key(&initial_payload);
    send_frame(&tx, &AgentFrame::Hello(initial_payload)).await?;

    let build_req = |use_h2: bool, body: StreamBody<ChannelBodyStream>| -> Result<Request<StreamBody<ChannelBodyStream>>, String> {
        let mut builder = Request::builder()
            .method("POST")
            .header("Content-Type", "application/x-ndjson")
            .header("Accept", "application/x-ndjson")
            .header("X-Device-Id", &state.device_id)
            .header("Cache-Control", "no-cache")
            .header("User-Agent", concat!("control-agent/", env!("CARGO_PKG_VERSION")));

        if use_h2 {
            // HTTP/2 uses :scheme, :authority, :path pseudo-headers from full URI (no Host header).
            builder = builder.uri(&uri).version(http::Version::HTTP_2);
        } else {
            builder = builder.uri(&path_and_query).header("Host", &host_header);
        }

        builder.body(body).map_err(|e| format!("build request: {e}"))
    };

    let resp = if is_https {
        let connector = tls::build_tls_connector(cfg)?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid TLS server name: {host}"))?;
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(10),
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        let io = TokioIo::new(tls_stream);

        if negotiated_h2 || cfg.prefer_http2 {
            let req = build_req(true, body)?;
            let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                .await
                .map_err(|e| format!("h2 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| format!("h2 send_request: {e}"))?
        } else {
            let req = build_req(false, body)?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| format!("http1 handshake: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| format!("http1 send_request: {e}"))?
        }
    } else if cfg.prefer_http2 {
        let req = build_req(true, body)?;
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|e| format!("h2c handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("h2c send_request: {e}"))?
    } else {
        let req = build_req(false, body)?;
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("http1 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| format!("http1 send_request: {e}"))?
    };

    if !resp.status().is_success() {
        return Err(format!("server rejected stream with HTTP {}", resp.status()));
    }

    eprintln!(
        "[control-agent] connected HTTP stream to {} (device_id={}, version={:?})",
        full_url,
        state.device_id,
        resp.version()
    );

    let mut incoming = resp.into_body();
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);

    let mut sensor_tick = tokio::time::interval(Duration::from_secs(cfg.interval_secs));
    sensor_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    sensor_tick.tick().await; // consume immediate tick

    let mut last_tx_time = Instant::now();

    loop {
        tokio::select! {
            biased;

            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    eprintln!("[control-agent] shutting down stream gracefully");
                    return Ok(());
                }
            }

            maybe_frame = incoming.frame() => {
                match maybe_frame {
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref() {
                            line_buf.extend_from_slice(data);
                            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                                let line: Vec<u8> = line_buf.drain(..=pos).collect();
                                let trimmed = std::str::from_utf8(&line).unwrap_or("").trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                match serde_json::from_str::<ServerFrame>(trimmed) {
                                    Ok(cmd) => {
                                        handle_server_frame(cmd, cfg, state, &tx, &mut last_sent_snapshot).await?;
                                        last_tx_time = Instant::now();
                                    }
                                    Err(e) => {
                                        eprintln!("[control-agent] ignoring malformed server frame: {e}");
                                    }
                                }
                            }
                            if line_buf.len() > 64 * 1024 {
                                return Err("server frame exceeded 64 KiB limit".to_string());
                            }
                        }
                    }
                    Some(Err(e)) => {
                        return Err(format!("stream read error: {e}"));
                    }
                    None => {
                        return Err("server closed stream".to_string());
                    }
                }
            }

            _ = sensor_tick.tick() => {
                let payload = state.collect_telemetry(cfg, false).await;
                let sig = snapshot_key(&payload);
                if sig != last_sent_snapshot {
                    last_sent_snapshot = sig;
                    send_frame(&tx, &AgentFrame::Telemetry(payload)).await?;
                    last_tx_time = Instant::now();
                } else if last_tx_time.elapsed() >= Duration::from_secs(cfg.heartbeat_secs) {
                    let rss_kib = payload.footprint.as_ref().map(|f| f.rss_kib).unwrap_or(0);
                    send_frame(&tx, &AgentFrame::Heartbeat {
                        timestamp: platform::now_unix_secs(),
                        rss_kib,
                    }).await?;
                    last_tx_time = Instant::now();
                }
            }
        }
    }
}

async fn handle_server_frame(
    frame: ServerFrame,
    cfg: &Config,
    state: &mut AgentState,
    tx: &mpsc::Sender<Bytes>,
    last_sent_snapshot: &mut String,
) -> Result<(), String> {
    match frame {
        ServerFrame::Ack { .. } => {}
        ServerFrame::Ping { .. } => {
            let fp = platform::collect_footprint();
            send_frame(
                tx,
                &AgentFrame::Heartbeat {
                    timestamp: platform::now_unix_secs(),
                    rss_kib: fp.rss_kib,
                },
            )
            .await?;
        }
        ServerFrame::RefreshNow {
            command_id,
            include_location,
        } => {
            let payload = state.collect_telemetry(cfg, include_location).await;
            *last_sent_snapshot = snapshot_key(&payload);
            send_frame(tx, &AgentFrame::Telemetry(payload)).await?;
            send_frame(
                tx,
                &AgentFrame::CommandResult {
                    command_id,
                    ok: true,
                    message: "refreshed telemetry".to_string(),
                },
            )
            .await?;
        }
        ServerFrame::PowerCommand { command_id, action } => {
            eprintln!("[control-agent] received power command: {action:?} (id={command_id})");
            let (ok, message) = match platform::trigger_power_action(action, cfg.dry_run_power) {
                Ok(msg) => (true, msg),
                Err(err) => (false, err),
            };
            send_frame(
                tx,
                &AgentFrame::CommandResult {
                    command_id,
                    ok,
                    message,
                },
            )
            .await?;
        }
        ServerFrame::WakeOnLan {
            command_id,
            mac_address,
            broadcast_ip,
        } => {
            eprintln!(
                "[control-agent] relaying WoL for {mac_address} (bcast={broadcast_ip:?})"
            );
            let (ok, message) = match platform::send_wol(&mac_address, broadcast_ip.as_deref()) {
                Ok(msg) => (true, msg),
                Err(err) => (false, err),
            };
            send_frame(
                tx,
                &AgentFrame::CommandResult {
                    command_id,
                    ok,
                    message,
                },
            )
            .await?;
        }
    }
    Ok(())
}

async fn send_frame(tx: &mpsc::Sender<Bytes>, frame: &AgentFrame) -> Result<(), String> {
    let mut json = serde_json::to_vec(frame).map_err(|e| format!("serialize frame: {e}"))?;
    json.push(b'\n');
    tx.send(Bytes::from(json))
        .await
        .map_err(|_| "outgoing stream channel closed".to_string())
}

/// Compact change-detection key so unchanged telemetry doesn't retransmit full JSON.
fn snapshot_key(p: &TelemetryPayload) -> String {
    let net = p
        .network
        .as_ref()
        .map(|n| format!("{}|{}|{:?}|{}|{}", n.local_ip, n.interface, n.connection_kind, n.ssid.as_deref().unwrap_or(""), n.mac_address.as_deref().unwrap_or("")))
        .unwrap_or_default();
    let bat = p
        .battery
        .as_ref()
        .map(|b| format!("{}|{:?}", b.percent, b.status))
        .unwrap_or_default();
    let loc = p
        .location
        .as_ref()
        .map(|l| format!("{:.4},{:.4},{:?}", l.lat, l.lng, l.source))
        .unwrap_or_default();
    format!("{net}#{bat}#{loc}")
}
