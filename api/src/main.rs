mod agent_stream;
mod config;
mod db;
mod metrics;
mod routes;
mod state;
mod tls;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use config::Config;
use control_shared::Sha256;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use hyper_util::service::TowerToHyperService;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use state::{AppConfigMeta, AppState};
use std::fs::{self, File};
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};

const OTA_SIG_DOMAIN: &[u8] = b"control-agent-ota-v1:";

const MAX_CONCURRENT_CONNECTIONS: usize = 1024;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const CSP_POLICY: &str = concat!(
    "default-src 'self'; ",
    "script-src 'self'; ",
    "style-src 'self' 'unsafe-inline'; ",
    "img-src 'self' data: blob: https://*.basemaps.cartocdn.com https://basemaps.cartocdn.com; ",
    "connect-src 'self' https://*.basemaps.cartocdn.com https://basemaps.cartocdn.com; ",
    "worker-src 'self' blob:; ",
    "font-src 'self' data:; ",
    "frame-ancestors 'none'; ",
    "base-uri 'self'"
);

// Single-threaded async runtime handles thousands of concurrent HTTP streams in ~2-4 MB RSS.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Some(code) = maybe_run_ota_cli() {
        std::process::exit(code);
    }

    let cfg = match Config::from_env_and_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[control-api] config error: {e}");
            std::process::exit(2);
        }
    };

    let tls_acceptor = match tls::build_tls_acceptor(&cfg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[control-api] TLS configuration error: {e}");
            std::process::exit(2);
        }
    };

    let split_mode = cfg.agent_bind.is_some();
    if split_mode && tls_acceptor.is_none() {
        eprintln!(
            "[control-api] --agent-bind requires --tls-cert and --tls-key (and --tls-client-ca for mTLS)"
        );
        std::process::exit(2);
    }

    let (db_handle, initial_devices, initial_revoked) = if cfg.db.is_configured() {
        let db = match db::Db::connect(cfg.db.clone()).await {
            Ok(d) => d,
            Err(e) => {
                eprintln!("[control-api] database connection error: {e}");
                std::process::exit(1);
            }
        };
        let devs = db.load_devices().await.unwrap_or_else(|e| {
            eprintln!("[control-api] warning: failed to load devices from postgres: {e}");
            Vec::new()
        });
        let revs = db.load_revoked().await.unwrap_or_else(|e| {
            eprintln!("[control-api] warning: failed to load revoked certs from postgres: {e}");
            Vec::new()
        });
        eprintln!(
            "[control-api] connected to PostgreSQL (loaded {} devices, {} revoked certs)",
            devs.len(),
            revs.len()
        );
        (Some(db), Some(devs), Some(revs))
    } else {
        (None, None, None)
    };

    let state = AppState::new(AppConfigMeta {
        data_dir: cfg.data_dir.clone(),
        binaries_dir: cfg.binaries_dir.clone(),
        agent_url: cfg.agent_url.clone(),
        public_url: cfg.public_url.clone(),
        step_ca_url: cfg.step_ca_url.clone(),
        device_domain: cfg.device_domain.clone(),
        allowed_issuer: cfg.allowed_issuer.clone(),
        auth_header_name: cfg.require_auth_header.clone(),
        canary_soak_secs: cfg.canary_soak_secs,
        tls_enabled: tls_acceptor.is_some(),
        seed_demo: cfg.seed_demo,
        db: db_handle,
        initial_devices,
        initial_revoked,
    });

    // Periodic debounced disk persistence (when running without Postgres) + hourly 7d DB retention prune
    let flusher_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.tick().await;
        loop {
            tick.tick().await;
            flusher_state.flush_if_dirty();
        }
    });

    if let Some(db_pruner) = state.db() {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(3600));
            tick.tick().await;
            loop {
                tick.tick().await;
                let cutoff = state::now_unix_secs().saturating_sub(7 * 86400);
                if let Err(e) = db_pruner.prune_old_samples(cutoff).await {
                    eprintln!("[control-api] telemetry prune error: {e}");
                }
            }
        });
    }

    // Sensitive control & telemetry REST routes (protected by optional proxy identity header)
    let mut protected_api = Router::new()
        .route("/api/v1/events", get(routes::ui_events))
        .route("/api/v1/audit", get(routes::list_audit))
        .route("/api/v1/devices", get(routes::list_devices))
        .route(
            "/api/v1/devices/{id}",
            patch(routes::patch_device).delete(routes::delete_device),
        )
        .route("/api/v1/devices/{id}/history", get(routes::device_history))
        .route("/api/v1/devices/{id}/power", post(routes::power_command))
        .route("/api/v1/devices/{id}/locate", post(routes::locate_device))
        .route("/api/v1/devices/{id}/update", post(routes::trigger_update))
        .route("/api/v1/devices/{id}/revoke", post(routes::revoke_device))
        .route(
            "/api/v1/devices/{id}/unrevoke",
            post(routes::unrevoke_device),
        )
        .layer(DefaultBodyLimit::max(64 * 1024));

    if let Some(ref hdr_name) = cfg.require_auth_header {
        let header_name = HeaderName::from_bytes(hdr_name.as_bytes()).unwrap_or_else(|e| {
            eprintln!("[control-api] invalid --require-auth-header '{hdr_name}': {e}");
            std::process::exit(2);
        });
        let auth_cfg = Arc::new(ProxyAuthConfig {
            header_name,
            allowed_users: cfg.allowed_users.clone(),
        });
        eprintln!(
            "[control-api] enforcing proxy auth header '{}' on REST control routes (allowed_users={:?})",
            hdr_name, cfg.allowed_users
        );
        protected_api =
            protected_api.layer(middleware::from_fn_with_state(auth_cfg, require_proxy_auth));
    }

    // Public read-only health & installer bootstrap routes (matching SSO skip_path_regex)
    let mut ui_app = Router::new()
        .route("/api/v1/health", get(routes::health))
        .route("/install.sh", get(routes::install_script))
        .route("/downloads/{filename}", get(routes::download_agent_binary))
        .route(
            "/api/v1/agent/binary/{arch}",
            get(routes::download_agent_by_arch),
        )
        .merge(protected_api);

    // In single-port mode, agent stream lives on the same router (without the 64 KiB body cap or UI auth);
    // in split mode (--agent-bind), agent stream is ONLY exposed on the dedicated mTLS listener!
    if !split_mode {
        ui_app = ui_app.route(
            "/api/v1/agent/stream",
            post(agent_stream::handle_agent_stream),
        );
    }

    let mut ui_app = ui_app.with_state(state.clone());

    if let Some(static_dir) = &cfg.static_dir {
        let index = static_dir.join("index.html");
        let serve = ServeDir::new(static_dir).not_found_service(ServeFile::new(index));
        eprintln!(
            "[control-api] serving static UI from {}",
            static_dir.display()
        );
        ui_app = ui_app.fallback_service(serve);
    }

    // Apply security headers (and optional CORS) AFTER fallback_service so static UI assets get them too
    ui_app = ui_app.layer(middleware::from_fn(security_headers));

    if let Some(ref origin) = cfg.cors_origin {
        if let Ok(origin_val) = HeaderValue::from_str(origin) {
            let cors = CorsLayer::new()
                .allow_origin(origin_val)
                .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::DELETE])
                .allow_headers([header::CONTENT_TYPE]);
            ui_app = ui_app.layer(cors);
        } else {
            eprintln!("[control-api] invalid --cors-origin '{origin}'");
            std::process::exit(2);
        }
    }

    let ui_addr: SocketAddr = cfg.bind.parse().unwrap_or_else(|e| {
        eprintln!("[control-api] invalid bind address '{}': {e}", cfg.bind);
        std::process::exit(2);
    });
    let ui_listener = TcpListener::bind(ui_addr).await.unwrap_or_else(|e| {
        eprintln!("[control-api] failed to bind {ui_addr}: {e}");
        std::process::exit(1);
    });

    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let shutdown_state = Arc::clone(&state);

    // Optional dedicated internal Prometheus metrics listener (--metrics-bind 0.0.0.0:9090)
    if let Some(ref metrics_bind) = cfg.metrics_bind {
        let metrics_addr: SocketAddr = metrics_bind.parse().unwrap_or_else(|e| {
            eprintln!("[control-api] invalid --metrics-bind '{metrics_bind}': {e}");
            std::process::exit(2);
        });
        let metrics_listener = TcpListener::bind(metrics_addr).await.unwrap_or_else(|e| {
            eprintln!("[control-api] failed to bind metrics {metrics_addr}: {e}");
            std::process::exit(1);
        });
        let metrics_app = Router::new()
            .route("/metrics", get(metrics::prometheus_metrics))
            .with_state(Arc::clone(&state));
        let metrics_limit = Arc::clone(&conn_limit);
        eprintln!("[control-api] Prometheus metrics on http://{metrics_addr}/metrics");
        tokio::spawn(async move {
            let _ = serve_plain(metrics_listener, metrics_app, metrics_limit).await;
        });
    }

    if let Some(agent_bind) = &cfg.agent_bind {
        let agent_addr: SocketAddr = agent_bind.parse().unwrap_or_else(|e| {
            eprintln!("[control-api] invalid --agent-bind '{agent_bind}': {e}");
            std::process::exit(2);
        });
        let agent_listener = TcpListener::bind(agent_addr).await.unwrap_or_else(|e| {
            eprintln!("[control-api] failed to bind {agent_addr}: {e}");
            std::process::exit(1);
        });
        let agent_app = Router::new()
            .route("/api/v1/health", get(routes::health))
            .route(
                "/api/v1/agent/stream",
                post(agent_stream::handle_agent_stream),
            )
            .route(
                "/api/v1/agent/binary/{arch}",
                get(routes::download_agent_by_arch),
            )
            .with_state(state);

        let acceptor = tls_acceptor.unwrap();
        let mode = if cfg.tls_client_ca.is_some() {
            "HTTPS + strict mTLS (step-ca)"
        } else {
            "HTTPS"
        };
        eprintln!(
            "[control-api] UI/REST listener on http://{ui_addr} (agent stream disabled on this port)"
        );
        eprintln!("[control-api] Agent listener on https://{agent_addr} ({mode})");

        tokio::select! {
            _ = serve_plain(ui_listener, ui_app, Arc::clone(&conn_limit)) => {}
            _ = serve_tls(agent_listener, acceptor, agent_app, conn_limit) => {}
            _ = shutdown_signal() => {}
        }
    } else if let Some(acceptor) = tls_acceptor {
        let mode = if cfg.tls_client_ca.is_some() {
            "HTTPS + mTLS (step-ca)"
        } else {
            "HTTPS"
        };
        eprintln!("[control-api] listening on https://{ui_addr} ({mode})");
        tokio::select! {
            _ = serve_tls(ui_listener, acceptor, ui_app, conn_limit) => {}
            _ = shutdown_signal() => {}
        }
    } else {
        eprintln!("[control-api] listening on http://{ui_addr} (HTTP/1.1 + h2c streaming)");
        tokio::select! {
            res = serve_plain(ui_listener, ui_app, conn_limit) => {
                if let Err(e) = res {
                    eprintln!("[control-api] server error: {e}");
                }
            }
            _ = shutdown_signal() => {}
        }
    }

    eprintln!("[control-api] flushing device store and shutting down");
    shutdown_state.flush_now();
}

async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), camera=(), microphone=()"),
    );
    if !path.starts_with("/api/") && !path.starts_with("/downloads/") && path != "/install.sh" {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CSP_POLICY),
        );
    }
    if path.starts_with("/assets/") {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    }
    resp
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn serve_tls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    conn_limit: Arc<Semaphore>,
) {
    loop {
        let Ok(permit) = Arc::clone(&conn_limit).acquire_owned().await else {
            break;
        };
        let (tcp, _peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[control-api] tls accept error: {e}");
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(tls_stream)) =
                tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await
            else {
                return;
            };
            let peer_id = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(tls::extract_peer_identity);

            let app = if let Some(peer) = peer_id {
                app.layer(axum::Extension(peer))
            } else {
                app
            };

            let io = TokioIo::new(tls_stream);
            let svc = TowerToHyperService::new(app);
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });
    }
}

async fn serve_plain(
    listener: TcpListener,
    app: Router,
    conn_limit: Arc<Semaphore>,
) -> Result<(), std::io::Error> {
    loop {
        let Ok(permit) = Arc::clone(&conn_limit).acquire_owned().await else {
            return Ok(());
        };
        let (tcp, _peer) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let app = app.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(tcp);
            let svc = TowerToHyperService::new(app);
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });
    }
}

#[allow(dead_code)]
fn _assert_incoming(_: Incoming) {}

#[derive(Clone)]
struct ProxyAuthConfig {
    header_name: HeaderName,
    allowed_users: Vec<String>,
}

async fn require_proxy_auth(
    State(auth): State<Arc<ProxyAuthConfig>>,
    req: Request,
    next: Next,
) -> Response {
    let user = req
        .headers()
        .get(&auth.header_name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(user) = user else {
        return (StatusCode::UNAUTHORIZED, "missing proxy identity header").into_response();
    };

    if !auth.allowed_users.is_empty() && !auth.allowed_users.iter().any(|u| u == user) {
        return (StatusCode::FORBIDDEN, "user not authorized").into_response();
    }

    next.run(req).await
}

fn maybe_run_ota_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--keygen-ota") {
        let rng = SystemRandom::new();
        let Ok(pkcs8) = Ed25519KeyPair::generate_pkcs8(&rng) else {
            eprintln!("[control-api] failed to generate Ed25519 keypair");
            return Some(1);
        };
        let Ok(kp) = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()) else {
            eprintln!("[control-api] failed to parse generated Ed25519 keypair");
            return Some(1);
        };
        let pub_hex = encode_hex(kp.public_key().as_ref());
        let priv_hex = encode_hex(pkcs8.as_ref());
        println!("OTA_PUBKEY={pub_hex}");
        println!("OTA_PRIVKEY_PKCS8={priv_hex}");
        return Some(0);
    }

    if let Some(pos) = args.iter().position(|a| a == "--sign-binary") {
        let Some(bin_path) = args.get(pos + 1) else {
            eprintln!("error: --sign-binary requires <BINARY_PATH>");
            return Some(2);
        };
        let Some(kpos) = args.iter().position(|a| a == "--ota-key") else {
            eprintln!("error: --sign-binary requires --ota-key <PKCS8_HEX_KEY_FILE>");
            return Some(2);
        };
        let Some(key_path) = args.get(kpos + 1) else {
            eprintln!("error: --ota-key requires <KEY_FILE>");
            return Some(2);
        };
        match sign_agent_binary(Path::new(bin_path), Path::new(key_path)) {
            Ok((sig_path, sig_hex)) => {
                println!("signed {} -> {} ({}..)", bin_path, sig_path, &sig_hex[..16]);
                return Some(0);
            }
            Err(e) => {
                eprintln!("error: {e}");
                return Some(1);
            }
        }
    }
    None
}

fn sign_agent_binary(bin_path: &Path, key_path: &Path) -> Result<(String, String), String> {
    let key_hex = fs::read_to_string(key_path)
        .map_err(|e| format!("read key {}: {e}", key_path.display()))?;
    let trimmed = key_hex
        .trim()
        .strip_prefix("OTA_PRIVKEY_PKCS8=")
        .unwrap_or(key_hex.trim());
    let pkcs8 =
        decode_hex_vec(trimmed).ok_or_else(|| "invalid hex in OTA private key".to_string())?;
    let kp = Ed25519KeyPair::from_pkcs8(&pkcs8)
        .map_err(|_| "invalid PKCS#8 Ed25519 private key".to_string())?;

    let mut f = File::open(bin_path).map_err(|e| format!("open {}: {e}", bin_path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read binary: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha_hex = hasher.finalize_hex();
    let digest = decode_hex_vec(&sha_hex).ok_or_else(|| "internal sha256 error".to_string())?;
    let mut msg = Vec::with_capacity(OTA_SIG_DOMAIN.len() + digest.len());
    msg.extend_from_slice(OTA_SIG_DOMAIN);
    msg.extend_from_slice(&digest);
    let sig = kp.sign(&msg);
    let sig_hex = encode_hex(sig.as_ref());

    let sig_path = format!("{}.sig", bin_path.display());
    fs::write(&sig_path, format!("{sig_hex}\n")).map_err(|e| format!("write {sig_path}: {e}"))?;
    Ok((sig_path, sig_hex))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn decode_hex_vec(hex: &str) -> Option<Vec<u8>> {
    let t = hex.trim();
    if !t.len().is_multiple_of(2) || t.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(t.len() / 2);
    for i in (0..t.len()).step_by(2) {
        out.push(u8::from_str_radix(&t[i..i + 2], 16).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_status(addr: SocketAddr, req_raw: &str) -> u16 {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req_raw.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).await.unwrap();
        let line = std::str::from_utf8(&buf[..n])
            .unwrap()
            .lines()
            .next()
            .unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    #[tokio::test]
    async fn proxy_auth_header_blocks_unauthenticated_and_wrong_users() {
        let auth_cfg = Arc::new(ProxyAuthConfig {
            header_name: HeaderName::from_static("x-authentik-username"),
            allowed_users: vec!["raulnid".to_string()],
        });
        let app = Router::new()
            .route("/api/v1/devices", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(auth_cfg, require_proxy_auth))
            .route("/api/v1/health", get(|| async { StatusCode::OK }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = serve_plain(listener, app, Arc::new(Semaphore::new(16))).await;
        });

        // /api/v1/health stays accessible without auth header
        assert_eq!(
            http_status(
                addr,
                "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .await,
            200
        );
        // Missing header -> 401
        assert_eq!(
            http_status(
                addr,
                "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            )
            .await,
            401
        );
        // Wrong user -> 403
        assert_eq!(
            http_status(
                addr,
                "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nX-authentik-username: intruder\r\nConnection: close\r\n\r\n"
            )
            .await,
            403
        );
        // Allowed user -> 200
        assert_eq!(
            http_status(
                addr,
                "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nX-authentik-username: raulnid\r\nConnection: close\r\n\r\n"
            )
            .await,
            200
        );

        handle.abort();
    }
}
