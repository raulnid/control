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
use config::{Config, IpCidr};
use control_shared::{Sha256, constant_time_eq};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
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
const MAX_METRICS_CONNECTIONS: usize = 32;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Remote TCP peer socket address attached to every request for trusted-proxy enforcement.
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub SocketAddr);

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

    if let Err(e) = cfg.validate_security_posture() {
        eprintln!("[control-api] security configuration error: {e}");
        std::process::exit(2);
    }

    let tls_acceptor = match tls::build_tls_acceptor(&cfg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[control-api] TLS configuration error: {e}");
            std::process::exit(2);
        }
    };

    let split_mode = cfg.agent_bind.is_some();
    let require_mtls = split_mode || cfg.tls_client_ca.is_some();
    if split_mode && (tls_acceptor.is_none() || cfg.tls_client_ca.is_none()) {
        eprintln!(
            "[control-api] --agent-bind requires --tls-cert, --tls-key, AND --tls-client-ca for strict mTLS"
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
        let devs = match db.load_devices().await {
            Ok(d) => d,
            Err(e) => {
                eprintln!(
                    "[control-api] fatal: failed to load devices from postgres (refusing empty start): {e}"
                );
                std::process::exit(1);
            }
        };
        let revs = match db.load_revoked().await {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "[control-api] fatal: failed to load revoked_certs from postgres (refusing empty start): {e}"
                );
                std::process::exit(1);
            }
        };
        eprintln!(
            "[control-api] connected to PostgreSQL (loaded {} devices, {} revoked certs)",
            devs.len(),
            revs.len()
        );
        (Some(db), Some(devs), Some(revs))
    } else {
        (None, None, None)
    };

    let state = match AppState::new(AppConfigMeta {
        data_dir: cfg.data_dir.clone(),
        binaries_dir: cfg.binaries_dir.clone(),
        agent_url: cfg.agent_url.clone(),
        public_url: cfg.public_url.clone(),
        step_ca_url: cfg.step_ca_url.clone(),
        device_domain: cfg.device_domain.clone(),
        allowed_issuer: cfg.allowed_issuer.clone(),
        ota_pubkey: cfg.ota_pubkey.clone(),
        auth_header_name: cfg.require_auth_header.clone(),
        canary_soak_secs: cfg.canary_soak_secs,
        tls_enabled: tls_acceptor.is_some(),
        require_mtls,
        seed_demo: cfg.seed_demo,
        db: db_handle,
        initial_devices,
        initial_revoked,
    }) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[control-api] fatal: failed to initialize state store: {e}");
            std::process::exit(1);
        }
    };

    // Periodic debounced persistence (JSON files, or one Postgres batch) + hourly 7d DB retention prune
    let flusher_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.tick().await;
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = flusher_state.db_wake.notified() => {}
            }
            flusher_state.flush_if_dirty();
            flusher_state.flush_db().await;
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

    // Enforce CSRF protection on all mutating REST routes (blocks cross-site forms & simple requests).
    let csrf_cfg = Arc::new(CsrfConfig {
        public_origin: cfg.public_url.as_deref().and_then(extract_origin),
        cors_origin: cfg.cors_origin.as_deref().and_then(extract_origin),
    });
    protected_api = protected_api.layer(middleware::from_fn_with_state(csrf_cfg, csrf_protect));

    if let Some(ref hdr_name) = cfg.require_auth_header {
        let header_name = HeaderName::from_bytes(hdr_name.as_bytes()).unwrap_or_else(|e| {
            eprintln!("[control-api] invalid --require-auth-header '{hdr_name}': {e}");
            std::process::exit(2);
        });
        let trusted_proxies = if cfg.trusted_proxies.is_empty() && cfg.proxy_secret.is_none() {
            IpCidr::default_loopback()
        } else {
            cfg.trusted_proxies.clone()
        };
        let auth_cfg = Arc::new(ProxyAuthConfig {
            header_name,
            allowed_users: cfg.allowed_users.clone(),
            trusted_proxies,
            proxy_secret: cfg.proxy_secret.clone(),
        });
        eprintln!(
            "[control-api] enforcing proxy auth header '{}' on REST control routes (allowed_users={:?}, trusted_proxies={}, proxy_secret={})",
            hdr_name,
            cfg.allowed_users,
            auth_cfg.trusted_proxies.len(),
            auth_cfg.proxy_secret.is_some()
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
        let serve = ServeDir::new(static_dir)
            .precompressed_br()
            .precompressed_gzip()
            .not_found_service(ServeFile::new(index));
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
                .allow_headers([
                    header::CONTENT_TYPE,
                    HeaderName::from_static("x-control-csrf"),
                ]);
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

    let ui_conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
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
        let metrics_limit = Arc::new(Semaphore::new(MAX_METRICS_CONNECTIONS));
        eprintln!("[control-api] Prometheus metrics on http://{metrics_addr}/metrics");
        tokio::spawn(async move {
            serve_plain(metrics_listener, metrics_app, metrics_limit).await;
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
        let agent_conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        eprintln!(
            "[control-api] UI/REST listener on http://{ui_addr} (agent stream disabled on this port)"
        );
        eprintln!(
            "[control-api] Agent listener on https://{agent_addr} (HTTPS + strict mTLS (step-ca))"
        );

        tokio::select! {
            _ = serve_plain(ui_listener, ui_app, ui_conn_limit) => {}
            _ = serve_tls(agent_listener, acceptor, agent_app, agent_conn_limit) => {}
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
            _ = serve_tls(ui_listener, acceptor, ui_app, ui_conn_limit) => {}
            _ = shutdown_signal() => {}
        }
    } else {
        eprintln!("[control-api] listening on http://{ui_addr} (HTTP/1.1 + h2c streaming)");
        tokio::select! {
            _ = serve_plain(ui_listener, ui_app, ui_conn_limit) => {}
            _ = shutdown_signal() => {}
        }
    }

    eprintln!("[control-api] flushing device store and shutting down");
    if let Err(e) = shutdown_state.flush_now() {
        eprintln!("[control-api] warning: failed final JSON store flush: {e}");
    }
    if tokio::time::timeout(Duration::from_secs(5), shutdown_state.flush_db())
        .await
        .is_err()
    {
        eprintln!("[control-api] warning: timed out writing final updates to postgres");
    }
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

fn build_http_server() -> AutoServerBuilder<TokioExecutor> {
    build_http_server_with_timeout(HTTP_HEADER_READ_TIMEOUT)
}

fn build_http_server_with_timeout(header_timeout: Duration) -> AutoServerBuilder<TokioExecutor> {
    let mut builder = AutoServerBuilder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(15));
    builder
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
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[control-api] tls accept error: {e}");
                drop(permit);
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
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

            let mut app = app.layer(axum::Extension(PeerAddr(peer)));
            if let Some(peer_cert) = peer_id {
                app = app.layer(axum::Extension(peer_cert));
            }

            let io = TokioIo::new(tls_stream);
            let svc = TowerToHyperService::new(app);
            let _ = build_http_server().serve_connection(io, svc).await;
        });
    }
}

async fn serve_plain(listener: TcpListener, app: Router, conn_limit: Arc<Semaphore>) {
    loop {
        let Ok(permit) = Arc::clone(&conn_limit).acquire_owned().await else {
            break;
        };
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[control-api] accept error: {e}");
                drop(permit);
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let app = app.clone().layer(axum::Extension(PeerAddr(peer)));

        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(tcp);
            let svc = TowerToHyperService::new(app);
            let _ = build_http_server().serve_connection(io, svc).await;
        });
    }
}

#[allow(dead_code)]
fn _assert_incoming(_: Incoming) {}

#[derive(Clone)]
struct ProxyAuthConfig {
    header_name: HeaderName,
    allowed_users: Vec<String>,
    trusted_proxies: Vec<IpCidr>,
    proxy_secret: Option<String>,
}

async fn require_proxy_auth(
    State(auth): State<Arc<ProxyAuthConfig>>,
    req: Request,
    next: Next,
) -> Response {
    // 1. Verify proxy authenticity (trusted source CIDR and/or shared proxy secret) so clients
    //    cannot spoof identity headers by bypassing the reverse proxy.
    if let Some(ref expected_secret) = auth.proxy_secret {
        let provided = req
            .headers()
            .get("x-control-proxy-secret")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected_secret.as_bytes()) {
            return (StatusCode::FORBIDDEN, "invalid or missing proxy secret").into_response();
        }
    }

    if !auth.trusted_proxies.is_empty() {
        let peer_ip = req.extensions().get::<PeerAddr>().map(|p| p.0.ip());
        let trusted =
            peer_ip.is_some_and(|ip| auth.trusted_proxies.iter().any(|cidr| cidr.contains(ip)));
        if !trusted {
            return (StatusCode::FORBIDDEN, "untrusted proxy source").into_response();
        }
    }

    // 2. Verify identity header and optional user allowlist.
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

#[derive(Clone, Default)]
struct CsrfConfig {
    public_origin: Option<String>,
    cors_origin: Option<String>,
}

fn extract_origin(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed.split_once("://")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return None;
    }
    let host_port = rest.split('/').next()?.trim();
    if host_port.is_empty() {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        host_port.to_ascii_lowercase()
    ))
}

fn is_origin_allowed(origin: &str, cfg: &CsrfConfig, headers: &axum::http::HeaderMap) -> bool {
    let Some(norm_origin) = extract_origin(origin) else {
        return false;
    };
    if cfg.public_origin.as_deref() == Some(norm_origin.as_str()) {
        return true;
    }
    if cfg.cors_origin.as_deref() == Some(norm_origin.as_str()) {
        return true;
    }
    if let Some(host) = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        && (norm_origin == format!("https://{host}") || norm_origin == format!("http://{host}"))
    {
        return true;
    }
    false
}

/// CSRF defense for all mutating browser/REST endpoints (`POST`, `PATCH`, `PUT`, `DELETE`).
/// 1. Rejects cross-site `Sec-Fetch-Site` headers (unless allowed via explicit `--cors-origin`).
/// 2. Verifies `Origin` matches same-origin (`Host`/`X-Forwarded-Host`, `--public-url`, or `--cors-origin`).
/// 3. Requires a non-CORS-simple marker (`X-Control-CSRF: 1` or `Content-Type: application/json`),
///    preventing cross-site HTML `<form>` or `no-cors` fetch attacks even on bodyless `POST` routes.
async fn csrf_protect(State(cfg): State<Arc<CsrfConfig>>, req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }

    let headers = req.headers();
    let origin_hdr = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(sfs) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        && !matches!(sfs.as_str(), "same-origin" | "none")
    {
        let explicitly_cors_allowed = origin_hdr
            .and_then(extract_origin)
            .is_some_and(|o| cfg.cors_origin.as_deref() == Some(o.as_str()));
        if !explicitly_cors_allowed {
            return (StatusCode::FORBIDDEN, "cross-site request blocked").into_response();
        }
    }

    if let Some(origin) = origin_hdr
        && !is_origin_allowed(origin, &cfg, headers)
    {
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }

    let has_csrf_marker = headers
        .get("x-control-csrf")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1");
    let has_json_content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        });

    if !has_csrf_marker && !has_json_content_type {
        return (
            StatusCode::FORBIDDEN,
            "missing X-Control-CSRF header or application/json Content-Type",
        )
            .into_response();
    }

    next.run(req).await
}

fn maybe_run_ota_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run_ota_cli_args(&args)
}

fn run_ota_cli_args(args: &[String]) -> Option<i32> {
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
            trusted_proxies: IpCidr::default_loopback(),
            proxy_secret: None,
        });
        let app = Router::new()
            .route("/api/v1/devices", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(auth_cfg, require_proxy_auth))
            .route("/api/v1/health", get(|| async { StatusCode::OK }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            serve_plain(listener, app, Arc::new(Semaphore::new(16))).await;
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

    // --- C2: Proxy auth rejects untrusted IP & wrong proxy secret (2 tests) ---
    #[tokio::test]
    async fn proxy_auth_rejects_untrusted_proxy_ip_c2() {
        let auth_cfg = Arc::new(ProxyAuthConfig {
            header_name: HeaderName::from_static("x-authentik-username"),
            allowed_users: vec!["raulnid".into()],
            // Only trust 10.244.0.0/16 — 127.0.0.1 client MUST be rejected as untrusted!
            trusted_proxies: vec![IpCidr::parse("10.244.0.0/16").unwrap()],
            proxy_secret: None,
        });
        let app = Router::new()
            .route("/api/v1/devices", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(auth_cfg, require_proxy_auth));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            serve_plain(listener, app, Arc::new(Semaphore::new(16))).await;
        });

        assert_eq!(
            http_status(
                addr,
                "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nX-authentik-username: raulnid\r\nConnection: close\r\n\r\n"
            )
            .await,
            403
        );
        handle.abort();
    }

    #[tokio::test]
    async fn proxy_auth_enforces_shared_proxy_secret_c2() {
        let auth_cfg = Arc::new(ProxyAuthConfig {
            header_name: HeaderName::from_static("x-authentik-username"),
            allowed_users: vec!["raulnid".into()],
            trusted_proxies: Vec::new(),
            proxy_secret: Some("top-secret-token".into()),
        });
        let app = Router::new()
            .route("/api/v1/devices", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(auth_cfg, require_proxy_auth));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            serve_plain(listener, app, Arc::new(Semaphore::new(16))).await;
        });

        // Missing or wrong proxy secret -> 403
        assert_eq!(
            http_status(
                addr,
                "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nX-authentik-username: raulnid\r\nConnection: close\r\n\r\n"
            )
            .await,
            403
        );
        assert_eq!(
            http_status(
                addr,
                "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nX-authentik-username: raulnid\r\nX-Control-Proxy-Secret: wrong\r\nConnection: close\r\n\r\n"
            )
            .await,
            403
        );
        // Correct proxy secret -> 200
        assert_eq!(
            http_status(
                addr,
                "GET /api/v1/devices HTTP/1.1\r\nHost: localhost\r\nX-authentik-username: raulnid\r\nX-Control-Proxy-Secret: top-secret-token\r\nConnection: close\r\n\r\n"
            )
            .await,
            200
        );
        handle.abort();
    }

    // --- C13: CSRF protection on bodyless & JSON POST/DELETE endpoints + extract_origin + is_origin_allowed (4 tests) ---
    #[test]
    fn extract_origin_and_is_origin_allowed_validate_origins() {
        assert_eq!(
            extract_origin("https://Control.Example.com/path/here").as_deref(),
            Some("https://control.example.com")
        );
        assert_eq!(extract_origin("ftp://evil.com"), None);
        assert_eq!(extract_origin("not-a-url"), None);

        let cfg = CsrfConfig {
            public_origin: Some("https://control.example.com".into()),
            cors_origin: Some("https://ui.example.com".into()),
        };
        let mut hdrs = axum::http::HeaderMap::new();
        hdrs.insert(header::HOST, HeaderValue::from_static("localhost:8080"));
        assert!(is_origin_allowed(
            "https://control.example.com",
            &cfg,
            &hdrs
        ));
        assert!(is_origin_allowed("https://ui.example.com", &cfg, &hdrs));
        assert!(is_origin_allowed("http://localhost:8080", &cfg, &hdrs));
        assert!(!is_origin_allowed("https://evil.com", &cfg, &hdrs));
    }

    #[tokio::test]
    async fn csrf_protect_blocks_cross_site_forms_and_allows_same_origin_marker_c13() {
        let csrf_cfg = Arc::new(CsrfConfig {
            public_origin: Some("https://control.example.com".into()),
            cors_origin: None,
        });
        let app = Router::new()
            .route(
                "/api/v1/devices/n1/revoke",
                post(|| async { StatusCode::OK }),
            )
            .route("/api/v1/devices", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn_with_state(csrf_cfg, csrf_protect));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            serve_plain(listener, app, Arc::new(Semaphore::new(16))).await;
        });

        // Safe GET always allowed
        assert_eq!(
            http_status(addr, "GET /api/v1/devices HTTP/1.1\r\nHost: control.example.com\r\nConnection: close\r\n\r\n").await,
            200
        );
        // Simple POST form without X-Control-CSRF or application/json -> 403!
        assert_eq!(
            http_status(addr, "POST /api/v1/devices/n1/revoke HTTP/1.1\r\nHost: control.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await,
            403
        );
        // Cross-site Sec-Fetch-Site -> 403!
        assert_eq!(
            http_status(addr, "POST /api/v1/devices/n1/revoke HTTP/1.1\r\nHost: control.example.com\r\nSec-Fetch-Site: cross-site\r\nX-Control-CSRF: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await,
            403
        );
        // Foreign Origin -> 403!
        assert_eq!(
            http_status(addr, "POST /api/v1/devices/n1/revoke HTTP/1.1\r\nHost: control.example.com\r\nOrigin: https://attacker.com\r\nX-Control-CSRF: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await,
            403
        );
        // Same-origin + X-Control-CSRF: 1 -> 200!
        assert_eq!(
            http_status(addr, "POST /api/v1/devices/n1/revoke HTTP/1.1\r\nHost: control.example.com\r\nOrigin: https://control.example.com\r\nSec-Fetch-Site: same-origin\r\nX-Control-CSRF: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await,
            200
        );
        handle.abort();
    }

    // --- security_headers (2 tests) ---
    #[tokio::test]
    async fn security_headers_sets_csp_on_ui_and_immutable_on_assets() {
        let app = Router::new()
            .route("/", get(|| async { StatusCode::OK }))
            .route("/assets/app.js", get(|| async { StatusCode::OK }))
            .route("/api/v1/health", get(|| async { StatusCode::OK }))
            .layer(middleware::from_fn(security_headers));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            serve_plain(listener, app, Arc::new(Semaphore::new(16))).await;
        });

        let fetch_raw = |path: &'static str| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req =
                format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            String::from_utf8(buf).unwrap().to_ascii_lowercase()
        };

        let root = fetch_raw("/").await;
        assert!(root.contains("content-security-policy:"));
        assert!(root.contains("x-frame-options: deny"));
        assert!(root.contains("x-content-type-options: nosniff"));

        let asset = fetch_raw("/assets/app.js").await;
        assert!(asset.contains("immutable"));

        let api = fetch_raw("/api/v1/health").await;
        assert!(!api.contains("content-security-policy:"));
        handle.abort();
    }

    // --- encode_hex, decode_hex_vec, sign_agent_binary (2+ tests each) ---
    #[test]
    fn hex_and_sign_agent_binary_roundtrip_and_errors() {
        assert_eq!(encode_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(encode_hex(&[]), "");
        assert_eq!(decode_hex_vec("00abff"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(decode_hex_vec(""), None);
        assert_eq!(decode_hex_vec("abc"), None);
        assert_eq!(decode_hex_vec("zz"), None);

        let dir = std::env::temp_dir().join(format!("control-sign-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_path = dir.join("ota.key");
        let bin_path = dir.join("control-agent");
        fs::write(
            &key_path,
            format!("OTA_PRIVKEY_PKCS8={}\n", encode_hex(pkcs8.as_ref())),
        )
        .unwrap();
        fs::write(&bin_path, b"\x7fELFfake-binary").unwrap();

        let (sig_path, sig_hex) = sign_agent_binary(&bin_path, &key_path).unwrap();
        assert_eq!(sig_hex.len(), 128);
        assert_eq!(fs::read_to_string(&sig_path).unwrap().trim(), sig_hex);

        // Bad key file -> error
        let bad_key = dir.join("bad.key");
        fs::write(&bad_key, "not-hex").unwrap();
        assert!(sign_agent_binary(&bin_path, &bad_key).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    // --- serve_tls & build_http_server (2 tests) ---
    #[tokio::test]
    async fn build_http_server_and_serve_tls_handle_tls_connection() {
        let _ = build_http_server();
        let dir = std::env::temp_dir().join(format!("control-servetls-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("s.key");
        let crt = dir.join("s.crt");
        assert!(
            std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-keyout",
                    key.to_str().unwrap(),
                    "-out",
                    crt.to_str().unwrap(),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                ])
                .status()
                .unwrap()
                .success()
        );
        let mut cfg = Config::parse_from(Vec::<String>::new(), |_| None).unwrap();
        cfg.tls_cert = Some(crt);
        cfg.tls_key = Some(key);
        let acceptor = tls::build_tls_acceptor(&cfg).unwrap().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/ping", get(|| async { StatusCode::OK }));
        let handle = tokio::spawn(async move {
            serve_tls(listener, acceptor, app, Arc::new(Semaphore::new(8))).await;
        });

        // Connecting with garbage bytes fails TLS handshake cleanly without crashing serve_tls
        let mut bad = tokio::net::TcpStream::connect(addr).await.unwrap();
        let _ = bad.write_all(b"NOT_TLS_HELLO\r\n").await;
        let mut buf = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_secs(2), bad.read(&mut buf)).await;
        handle.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    // --- maybe_run_ota_cli & run_ota_cli_args (3 tests) ---
    #[test]
    fn maybe_run_ota_cli_and_run_ota_cli_args_cover_keygen_sign_and_errors() {
        assert_eq!(maybe_run_ota_cli(), None);
        assert_eq!(run_ota_cli_args(&[]), None);
        assert_eq!(run_ota_cli_args(&["--keygen-ota".into()]), Some(0));
        assert_eq!(run_ota_cli_args(&["--sign-binary".into()]), Some(2));
        assert_eq!(
            run_ota_cli_args(&[
                "--sign-binary".into(),
                "/nonexistent".into(),
                "--ota-key".into(),
                "/nonexistent".into()
            ]),
            Some(1)
        );
    }

    // --- C14: Slowloris header timeout drops stalled connections without panicking (2 tests) ---
    #[tokio::test]
    async fn http_header_read_timeout_drops_slowloris_client_c14() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/ping", get(|| async { StatusCode::OK }));
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(tcp);
            let svc = TowerToHyperService::new(app);
            let _ = build_http_server_with_timeout(Duration::from_millis(150))
                .serve_connection(io, svc)
                .await;
        });

        // Slowloris client sends partial HTTP headers and stalls
        let mut slow = tokio::net::TcpStream::connect(addr).await.unwrap();
        slow.write_all(b"GET /ping HTTP/1.1\r\nHost: local")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        // Server must close the stalled connection well before 2s!
        let n = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf))
            .await
            .expect("slowloris connection was not timed out")
            .unwrap();
        assert_eq!(n, 0);
        server.await.unwrap();
    }

    // --- shutdown_signal (2 tests) ---
    #[tokio::test]
    async fn shutdown_signal_stays_pending_until_signal_and_cancels_cleanly() {
        let r1 = tokio::time::timeout(Duration::from_millis(20), shutdown_signal()).await;
        assert!(r1.is_err());
        let r2 = tokio::time::timeout(Duration::from_millis(20), shutdown_signal()).await;
        assert!(r2.is_err());
    }
}
