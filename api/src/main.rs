mod agent_stream;
mod config;
mod routes;
mod state;
mod tls;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{HeaderValue, Method, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, patch, post};
use config::Config;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use hyper_util::service::TowerToHyperService;
use state::{AppConfigMeta, AppState};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};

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

    let state = AppState::new(AppConfigMeta {
        data_dir: cfg.data_dir.clone(),
        binaries_dir: cfg.binaries_dir.clone(),
        agent_url: cfg.agent_url.clone(),
        public_url: cfg.public_url.clone(),
        step_ca_url: cfg.step_ca_url.clone(),
        device_domain: cfg.device_domain.clone(),
        tls_enabled: tls_acceptor.is_some(),
        seed_demo: cfg.seed_demo,
    });

    // Periodic debounced disk persistence (avoids blocking event loop on every telemetry tick)
    let flusher_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.tick().await;
        loop {
            tick.tick().await;
            flusher_state.flush_if_dirty();
        }
    });

    let mut ui_app = Router::new()
        .route("/install.sh", get(routes::install_script))
        .route("/downloads/{filename}", get(routes::download_agent_binary))
        .route("/api/v1/health", get(routes::health))
        .route("/api/v1/events", get(routes::ui_events))
        .route("/api/v1/devices", get(routes::list_devices))
        .route(
            "/api/v1/devices/{id}",
            patch(routes::patch_device).delete(routes::delete_device),
        )
        .route("/api/v1/devices/{id}/power", post(routes::power_command))
        .route("/api/v1/devices/{id}/locate", post(routes::locate_device))
        .route("/api/v1/devices/{id}/update", post(routes::trigger_update))
        .route(
            "/api/v1/agent/binary/{arch}",
            get(routes::download_agent_by_arch),
        )
        .layer(DefaultBodyLimit::max(64 * 1024));

    // In single-port mode, agent stream lives on the same router (without the 64 KiB body cap);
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
