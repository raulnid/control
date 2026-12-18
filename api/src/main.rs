mod agent_stream;
mod config;
mod routes;
mod state;
mod tls;

use axum::Router;
use axum::routing::{get, patch, post};
use config::Config;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use hyper_util::service::TowerToHyperService;
use state::AppState;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};

// Single-threaded async runtime handles thousands of concurrent HTTP streams in ~3-6 MB RSS.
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

    let state = AppState::new(
        cfg.data_dir.clone(),
        cfg.binaries_dir.clone(),
        tls_acceptor.is_some(),
        cfg.seed_demo,
    );

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let mut app = Router::new()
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
        .route("/api/v1/agent/stream", post(agent_stream::handle_agent_stream))
        .layer(cors)
        .with_state(state);

    if let Some(static_dir) = &cfg.static_dir {
        let index = static_dir.join("index.html");
        let serve = ServeDir::new(static_dir).not_found_service(ServeFile::new(index));
        eprintln!("[control-api] serving static UI from {}", static_dir.display());
        app = app.fallback_service(serve);
    }

    let addr: SocketAddr = cfg.bind.parse().unwrap_or_else(|e| {
        eprintln!("[control-api] invalid bind address '{}': {e}", cfg.bind);
        std::process::exit(2);
    });

    let listener = TcpListener::bind(addr).await.unwrap_or_else(|e| {
        eprintln!("[control-api] failed to bind {addr}: {e}");
        std::process::exit(1);
    });

    if let Some(acceptor) = tls_acceptor {
        let mode = if cfg.tls_client_ca.is_some() {
            "HTTPS + mTLS (step-ca)"
        } else {
            "HTTPS"
        };
        eprintln!("[control-api] listening on https://{addr} ({mode})");

        loop {
            let (tcp, _peer) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[control-api] accept error: {e}");
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);
            let acceptor = acceptor.clone();
            let app = app.clone();

            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls_stream);
                let svc = TowerToHyperService::new(app);
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    } else {
        eprintln!("[control-api] listening on http://{addr} (HTTP/1.1 + h2c streaming)");
        if let Err(e) = serve_plain(listener, app).await {
            eprintln!("[control-api] server error: {e}");
        }
    }
}

async fn serve_plain(listener: TcpListener, app: Router) -> Result<(), std::io::Error> {
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let app = app.clone();

        tokio::spawn(async move {
            let io = TokioIo::new(tcp);
            let svc = TowerToHyperService::new(app);
            // AutoServerBuilder supports both HTTP/1.1 chunked full-duplex AND HTTP/2 h2c!
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });
    }
}

// Keep Incoming imported for hyper 1.x trait resolution if needed
#[allow(dead_code)]
fn _assert_incoming(_: Incoming) {}
