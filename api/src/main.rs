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
use tokio_rustls::TlsAcceptor;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};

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
        eprintln!("[control-api] --agent-bind requires --tls-cert and --tls-key (and --tls-client-ca for mTLS)");
        std::process::exit(2);
    }

    let state = AppState::new(
        cfg.data_dir.clone(),
        cfg.binaries_dir.clone(),
        cfg.agent_url.clone(),
        tls_acceptor.is_some(),
        cfg.seed_demo,
    );

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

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
        .route("/api/v1/agent/binary/{arch}", get(routes::download_agent_by_arch));

    // In single-port mode, agent stream lives on the same router;
    // in split mode (--agent-bind), agent stream is ONLY exposed on the dedicated mTLS listener!
    if !split_mode {
        ui_app = ui_app.route("/api/v1/agent/stream", post(agent_stream::handle_agent_stream));
    }

    let mut ui_app = ui_app.layer(cors).with_state(state.clone());

    if let Some(static_dir) = &cfg.static_dir {
        let index = static_dir.join("index.html");
        let serve = ServeDir::new(static_dir).not_found_service(ServeFile::new(index));
        eprintln!("[control-api] serving static UI from {}", static_dir.display());
        ui_app = ui_app.fallback_service(serve);
    }

    let ui_addr: SocketAddr = cfg.bind.parse().unwrap_or_else(|e| {
        eprintln!("[control-api] invalid bind address '{}': {e}", cfg.bind);
        std::process::exit(2);
    });
    let ui_listener = TcpListener::bind(ui_addr).await.unwrap_or_else(|e| {
        eprintln!("[control-api] failed to bind {ui_addr}: {e}");
        std::process::exit(1);
    });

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
            .route("/api/v1/agent/stream", post(agent_stream::handle_agent_stream))
            .route("/api/v1/agent/binary/{arch}", get(routes::download_agent_by_arch))
            .with_state(state);

        let acceptor = tls_acceptor.unwrap();
        let mode = if cfg.tls_client_ca.is_some() {
            "HTTPS + strict mTLS (step-ca)"
        } else {
            "HTTPS"
        };
        eprintln!("[control-api] UI/REST listener on http://{ui_addr} (agent stream disabled on this port)");
        eprintln!("[control-api] Agent listener on https://{agent_addr} ({mode})");

        let ui_task = serve_plain(ui_listener, ui_app);
        let agent_task = serve_tls(agent_listener, acceptor, agent_app);
        let _ = tokio::join!(ui_task, agent_task);
    } else if let Some(acceptor) = tls_acceptor {
        let mode = if cfg.tls_client_ca.is_some() {
            "HTTPS + mTLS (step-ca)"
        } else {
            "HTTPS"
        };
        eprintln!("[control-api] listening on https://{ui_addr} ({mode})");
        serve_tls(ui_listener, acceptor, ui_app).await;
    } else {
        eprintln!("[control-api] listening on http://{ui_addr} (HTTP/1.1 + h2c streaming)");
        if let Err(e) = serve_plain(ui_listener, ui_app).await {
            eprintln!("[control-api] server error: {e}");
        }
    }
}

async fn serve_tls(listener: TcpListener, acceptor: TlsAcceptor, app: Router) {
    loop {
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
}

async fn serve_plain(listener: TcpListener, app: Router) -> Result<(), std::io::Error> {
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);
        let app = app.clone();

        tokio::spawn(async move {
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
