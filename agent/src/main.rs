mod config;
mod location;
mod platform;
mod stream;
mod tls;

use config::Config;
use std::time::Duration;
use stream::AgentState;
use tokio::sync::watch;

// Single-threaded Tokio runtime: eliminates multi-thread stack/scheduler overhead (~1.5-4 MB RSS).
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cfg = match Config::from_env_and_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[control-agent] config error: {e}");
            std::process::exit(2);
        }
    };

    // Lock our tiny ~3-4 MB footprint in RAM so OOM/swap storms cannot page out the agent.
    platform::lock_memory_for_crash_resilience();

    let mut state = AgentState::init(&cfg);
    eprintln!(
        "[control-agent] starting v{} device_id={} host={} kind={:?} server={}",
        env!("CARGO_PKG_VERSION"),
        state.device_id,
        state.hostname,
        state.default_kind,
        cfg.server_url
    );

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let mut backoff_secs: u64 = 1;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let started = std::time::Instant::now();
        match stream::run_session(&cfg, &mut state, &mut shutdown_rx).await {
            Ok(()) => break,
            Err(err) => {
                // Reset backoff if we stayed connected for >30s
                if started.elapsed() > Duration::from_secs(30) {
                    backoff_secs = 1;
                }
                eprintln!("[control-agent] disconnected ({err}); reconnecting in {backoff_secs}s");
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }

        backoff_secs = (backoff_secs * 2).min(30);
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
