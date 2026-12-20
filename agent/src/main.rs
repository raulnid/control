mod config;
mod json;
mod location;
mod platform;
mod stream;
mod tls;
mod updater;

use config::Config;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use stream::AgentState;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

fn main() {
    #[cfg(unix)]
    install_signal_handlers();

    let cfg = match Config::from_env_and_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("[control-agent] config error: {e}");
            std::process::exit(2);
        }
    };

    if cfg.self_check {
        // Lightweight health probe invoked during OTA staging before atomic binary swap.
        std::process::exit(0);
    }

    let mut ota_pending = match updater::check_pending_ota_on_startup() {
        updater::OtaBootState::Normal => false,
        updater::OtaBootState::PendingConfirmation => {
            eprintln!(
                "[control-agent] newly updated binary awaiting ServerFrame::Ack confirmation (60s rollback deadline)"
            );
            true
        }
        updater::OtaBootState::RolledBack => {
            eprintln!(
                "[control-agent] OTA rollback restored previous binary after repeated boot failures; exiting for restart"
            );
            std::process::exit(1);
        }
    };
    let boot_time = Instant::now();

    if cfg.lock_memory {
        platform::lock_memory_for_crash_resilience();
    }

    let mut state = match AgentState::init(&cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[control-agent] init error: {e}");
            if ota_pending {
                let _ = updater::rollback_to_previous();
            }
            std::process::exit(2);
        }
    };

    eprintln!(
        "[control-agent] starting v{} device_id={} host={} kind={:?} server={}",
        env!("CARGO_PKG_VERSION"),
        state.device_id,
        state.hostname,
        state.default_kind,
        cfg.server_url
    );

    let mut backoff_secs: u64 = 1;

    while !SHUTDOWN.load(Ordering::Relaxed) {
        let started = Instant::now();
        match stream::run_session(&cfg, &mut state, &SHUTDOWN, &mut ota_pending) {
            Ok(()) => break,
            Err(err) => {
                if started.elapsed() > Duration::from_secs(30) {
                    backoff_secs = 1;
                }
                eprintln!("[control-agent] disconnected ({err}); reconnecting in {backoff_secs}s");
            }
        }

        if ota_pending && boot_time.elapsed() >= Duration::from_secs(60) {
            eprintln!(
                "[control-agent] updated binary failed to confirm health within 60s; rolling back to previous version"
            );
            if let Err(e) = updater::rollback_to_previous() {
                eprintln!("[control-agent] rollback failed: {e}");
            }
            std::process::exit(1);
        }

        // Interruptible backoff sleep (checks SIGTERM every 200ms)
        let wake_at = Instant::now() + Duration::from_secs(backoff_secs);
        while Instant::now() < wake_at && !SHUTDOWN.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
        }

        backoff_secs = (backoff_secs * 2).min(30);
    }
}
