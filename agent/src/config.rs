use std::env;
use std::path::PathBuf;

/// Minimal zero-dependency configuration parsed from CLI args & environment variables.
#[derive(Debug, Clone)]
pub struct Config {
    /// Base URL of the control API server, e.g. `http://127.0.0.1:8080` or `https://control.example.com`.
    pub server_url: String,
    /// Optional explicit device ID override (defaults to hashed machine-id).
    pub device_id: Option<String>,
    /// Telemetry check interval in seconds (only sends full payload on change; heartbeats otherwise).
    pub interval_secs: u64,
    /// Heartbeat interval in seconds when telemetry is unchanged.
    pub heartbeat_secs: u64,
    /// Location refresh interval in seconds.
    pub location_interval_secs: u64,
    /// Disable IP-based geolocation fallback.
    pub disable_ip_geo: bool,
    /// Force HTTP/2 (h2c on plain HTTP; ALPN h2 on HTTPS).
    pub prefer_http2: bool,
    /// Optional mTLS client certificate PEM path (for step-ca).
    pub tls_cert: Option<PathBuf>,
    /// Optional mTLS client private key PEM path (for step-ca).
    pub tls_key: Option<PathBuf>,
    /// Optional custom CA bundle PEM path (for step-ca root/intermediate).
    pub tls_ca: Option<PathBuf>,
    /// Optional dry-run mode for power commands (logs action without shutting down host).
    pub dry_run_power: bool,
}

impl Config {
    pub fn from_env_and_args() -> Result<Self, String> {
        let mut cfg = Self {
            server_url: env::var("CONTROL_SERVER")
                .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string()),
            device_id: env::var("CONTROL_DEVICE_ID").ok().filter(|s| !s.is_empty()),
            interval_secs: env_u64("CONTROL_INTERVAL_SECS", 10),
            heartbeat_secs: env_u64("CONTROL_HEARTBEAT_SECS", 30),
            location_interval_secs: env_u64("CONTROL_LOCATION_INTERVAL_SECS", 600),
            disable_ip_geo: env_bool("CONTROL_NO_IP_GEO"),
            prefer_http2: env_bool("CONTROL_HTTP2"),
            tls_cert: env::var("CONTROL_TLS_CERT").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
            tls_key: env::var("CONTROL_TLS_KEY").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
            tls_ca: env::var("CONTROL_TLS_CA").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
            dry_run_power: env_bool("CONTROL_DRY_RUN_POWER"),
        };

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-s" | "--server" => {
                    cfg.server_url = next_val(&mut args, "--server")?;
                }
                "--device-id" => {
                    cfg.device_id = Some(next_val(&mut args, "--device-id")?);
                }
                "--interval" => {
                    cfg.interval_secs = next_val(&mut args, "--interval")?
                        .parse()
                        .map_err(|_| "--interval must be a positive integer")?;
                }
                "--heartbeat" => {
                    cfg.heartbeat_secs = next_val(&mut args, "--heartbeat")?
                        .parse()
                        .map_err(|_| "--heartbeat must be a positive integer")?;
                }
                "--location-interval" => {
                    cfg.location_interval_secs = next_val(&mut args, "--location-interval")?
                        .parse()
                        .map_err(|_| "--location-interval must be a positive integer")?;
                }
                "--no-ip-geo" => cfg.disable_ip_geo = true,
                "--http2" => cfg.prefer_http2 = true,
                "--tls-cert" => cfg.tls_cert = Some(PathBuf::from(next_val(&mut args, "--tls-cert")?)),
                "--tls-key" => cfg.tls_key = Some(PathBuf::from(next_val(&mut args, "--tls-key")?)),
                "--tls-ca" => cfg.tls_ca = Some(PathBuf::from(next_val(&mut args, "--tls-ca")?)),
                "--dry-run-power" => cfg.dry_run_power = true,
                other => return Err(format!("unknown argument: {other} (use --help)")),
            }
        }

        cfg.server_url = cfg.server_url.trim_end_matches('/').to_string();
        if cfg.interval_secs == 0 {
            cfg.interval_secs = 5;
        }
        if cfg.heartbeat_secs == 0 {
            cfg.heartbeat_secs = 30;
        }
        Ok(cfg)
    }
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn env_u64(key: &str, default: u64) -> u64 {
    env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str) -> bool {
    matches!(
        env::var(key).ok().as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

fn print_help() {
    eprintln!(
        "control-agent {} - ultra-lightweight device telemetry & power agent\n\
         \n\
         USAGE:\n\
           control-agent [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           -s, --server <URL>           Control API base URL [env: CONTROL_SERVER, default: http://127.0.0.1:8080]\n\
               --device-id <ID>         Override auto-generated stable device ID [env: CONTROL_DEVICE_ID]\n\
               --interval <SECS>        Local sensor poll interval [default: 10]\n\
               --heartbeat <SECS>       Heartbeat interval when idle [default: 30]\n\
               --location-interval <S>  Location refresh interval [default: 600]\n\
               --no-ip-geo              Disable IP geolocation fallback [env: CONTROL_NO_IP_GEO]\n\
               --http2                  Use HTTP/2 streaming (h2c on http, h2 on https) [env: CONTROL_HTTP2]\n\
               --tls-cert <PATH>        Client mTLS cert PEM (step-ca) [env: CONTROL_TLS_CERT]\n\
               --tls-key <PATH>         Client mTLS key PEM (step-ca) [env: CONTROL_TLS_KEY]\n\
               --tls-ca <PATH>          Custom CA cert PEM (step-ca) [env: CONTROL_TLS_CA]\n\
               --dry-run-power          Log shutdown/reboot/suspend instead of executing [env: CONTROL_DRY_RUN_POWER]\n\
           -h, --help                   Show this help",
        env!("CARGO_PKG_VERSION")
    );
}
