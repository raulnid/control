use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct DbConfig {
    pub url: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub name: Option<String>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub tls_ca: Option<PathBuf>,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

impl DbConfig {
    pub fn is_configured(&self) -> bool {
        self.url.is_some() || self.host.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    /// Optional dedicated mTLS listener for agents (e.g. `0.0.0.0:8443`).
    /// When set, `/api/v1/agent/stream` is served ONLY on this mTLS port, never on `--bind`.
    pub agent_bind: Option<String>,
    /// Optional dedicated internal Prometheus metrics listener (e.g. `0.0.0.0:9090`).
    pub metrics_bind: Option<String>,
    /// Public agent endpoint URL injected into `/install.sh` (e.g. `https://agent.control.example.com`).
    pub agent_url: Option<String>,
    /// Optional explicit public UI URL injected into `/install.sh` (avoids relying on `Host` headers).
    pub public_url: Option<String>,
    /// Optional `step-ca` URL injected into `/install.sh` and the UI enrollment modal.
    pub step_ca_url: Option<String>,
    /// Optional device certificate domain suffix (e.g. `devices.example.com`).
    /// When set on an mTLS listener, client cert CNs MUST match `<label>.<device_domain>`.
    pub device_domain: Option<String>,
    /// Optional required substring of the client certificate's Issuer CN/DN.
    pub allowed_issuer: Option<String>,
    /// Optional reverse-proxy identity header required on UI/REST routes (e.g. `X-authentik-username`).
    pub require_auth_header: Option<String>,
    /// Optional comma-separated allowlist of usernames permitted in `require_auth_header`.
    pub allowed_users: Vec<String>,
    /// Optional explicit CORS allowed origin (same-origin by default when unset).
    pub cors_origin: Option<String>,
    /// Canary soak period in seconds before promoting a signed OTA binary to non-canary devices.
    pub canary_soak_secs: u64,
    pub data_dir: PathBuf,
    pub static_dir: Option<PathBuf>,
    /// Directory containing prebuilt `control-agent-linux-<arch>` binaries for `/install.sh` & OTA.
    pub binaries_dir: Option<PathBuf>,
    pub seed_demo: bool,
    /// Optional server TLS cert PEM (for step-ca TLS/mTLS).
    pub tls_cert: Option<PathBuf>,
    /// Optional server TLS private key PEM (for step-ca TLS/mTLS).
    pub tls_key: Option<PathBuf>,
    /// Optional client CA PEM to require mTLS client certificates (step-ca root/intermediate).
    pub tls_client_ca: Option<PathBuf>,
    /// Optional PostgreSQL persistence config (supports rustls verify-full + mTLS client certs).
    pub db: DbConfig,
}

impl Config {
    pub fn from_env_and_args() -> Result<Self, String> {
        let mut cfg = Self {
            bind: env::var("CONTROL_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string()),
            agent_bind: env_opt("CONTROL_AGENT_BIND"),
            metrics_bind: env_opt("CONTROL_METRICS_BIND"),
            agent_url: env_opt("CONTROL_AGENT_URL"),
            public_url: env_opt("CONTROL_PUBLIC_URL"),
            step_ca_url: env_opt("CONTROL_STEP_CA_URL"),
            device_domain: env_opt("CONTROL_DEVICE_DOMAIN"),
            allowed_issuer: env_opt("CONTROL_ALLOWED_ISSUER"),
            require_auth_header: env_opt("CONTROL_AUTH_HEADER"),
            allowed_users: env_opt("CONTROL_ALLOWED_USERS")
                .map(|s| parse_csv_list(&s))
                .unwrap_or_default(),
            cors_origin: env_opt("CONTROL_CORS_ORIGIN"),
            canary_soak_secs: env::var("CONTROL_CANARY_SOAK_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(300),
            data_dir: env::var("CONTROL_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("./data")),
            static_dir: env_opt("CONTROL_STATIC_DIR").map(PathBuf::from),
            binaries_dir: env_opt("CONTROL_BINARIES_DIR").map(PathBuf::from),
            seed_demo: matches!(
                env::var("CONTROL_DEMO").ok().as_deref(),
                Some("1" | "true" | "TRUE" | "yes")
            ),
            tls_cert: env_opt("CONTROL_TLS_CERT").map(PathBuf::from),
            tls_key: env_opt("CONTROL_TLS_KEY").map(PathBuf::from),
            tls_client_ca: env_opt("CONTROL_TLS_CLIENT_CA").map(PathBuf::from),
            db: DbConfig {
                url: env_opt("CONTROL_DATABASE_URL"),
                host: env_opt("CONTROL_DB_HOST"),
                port: env_opt("CONTROL_DB_PORT").and_then(|s| s.parse().ok()),
                name: env_opt("CONTROL_DB_NAME"),
                user: env_opt("CONTROL_DB_USER"),
                password: env_opt("CONTROL_DB_PASSWORD"),
                tls_ca: env_opt("CONTROL_DB_TLS_CA").map(PathBuf::from),
                tls_cert: env_opt("CONTROL_DB_TLS_CERT").map(PathBuf::from),
                tls_key: env_opt("CONTROL_DB_TLS_KEY").map(PathBuf::from),
            },
        };

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-b" | "--bind" => cfg.bind = next_val(&mut args, "--bind")?,
                "--agent-bind" => cfg.agent_bind = Some(next_val(&mut args, "--agent-bind")?),
                "--metrics-bind" => cfg.metrics_bind = Some(next_val(&mut args, "--metrics-bind")?),
                "--agent-url" => cfg.agent_url = Some(next_val(&mut args, "--agent-url")?),
                "--public-url" => cfg.public_url = Some(next_val(&mut args, "--public-url")?),
                "--step-ca-url" => cfg.step_ca_url = Some(next_val(&mut args, "--step-ca-url")?),
                "--device-domain" => {
                    cfg.device_domain = Some(next_val(&mut args, "--device-domain")?)
                }
                "--allowed-issuer" => {
                    cfg.allowed_issuer = Some(next_val(&mut args, "--allowed-issuer")?)
                }
                "--require-auth-header" => {
                    cfg.require_auth_header = Some(next_val(&mut args, "--require-auth-header")?)
                }
                "--allowed-users" => {
                    cfg.allowed_users = parse_csv_list(&next_val(&mut args, "--allowed-users")?)
                }
                "--cors-origin" => cfg.cors_origin = Some(next_val(&mut args, "--cors-origin")?),
                "--canary-soak-secs" => {
                    cfg.canary_soak_secs = next_val(&mut args, "--canary-soak-secs")?
                        .parse()
                        .map_err(|_| "--canary-soak-secs must be a non-negative integer")?;
                }
                "--database-url" => cfg.db.url = Some(next_val(&mut args, "--database-url")?),
                "--db-tls-ca" => {
                    cfg.db.tls_ca = Some(PathBuf::from(next_val(&mut args, "--db-tls-ca")?))
                }
                "--db-tls-cert" => {
                    cfg.db.tls_cert = Some(PathBuf::from(next_val(&mut args, "--db-tls-cert")?))
                }
                "--db-tls-key" => {
                    cfg.db.tls_key = Some(PathBuf::from(next_val(&mut args, "--db-tls-key")?))
                }
                "--data-dir" => cfg.data_dir = PathBuf::from(next_val(&mut args, "--data-dir")?),
                "--static-dir" => {
                    cfg.static_dir = Some(PathBuf::from(next_val(&mut args, "--static-dir")?))
                }
                "--binaries-dir" => {
                    cfg.binaries_dir = Some(PathBuf::from(next_val(&mut args, "--binaries-dir")?))
                }
                "--demo" => cfg.seed_demo = true,
                "--tls-cert" => {
                    cfg.tls_cert = Some(PathBuf::from(next_val(&mut args, "--tls-cert")?))
                }
                "--tls-key" => cfg.tls_key = Some(PathBuf::from(next_val(&mut args, "--tls-key")?)),
                "--tls-client-ca" => {
                    cfg.tls_client_ca = Some(PathBuf::from(next_val(&mut args, "--tls-client-ca")?))
                }
                other => return Err(format!("unknown argument: {other} (use --help)")),
            }
        }

        // Auto-detect ./ui/dist if it exists and --static-dir wasn't passed
        if cfg.static_dir.is_none() {
            let default_dist = PathBuf::from("./ui/dist");
            if default_dist.join("index.html").exists() {
                cfg.static_dir = Some(default_dist);
            }
        }

        // Auto-detect ./target/release if it has control-agent and --binaries-dir wasn't passed
        if cfg.binaries_dir.is_none() {
            let default_rel = PathBuf::from("./target/release");
            if default_rel.join("control-agent").exists() {
                cfg.binaries_dir = Some(default_rel);
            }
        }

        Ok(cfg)
    }
}

fn env_opt(key: &str) -> Option<String> {
    env::var(key).ok().filter(|s| !s.trim().is_empty())
}

fn parse_csv_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn print_help() {
    eprintln!(
        "control-api {} - ultra-lightweight device control API & streaming hub\n\
         \n\
         USAGE:\n\
           control-api [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           -b, --bind <ADDR>            UI/REST listen address [env: CONTROL_BIND, default: 0.0.0.0:8080]\n\
               --agent-bind <ADDR>      Dedicated mTLS listener for agents only [env: CONTROL_AGENT_BIND]\n\
               --agent-url <URL>        Public agent mTLS URL injected into /install.sh [env: CONTROL_AGENT_URL]\n\
               --public-url <URL>       Public UI URL injected into /install.sh [env: CONTROL_PUBLIC_URL]\n\
               --step-ca-url <URL>      step-ca URL injected into /install.sh & UI [env: CONTROL_STEP_CA_URL]\n\
               --device-domain <DOM>    Enforced mTLS CN suffix (*.DOM) & enrollment domain [env: CONTROL_DEVICE_DOMAIN]\n\
               --require-auth-header H  Require proxy identity header on REST/UI routes (e.g. X-authentik-username) [env: CONTROL_AUTH_HEADER]\n\
               --allowed-users <LIST>   Optional comma-separated allowlist for --require-auth-header [env: CONTROL_ALLOWED_USERS]\n\
               --cors-origin <ORIGIN>   Optional allowed CORS origin [env: CONTROL_CORS_ORIGIN]\n\
               --keygen-ota             Generate an Ed25519 OTA signing keypair (PKCS#8 hex + pubkey hex) and exit\n\
               --sign-binary <BIN> --ota-key <KEYFILE>  Sign an agent binary into <BIN>.sig and exit\n\
               --data-dir <DIR>         Directory for persisted devices.json [default: ./data]\n\
               --static-dir <DIR>       Directory containing built Web UI (optional)\n\
               --binaries-dir <DIR>     Directory containing prebuilt control-agent binaries\n\
               --demo                   Seed sample demo devices if store is empty [env: CONTROL_DEMO]\n\
               --tls-cert <PATH>        Server TLS cert PEM (step-ca) [env: CONTROL_TLS_CERT]\n\
               --tls-key <PATH>         Server TLS key PEM (step-ca) [env: CONTROL_TLS_KEY]\n\
               --tls-client-ca <PATH>   Client CA PEM for mTLS enforcement [env: CONTROL_TLS_CLIENT_CA]\n\
           -h, --help                   Show this help",
        env!("CARGO_PKG_VERSION")
    );
}
