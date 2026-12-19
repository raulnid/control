use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    /// Optional dedicated mTLS listener for agents (e.g. `0.0.0.0:8443`).
    /// When set, `/api/v1/agent/stream` is served ONLY on this mTLS port, never on `--bind`.
    pub agent_bind: Option<String>,
    /// Public agent endpoint URL injected into `/install.sh` (e.g. `https://agent.control.xzr.es`).
    pub agent_url: Option<String>,
    pub data_dir: PathBuf,
    pub static_dir: Option<PathBuf>,
    /// Directory containing prebuilt `control-agent-linux-<arch>` binaries for `/install.sh`.
    pub binaries_dir: Option<PathBuf>,
    pub seed_demo: bool,
    /// Optional server TLS cert PEM (for step-ca TLS/mTLS).
    pub tls_cert: Option<PathBuf>,
    /// Optional server TLS private key PEM (for step-ca TLS/mTLS).
    pub tls_key: Option<PathBuf>,
    /// Optional client CA PEM to require mTLS client certificates (step-ca root/intermediate).
    pub tls_client_ca: Option<PathBuf>,
}

impl Config {
    pub fn from_env_and_args() -> Result<Self, String> {
        let mut cfg = Self {
            bind: env::var("CONTROL_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string()),
            agent_bind: env::var("CONTROL_AGENT_BIND")
                .ok()
                .filter(|s| !s.is_empty()),
            agent_url: env::var("CONTROL_AGENT_URL")
                .ok()
                .filter(|s| !s.is_empty()),
            data_dir: env::var("CONTROL_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("./data")),
            static_dir: env::var("CONTROL_STATIC_DIR")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            binaries_dir: env::var("CONTROL_BINARIES_DIR")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            seed_demo: matches!(
                env::var("CONTROL_DEMO").ok().as_deref(),
                Some("1" | "true" | "TRUE" | "yes")
            ),
            tls_cert: env::var("CONTROL_TLS_CERT")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            tls_key: env::var("CONTROL_TLS_KEY")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            tls_client_ca: env::var("CONTROL_TLS_CLIENT_CA")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
        };

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-b" | "--bind" => {
                    cfg.bind = next_val(&mut args, "--bind")?;
                }
                "--agent-bind" => {
                    cfg.agent_bind = Some(next_val(&mut args, "--agent-bind")?);
                }
                "--agent-url" => {
                    cfg.agent_url = Some(next_val(&mut args, "--agent-url")?);
                }
                "--data-dir" => {
                    cfg.data_dir = PathBuf::from(next_val(&mut args, "--data-dir")?);
                }
                "--static-dir" => {
                    cfg.static_dir = Some(PathBuf::from(next_val(&mut args, "--static-dir")?));
                }
                "--binaries-dir" => {
                    cfg.binaries_dir = Some(PathBuf::from(next_val(&mut args, "--binaries-dir")?));
                }
                "--demo" => {
                    cfg.seed_demo = true;
                }
                "--tls-cert" => {
                    cfg.tls_cert = Some(PathBuf::from(next_val(&mut args, "--tls-cert")?));
                }
                "--tls-key" => {
                    cfg.tls_key = Some(PathBuf::from(next_val(&mut args, "--tls-key")?));
                }
                "--tls-client-ca" => {
                    cfg.tls_client_ca = Some(PathBuf::from(next_val(&mut args, "--tls-client-ca")?));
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
               --data-dir <DIR>         Directory for persisted devices.json [default: ./data]\n\
               --static-dir <DIR>       Directory containing built Web UI (optional)\n\
               --demo                   Seed sample demo devices if store is empty [env: CONTROL_DEMO]\n\
               --tls-cert <PATH>        Server TLS cert PEM (step-ca) [env: CONTROL_TLS_CERT]\n\
               --tls-key <PATH>         Server TLS key PEM (step-ca) [env: CONTROL_TLS_KEY]\n\
               --tls-client-ca <PATH>   Client CA PEM for mTLS enforcement [env: CONTROL_TLS_CLIENT_CA]\n\
           -h, --help                   Show this help",
        env!("CARGO_PKG_VERSION")
    );
}
