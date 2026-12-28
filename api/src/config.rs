use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

/// IPv4 or IPv6 CIDR block used to restrict which reverse proxies may supply identity headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let (addr_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|_| format!("invalid IP/CIDR '{s}'"))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("invalid IPv4 prefix in '{s}'"))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(format!("IPv4 prefix > 32 in '{s}'"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("invalid IPv6 prefix in '{s}'"))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(format!("IPv6 prefix > 128 in '{s}'"));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // Normalize IPv4-mapped IPv6 addresses (::ffff:127.0.0.1) so V4 CIDRs match dual-stack sockets.
        let ip = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        match (*self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }

    pub fn default_loopback() -> Vec<Self> {
        vec![
            Self::V4 {
                net: u32::from(Ipv4Addr::LOCALHOST),
                mask: u32::MAX,
            },
            Self::V6 {
                net: u128::from(Ipv6Addr::LOCALHOST),
                mask: u128::MAX,
            },
        ]
    }
}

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
    /// Explicit opt-in to allow unencrypted Postgres connections (default: TLS required).
    pub allow_plaintext: bool,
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
    /// Optional 64-hex Ed25519 OTA public key injected into `/install.sh`.
    pub ota_pubkey: Option<String>,
    /// Optional reverse-proxy identity header required on UI/REST routes (e.g. `X-authentik-username`).
    pub require_auth_header: Option<String>,
    /// Optional comma-separated allowlist of usernames permitted in `require_auth_header`.
    pub allowed_users: Vec<String>,
    /// Source IP/CIDR allowlist trusted to supply `require_auth_header` (defaults to loopback).
    pub trusted_proxies: Vec<IpCidr>,
    /// Optional shared secret required in `X-Control-Proxy-Secret` alongside `require_auth_header`.
    pub proxy_secret: Option<String>,
    /// Explicit opt-in to accept unauthenticated (non-mTLS) agent streams on non-loopback single-port binds.
    pub allow_insecure_agents: bool,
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
        Self::parse_from(env::args().skip(1), |k| env::var(k).ok())
    }

    pub fn parse_from<I, F>(args_iter: I, env_get: F) -> Result<Self, String>
    where
        I: IntoIterator<Item = String>,
        F: Fn(&str) -> Option<String>,
    {
        let trusted_proxies = match env_opt_from(&env_get, "CONTROL_TRUSTED_PROXIES") {
            Some(raw) => parse_cidr_list(&raw)?,
            None => Vec::new(),
        };

        let mut cfg = Self {
            bind: env_opt_from(&env_get, "CONTROL_BIND")
                .unwrap_or_else(|| "127.0.0.1:8080".to_string()),
            agent_bind: env_opt_from(&env_get, "CONTROL_AGENT_BIND"),
            metrics_bind: env_opt_from(&env_get, "CONTROL_METRICS_BIND"),
            agent_url: env_opt_from(&env_get, "CONTROL_AGENT_URL"),
            public_url: env_opt_from(&env_get, "CONTROL_PUBLIC_URL"),
            step_ca_url: env_opt_from(&env_get, "CONTROL_STEP_CA_URL"),
            device_domain: env_opt_from(&env_get, "CONTROL_DEVICE_DOMAIN"),
            allowed_issuer: env_opt_from(&env_get, "CONTROL_ALLOWED_ISSUER"),
            ota_pubkey: env_opt_from(&env_get, "CONTROL_OTA_PUBKEY"),
            require_auth_header: env_opt_from(&env_get, "CONTROL_AUTH_HEADER"),
            allowed_users: env_opt_from(&env_get, "CONTROL_ALLOWED_USERS")
                .map(|s| parse_csv_list(&s))
                .unwrap_or_default(),
            trusted_proxies,
            proxy_secret: env_opt_from(&env_get, "CONTROL_PROXY_SECRET"),
            allow_insecure_agents: env_bool_from(&env_get, "CONTROL_ALLOW_INSECURE_AGENTS"),
            cors_origin: env_opt_from(&env_get, "CONTROL_CORS_ORIGIN"),
            canary_soak_secs: env_opt_from(&env_get, "CONTROL_CANARY_SOAK_SECS")
                .and_then(|s| s.parse().ok())
                .unwrap_or(300),
            data_dir: env_opt_from(&env_get, "CONTROL_DATA_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("./data")),
            static_dir: env_opt_from(&env_get, "CONTROL_STATIC_DIR").map(PathBuf::from),
            binaries_dir: env_opt_from(&env_get, "CONTROL_BINARIES_DIR").map(PathBuf::from),
            seed_demo: env_bool_from(&env_get, "CONTROL_DEMO"),
            tls_cert: env_opt_from(&env_get, "CONTROL_TLS_CERT").map(PathBuf::from),
            tls_key: env_opt_from(&env_get, "CONTROL_TLS_KEY").map(PathBuf::from),
            tls_client_ca: env_opt_from(&env_get, "CONTROL_TLS_CLIENT_CA").map(PathBuf::from),
            db: DbConfig {
                url: env_opt_from(&env_get, "CONTROL_DATABASE_URL"),
                host: env_opt_from(&env_get, "CONTROL_DB_HOST"),
                port: env_opt_from(&env_get, "CONTROL_DB_PORT").and_then(|s| s.parse().ok()),
                name: env_opt_from(&env_get, "CONTROL_DB_NAME"),
                user: env_opt_from(&env_get, "CONTROL_DB_USER"),
                password: env_opt_from(&env_get, "CONTROL_DB_PASSWORD"),
                tls_ca: env_opt_from(&env_get, "CONTROL_DB_TLS_CA").map(PathBuf::from),
                tls_cert: env_opt_from(&env_get, "CONTROL_DB_TLS_CERT").map(PathBuf::from),
                tls_key: env_opt_from(&env_get, "CONTROL_DB_TLS_KEY").map(PathBuf::from),
                allow_plaintext: env_bool_from(&env_get, "CONTROL_DB_ALLOW_PLAINTEXT"),
            },
        };

        let mut args = args_iter.into_iter();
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
                "--ota-pubkey" => cfg.ota_pubkey = Some(next_val(&mut args, "--ota-pubkey")?),
                "--require-auth-header" => {
                    cfg.require_auth_header = Some(next_val(&mut args, "--require-auth-header")?)
                }
                "--allowed-users" => {
                    cfg.allowed_users = parse_csv_list(&next_val(&mut args, "--allowed-users")?)
                }
                "--trusted-proxies" => {
                    cfg.trusted_proxies =
                        parse_cidr_list(&next_val(&mut args, "--trusted-proxies")?)?
                }
                "--proxy-secret" => cfg.proxy_secret = Some(next_val(&mut args, "--proxy-secret")?),
                "--allow-insecure-agents" => cfg.allow_insecure_agents = true,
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
                "--db-allow-plaintext" => cfg.db.allow_plaintext = true,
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

        if let Some(ref pk) = cfg.ota_pubkey
            && !control_shared::is_valid_sha256_hex(pk.trim())
        {
            return Err(
                "invalid --ota-pubkey / CONTROL_OTA_PUBKEY: expected 64 hex characters".to_string(),
            );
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

    /// Fail-closed validation of listener & mTLS posture before opening any sockets.
    pub fn validate_security_posture(&self) -> Result<(), String> {
        let ui_addr: SocketAddr = self
            .bind
            .parse()
            .map_err(|e| format!("invalid bind address '{}': {e}", self.bind))?;

        if self.agent_bind.is_some() {
            if self.tls_cert.is_none() || self.tls_key.is_none() || self.tls_client_ca.is_none() {
                return Err(
                    "--agent-bind requires --tls-cert, --tls-key, AND --tls-client-ca for strict mTLS"
                        .to_string(),
                );
            }
        } else if self.tls_client_ca.is_none()
            && !ui_addr.ip().is_loopback()
            && !self.seed_demo
            && !self.allow_insecure_agents
        {
            return Err(format!(
                "refusing to expose unauthenticated agent streams on non-loopback address '{}' without --tls-client-ca (bind to 127.0.0.1:8080, configure --agent-bind + mTLS, or pass --allow-insecure-agents for isolated LAN testing)",
                self.bind
            ));
        }
        Ok(())
    }
}

fn env_opt_from<F: Fn(&str) -> Option<String>>(env_get: &F, key: &str) -> Option<String> {
    env_get(key).filter(|s| !s.trim().is_empty())
}

fn env_bool_from<F: Fn(&str) -> Option<String>>(env_get: &F, key: &str) -> bool {
    matches!(
        env_get(key).as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

pub fn parse_csv_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub fn parse_cidr_list(raw: &str) -> Result<Vec<IpCidr>, String> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(IpCidr::parse(item)?);
    }
    Ok(out)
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
           -b, --bind <ADDR>            UI/REST listen address [env: CONTROL_BIND, default: 127.0.0.1:8080]\n\
               --agent-bind <ADDR>      Dedicated mTLS listener for agents only [env: CONTROL_AGENT_BIND]\n\
               --metrics-bind <ADDR>    Dedicated internal Prometheus metrics listener [env: CONTROL_METRICS_BIND]\n\
               --agent-url <URL>        Public agent mTLS URL injected into /install.sh [env: CONTROL_AGENT_URL]\n\
               --public-url <URL>       Public UI URL injected into /install.sh [env: CONTROL_PUBLIC_URL]\n\
               --step-ca-url <URL>      step-ca URL injected into /install.sh & UI [env: CONTROL_STEP_CA_URL]\n\
               --device-domain <DOM>    Enforced mTLS CN suffix (*.DOM) & enrollment domain [env: CONTROL_DEVICE_DOMAIN]\n\
               --allowed-issuer <STR>   Required client certificate Issuer CN/DN substring [env: CONTROL_ALLOWED_ISSUER]\n\
               --ota-pubkey <HEX>       64-hex Ed25519 public key injected into /install.sh [env: CONTROL_OTA_PUBKEY]\n\
               --require-auth-header H  Require proxy identity header on REST/UI routes [env: CONTROL_AUTH_HEADER]\n\
               --allowed-users <LIST>   Optional comma-separated allowlist for --require-auth-header [env: CONTROL_ALLOWED_USERS]\n\
               --trusted-proxies <CIDR> Comma-separated proxy IPs/CIDRs trusted for auth header [env: CONTROL_TRUSTED_PROXIES, default: loopback]\n\
               --proxy-secret <SECRET>  Shared secret required in X-Control-Proxy-Secret [env: CONTROL_PROXY_SECRET]\n\
               --allow-insecure-agents  Allow non-mTLS agent streams on non-loopback binds [env: CONTROL_ALLOW_INSECURE_AGENTS]\n\
               --cors-origin <ORIGIN>   Optional allowed CORS origin [env: CONTROL_CORS_ORIGIN]\n\
               --canary-soak-secs <S>   Canary soak period before fleet OTA rollout [env: CONTROL_CANARY_SOAK_SECS, default: 300]\n\
               --database-url <URL>     PostgreSQL connection URL [env: CONTROL_DATABASE_URL]\n\
               --db-tls-ca <PATH>       PostgreSQL CA bundle PEM [env: CONTROL_DB_TLS_CA]\n\
               --db-tls-cert <PATH>     PostgreSQL mTLS client cert PEM [env: CONTROL_DB_TLS_CERT]\n\
               --db-tls-key <PATH>      PostgreSQL mTLS client key PEM [env: CONTROL_DB_TLS_KEY]\n\
               --db-allow-plaintext     Allow plaintext Postgres (disables default TLS requirement) [env: CONTROL_DB_ALLOW_PLAINTEXT]\n\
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    // --- IpCidr::parse (3 tests) ---
    #[test]
    fn ip_cidr_parse_v4_and_v6_single_and_prefix() {
        assert!(IpCidr::parse("127.0.0.1").is_ok());
        assert!(IpCidr::parse("10.244.0.0/16").is_ok());
        assert!(IpCidr::parse("::1").is_ok());
        assert!(IpCidr::parse("fd00::/8").is_ok());
        assert!(IpCidr::parse("0.0.0.0/0").is_ok());
        assert!(IpCidr::parse("::/0").is_ok());
    }

    #[test]
    fn ip_cidr_parse_rejects_invalid_ip_and_prefix() {
        assert!(IpCidr::parse("not-an-ip").is_err());
        assert!(IpCidr::parse("10.0.0.1/33").is_err());
        assert!(IpCidr::parse("::1/129").is_err());
        assert!(IpCidr::parse("10.0.0.1/abc").is_err());
    }

    // --- IpCidr::contains (3 tests) ---
    #[test]
    fn ip_cidr_contains_matches_v4_subnet_and_v4_mapped_v6() {
        let cidr = IpCidr::parse("10.244.0.0/16").unwrap();
        assert!(cidr.contains("10.244.1.205".parse().unwrap()));
        assert!(cidr.contains("::ffff:10.244.1.205".parse().unwrap()));
        assert!(!cidr.contains("10.245.0.1".parse().unwrap()));
        assert!(!cidr.contains("::1".parse().unwrap()));
    }

    #[test]
    fn ip_cidr_contains_matches_v6_subnet() {
        let cidr = IpCidr::parse("fd00::/8").unwrap();
        assert!(cidr.contains("fd12::1".parse().unwrap()));
        assert!(!cidr.contains("fe80::1".parse().unwrap()));
        assert!(!cidr.contains("127.0.0.1".parse().unwrap()));
    }

    // --- IpCidr::default_loopback (2 tests) ---
    #[test]
    fn ip_cidr_default_loopback_matches_v4_and_v6_localhost() {
        let lb = IpCidr::default_loopback();
        assert!(lb.iter().any(|c| c.contains("127.0.0.1".parse().unwrap())));
        assert!(lb.iter().any(|c| c.contains("::1".parse().unwrap())));
        assert!(
            lb.iter()
                .any(|c| c.contains("::ffff:127.0.0.1".parse().unwrap()))
        );
    }

    #[test]
    fn ip_cidr_default_loopback_rejects_lan_and_public_ips() {
        let lb = IpCidr::default_loopback();
        assert!(
            !lb.iter()
                .any(|c| c.contains("192.168.1.5".parse().unwrap()))
        );
        assert!(!lb.iter().any(|c| c.contains("10.244.1.2".parse().unwrap())));
        assert!(!lb.iter().any(|c| c.contains("8.8.8.8".parse().unwrap())));
    }

    // --- DbConfig::is_configured (2 tests) ---
    #[test]
    fn db_config_is_configured_false_when_empty() {
        assert!(!DbConfig::default().is_configured());
    }

    #[test]
    fn db_config_is_configured_true_for_url_or_host() {
        let d1 = DbConfig {
            url: Some("postgres://localhost/control".into()),
            ..Default::default()
        };
        assert!(d1.is_configured());
        let d2 = DbConfig {
            host: Some("pg-rw".into()),
            ..Default::default()
        };
        assert!(d2.is_configured());
    }

    // --- Config::parse_from & from_env_and_args (4 tests) ---
    #[test]
    fn config_defaults_bind_to_loopback_c2() {
        let cfg = Config::parse_from(Vec::<String>::new(), |_| None).unwrap();
        assert_eq!(cfg.bind, "127.0.0.1:8080");
        assert!(!cfg.db.allow_plaintext);
        assert!(!cfg.allow_insecure_agents);
        assert_eq!(cfg.canary_soak_secs, 300);
    }

    #[test]
    fn config_parse_from_reads_all_env_and_cli_options() {
        let pk = "ab".repeat(32);
        let pairs = [
            ("CONTROL_BIND", "0.0.0.0:8080"),
            ("CONTROL_AGENT_BIND", "0.0.0.0:8443"),
            ("CONTROL_METRICS_BIND", "0.0.0.0:9090"),
            ("CONTROL_AUTH_HEADER", "X-authentik-username"),
            ("CONTROL_ALLOWED_USERS", "alice, bob"),
            ("CONTROL_TRUSTED_PROXIES", "10.244.0.0/16,127.0.0.1"),
            ("CONTROL_PROXY_SECRET", "s3cr3t"),
            ("CONTROL_OTA_PUBKEY", pk.as_str()),
            ("CONTROL_DB_ALLOW_PLAINTEXT", "true"),
        ];
        let cfg = Config::parse_from(
            args(&[
                "--agent-url",
                "https://agent.example.com",
                "--public-url",
                "https://control.example.com",
                "--step-ca-url",
                "https://ca.example.com",
                "--device-domain",
                "devices.example.com",
                "--allowed-issuer",
                "Devices CA",
                "--cors-origin",
                "https://ui.example.com",
                "--canary-soak-secs",
                "60",
                "--database-url",
                "postgres://u:p@localhost/control",
                "--db-tls-ca",
                "/ca.crt",
                "--db-tls-cert",
                "/c.crt",
                "--db-tls-key",
                "/c.key",
                "--data-dir",
                "/tmp/data",
                "--static-dir",
                "/tmp/ui",
                "--binaries-dir",
                "/tmp/bins",
                "--tls-cert",
                "/s.crt",
                "--tls-key",
                "/s.key",
                "--tls-client-ca",
                "/ca.crt",
                "--demo",
                "--allow-insecure-agents",
            ]),
            env_map(&pairs),
        )
        .unwrap();
        assert_eq!(cfg.bind, "0.0.0.0:8080");
        assert_eq!(cfg.agent_bind.as_deref(), Some("0.0.0.0:8443"));
        assert_eq!(cfg.metrics_bind.as_deref(), Some("0.0.0.0:9090"));
        assert_eq!(cfg.allowed_users, vec!["alice", "bob"]);
        assert_eq!(cfg.trusted_proxies.len(), 2);
        assert_eq!(cfg.proxy_secret.as_deref(), Some("s3cr3t"));
        assert_eq!(cfg.ota_pubkey.as_deref(), Some(pk.as_str()));
        assert_eq!(cfg.canary_soak_secs, 60);
        assert!(cfg.db.allow_plaintext);
        assert!(cfg.allow_insecure_agents);
        assert!(cfg.seed_demo);
    }

    #[test]
    fn config_parse_from_rejects_bad_ota_pubkey_bad_cidr_and_unknown_arg() {
        assert!(Config::parse_from(args(&["--ota-pubkey", "short"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--trusted-proxies", "bad/99"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--canary-soak-secs", "nope"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--nope"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--bind"]), |_| None).is_err());
    }

    #[test]
    fn config_from_env_and_args_and_print_help_safe() {
        let _ = Config::from_env_and_args();
        print_help();
        print_help();
    }

    // --- Config::validate_security_posture (C3: 4 tests) ---
    #[test]
    fn validate_security_posture_rejects_agent_bind_without_client_ca_c3() {
        let cfg = Config::parse_from(
            args(&[
                "--agent-bind",
                "0.0.0.0:8443",
                "--tls-cert",
                "/s.crt",
                "--tls-key",
                "/s.key",
            ]),
            |_| None,
        )
        .unwrap();
        let err = cfg.validate_security_posture().unwrap_err();
        assert!(err.contains("--tls-client-ca"));
    }

    #[test]
    fn validate_security_posture_accepts_agent_bind_with_full_mtls_c3() {
        let cfg = Config::parse_from(
            args(&[
                "--bind",
                "0.0.0.0:8080",
                "--agent-bind",
                "0.0.0.0:8443",
                "--tls-cert",
                "/s.crt",
                "--tls-key",
                "/s.key",
                "--tls-client-ca",
                "/ca.crt",
            ]),
            |_| None,
        )
        .unwrap();
        assert!(cfg.validate_security_posture().is_ok());
    }

    #[test]
    fn validate_security_posture_blocks_open_single_port_without_mtls_or_optin() {
        let cfg = Config::parse_from(args(&["--bind", "0.0.0.0:8080"]), |_| None).unwrap();
        assert!(cfg.validate_security_posture().is_err());

        let ok_loopback =
            Config::parse_from(args(&["--bind", "127.0.0.1:8080"]), |_| None).unwrap();
        assert!(ok_loopback.validate_security_posture().is_ok());

        let ok_optin = Config::parse_from(
            args(&["--bind", "0.0.0.0:8080", "--allow-insecure-agents"]),
            |_| None,
        )
        .unwrap();
        assert!(ok_optin.validate_security_posture().is_ok());
    }

    #[test]
    fn validate_security_posture_rejects_unparseable_bind_addr() {
        let cfg = Config::parse_from(args(&["--bind", "not-a-socket"]), |_| None).unwrap();
        assert!(cfg.validate_security_posture().is_err());
    }

    // --- env_opt_from, env_bool_from, parse_csv_list, parse_cidr_list, next_val (2 tests each) ---
    #[test]
    fn env_helpers_parse_trimmed_and_booleans() {
        let e = env_map(&[("A", "val"), ("EMPTY", "   "), ("T", "true"), ("F", "0")]);
        assert_eq!(env_opt_from(&e, "A").as_deref(), Some("val"));
        assert_eq!(env_opt_from(&e, "EMPTY"), None);
        assert!(env_bool_from(&e, "T"));
        assert!(!env_bool_from(&e, "F"));
        assert!(!env_bool_from(&e, "MISSING"));
    }

    #[test]
    fn list_and_arg_helpers_handle_valid_and_invalid_inputs() {
        assert_eq!(parse_csv_list("a, b , , c"), vec!["a", "b", "c"]);
        assert!(parse_csv_list(" , ").is_empty());

        assert_eq!(parse_cidr_list("127.0.0.1, ::1/128").unwrap().len(), 2);
        assert!(parse_cidr_list("127.0.0.1, bad").is_err());

        let mut it = args(&["v1"]).into_iter();
        assert_eq!(next_val(&mut it, "--x").unwrap(), "v1");
        assert!(next_val(&mut it, "--x").is_err());
    }
}
