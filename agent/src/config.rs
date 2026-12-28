use crate::location::{is_loopback_host, parse_simple_url};
use std::env;
use std::path::PathBuf;

/// Minimal zero-dependency configuration parsed from CLI args & environment variables.
#[derive(Debug, Clone)]
pub struct Config {
    /// Base URL of the control API server, e.g. `http://127.0.0.1:8080` or `https://agent.control.example.com`.
    pub server_url: String,
    /// Explicit opt-in required to allow plaintext `http://` to non-loopback servers.
    pub allow_insecure_http: bool,
    /// Optional explicit device ID override (defaults to hashed machine-id).
    pub device_id: Option<String>,
    /// Telemetry check interval in seconds (only sends full payload on change; heartbeats otherwise).
    pub interval_secs: u64,
    /// Heartbeat interval in seconds when telemetry is unchanged.
    pub heartbeat_secs: u64,
    /// Location refresh interval in seconds.
    pub location_interval_secs: u64,
    /// Optional fixed location override (`lat,lng[,label]`) for headless/wired servers.
    pub static_location: Option<(f64, f64, Option<String>)>,
    /// MLS/BeaconDB-compatible Wi-Fi Positioning endpoint URL.
    pub wps_url: String,
    /// Disable Wi-Fi BSSID positioning (BeaconDB WPS).
    pub disable_wps: bool,
    /// Disable IP-based geolocation fallback.
    pub disable_ip_geo: bool,
    /// Optional mTLS client certificate PEM path (for step-ca).
    pub tls_cert: Option<PathBuf>,
    /// Optional mTLS client private key PEM path (for step-ca).
    pub tls_key: Option<PathBuf>,
    /// Optional custom CA bundle PEM path (for step-ca root/intermediate).
    pub tls_ca: Option<PathBuf>,
    /// Optional dry-run mode for power commands (logs action without shutting down host).
    pub dry_run_power: bool,
    /// Lock process memory in RAM (`mlockall`) to survive OOM/swap storms.
    pub lock_memory: bool,
    /// Disable automatic mTLS binary self-updates pushed from the server.
    pub disable_auto_update: bool,
    /// Pinned 32-byte Ed25519 public key required to authenticate OTA binary updates.
    /// When unset, all OTA updates are refused (fail-closed).
    pub ota_pubkey: Option<[u8; 32]>,
    /// Pre-flight self-check mode used during OTA staging: verify binary/config and exit 0.
    pub self_check: bool,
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
        let mut ota_pubkey_hex: Option<String> = env_get("CONTROL_OTA_PUBKEY")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                option_env!("CONTROL_OTA_PUBKEY")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            });

        let mut cfg = Self {
            server_url: env_get("CONTROL_SERVER")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "http://127.0.0.1:8080".to_string()),
            allow_insecure_http: env_bool_from(&env_get, "CONTROL_ALLOW_INSECURE_HTTP"),
            device_id: env_get("CONTROL_DEVICE_ID").filter(|s| !s.is_empty()),
            interval_secs: env_u64_from(&env_get, "CONTROL_INTERVAL_SECS", 10),
            heartbeat_secs: env_u64_from(&env_get, "CONTROL_HEARTBEAT_SECS", 30),
            location_interval_secs: env_u64_from(&env_get, "CONTROL_LOCATION_INTERVAL_SECS", 600),
            static_location: env_get("CONTROL_LOCATION")
                .filter(|s| !s.is_empty())
                .map(|s| parse_static_location(&s))
                .transpose()?,
            wps_url: env_get("CONTROL_WPS_URL")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://api.beacondb.net/v1/geolocate".to_string()),
            disable_wps: env_bool_from(&env_get, "CONTROL_NO_WPS"),
            disable_ip_geo: env_bool_from(&env_get, "CONTROL_NO_IP_GEO"),
            tls_cert: env_get("CONTROL_TLS_CERT")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            tls_key: env_get("CONTROL_TLS_KEY")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            tls_ca: env_get("CONTROL_TLS_CA")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            dry_run_power: env_bool_from(&env_get, "CONTROL_DRY_RUN_POWER"),
            lock_memory: env_bool_from(&env_get, "CONTROL_LOCK_MEMORY"),
            disable_auto_update: env_bool_from(&env_get, "CONTROL_NO_AUTO_UPDATE"),
            ota_pubkey: None,
            self_check: false,
        };

        let mut args = args_iter.into_iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_help();
                    std::process::exit(0);
                }
                "-s" | "--server" => {
                    cfg.server_url = next_val(&mut args, "--server")?;
                }
                "--allow-insecure-http" => cfg.allow_insecure_http = true,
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
                "--location" => {
                    cfg.static_location =
                        Some(parse_static_location(&next_val(&mut args, "--location")?)?);
                }
                "--wps-url" => {
                    cfg.wps_url = next_val(&mut args, "--wps-url")?;
                }
                "--no-wps" => cfg.disable_wps = true,
                "--no-ip-geo" => cfg.disable_ip_geo = true,
                "--tls-cert" => {
                    cfg.tls_cert = Some(PathBuf::from(next_val(&mut args, "--tls-cert")?))
                }
                "--tls-key" => cfg.tls_key = Some(PathBuf::from(next_val(&mut args, "--tls-key")?)),
                "--tls-ca" => cfg.tls_ca = Some(PathBuf::from(next_val(&mut args, "--tls-ca")?)),
                "--dry-run-power" => cfg.dry_run_power = true,
                "--lock-memory" => cfg.lock_memory = true,
                "--no-auto-update" => cfg.disable_auto_update = true,
                "--ota-pubkey" => ota_pubkey_hex = Some(next_val(&mut args, "--ota-pubkey")?),
                "--self-check" => cfg.self_check = true,
                other => return Err(format!("unknown argument: {other} (use --help)")),
            }
        }

        if let Some(hex) = ota_pubkey_hex {
            cfg.ota_pubkey = Some(parse_hex_32(&hex).ok_or_else(|| {
                "invalid --ota-pubkey / CONTROL_OTA_PUBKEY: expected 64 hex characters (32-byte Ed25519 public key)".to_string()
            })?);
        }

        cfg.server_url = cfg.server_url.trim().trim_end_matches('/').to_string();
        let (is_https, host, _port, _path) = parse_simple_url(&cfg.server_url).ok_or_else(|| {
            format!(
                "invalid --server URL '{}': must be a valid http:// or https:// URL without control characters",
                cfg.server_url
            )
        })?;
        if !is_https && !is_loopback_host(&host) && !cfg.allow_insecure_http {
            return Err(format!(
                "refusing unencrypted http:// server URL '{}' for remote host '{}' (use https:// or pass --allow-insecure-http for trusted LAN testing)",
                cfg.server_url, host
            ));
        }

        if let Some(ref id) = cfg.device_id
            && !is_valid_device_id(id)
        {
            return Err(format!(
                "invalid --device-id '{id}': must be 1..=64 ASCII [A-Za-z0-9._-]"
            ));
        }

        if cfg.interval_secs == 0 {
            cfg.interval_secs = 5;
        }
        if cfg.heartbeat_secs == 0 {
            cfg.heartbeat_secs = 30;
        }
        Ok(cfg)
    }
}

pub fn is_valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn env_u64_from<F: Fn(&str) -> Option<String>>(env_get: &F, key: &str, default: u64) -> u64 {
    env_get(key).and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn env_bool_from<F: Fn(&str) -> Option<String>>(env_get: &F, key: &str) -> bool {
    matches!(
        env_get(key).as_deref(),
        Some("1" | "true" | "TRUE" | "yes" | "YES")
    )
}

pub fn parse_static_location(raw: &str) -> Result<(f64, f64, Option<String>), String> {
    let mut parts = raw.splitn(3, ',');
    let lat: f64 = parts
        .next()
        .ok_or_else(|| "invalid --location: expected lat,lng[,label]".to_string())?
        .trim()
        .parse()
        .map_err(|_| "invalid latitude in --location".to_string())?;
    let lng: f64 = parts
        .next()
        .ok_or_else(|| "invalid --location: expected lat,lng[,label]".to_string())?
        .trim()
        .parse()
        .map_err(|_| "invalid longitude in --location".to_string())?;
    if !lat.is_finite()
        || !lng.is_finite()
        || !(-90.0..=90.0).contains(&lat)
        || !(-180.0..=180.0).contains(&lng)
    {
        return Err("coordinates out of range in --location".to_string());
    }
    let label = parts
        .next()
        .map(|s| s.trim().chars().take(128).collect::<String>())
        .filter(|s| !s.is_empty());
    Ok((lat, lng, label))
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
               --allow-insecure-http    Allow plaintext http:// to remote servers [env: CONTROL_ALLOW_INSECURE_HTTP]\n\
               --device-id <ID>         Override auto-generated stable device ID [env: CONTROL_DEVICE_ID]\n\
               --interval <SECS>        Local sensor poll interval [default: 10]\n\
               --heartbeat <SECS>       Heartbeat interval when idle [default: 30]\n\
               --location-interval <S>  Location refresh interval [default: 600]\n\
               --location <LAT,LNG[,L]> Fixed coordinates for wired servers [env: CONTROL_LOCATION]\n\
               --wps-url <URL>          Wi-Fi WPS endpoint [default: https://api.beacondb.net/v1/geolocate]\n\
               --no-wps                 Disable Wi-Fi BSSID positioning [env: CONTROL_NO_WPS]\n\
               --no-ip-geo              Disable IP geolocation fallback [env: CONTROL_NO_IP_GEO]\n\
               --tls-cert <PATH>        Client mTLS cert PEM (step-ca) [env: CONTROL_TLS_CERT]\n\
               --tls-key <PATH>         Client mTLS key PEM (step-ca) [env: CONTROL_TLS_KEY]\n\
               --tls-ca <PATH>          Custom CA cert PEM (step-ca) [env: CONTROL_TLS_CA]\n\
               --dry-run-power          Log shutdown/reboot/suspend instead of executing [env: CONTROL_DRY_RUN_POWER]\n\
               --lock-memory            Pin agent pages in RAM via mlockall (anti-swap) [env: CONTROL_LOCK_MEMORY]\n\
               --no-auto-update         Disable automatic mTLS self-updates [env: CONTROL_NO_AUTO_UPDATE]\n\
               --ota-pubkey <HEX>       Pinned 32-byte Ed25519 pubkey (64 hex) for signed OTA updates [env: CONTROL_OTA_PUBKEY]\n\
               --self-check             Verify binary health and exit 0 (used during OTA staging)\n\
           -h, --help                   Show this help",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn parse_hex_32(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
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

    // --- Config::parse_from & from_env_and_args (7 tests) ---
    #[test]
    fn parse_from_defaults_to_loopback_http() {
        let cfg = Config::parse_from(Vec::<String>::new(), |_| None).unwrap();
        assert_eq!(cfg.server_url, "http://127.0.0.1:8080");
        assert!(!cfg.allow_insecure_http);
        assert_eq!(cfg.interval_secs, 10);
        assert_eq!(cfg.heartbeat_secs, 30);
        assert_eq!(cfg.location_interval_secs, 600);
        assert!(cfg.ota_pubkey.is_none());
    }

    #[test]
    fn parse_from_rejects_remote_plaintext_http_by_default_c10() {
        let err = Config::parse_from(args(&["--server", "http://192.168.1.10:8080"]), |_| None)
            .unwrap_err();
        assert!(err.contains("unencrypted http://"));
    }

    #[test]
    fn parse_from_allows_remote_http_only_with_explicit_flag_and_allows_https_c10() {
        let ok_http = Config::parse_from(
            args(&[
                "--server",
                "http://192.168.1.10:8080/",
                "--allow-insecure-http",
            ]),
            |_| None,
        )
        .unwrap();
        assert_eq!(ok_http.server_url, "http://192.168.1.10:8080");
        assert!(ok_http.allow_insecure_http);

        let ok_https = Config::parse_from(
            args(&["--server", "https://agent.control.example.com/"]),
            |_| None,
        )
        .unwrap();
        assert_eq!(ok_https.server_url, "https://agent.control.example.com");
    }

    #[test]
    fn parse_from_reads_env_and_cli_overrides_all_flags() {
        let pk_hex = "ab".repeat(32);
        let env = env_map(&[
            ("CONTROL_SERVER", "https://env.example.com"),
            ("CONTROL_DEVICE_ID", "env-dev"),
            ("CONTROL_INTERVAL_SECS", "15"),
            ("CONTROL_HEARTBEAT_SECS", "45"),
            ("CONTROL_LOCATION_INTERVAL_SECS", "120"),
            ("CONTROL_NO_WPS", "true"),
            ("CONTROL_NO_IP_GEO", "1"),
            ("CONTROL_DRY_RUN_POWER", "yes"),
            ("CONTROL_LOCK_MEMORY", "TRUE"),
            ("CONTROL_NO_AUTO_UPDATE", "YES"),
            ("CONTROL_OTA_PUBKEY", &pk_hex),
        ]);
        let cfg = Config::parse_from(
            args(&[
                "--device-id",
                "cli-dev",
                "--interval",
                "0",
                "--heartbeat",
                "0",
                "--location-interval",
                "90",
                "--location",
                "40.4,-3.7,Lab",
                "--wps-url",
                "https://wps.example.com/v1",
                "--tls-cert",
                "/tmp/c.crt",
                "--tls-key",
                "/tmp/c.key",
                "--tls-ca",
                "/tmp/ca.crt",
                "--self-check",
            ]),
            env,
        )
        .unwrap();
        assert_eq!(cfg.device_id.as_deref(), Some("cli-dev"));
        assert_eq!(cfg.interval_secs, 5); // 0 clamped to 5
        assert_eq!(cfg.heartbeat_secs, 30); // 0 clamped to 30
        assert_eq!(cfg.location_interval_secs, 90);
        assert!(cfg.static_location.is_some());
        assert_eq!(cfg.wps_url, "https://wps.example.com/v1");
        assert!(cfg.disable_wps);
        assert!(cfg.disable_ip_geo);
        assert!(cfg.dry_run_power);
        assert!(cfg.lock_memory);
        assert!(cfg.disable_auto_update);
        assert!(cfg.self_check);
        assert_eq!(cfg.ota_pubkey, Some([0xab; 32]));
        assert_eq!(cfg.tls_cert, Some(PathBuf::from("/tmp/c.crt")));
        assert_eq!(cfg.tls_key, Some(PathBuf::from("/tmp/c.key")));
        assert_eq!(cfg.tls_ca, Some(PathBuf::from("/tmp/ca.crt")));
    }

    #[test]
    fn parse_from_rejects_bad_pubkey_bad_device_id_and_unknown_args() {
        assert!(Config::parse_from(args(&["--ota-pubkey", "short"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--device-id", "../evil"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--bogus-flag"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--server"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--interval", "notnum"]), |_| None).is_err());
        assert!(Config::parse_from(args(&["--server", "ftp://example.com"]), |_| None).is_err());
    }

    #[test]
    fn from_env_and_args_callable_safely() {
        // Under cargo test harness, env::args() includes test runner flags; verify it returns a Result without panicking.
        let _ = Config::from_env_and_args();
    }

    // --- is_valid_device_id (2 tests) ---
    #[test]
    fn device_id_validation_accepts_safe_ids() {
        assert!(is_valid_device_id("dev-1562f7f1890a"));
        assert!(is_valid_device_id("node1.rack_2"));
    }

    #[test]
    fn device_id_validation_blocks_header_injection() {
        assert!(!is_valid_device_id(""));
        assert!(!is_valid_device_id("dev-1\r\nX-Injected: true"));
        assert!(!is_valid_device_id("../root"));
        assert!(!is_valid_device_id(&"x".repeat(65)));
    }

    // --- next_val (2 tests) ---
    #[test]
    fn next_val_returns_next_argument() {
        let mut it = args(&["val1", "val2"]).into_iter();
        assert_eq!(next_val(&mut it, "--flag").unwrap(), "val1");
        assert_eq!(next_val(&mut it, "--flag").unwrap(), "val2");
    }

    #[test]
    fn next_val_errors_when_exhausted() {
        let mut it = std::iter::empty::<String>();
        let err = next_val(&mut it, "--server").unwrap_err();
        assert!(err.contains("--server"));
    }

    // --- env_u64_from (2 tests) ---
    #[test]
    fn env_u64_from_parses_valid_numbers() {
        let env = env_map(&[("NUM", "42")]);
        assert_eq!(env_u64_from(&env, "NUM", 10), 42);
    }

    #[test]
    fn env_u64_from_falls_back_on_missing_or_invalid() {
        let env = env_map(&[("BAD", "abc")]);
        assert_eq!(env_u64_from(&env, "BAD", 10), 10);
        assert_eq!(env_u64_from(&env, "MISSING", 99), 99);
    }

    // --- env_bool_from (2 tests) ---
    #[test]
    fn env_bool_from_recognizes_truthy_values() {
        for v in ["1", "true", "TRUE", "yes", "YES"] {
            let env = env_map(&[("FLAG", v)]);
            assert!(env_bool_from(&env, "FLAG"), "expected true for {v}");
        }
    }

    #[test]
    fn env_bool_from_rejects_falsy_and_missing() {
        for v in ["0", "false", "no", ""] {
            let env = env_map(&[("FLAG", v)]);
            assert!(!env_bool_from(&env, "FLAG"), "expected false for {v}");
        }
        assert!(!env_bool_from(&|_| None, "MISSING"));
    }

    // --- parse_static_location (3 tests) ---
    #[test]
    fn static_location_parsing_with_and_without_label() {
        let (lat, lng, lbl) = parse_static_location("40.4168, -3.7038, Home").unwrap();
        assert!((lat - 40.4168).abs() < 1e-6);
        assert!((lng - -3.7038).abs() < 1e-6);
        assert_eq!(lbl.as_deref(), Some("Home"));

        let (lat2, lng2, lbl2) = parse_static_location("-33.86, 151.20").unwrap();
        assert!((lat2 - -33.86).abs() < 1e-6);
        assert!((lng2 - 151.20).abs() < 1e-6);
        assert!(lbl2.is_none());
    }

    #[test]
    fn static_location_rejects_invalid_and_out_of_range() {
        assert!(parse_static_location("NaN,0").is_err());
        assert!(parse_static_location("95.0,0").is_err());
        assert!(parse_static_location("10.0,190.0").is_err());
        assert!(parse_static_location("onlylat").is_err());
        assert!(parse_static_location("bad,0").is_err());
    }

    #[test]
    fn static_location_clamps_long_labels() {
        let long = "x".repeat(200);
        let (_, _, lbl) = parse_static_location(&format!("1.0,2.0,{long}")).unwrap();
        assert_eq!(lbl.unwrap().len(), 128);
    }

    // --- print_help (2 tests) ---
    #[test]
    fn print_help_runs_cleanly() {
        print_help();
        print_help();
    }

    // --- parse_hex_32 (2 tests) ---
    #[test]
    fn parse_hex_32_decodes_valid_keys() {
        let key = parse_hex_32(&format!("  {}  ", "0f".repeat(32))).unwrap();
        assert_eq!(key, [0x0f; 32]);
        let key_upper = parse_hex_32(&"AB".repeat(32)).unwrap();
        assert_eq!(key_upper, [0xab; 32]);
    }

    #[test]
    fn parse_hex_32_rejects_wrong_length_or_non_hex() {
        assert!(parse_hex_32("deadbeef").is_none());
        assert!(parse_hex_32(&"a".repeat(65)).is_none());
        assert!(parse_hex_32(&format!("{}zz", "a".repeat(62))).is_none());
    }
}
