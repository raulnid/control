use crate::config::Config;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut reader = BufReader::new(f);
    rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse {}: {e}", path.display()))
}

fn build_root_store(ca_override: Option<&Path>) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = ca_override {
        // Loading ONLY the single step-ca Root CA (~1 KB) uses ~4 KB RAM instead of ~1 MB!
        for cert in load_pem_certs(ca_path)? {
            roots
                .add(cert)
                .map_err(|e| format!("invalid CA cert: {e}"))?;
        }
        return Ok(roots);
    }

    for candidate in SYSTEM_CA_PATHS {
        let p = Path::new(candidate);
        if p.is_file()
            && let Ok(certs) = load_pem_certs(p)
        {
            for c in certs {
                let _ = roots.add(c);
            }
            if !roots.is_empty() {
                return Ok(roots);
            }
        }
    }
    Err("no CA bundle found (pass --tls-ca /path/to/root_ca.crt)".to_string())
}

/// Build synchronous rustls ClientConfig for the control mTLS stream (cached once at startup).
pub fn build_client_config(cfg: &Config) -> Result<Arc<ClientConfig>, String> {
    let roots = build_root_store(cfg.tls_ca.as_deref())?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls versions: {e}"))?
        .with_root_certificates(roots);

    let mut client_cfg = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let cert_chain = load_pem_certs(cert_path)?;
            let key_file = File::open(key_path)
                .map_err(|e| format!("open tls_key {}: {e}", key_path.display()))?;
            let mut key_reader = BufReader::new(key_file);
            let key = rustls_pemfile::private_key(&mut key_reader)
                .map_err(|e| format!("parse tls_key: {e}"))?
                .ok_or_else(|| "no private key found in tls_key PEM".to_string())?;
            builder
                .with_client_auth_cert(cert_chain, key)
                .map_err(|e| format!("invalid mTLS client cert/key: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err("both --tls-cert and --tls-key must be set for mTLS".to_string()),
    };

    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(client_cfg))
}

/// Minimal public-CA TLS config used only when querying external HTTPS WPS (BeaconDB),
/// dropped immediately after the single lookup so system CA memory is freed!
pub fn build_public_tls_config() -> Option<Arc<ClientConfig>> {
    let roots = build_root_store(None).ok()?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Some(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn gen_test_cert_pair() -> (PathBuf, PathBuf, PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "control-agent-tls-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("client.key");
        let crt = dir.join("client.crt");
        let st = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                crt.to_str().unwrap(),
                "-days",
                "1",
                "-subj",
                "/CN=node1.devices.example.com",
            ])
            .status()
            .unwrap();
        assert!(st.success(), "openssl cert generation failed");
        (dir, crt, key)
    }

    // --- load_pem_certs (2 tests) ---
    #[test]
    fn load_pem_certs_reads_valid_certificate() {
        let (dir, crt, _) = gen_test_cert_pair();
        let certs = load_pem_certs(&crt).unwrap();
        assert_eq!(certs.len(), 1);
        assert!(!certs[0].as_ref().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_pem_certs_errors_on_missing_file_and_empty_non_pem() {
        assert!(load_pem_certs(Path::new("/nonexistent/ca.pem")).is_err());
        let tmp = std::env::temp_dir().join(format!("control-notpem-{}.pem", std::process::id()));
        std::fs::write(&tmp, b"not a pem file").unwrap();
        assert!(load_pem_certs(&tmp).unwrap().is_empty());
        let _ = std::fs::remove_file(&tmp);
    }

    // --- build_root_store (2 tests) ---
    #[test]
    fn build_root_store_loads_custom_ca_override() {
        let (dir, crt, _) = gen_test_cert_pair();
        let store = build_root_store(Some(&crt)).unwrap();
        assert_eq!(store.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_root_store_rejects_missing_ca_and_loads_system_bundle() {
        assert!(build_root_store(Some(Path::new("/nonexistent/root.crt"))).is_err());
        if SYSTEM_CA_PATHS.iter().any(|p| Path::new(p).is_file()) {
            let store = build_root_store(None).unwrap();
            assert!(!store.is_empty());
        }
    }

    // --- build_client_config (3 tests) ---
    #[test]
    fn build_client_config_supports_ca_only_and_full_mtls() {
        let (dir, crt, key) = gen_test_cert_pair();
        let mut cfg = Config::parse_from(Vec::<String>::new(), |_| None).unwrap();
        cfg.tls_ca = Some(crt.clone());
        let c1 = build_client_config(&cfg).unwrap();
        assert_eq!(c1.alpn_protocols, vec![b"http/1.1".to_vec()]);

        cfg.tls_cert = Some(crt);
        cfg.tls_key = Some(key);
        let c2 = build_client_config(&cfg).unwrap();
        assert_eq!(c2.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_client_config_rejects_partial_mtls_flags() {
        let (dir, crt, _) = gen_test_cert_pair();
        let mut cfg = Config::parse_from(Vec::<String>::new(), |_| None).unwrap();
        cfg.tls_ca = Some(crt.clone());
        cfg.tls_cert = Some(crt);
        cfg.tls_key = None;
        assert!(build_client_config(&cfg).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_client_config_rejects_invalid_key_pem() {
        let (dir, crt, _) = gen_test_cert_pair();
        let bad_key = dir.join("bad.key");
        std::fs::write(&bad_key, b"not a key").unwrap();
        let mut cfg = Config::parse_from(Vec::<String>::new(), |_| None).unwrap();
        cfg.tls_ca = Some(crt.clone());
        cfg.tls_cert = Some(crt);
        cfg.tls_key = Some(bad_key);
        assert!(build_client_config(&cfg).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- build_public_tls_config (2 tests) ---
    #[test]
    fn build_public_tls_config_builds_when_system_ca_present() {
        if SYSTEM_CA_PATHS.iter().any(|p| Path::new(p).is_file()) {
            assert!(build_public_tls_config().is_some());
        }
    }

    #[test]
    fn build_public_tls_config_returns_independent_configs() {
        if SYSTEM_CA_PATHS.iter().any(|p| Path::new(p).is_file()) {
            let a = build_public_tls_config().unwrap();
            let b = build_public_tls_config().unwrap();
            assert!(!Arc::ptr_eq(&a, &b));
        }
    }
}
