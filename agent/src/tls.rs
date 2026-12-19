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
        if p.is_file() {
            if let Ok(certs) = load_pem_certs(p) {
                for c in certs {
                    let _ = roots.add(c);
                }
                if !roots.is_empty() {
                    return Ok(roots);
                }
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
