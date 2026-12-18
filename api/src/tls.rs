use crate::config::Config;
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Build an optional TLS/mTLS acceptor (ready for step-ca certificates).
pub fn build_tls_acceptor(cfg: &Config) -> Result<Option<TlsAcceptor>, String> {
    let (Some(cert_path), Some(key_path)) = (&cfg.tls_cert, &cfg.tls_key) else {
        if cfg.tls_cert.is_some() || cfg.tls_key.is_some() || cfg.tls_client_ca.is_some() {
            return Err("TLS requires both --tls-cert and --tls-key".to_string());
        }
        return Ok(None);
    };

    let cert_file = File::open(cert_path)
        .map_err(|e| format!("open tls_cert {}: {e}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse tls_cert: {e}"))?;

    let key_file = File::open(key_path)
        .map_err(|e| format!("open tls_key {}: {e}", key_path.display()))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("parse tls_key: {e}"))?
        .ok_or_else(|| "no private key found in tls_key PEM".to_string())?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_config = if let Some(ca_path) = &cfg.tls_client_ca {
        let ca_file = File::open(ca_path)
            .map_err(|e| format!("open tls_client_ca {}: {e}", ca_path.display()))?;
        let mut ca_reader = BufReader::new(ca_file);
        let mut roots = RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut ca_reader) {
            let cert = cert.map_err(|e| format!("parse tls_client_ca: {e}"))?;
            roots
                .add(cert)
                .map_err(|e| format!("invalid client CA cert: {e}"))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| format!("build mTLS client verifier: {e}"))?;

        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("tls protocol versions: {e}"))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(cert_chain, key)
            .map_err(|e| format!("build mTLS server config: {e}"))?
    } else {
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("tls protocol versions: {e}"))?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .map_err(|e| format!("build TLS server config: {e}"))?
    };

    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(TlsAcceptor::from(Arc::new(server_config))))
}
