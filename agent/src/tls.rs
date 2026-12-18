use crate::config::Config;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsConnector;

pub fn build_tls_connector(cfg: &Config) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();

    if let Some(ca_path) = &cfg.tls_ca {
        let f = File::open(ca_path).map_err(|e| format!("open tls_ca {}: {e}", ca_path.display()))?;
        let mut reader = BufReader::new(f);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("parse tls_ca: {e}"))?;
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| format!("invalid CA cert in tls_ca: {e}"))?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls protocol versions: {e}"))?
        .with_root_certificates(roots);

    let mut client_config = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert_path), Some(key_path)) => {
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

            builder
                .with_client_auth_cert(cert_chain, key)
                .map_err(|e| format!("invalid mTLS client cert/key: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err("both --tls-cert and --tls-key must be provided for mTLS".to_string()),
    };

    client_config.alpn_protocols = if cfg.prefer_http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec(), b"h2".to_vec()]
    };

    Ok(TlsConnector::from(Arc::new(client_config)))
}
