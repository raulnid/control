use crate::config::Config;
use control_shared::Sha256;
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

/// Verified client certificate identity parsed with `x509-parser` and attached to each mTLS request.
#[derive(Debug, Clone)]
pub struct PeerIdentity {
    /// Subject Common Name (`OID 2.5.4.3`) if present in the leaf client certificate.
    pub cn: Option<String>,
    /// Stable subject string (`cn` when present, else formatted Subject DN / SHA-256 fallback).
    pub subject: String,
    /// Hex-encoded certificate serial number.
    pub serial_hex: Option<String>,
    /// Issuer Common Name (or formatted Issuer DN).
    pub issuer: Option<String>,
    /// Certificate expiration timestamp (`notAfter`, Unix seconds).
    pub not_after: Option<u64>,
    /// DNS Subject Alternative Names present on the leaf cert.
    pub dns_sans: Vec<String>,
    /// Whether EKU explicitly permits client authentication (true if EKU absent or contains clientAuth).
    pub client_auth_eku: bool,
}

/// Derive and authorize an authoritative `device_id` from a verified mTLS client certificate.
///
/// Enforces:
/// 1. Certificate EKU permits client authentication (`client_auth_eku == true`).
/// 2. Subject Common Name (CN) is present.
/// 3. When `device_domain` is configured (e.g. `devices.example.com`), CN MUST be
///    `<single-label>.<device_domain>`, rejecting unrelated certificates (DB certs,
///    OpenBao certs, ACME certs) even if chained to the same root CA.
/// 4. If `allowed_issuer` is configured, Issuer CN/DN must contain it (case-insensitive).
pub fn authorize_peer_device_id(
    peer: &PeerIdentity,
    device_domain: Option<&str>,
    allowed_issuer: Option<&str>,
) -> Result<String, String> {
    if !peer.client_auth_eku {
        return Err("client certificate Extended Key Usage does not allow clientAuth".to_string());
    }

    if let Some(req_issuer) = allowed_issuer.map(str::trim).filter(|s| !s.is_empty()) {
        let actual = peer.issuer.as_deref().unwrap_or("");
        if !actual
            .to_ascii_lowercase()
            .contains(&req_issuer.to_ascii_lowercase())
        {
            return Err(format!(
                "client cert issuer '{actual}' does not match required '{req_issuer}'"
            ));
        }
    }

    let cn = peer
        .cn
        .as_deref()
        .or_else(|| peer.dns_sans.first().map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "client certificate is missing a Subject CN / DNS SAN".to_string())?;

    if let Some(raw_domain) = device_domain {
        let domain = raw_domain
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase();
        let suffix = format!(".{domain}");
        let label = cn.strip_suffix(&suffix).ok_or_else(|| {
            format!("client cert CN '{cn}' does not match required '*.{domain}' device domain")
        })?;
        if label.is_empty() || label.contains('.') || !control_shared::is_valid_device_id(label) {
            return Err(format!(
                "client cert CN '{cn}' has invalid device label '{label}' for domain '{domain}'"
            ));
        }
        return Ok(label.to_string());
    }

    if !control_shared::is_valid_device_id(cn) {
        return Err(format!(
            "client cert CN '{cn}' is not a valid device identifier"
        ));
    }
    Ok(cn.to_string())
}

/// Build an optional TLS/mTLS acceptor (ready for step-ca certificates).
pub fn build_tls_acceptor(cfg: &Config) -> Result<Option<TlsAcceptor>, String> {
    let (Some(cert_path), Some(key_path)) = (&cfg.tls_cert, &cfg.tls_key) else {
        if cfg.tls_cert.is_some() || cfg.tls_key.is_some() || cfg.tls_client_ca.is_some() {
            return Err("TLS requires both --tls-cert and --tls-key".to_string());
        }
        return Ok(None);
    };

    let cert_file =
        File::open(cert_path).map_err(|e| format!("open tls_cert {}: {e}", cert_path.display()))?;
    let mut cert_reader = BufReader::new(cert_file);
    let cert_chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("parse tls_cert: {e}"))?;

    let key_file =
        File::open(key_path).map_err(|e| format!("open tls_key {}: {e}", key_path.display()))?;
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
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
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

/// Extract rich X.509 identity metadata from the verified leaf client certificate using `x509-parser`.
pub fn extract_peer_identity(certs: &[CertificateDer<'_>]) -> Option<PeerIdentity> {
    let leaf = certs.first()?.as_ref();
    if let Ok((_, cert)) = X509Certificate::from_der(leaf) {
        let cn = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        let subject = cn.clone().unwrap_or_else(|| cert.subject().to_string());
        let serial_hex = Some(cert.raw_serial_as_string());

        let issuer = cert
            .issuer()
            .iter_common_name()
            .next()
            .and_then(|attr| attr.as_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| Some(cert.issuer().to_string()));

        let not_after = u64::try_from(cert.validity().not_after.timestamp()).ok();

        let mut dns_sans = Vec::new();
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for name in &san.value.general_names {
                if let GeneralName::DNSName(dns) = name {
                    dns_sans.push(dns.trim().to_ascii_lowercase());
                }
            }
        }

        let client_auth_eku = match cert.extended_key_usage() {
            Ok(Some(eku)) => eku.value.client_auth || eku.value.any,
            Ok(None) => true,
            Err(_) => false,
        };

        return Some(PeerIdentity {
            cn,
            subject,
            serial_hex,
            issuer,
            not_after,
            dns_sans,
            client_auth_eku,
        });
    }

    // Fallback if leaf DER somehow couldn't be parsed after rustls accepted it
    let mut h = Sha256::new();
    h.update(leaf);
    Some(PeerIdentity {
        cn: None,
        subject: format!("sha256:{}", &h.finalize_hex()[..24]),
        serial_hex: None,
        issuer: None,
        not_after: None,
        dns_sans: Vec::new(),
        client_auth_eku: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_peer(cn: Option<&str>, issuer: Option<&str>, eku: bool) -> PeerIdentity {
        PeerIdentity {
            cn: cn.map(ToOwned::to_owned),
            subject: cn.unwrap_or("dn:unknown").to_string(),
            serial_hex: Some("aa:bb:cc".into()),
            issuer: issuer.map(ToOwned::to_owned),
            not_after: Some(1_900_000_000),
            dns_sans: cn.map(|c| vec![c.to_string()]).unwrap_or_default(),
            client_auth_eku: eku,
        }
    }

    #[test]
    fn enforces_device_domain_eku_and_issuer() {
        let ok_peer = mk_peer(
            Some("node1.devices.example.com"),
            Some("Homelab Devices Intermediate CA"),
            true,
        );
        assert_eq!(
            authorize_peer_device_id(
                &ok_peer,
                Some("devices.example.com"),
                Some("Devices Intermediate")
            )
            .as_deref(),
            Ok("node1")
        );

        // Wrong issuer rejected
        assert!(
            authorize_peer_device_id(&ok_peer, Some("devices.example.com"), Some("Other CA"))
                .is_err()
        );

        // Missing clientAuth EKU rejected
        let no_eku = mk_peer(Some("node1.devices.example.com"), None, false);
        assert!(authorize_peer_device_id(&no_eku, Some("devices.example.com"), None).is_err());

        for bad_cn in [
            "postgres.db.example.com",
            "openbao.example.com",
            "devices.example.com",
            "evil-devices.example.com",
            "sub.node1.devices.example.com",
            ".devices.example.com",
        ] {
            let p = mk_peer(Some(bad_cn), None, true);
            assert!(
                authorize_peer_device_id(&p, Some("devices.example.com"), None).is_err(),
                "expected rejection for CN '{bad_cn}'"
            );
        }

        let no_cn = mk_peer(None, None, true);
        assert!(authorize_peer_device_id(&no_cn, Some("devices.example.com"), None).is_err());
        assert!(authorize_peer_device_id(&no_cn, None, None).is_err());
    }
}
