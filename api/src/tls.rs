use crate::config::Config;
use control_shared::Sha256;
use rustls::pki_types::CertificateDer;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

/// Verified client certificate identity attached to each mTLS agent request.
#[derive(Debug, Clone)]
pub struct PeerIdentity {
    /// Subject Common Name (or SHA-256 fallback of the Subject DN) stable across certificate renewals.
    pub subject: String,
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

/// Extract a stable peer identity from the verified leaf client X.509 certificate.
/// Prefers the Subject Common Name (`OID 2.5.4.3`), falling back to a hash of the raw Subject DN
/// so certificate renewals keep the exact same identity while preventing cross-device spoofing.
pub fn extract_peer_identity(certs: &[CertificateDer<'_>]) -> Option<PeerIdentity> {
    let leaf = certs.first()?.as_ref();
    let subject = extract_subject_cn(leaf).unwrap_or_else(|| {
        let mut h = Sha256::new();
        h.update(leaf);
        format!("sha256:{}", &h.finalize_hex()[..24])
    });
    Some(PeerIdentity { subject })
}

/// Minimal zero-dependency ASN.1 DER extractor for X.509 Subject Common Name (OID `2.5.4.3`).
fn extract_subject_cn(cert_der: &[u8]) -> Option<String> {
    // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE, ... }
    let cert_body = read_der_tlv(cert_der, 0x30)?.0;
    let tbs_body = read_der_tlv(cert_body, 0x30)?.0;

    let mut rem = tbs_body;
    // Optional explicit version [0]
    if rem.first() == Some(&0xA0) {
        rem = read_der_tlv(rem, 0xA0)?.1;
    }
    // serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE)
    rem = read_der_tlv(rem, 0x02)?.1;
    rem = read_der_tlv(rem, 0x30)?.1;
    rem = read_der_tlv(rem, 0x30)?.1;
    rem = read_der_tlv(rem, 0x30)?.1;
    // subject (SEQUENCE of RDN SETs)
    let subject_body = read_der_tlv(rem, 0x30)?.0;

    // OID 2.5.4.3 (id-at-commonName) DER encoding: 06 03 55 04 03
    const CN_OID: &[u8] = &[0x55, 0x04, 0x03];
    let mut rdn_rem = subject_body;
    while !rdn_rem.is_empty() {
        let (set_body, next_rdn) = read_der_tlv(rdn_rem, 0x31)?;
        rdn_rem = next_rdn;
        let mut attr_rem = set_body;
        while !attr_rem.is_empty() {
            let (seq_body, next_attr) = read_der_tlv(attr_rem, 0x30)?;
            attr_rem = next_attr;
            if let Some((oid, val_rem)) = read_der_tlv(seq_body, 0x06)
                && oid == CN_OID
                && let Some((val_bytes, _)) = read_der_any(val_rem)
                && let Ok(cn) = std::str::from_utf8(val_bytes)
            {
                let trimmed = cn.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_ascii_lowercase());
                }
            }
        }
    }

    // Fallback: hash the exact Subject DN bytes (still stable across renewals!)
    if !subject_body.is_empty() {
        let mut h = Sha256::new();
        h.update(subject_body);
        return Some(format!("dn:{}", &h.finalize_hex()[..24]));
    }
    None
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if *input.first()? != expected_tag {
        return None;
    }
    read_der_any(input)
}

fn read_der_any(input: &[u8]) -> Option<(&[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_octets)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((&input[header_len..end], &input[end..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cn_from_minimal_der_cert() {
        // Minimal synthetic DER Certificate with Subject CN="node1.devices.local"
        fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if content.len() < 0x80 {
                out.push(content.len() as u8);
            } else {
                out.push(0x81);
                out.push(content.len() as u8);
            }
            out.extend_from_slice(content);
            out
        }
        let oid = tlv(0x06, &[0x55, 0x04, 0x03]);
        let val = tlv(0x0C, b"Node1.Devices.Local");
        let mut atv = oid;
        atv.extend_from_slice(&val);
        let rdn = tlv(0x31, &tlv(0x30, &atv));
        let subject = tlv(0x30, &rdn);

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&tlv(0xA0, &tlv(0x02, &[2]))); // v3
        tbs.extend_from_slice(&tlv(0x02, &[1])); // serial
        tbs.extend_from_slice(&tlv(0x30, &[])); // sig alg
        tbs.extend_from_slice(&tlv(0x30, &[])); // issuer
        tbs.extend_from_slice(&tlv(0x30, &[])); // validity
        tbs.extend_from_slice(&subject); // subject
        let cert = tlv(0x30, &tlv(0x30, &tbs));

        assert_eq!(
            extract_subject_cn(&cert).as_deref(),
            Some("node1.devices.local")
        );
    }
}
