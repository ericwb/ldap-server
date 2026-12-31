//! TLS configuration for the server and the bundled client, and mapping of
//! X.509 subjects to DNs.

use crate::config::{ClientAuth, Tls};
use crate::dn::{Ava, Dn, Rdn};
use anyhow::{Context, Result, anyhow, bail};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig,
    SignatureScheme,
};
use std::path::Path;
use std::sync::Arc;

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("reading {}", path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing {}", path.display()))?;
    if certs.is_empty() {
        bail!("{} contains no certificates", path.display());
    }
    Ok(certs)
}

pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .with_context(|| format!("reading private key {}", path.display()))
}

fn roots(path: &Path) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in load_certs(path)? {
        store.add(cert)?;
    }
    Ok(store)
}

/// Accepts any client certificate at the TLS layer. The handshake still
/// proves the client holds the certificate's private key; whether the
/// certificate means anything is decided later, by looking it up in the
/// directory.
#[derive(Debug)]
struct PinnedClientVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub fn server_config(tls: &Tls) -> Result<Arc<ServerConfig>> {
    let provider = provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match tls.client_auth {
        ClientAuth::None => builder.with_no_client_auth(),
        ClientAuth::Ca => {
            let ca = tls
                .client_ca
                .as_ref()
                .ok_or_else(|| anyhow!("tls.client_auth = \"ca\" requires tls.client_ca"))?;
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots(ca)?), provider.clone())
                    .allow_unauthenticated()
                    .build()?;
            builder.with_client_cert_verifier(verifier)
        }
        ClientAuth::Pinned => builder.with_client_cert_verifier(Arc::new(PinnedClientVerifier {
            algorithms: provider.signature_verification_algorithms,
        })),
    };
    Ok(Arc::new(builder.with_single_cert(
        load_certs(&tls.cert)?,
        load_key(&tls.key)?,
    )?))
}

/// Client configuration trusting `ca`, optionally presenting a certificate.
pub fn client_config(ca: &Path, identity: Option<(&Path, &Path)>) -> Result<Arc<ClientConfig>> {
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots(ca)?);
    Ok(Arc::new(match identity {
        Some((cert, key)) => builder.with_client_auth_cert(load_certs(cert)?, load_key(key)?)?,
        None => builder.with_no_client_auth(),
    }))
}

pub struct CertInfo {
    /// Subject as an LDAP DN (most specific RDN first).
    pub subject: Dn,
    pub currently_valid: bool,
}

pub fn inspect_certificate(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|e| anyhow!("bad certificate: {e}"))?;
    let mut rdns = Vec::new();
    for rdn in cert.subject().iter_rdn() {
        let mut avas = Vec::new();
        for ava in rdn.iter() {
            let oid = ava.attr_type().to_id_string();
            let attr = match oid.as_str() {
                "2.5.4.3" => "cn",
                "2.5.4.4" => "sn",
                "2.5.4.5" => "serialNumber",
                "2.5.4.6" => "c",
                "2.5.4.7" => "l",
                "2.5.4.8" => "st",
                "2.5.4.9" => "street",
                "2.5.4.10" => "o",
                "2.5.4.11" => "ou",
                "2.5.4.12" => "title",
                "2.5.4.42" => "givenName",
                "0.9.2342.19200300.100.1.1" => "uid",
                "0.9.2342.19200300.100.1.25" => "dc",
                "1.2.840.113549.1.9.1" => "emailAddress",
                other => other,
            };
            let value = ava
                .as_str()
                .map_err(|e| anyhow!("unsupported subject value: {e}"))?;
            avas.push(Ava {
                attr: attr.to_owned(),
                value: value.as_bytes().to_vec(),
            });
        }
        rdns.push(Rdn(avas));
    }
    // X.509 lists RDNs from the root down; LDAP writes them leaf first.
    rdns.reverse();
    Ok(CertInfo {
        subject: Dn(rdns),
        currently_valid: cert.validity().is_valid(),
    })
}
