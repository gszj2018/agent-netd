//! Ephemeral signing identity and a single server certificate for the benchmark domain.

use std::{fs, path::Path, sync::Arc};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::{
    destination::DomainName,
    error::{Error, Result},
};

pub(super) fn server_config(domain: &DomainName, h2: bool, ca_cert: Option<&Path>) -> Result<Arc<ServerConfig>> {
    let now = OffsetDateTime::now_utc();
    let mut root = CertificateParams::default();
    root.distinguished_name
        .push(DnType::CommonName, "agent-netd Benchmark CA");
    root.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    root.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    root.not_before = now - Duration::minutes(5);
    root.not_after = now + Duration::days(7);

    let mut leaf = CertificateParams::new(vec![domain.as_str().to_owned()])
        .map_err(|_| Error::Tls("invalid benchmark certificate name"))?;
    leaf.distinguished_name.push(DnType::CommonName, domain.as_str());
    leaf.not_before = root.not_before;
    leaf.not_after = root.not_after;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;

    let ca_key = Zeroizing::new(KeyPair::generate().map_err(|_| Error::Tls("cannot generate benchmark CA key"))?);
    let issuer = CertifiedIssuer::self_signed(root, &*ca_key)
        .map_err(|_| Error::Tls("cannot create benchmark CA certificate"))?;
    let key = Zeroizing::new(KeyPair::generate().map_err(|_| Error::Tls("cannot generate benchmark server key"))?);
    let certificate = leaf
        .signed_by(&*key, &issuer)
        .map_err(|_| Error::Tls("cannot sign benchmark certificate"))?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Tls("cannot initialize benchmark TLS"))?
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .map_err(|_| Error::Tls("cannot load benchmark certificate"))?;
    if h2 {
        config.alpn_protocols.push(b"h2".to_vec());
    }
    config.alpn_protocols.push(b"http/1.1".to_vec());
    if let Some(path) = ca_cert {
        fs::write(path, issuer.pem()).map_err(|source| Error::Service {
            operation: "write benchmark CA certificate",
            source,
        })?;
    }
    Ok(Arc::new(config))
}
