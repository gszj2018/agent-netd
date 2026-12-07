//! Creation and validation of the administrator-managed CA.

use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use moka::{Expiry, future::Cache};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PublicKeyData,
};
use rustls::{
    ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, pem::PemObject},
    server::{ClientHello, NoServerSessionStorage, ResolvesServerCert},
    sign::CertifiedKey,
};
use time::{Duration as TimeDuration, OffsetDateTime};
use x509_parser::parse_x509_certificate;
use zeroize::Zeroizing;

use crate::{
    destination::DomainName,
    error::{Error, Result},
};

#[cfg(test)]
#[path = "../unit_tests/provider_auth/ca_tests.rs"]
mod tests;

const CACHE_CAPACITY: u64 = 256;
const LEAF_LIFETIME: TimeDuration = TimeDuration::days(7);
const REFRESH_MARGIN: TimeDuration = TimeDuration::hours(1);

pub(crate) fn generate() -> Result<(String, Zeroizing<String>)> {
    let key = Zeroizing::new(KeyPair::generate().map_err(|_| Error::Tls("cannot generate CA key"))?);
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "agent-netd Root CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = now - TimeDuration::minutes(5);
    params.not_after = now + TimeDuration::days(3650);
    let cert = params
        .self_signed(&*key)
        .map_err(|_| Error::Tls("cannot create CA certificate"))?;
    Ok((cert.pem(), Zeroizing::new(key.serialize_pem())))
}

pub(crate) fn certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::Tls("invalid certificate PEM"))?;
    if certificates.is_empty() {
        return Err(Error::Tls("no certificate in PEM"));
    }
    for certificate in &certificates {
        let (remaining, _) = parse_x509_certificate(certificate).map_err(|_| Error::Tls("invalid certificate DER"))?;
        if !remaining.is_empty() {
            return Err(Error::Tls("invalid certificate DER"));
        }
    }
    Ok(certificates)
}

/// The fixed signing identity and its bounded in-memory leaf cache.
pub struct Authority {
    issuer: Issuer<'static, SigningIdentity>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    cache: Cache<DomainName, Arc<CachedCertificate>>,
}

impl fmt::Debug for Authority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authority")
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Authority {
    pub(crate) fn load(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        let mut certs = certificates(cert_pem)?;
        if certs.len() != 1 {
            return Err(Error::Tls("expected exactly one root CA certificate"));
        }
        let cert = certs.pop().unwrap();
        let mut keys = PrivateKeyDer::pem_slice_iter(key_pem);
        let key = Zeroizing::new(
            keys.next()
                .ok_or(Error::Tls("missing CA private key"))?
                .map_err(|_| Error::Tls("invalid CA private key PEM"))?,
        );
        if let Some(extra) = keys.next() {
            let _extra = extra.map(Zeroizing::new);
            return Err(Error::Tls("expected exactly one CA private key"));
        }
        let key_pair = Zeroizing::new(KeyPair::try_from(&*key).map_err(|_| Error::Tls("invalid CA private key"))?);
        let (_, parsed) = parse_x509_certificate(&cert).map_err(|_| Error::Tls("invalid CA certificate"))?;
        parsed
            .extensions_map()
            .map_err(|_| Error::Tls("invalid CA extensions"))?;
        if parsed.iter_extensions().any(|extension| {
            extension.parsed_extension().error().is_some()
                || (extension.critical && extension.parsed_extension().unsupported())
        }) {
            return Err(Error::Tls("invalid or unsupported CA extensions"));
        }
        if parsed
            .name_constraints()
            .map_err(|_| Error::Tls("invalid CA name constraints"))?
            .is_some()
        {
            return Err(Error::Tls("name-constrained CA is not supported"));
        }
        if !parsed.is_ca()
            || parsed.subject() != parsed.issuer()
            || !parsed
                .key_usage()
                .map_err(|_| Error::Tls("invalid CA key usage"))?
                .is_some_and(|usage| usage.value.key_cert_sign())
        {
            return Err(Error::Tls("certificate is not a self-issued signing CA"));
        }
        if !parsed.validity().is_valid() {
            return Err(Error::Tls("CA certificate is not currently valid"));
        }
        if parsed.public_key().raw != key_pair.subject_public_key_info() {
            return Err(Error::Tls("CA certificate and private key do not match"));
        }
        parsed
            .verify_signature(None)
            .map_err(|_| Error::Tls("invalid CA self-signature"))?;
        let issuer = Issuer::from_ca_cert_der(&cert, SigningIdentity(key_pair))
            .map_err(|_| Error::Tls("cannot load CA signing identity"))?;
        Ok(Self {
            issuer,
            not_before: parsed.validity().not_before.to_datetime(),
            not_after: parsed.validity().not_after.to_datetime(),
            cache: Cache::builder()
                .max_capacity(CACHE_CAPACITY)
                .expire_after(CertificateExpiry)
                .build(),
        })
    }

    /// Obtain the server configuration for an already authorized CONNECT domain.
    pub async fn server_config(&self, domain: &DomainName) -> Result<Arc<ServerConfig>> {
        let now = OffsetDateTime::now_utc();
        if now < self.not_before || now >= self.not_after {
            return Err(Error::Tls("CA certificate is not currently valid"));
        }
        let cached = self
            .cache
            .try_get_with_by_ref(domain, async { self.issue(domain) })
            .await
            .map_err(|_| Error::Tls("cannot prepare server certificate"))?;
        let now = OffsetDateTime::now_utc();
        if now < cached.not_before || now >= cached.not_after {
            self.cache.invalidate(domain).await;
            return Err(Error::Tls("cached server certificate is not currently valid"));
        }
        Ok(cached.config.clone())
    }

    fn issue(&self, domain: &DomainName) -> Result<Arc<CachedCertificate>> {
        let now = OffsetDateTime::now_utc();
        if now < self.not_before || now >= self.not_after {
            return Err(Error::Tls("CA certificate is not currently valid"));
        }
        let mut params = CertificateParams::new(vec![domain.as_str().to_owned()])
            .map_err(|_| Error::Tls("invalid certificate name"))?;
        params.distinguished_name.push(DnType::CommonName, domain.as_str());
        params.not_before = self.not_before.max(now - TimeDuration::minutes(5));
        params.not_after = self.not_after.min(now + LEAF_LIFETIME);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = Zeroizing::new(KeyPair::generate().map_err(|_| Error::Tls("cannot generate leaf key"))?);
        let cert = params
            .signed_by(&*key, &self.issuer)
            .map_err(|_| Error::Tls("cannot sign leaf certificate"))?;
        let provider = Arc::new(aws_lc_rs::default_provider());
        let certified_key = CertifiedKey::from_der(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            &provider,
        )
        .map_err(|_| Error::Tls("cannot load leaf certificate"))?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::Tls("cannot initialize server TLS configuration"))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(TargetCertificate {
                domain: domain.clone(),
                key: Arc::new(certified_key),
            }));
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Arc::new(CachedCertificate {
            config: Arc::new(config),
            not_before: params.not_before,
            not_after: params.not_after,
        }))
    }
}

// rcgen's Zeroize implementation clears the retained DER representation.
// Its signing backend retains its own internal key material.
struct SigningIdentity(Zeroizing<KeyPair>);

impl PublicKeyData for SigningIdentity {
    fn der_bytes(&self) -> &[u8] {
        self.0.der_bytes()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.0.algorithm()
    }
}

impl rcgen::SigningKey for SigningIdentity {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        self.0.sign(message)
    }
}

#[derive(Debug)]
struct TargetCertificate {
    domain: DomainName,
    key: Arc<CertifiedKey>,
}

impl ResolvesServerCert for TargetCertificate {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = DomainName::parse(hello.server_name()?).ok()?;
        (name == self.domain).then(|| self.key.clone())
    }
}

struct CachedCertificate {
    config: Arc<ServerConfig>,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
}

struct CertificateExpiry;

impl Expiry<DomainName, Arc<CachedCertificate>> for CertificateExpiry {
    fn expire_after_create(&self, _: &DomainName, value: &Arc<CachedCertificate>, _: Instant) -> Option<Duration> {
        let remaining = value.not_after - OffsetDateTime::now_utc();
        Some(Duration::try_from((remaining - REFRESH_MARGIN).max(TimeDuration::ZERO)).unwrap_or_default())
    }
}
