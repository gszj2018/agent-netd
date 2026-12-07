//! Static TLS resources for authorized Provider targets.

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore, crypto::aws_lc_rs, pki_types::CertificateDer};
use rustls_platform_verifier::Verifier;

use crate::error::{Error, Result};

mod body;
pub mod ca;
mod connector;
mod executor;
mod http;
pub(crate) mod session;

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
#[path = "../unit_tests/provider_auth/mod_tests.rs"]
mod tests;

pub(crate) fn upstream_config(roots: Vec<CertificateDer<'static>>) -> Result<Arc<ClientConfig>> {
    // Validate administrator-supplied certificates consistently before handing
    // them to the platform-specific verifier.
    let mut root_store = RootCertStore::empty();
    for root in &roots {
        root_store
            .add(root.clone())
            .map_err(|_| Error::Tls("invalid upstream CA certificate"))?;
    }
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Verifier::new_with_extra_roots(roots, provider.clone())
        .map_err(|_| Error::Tls("cannot initialize upstream certificate verifier"))?;
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Tls("cannot initialize upstream TLS configuration"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(Arc::new(config))
}
