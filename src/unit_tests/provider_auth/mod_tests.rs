use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ServerConfig,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use std::time::Duration;
use tokio::{io::duplex, time::timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn root(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

#[tokio::test]
async fn upstream_tls_requires_trusted_root_and_matching_hostname() {
    let trusted = root("Test Trusted Root CA");
    let unrelated = root("Test Unrelated Root CA");
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["api.example.com".to_owned()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, "api.example.com");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let leaf = params.signed_by(&key, &trusted).unwrap();
    let server = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap(),
    );
    for (root, domain, expected) in [
        (&trusted, "api.example.com", true),
        (&trusted, "other.example.com", false),
        (&unrelated, "api.example.com", false),
    ] {
        let client = upstream_config(vec![root.der().clone()]).unwrap();
        let (local, remote) = duplex(65536);
        let acceptor = TlsAcceptor::from(server.clone());
        let connector = TlsConnector::from(Arc::new(client));
        let (server_result, client_result) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                acceptor.accept(remote),
                connector.connect(ServerName::try_from(domain).unwrap(), local)
            )
        })
        .await
        .unwrap();
        assert_eq!(
            client_result.is_ok(),
            expected,
            "TLS verification for {domain}: client error: {:?}, server error: {:?}",
            client_result.as_ref().err(),
            server_result.as_ref().err(),
        );
        if expected {
            assert!(server_result.is_ok(), "server error: {:?}", server_result.err());
        }
    }
}
