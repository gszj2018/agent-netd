use super::*;

#[test]
fn generated_root_loads_and_rejects_unrelated_keys() {
    let (cert, key) = generate().unwrap();
    assert!(Authority::load(cert.as_bytes(), key.as_bytes(), false).is_ok());
    let (_, other_key) = generate().unwrap();
    assert!(matches!(
        Authority::load(cert.as_bytes(), other_key.as_bytes(), false),
        Err(Error::Tls("CA certificate and private key do not match"))
    ));
    assert!(Authority::load(b"invalid certificate", key.as_bytes(), false).is_err());
    assert!(Authority::load(cert.as_bytes(), b"fictional invalid key", false).is_err());
    let combined = format!("{cert}{cert}");
    assert!(Authority::load(combined.as_bytes(), key.as_bytes(), false).is_err());
}

#[test]
fn rejects_non_ca_and_invalid_validity() {
    let key = KeyPair::generate().unwrap();
    let pem = key.serialize_pem();
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    let non_ca = params.self_signed(&key).unwrap();
    assert!(Authority::load(non_ca.pem().as_bytes(), pem.as_bytes(), false).is_err());
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    for (start, end) in [
        (now - TimeDuration::days(2), now - TimeDuration::days(1)),
        (now + TimeDuration::days(1), now + TimeDuration::days(2)),
    ] {
        params.not_before = start;
        params.not_after = end;
        let invalid = params.self_signed(&key).unwrap();
        assert!(matches!(
            Authority::load(invalid.pem().as_bytes(), pem.as_bytes(), false),
            Err(Error::Tls("CA certificate is not currently valid"))
        ));
    }
}

#[tokio::test]
async fn cache_reuses_valid_leaf_configurations_by_domain() {
    let (cert, key) = generate().unwrap();
    let authority = Authority::load(cert.as_bytes(), key.as_bytes(), false).unwrap();
    let domain = DomainName::parse("api.example.com").unwrap();
    let another = DomainName::parse("other.example.com").unwrap();
    let first = authority.server_config(&domain).await.unwrap();
    let same = authority.server_config(&domain).await.unwrap();
    assert!(Arc::ptr_eq(&first, &same));
    assert!(!Arc::ptr_eq(&first, &authority.server_config(&another).await.unwrap()));
}

#[tokio::test]
async fn leaf_tls_checks_sni_trust_and_protocol_selection() {
    use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
    use tokio::{io::duplex, time::timeout};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    let (cert, key) = generate().unwrap();
    let domain = DomainName::parse("api.example.com").unwrap();
    let h1 = Authority::load(cert.as_bytes(), key.as_bytes(), false).unwrap();
    let h2 = Authority::load(cert.as_bytes(), key.as_bytes(), true).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(certificates(cert.as_bytes()).unwrap().pop().unwrap())
        .unwrap();
    for (authority, name, sni, trusted, succeeds, expected) in [
        (&h1, "api.example.com", true, true, true, None),
        (&h1, "api.example.com", true, true, true, Some(b"http/1.1".as_slice())),
        (&h2, "api.example.com", true, true, true, Some(b"h2".as_slice())),
        (&h1, "other.example.com", true, true, false, None),
        (&h1, "api.example.com", false, true, false, None),
        (&h1, "api.example.com", true, false, false, None),
    ] {
        let server = authority.server_config(&domain).await.unwrap();
        let mut client = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(if trusted { roots.clone() } else { RootCertStore::empty() })
            .with_no_client_auth();
        client.enable_sni = sni;
        if expected.is_some() {
            client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        let (downstream, upstream) = duplex(65536);
        let acceptor = TlsAcceptor::from(server);
        let connector = TlsConnector::from(Arc::new(client));
        let (server_result, client_result) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                acceptor.accept(downstream),
                connector.connect(ServerName::try_from(name).unwrap(), upstream)
            )
        })
        .await
        .unwrap();
        assert_eq!(server_result.is_ok() && client_result.is_ok(), succeeds);
        if let Some(protocol) = expected {
            assert_eq!(client_result.unwrap().get_ref().1.alpn_protocol(), Some(protocol));
        }
    }
}
