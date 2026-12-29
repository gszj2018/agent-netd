use super::*;

#[test]
fn generated_root_loads_and_rejects_unrelated_keys() {
    let (cert, key) = generate().unwrap();
    assert!(Authority::load(cert.as_bytes(), key.as_bytes(), false).is_ok());
    let (_, other_key) = generate().unwrap();
    let multiple = Zeroizing::new([key.as_bytes(), other_key.as_bytes()].concat());
    assert!(Authority::load(cert.as_bytes(), &multiple, false).is_err());
    assert!(matches!(
        Authority::load(cert.as_bytes(), other_key.as_bytes(), false),
        Err(Error::Tls("CA certificate and private key do not match"))
    ));
    assert!(Authority::load(b"invalid certificate", key.as_bytes(), false).is_err());
    assert!(Authority::load(cert.as_bytes(), b"fictional invalid key", false).is_err());
    // Invalid Base64 and valid Base64 containing invalid DER, respectively.
    for body in ["!!!!", "AA=="] {
        let invalid_cert = format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");
        let invalid_key = format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");
        assert!(Authority::load(invalid_cert.as_bytes(), key.as_bytes(), false).is_err());
        assert!(Authority::load(cert.as_bytes(), invalid_key.as_bytes(), false).is_err());
    }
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

#[test]
fn rejects_restricted_roots_and_invalid_self_signatures() {
    use rcgen::{CustomExtension, GeneralSubtree, NameConstraints};

    let key = KeyPair::generate().unwrap();
    let pem = key.serialize_pem();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let load = |params: &CertificateParams| {
        let cert = params.self_signed(&key).unwrap();
        Authority::load(cert.pem().as_bytes(), pem.as_bytes(), false)
    };
    assert!(load(&params).is_err());
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    load(&params).unwrap();

    let mut constrained = params.clone();
    constrained.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName("example.com".into())],
        excluded_subtrees: vec![],
    });
    assert!(load(&constrained).is_err());

    let mut extended = params.clone();
    let mut unknown = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 32473, 1], vec![5, 0]);
    unknown.set_criticality(true);
    extended.custom_extensions.push(unknown);
    assert!(load(&extended).is_err());
    extended.custom_extensions[0].set_criticality(false);
    load(&extended).unwrap();
    extended.custom_extensions.push(extended.custom_extensions[0].clone());
    assert!(matches!(load(&extended), Err(Error::Tls("invalid CA extensions"))));

    // Match both the issuer name and the supplied private key, but sign with a different key.
    let other = Issuer::new(params.clone(), KeyPair::generate().unwrap());
    let invalid = params.signed_by(&key, &other).unwrap();
    assert!(matches!(
        Authority::load(invalid.pem().as_bytes(), pem.as_bytes(), false),
        Err(Error::Tls("invalid CA self-signature"))
    ));
}

#[tokio::test]
async fn rechecks_cached_leaf_and_loaded_authority_validity() {
    let (cert, key) = generate().unwrap();
    let mut authority = Authority::load(cert.as_bytes(), key.as_bytes(), false).unwrap();
    let domain = DomainName::parse("api.example.com").unwrap();
    let original = authority.server_config(&domain).await.unwrap();
    let now = OffsetDateTime::now_utc();
    // Simulate a wall-clock rollback without expiring the cache's monotonic timer.
    let invalid = CachedCertificate {
        config: original.clone(),
        not_before: now + TimeDuration::days(1),
        not_after: now + TimeDuration::days(2),
    };
    authority.cache.insert(domain.clone(), Arc::new(invalid)).await;
    assert!(authority.server_config(&domain).await.is_err());
    assert!(authority.cache.get(&domain).await.is_none());
    let replacement = authority.server_config(&domain).await.unwrap();
    assert!(!Arc::ptr_eq(&original, &replacement));

    authority.not_after = now - TimeDuration::seconds(1);
    assert!(authority.server_config(&domain).await.is_err());
    let other = DomainName::parse("other.example.com").unwrap();
    assert!(authority.server_config(&other).await.is_err());
    assert!(authority.cache.get(&other).await.is_none());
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
        (&h1, "bad_name.example.com", true, true, false, None),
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
