//! Local TLS identities and a SOCKS5 client for Provider sessions.

use std::{fs, net::Ipv4Addr, path::Path, sync::Arc};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, lookup_host},
};
use tokio_rustls::{TlsAcceptor, TlsConnector, client::TlsStream};

pub(crate) async fn bind_upstream(via_socks: bool) -> TcpListener {
    // The mock SOCKS5 endpoint uses IPv4; direct connections resolve localhost in the proxy.
    let address = if via_socks {
        (Ipv4Addr::LOCALHOST, 0).into()
    } else {
        lookup_host(("localhost", 0)).await.unwrap().next().unwrap()
    };
    assert!(address.ip().is_loopback(), "localhost fixture must resolve to loopback");
    TcpListener::bind(address).await.unwrap()
}

pub(crate) fn root_ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

pub(crate) fn write_file(root: &Path, name: &str, content: &str) {
    let path = root.join(name);
    fs::write(&path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

pub(crate) async fn expect_connect(stream: &mut TcpStream, domain: &str, port: u16, expected: u8) {
    let mut request = vec![5, 1, 0, 5, 1, 0, 3, domain.len() as u8];
    request.extend(domain.as_bytes());
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 12];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 0, 5, expected, 0, 1, 0, 0, 0, 0, 0, 0]);
}

pub(crate) async fn tunnel(mut stream: TcpStream, domain: &str, port: u16) -> TcpStream {
    expect_connect(&mut stream, domain, port, 0).await;
    stream
}

pub(crate) fn connector(root: &Path, protocols: &[&[u8]]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(root.join("downstream.crt")).unwrap())
        .unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
    TlsConnector::from(Arc::new(config))
}

pub(crate) async fn connect_tls(
    stream: TcpStream,
    domain: &'static str,
    port: u16,
    root: &Path,
    h2: bool,
) -> TlsStream<TcpStream> {
    let stream = tunnel(stream, domain, port).await;
    let expected = if h2 { b"h2".as_slice() } else { b"http/1.1" };
    let tls = connector(root, &[expected])
        .connect(ServerName::try_from(domain).unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(expected));
    tls
}

pub(crate) fn tls_endpoint(domain: &str, issuer: &CertifiedIssuer<'_, KeyPair>, protocols: &[&[u8]]) -> TlsAcceptor {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![domain.to_owned()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, domain);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let cert = params.signed_by(&key, issuer).unwrap();
    let mut tls = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = protocols.iter().map(|protocol| protocol.to_vec()).collect();
    TlsAcceptor::from(Arc::new(tls))
}
