use super::*;

#[test]
fn ca_output_creation_and_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let key = temp.path().join("ca.key");
    let cert = temp.path().join("ca.crt");
    check_ca_outputs(&cert, &key).unwrap();
    write_ca_output(&key, b"fictional private key", Protection::Private, false).unwrap();
    assert!(matches!(
        write_ca_output(&key, b"another key", Protection::Private, false),
        Err(Error::Config("CA output already exists; refusing to overwrite"))
    ));
    fs::write(&cert, b"longer preexisting certificate content").unwrap();
    write_ca_output(&cert, b"new certificate", Protection::Trusted, true).unwrap();
    assert_eq!(fs::read(&cert).unwrap(), b"new certificate");
    assert_eq!(fs::read(&key).unwrap(), b"fictional private key");
}
