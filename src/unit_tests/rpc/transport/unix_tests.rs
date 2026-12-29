use super::*;

#[tokio::test]
async fn unix_listener_owns_only_its_socket() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("rpc.sock");
    fs::write(&path, b"existing").unwrap();
    assert!(Listener::bind(path.clone()).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"existing");
    fs::remove_file(&path).unwrap();

    let listener = Listener::bind(path.clone()).unwrap();
    assert!(Listener::bind(path.clone()).is_err());
    let _client = tokio::time::timeout(std::time::Duration::from_secs(2), UnixStream::connect(&path))
        .await
        .unwrap()
        .unwrap();
    drop(listener);
    assert!(!path.exists());

    let listener = Listener::bind(path.clone()).unwrap();
    fs::remove_file(&path).unwrap();
    drop(listener);
    assert!(!path.exists());

    let listener = Listener::bind(path.clone()).unwrap();
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"replacement").unwrap();
    drop(listener);
    assert_eq!(fs::read(&path).unwrap(), b"replacement");
}
