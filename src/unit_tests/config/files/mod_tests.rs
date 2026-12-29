use super::*;

#[cfg(target_os = "linux")]
#[test]
fn ca_output_reports_write_failure_after_a_successful_open() {
    use std::os::fd::AsRawFd;

    use rustix::{
        fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create},
        io::Errno,
    };

    // Only this anonymous file is affected: truncating to zero is legal, growing it by writing is not.
    if !Path::new("/proc/self/fd").is_dir() {
        eprintln!("procfs file descriptors not available");
        return;
    }
    let fd = match memfd_create("ca-output", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING) {
        Ok(fd) => fd,
        Err(Errno::NOSYS | Errno::PERM | Errno::ACCESS) => {
            eprintln!("memfd creation unavailable");
            return;
        }
        Err(error) => panic!("cannot create test memfd: {error}"),
    };
    fcntl_add_seals(&fd, SealFlags::GROW).unwrap();
    let output = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    let result = write_ca_output(&output, b"fictional certificate", Protection::Trusted, true);
    assert!(
        matches!(result, Err(Error::File { role: FileRole::CaOutput, path, message: "cannot write" }) if path == output)
    );
    assert_eq!(File::from(fd).metadata().unwrap().len(), 0);
}

#[test]
fn ca_output_creation_and_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let key = temp.path().join("ca.key");
    let cert = temp.path().join("ca.crt");
    check_ca_outputs(&cert, &key).unwrap();
    let missing = temp.path().join("missing/ca.key");
    assert!(matches!(
        write_ca_output(&missing, b"fictional private key", Protection::Private, false),
        Err(Error::File { role: FileRole::CaOutput, path, .. }) if path == missing
    ));
    assert!(!missing.parent().unwrap().exists());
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
