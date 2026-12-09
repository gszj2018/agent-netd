use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::PathBuf,
};

use tokio::net::{UnixListener, UnixStream};

#[cfg(test)]
#[path = "../../unit_tests/rpc/transport/unix_tests.rs"]
mod tests;

pub(super) struct Listener {
    listener: UnixListener,
    _path: Option<OwnedPath>,
}

impl Listener {
    pub(super) fn bind(path: PathBuf) -> io::Result<Self> {
        let listener = UnixListener::bind(&path)?;
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_socket() {
            return Err(io::Error::other("RPC socket path changed during bind"));
        }
        let owned = OwnedPath {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        Ok(Self {
            listener,
            _path: Some(owned),
        })
    }

    #[cfg(target_os = "linux")]
    pub(super) fn activated(listener: std::os::unix::net::UnixListener) -> io::Result<Self> {
        Ok(Self {
            listener: UnixListener::from_std(listener)?,
            _path: None,
        })
    }

    pub(super) async fn accept(&self) -> io::Result<UnixStream> {
        Ok(self.listener.accept().await?.0)
    }
}

struct OwnedPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Drop for OwnedPath {
    fn drop(&mut self) {
        // Do not unlink a replacement file or socket. The directory is under
        // trusted management; this is not a defense against concurrent hostile
        // changes to directory entries between the check and unlink.
        match fs::symlink_metadata(&self.path) {
            Ok(metadata)
                if metadata.file_type().is_socket()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode =>
            {
                if let Err(error) = fs::remove_file(&self.path) {
                    tracing::warn!(kind = ?error.kind(), "Could not remove owned RPC socket path");
                }
            }
            Ok(_) => tracing::warn!("RPC socket path was replaced; leaving replacement untouched"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!(kind = ?error.kind(), "Could not inspect RPC socket path for cleanup"),
        }
    }
}
