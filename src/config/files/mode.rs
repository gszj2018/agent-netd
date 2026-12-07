use std::{
    fs::{Metadata, OpenOptions},
    path::Path,
};

#[cfg(unix)]
use crate::error::Error;
use crate::error::{FileRole, Result};

#[derive(Clone, Copy)]
pub(in crate::config) enum Protection {
    Trusted,
    Private,
}

#[cfg(unix)]
pub(super) fn check_mode(metadata: &Metadata, protection: Protection, role: FileRole, path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let forbidden = match protection {
        Protection::Trusted => 0o022,
        Protection::Private => 0o077,
    };
    if metadata.mode() & forbidden != 0 {
        return Err(Error::File {
            role,
            path: path.to_path_buf(),
            message: "invalid Unix mode for",
        });
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn check_mode(_metadata: &Metadata, _protection: Protection, _role: FileRole, _path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(super) fn set_create_mode(options: &mut OpenOptions, protection: Protection) {
    use std::os::unix::fs::OpenOptionsExt;

    options.mode(match protection {
        Protection::Private => 0o600,
        Protection::Trusted => 0o644,
    });
}

#[cfg(not(unix))]
pub(super) fn set_create_mode(_options: &mut OpenOptions, _protection: Protection) {}
