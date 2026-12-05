use std::{fs::Metadata, path::Path};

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
