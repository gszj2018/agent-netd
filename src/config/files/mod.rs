//! Read-only file handling and validation for configuration inputs.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use self::mode::{Protection, check_mode, set_create_mode};
use crate::error::{Error, FileRole, Result};

pub(super) mod mode;

#[cfg(test)]
#[path = "../../unit_tests/config/files/mod_tests.rs"]
mod tests;

#[derive(Debug)]
pub(super) struct OpenedFile {
    role: FileRole,
    path: PathBuf,
    file: File,
}

pub(super) fn open_main(path: &Path) -> Result<OpenedFile> {
    if path.as_os_str().is_empty() {
        return Err(Error::Config("empty configuration path"));
    }
    open_required(FileRole::MainConfig, path, Protection::Trusted)
}

fn file_error(role: FileRole, path: &Path) -> Error {
    Error::File {
        role,
        path: path.to_path_buf(),
        message: "cannot access",
    }
}

fn check_opened(file: File, role: FileRole, path: &Path, protection: Protection) -> Result<OpenedFile> {
    let metadata = file.metadata().map_err(|_| file_error(role, path))?;
    if !metadata.is_file() {
        return Err(file_error(role, path));
    }
    check_mode(&metadata, protection, role, path)?;
    Ok(OpenedFile {
        role,
        path: path.to_path_buf(),
        file,
    })
}

pub(super) fn open_required(role: FileRole, path: &Path, protection: Protection) -> Result<OpenedFile> {
    let file = File::open(path).map_err(|_| file_error(role, path))?;
    check_opened(file, role, path, protection)
}

pub(super) fn open_optional(role: FileRole, path: &Path, protection: Protection) -> Result<Option<OpenedFile>> {
    match File::open(path) {
        Ok(file) => check_opened(file, role, path, protection).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(file_error(role, path)),
    }
}

pub(super) fn read_text(opened: &mut OpenedFile, limit: usize) -> Result<String> {
    let error = || file_error(opened.role, &opened.path);
    let mut bytes = Vec::new();
    (&mut opened.file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| error())?;
    if bytes.len() > limit {
        return Err(Error::Config("configuration or credential file exceeds size limit"));
    }
    String::from_utf8(bytes).map_err(|_| error())
}

pub(super) fn read_sensitive_text(opened: &mut OpenedFile, limit: usize) -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut opened.file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| file_error(opened.role, &opened.path))?;
    if bytes.len() > limit {
        return Err(Error::Config("configuration or credential file exceeds size limit"));
    }
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            let _invalid_bytes = Zeroizing::new(error.into_bytes());
            Err(file_error(opened.role, &opened.path))
        }
    }
}

pub(super) fn check_ca_outputs(cert: &Path, key: &Path) -> Result<()> {
    for path in [cert, key] {
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(Error::Config("CA output already exists; refusing to overwrite")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(file_error(FileRole::CaOutput, path)),
        }
    }
    Ok(())
}

pub(super) fn write_ca_output(path: &Path, content: &[u8], protection: Protection, overwrite: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    if overwrite {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    set_create_mode(&mut options, protection);
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            Error::Config("CA output already exists; refusing to overwrite")
        } else {
            file_error(FileRole::CaOutput, path)
        }
    })?;
    file.write_all(content)
        .and_then(|()| file.sync_all())
        .map_err(|_| Error::File {
            role: FileRole::CaOutput,
            path: path.to_owned(),
            message: "cannot write",
        })
}
