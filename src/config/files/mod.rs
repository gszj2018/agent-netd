//! File handling and identity checks for configuration inputs and request logs.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
};

use self::identity::{FileIdentity, identify};
pub(super) use self::mode::Protection;
use self::mode::check_mode;
use crate::{Error, FileRole, Result};

pub(crate) mod identity;
mod mode;

/// Keep the handle alive while its identity is used for conflict checks.
#[derive(Debug)]
pub struct OpenedFile {
    role: FileRole,
    path: PathBuf,
    identity: FileIdentity,
    file: File,
}

impl OpenedFile {
    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

pub(super) fn open_main(path: &Path) -> Result<OpenedFile> {
    if path.as_os_str().is_empty() {
        return Err(Error::Config("empty configuration path"));
    }
    open_required(FileRole::MainConfig, path, Protection::Trusted)
}

pub(crate) fn check_absolute_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::Config("path must be absolute"));
    }
    Ok(())
}

fn file_error(role: FileRole, path: &Path) -> Error {
    Error::File {
        role,
        path: path.to_path_buf(),
    }
}

fn check_opened(file: File, role: FileRole, path: &Path, protection: Protection) -> Result<OpenedFile> {
    let metadata = file.metadata().map_err(|_| file_error(role, path))?;
    if !metadata.is_file() {
        return Err(file_error(role, path));
    }
    check_mode(&metadata, protection, role, path)?;
    let identity = identify(&file, &metadata).map_err(|_| Error::FileIdentity {
        role,
        path: path.to_path_buf(),
    })?;
    Ok(OpenedFile {
        role,
        path: path.to_path_buf(),
        identity,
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

pub(super) fn check_ca_outputs(cert: &Path, key: &Path) -> Result<()> {
    for (path, protection) in [(cert, Protection::Trusted), (key, Protection::Private)] {
        if open_optional(FileRole::CaOutput, path, protection)?.is_some() {
            return Err(Error::Config("CA output already exists; refusing to overwrite"));
        }
    }
    Ok(())
}

pub(super) fn check_log_conflicts(log: &OpenedFile, inputs: &[OpenedFile]) -> Result<()> {
    if inputs.iter().any(|input| input.identity == log.identity) {
        return Err(Error::Config("request log conflicts with another opened file"));
    }
    Ok(())
}

pub(super) fn check_existing_log(path: &Path, inputs: &[OpenedFile]) -> Result<()> {
    if let Some(log) = open_optional(FileRole::RequestLog, path, Protection::Trusted)? {
        check_log_conflicts(&log, inputs)?;
    }
    Ok(())
}

pub(super) fn open_request_log(path: &Path, inputs: &[OpenedFile]) -> Result<OpenedFile> {
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|_| file_error(FileRole::RequestLog, path))?;
    let log = check_opened(file, FileRole::RequestLog, path, Protection::Trusted)?;
    check_log_conflicts(&log, inputs)?;
    Ok(log)
}
