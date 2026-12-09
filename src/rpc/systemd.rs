//! Linux socket activation: validate inherited descriptors before opening resources.

use std::{io, os::fd::AsFd};

use listenfd::ListenFd;
use rustix::net::sockopt;

use crate::error::{Error, Result};

use super::transport::PreparedEndpoint;

pub(super) fn prepare(systemd: bool) -> Result<Option<PreparedEndpoint>> {
    // Read activation metadata once at the CLI entry, before starting the runtime.
    let mut fds = ListenFd::from_env();
    match (systemd, fds.len()) {
        (false, 0) => Ok(None),
        (false, _) => Err(Error::Config("systemd socket activation requires --rpc-systemd")),
        (true, 1) => inherited_listener(&mut fds).map(Some),
        (true, _) => Err(Error::Config(
            "--rpc-systemd requires exactly one activation descriptor",
        )),
    }
}

fn inherited_listener(fds: &mut ListenFd) -> Result<PreparedEndpoint> {
    if let Some(endpoint) = prepare_tcp_listener(fds)? {
        return Ok(endpoint);
    }
    if let Some(endpoint) = prepare_unix_listener(fds)? {
        return Ok(endpoint);
    }
    Err(Error::Config("invalid systemd activation socket"))
}

fn prepare_tcp_listener(fds: &mut ListenFd) -> Result<Option<PreparedEndpoint>> {
    let Some(listener) = take_listener(fds.take_tcp_listener(0))? else {
        return Ok(None);
    };
    check_listening(&listener)?;
    listener.set_nonblocking(true).map_err(|source| Error::Service {
        operation: "prepare activated TCP listener",
        source,
    })?;
    Ok(Some(PreparedEndpoint::ActivatedTcp(listener)))
}

fn prepare_unix_listener(fds: &mut ListenFd) -> Result<Option<PreparedEndpoint>> {
    let Some(listener) = take_listener(fds.take_unix_listener(0))? else {
        return Ok(None);
    };
    check_listening(&listener)?;
    listener.set_nonblocking(true).map_err(|source| Error::Service {
        operation: "prepare activated Unix listener",
        source,
    })?;
    Ok(Some(PreparedEndpoint::ActivatedUnix(listener)))
}

fn take_listener<T>(result: io::Result<Option<T>>) -> Result<Option<T>> {
    match result {
        Ok(Some(listener)) => Ok(Some(listener)),
        Ok(None) => Err(Error::Config("missing systemd activation descriptor")),
        // listenfd retains the descriptor when socket validation fails. Treat
        // that case as a mismatch and let the caller try another listener type.
        Err(error) if error.kind() == io::ErrorKind::InvalidInput => Ok(None),
        Err(source) => Err(Error::Service {
            operation: "take systemd activation socket",
            source,
        }),
    }
}

fn check_listening(listener: impl AsFd) -> Result<()> {
    if !sockopt::socket_acceptconn(listener).map_err(|_| Error::Config("invalid systemd activation socket"))? {
        return Err(Error::Config(
            "systemd activation socket must be a listening stream socket",
        ));
    }
    Ok(())
}
