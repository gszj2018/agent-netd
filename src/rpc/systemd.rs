//! Linux socket activation: validate inherited descriptors before opening resources.

use std::{
    ffi::{OsString, c_int},
    net::TcpListener,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::net::UnixListener,
    },
};

use rustix::{
    io::{FdFlags, fcntl_setfd},
    net::{AddressFamily, SocketType, ipproto, sockopt},
};

use crate::error::{Error, Result};

use super::transport::PreparedEndpoint;

#[cfg(test)]
#[path = "../unit_tests/rpc/systemd_tests.rs"]
mod tests;

fn activation_count(pid: Option<OsString>, fds: Option<OsString>) -> Result<u32> {
    let Some(pid) = pid else {
        return if fds.is_some() {
            Err(Error::Config("missing systemd activation PID"))
        } else {
            Ok(0)
        };
    };
    let pid = pid
        .to_str()
        .and_then(|pid| pid.parse::<u32>().ok())
        .filter(|pid| *pid != 0)
        .ok_or(Error::Config("invalid systemd activation PID"))?;
    if pid != std::process::id() {
        return Ok(0);
    }
    fds.as_deref()
        .and_then(|fds| fds.to_str())
        .and_then(|fds| fds.parse().ok())
        .ok_or(Error::Config("invalid systemd activation FD count"))
}

pub(super) fn prepare(systemd: bool) -> Result<Option<PreparedEndpoint>> {
    let count = activation_count(std::env::var_os("LISTEN_PID"), std::env::var_os("LISTEN_FDS"))?;
    match (systemd, count) {
        (false, 0) => Ok(None),
        (false, _) => Err(Error::Config("systemd socket activation requires --rpc-systemd")),
        (true, 1) => inherited_listener().map(Some),
        (true, _) => Err(Error::Config(
            "--rpc-systemd requires exactly one activation descriptor",
        )),
    }
}

fn inherited_listener() -> Result<PreparedEndpoint> {
    const FD: c_int = 3;
    // Linux F_GETFD is 1. The safe rustix FD APIs require a valid AsFd; use
    // fcntl only to validate this untrusted raw descriptor number first.
    const F_GETFD: c_int = 1;
    unsafe extern "C" {
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    }
    // Safety: F_GETFD takes no additional argument, does not transfer ownership,
    // and handles invalid descriptor numbers by returning an error.
    if unsafe { fcntl(FD, F_GETFD) } < 0 {
        return Err(Error::Config("missing or invalid systemd activation descriptor"));
    }
    // Safety: FD is open and was inherited from the launcher. This runs once,
    // at the single-threaded CLI entry before creating any service resources;
    // no other Rust owner exists and no concurrent close can occur.
    let fd = unsafe { OwnedFd::from_raw_fd(FD) };
    let invalid = |_| Error::Config("invalid systemd activation socket");
    fcntl_setfd(&fd, FdFlags::CLOEXEC).map_err(invalid)?;
    if sockopt::socket_type(&fd).map_err(invalid)? != SocketType::STREAM
        || !sockopt::socket_acceptconn(&fd).map_err(invalid)?
    {
        return Err(Error::Config(
            "systemd activation socket must be a listening stream socket",
        ));
    }
    match sockopt::socket_domain(&fd).map_err(invalid)? {
        AddressFamily::INET | AddressFamily::INET6 => {
            if sockopt::socket_protocol(&fd).map_err(invalid)? != Some(ipproto::TCP) {
                return Err(Error::Config("systemd Internet socket must use TCP"));
            }
            let listener = TcpListener::from(fd);
            listener.set_nonblocking(true).map_err(|source| Error::Service {
                operation: "prepare activated TCP listener",
                source,
            })?;
            Ok(PreparedEndpoint::ActivatedTcp(listener))
        }
        AddressFamily::UNIX => {
            let listener = UnixListener::from(fd);
            let address = listener.local_addr().map_err(|source| Error::Service {
                operation: "inspect activated Unix listener",
                source,
            })?;
            if !address.as_pathname().is_some_and(|path| path.is_absolute()) {
                return Err(Error::Config(
                    "activated Unix socket must have an absolute filesystem path",
                ));
            }
            listener.set_nonblocking(true).map_err(|source| Error::Service {
                operation: "prepare activated Unix listener",
                source,
            })?;
            Ok(PreparedEndpoint::ActivatedUnix(listener))
        }
        _ => Err(Error::Config("unsupported systemd activation socket address family")),
    }
}
