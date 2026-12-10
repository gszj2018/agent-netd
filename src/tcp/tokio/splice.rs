//! Linux transparent TCP relay using nonblocking splice operations.

use std::io;

use rustix::{
    fd::OwnedFd,
    net::{Shutdown, shutdown},
    pipe::{PipeFlags, SpliceFlags, fcntl_getpipe_size, fcntl_setpipe_size, pipe_with, splice},
};
use tokio::{io::Interest, net::TcpStream};

use crate::relay::TransferStats;

#[cfg(test)]
#[path = "../../unit_tests/tcp/tokio/splice_tests.rs"]
mod tests;

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
    capacity: usize,
}

impl Pipe {
    fn new(pipe_size: usize) -> io::Result<Self> {
        let (read, write) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC)?;
        let capacity = match fcntl_setpipe_size(&read, pipe_size) {
            Ok(capacity) => capacity,
            Err(error) => {
                tracing::warn!(
                    requested_pipe_size = pipe_size,
                    os_error = error.raw_os_error(),
                    "Failed to set splice pipe capacity; retaining existing capacity"
                );
                fcntl_getpipe_size(&read)?
            }
        };
        Ok(Self { read, write, capacity })
    }
}

pub(super) async fn transfer(
    client: &TcpStream,
    target: &TcpStream,
    stats: &mut TransferStats,
    pipe_size: usize,
) -> io::Result<()> {
    let forward = Pipe::new(pipe_size)?;
    let reverse = Pipe::new(pipe_size)?;
    tokio::try_join!(
        transfer_direction(client, target, forward, &mut stats.client_to_target),
        transfer_direction(target, client, reverse, &mut stats.target_to_client),
    )?;
    Ok(())
}

async fn splice_io(
    socket: &TcpStream,
    interest: Interest,
    mut operation: impl FnMut() -> rustix::io::Result<usize>,
) -> io::Result<usize> {
    loop {
        // Tokio handles socket readiness, WouldBlock and cooperative scheduling.
        match socket.async_io(interest, || operation().map_err(Into::into)).await {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

async fn transfer_direction(source: &TcpStream, target: &TcpStream, pipe: Pipe, written: &mut u64) -> io::Result<()> {
    loop {
        // The pipe is empty here, so WouldBlock refers to source readiness.
        let mut pending = splice_io(source, Interest::READABLE, || {
            splice(source, None, &pipe.write, None, pipe.capacity, SpliceFlags::NONBLOCK)
        })
        .await?;
        if pending == 0 {
            shutdown(target, Shutdown::Write)?;
            return Ok(());
        }

        // Drain the entire batch before reading again. With pending bytes in the
        // pipe, WouldBlock refers to target readiness instead of pipe readiness.
        while pending != 0 {
            let count = splice_io(target, Interest::WRITABLE, || {
                splice(&pipe.read, None, target, None, pending, SpliceFlags::NONBLOCK)
            })
            .await?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            pending -= count;
            *written = written.saturating_add(count as u64);
        }
    }
}
