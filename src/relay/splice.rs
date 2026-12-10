//! Linux transparent TCP relay using nonblocking splice operations.

use std::io;

use rustix::{
    fd::OwnedFd,
    net::{Shutdown, shutdown},
    pipe::{PipeFlags, SpliceFlags, pipe_with, splice},
};
use tokio::{io::Interest, net::TcpStream};

use super::TransferStats;

#[cfg(test)]
#[path = "../unit_tests/relay/splice_tests.rs"]
mod tests;

const SPLICE_CHUNK: usize = 64 * 1024;

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let (read, write) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC)?;
        Ok(Self { read, write })
    }
}

pub(super) async fn transfer(client: &TcpStream, target: &TcpStream, stats: &mut TransferStats) -> io::Result<()> {
    let forward = Pipe::new()?;
    let reverse = Pipe::new()?;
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
            splice(source, None, &pipe.write, None, SPLICE_CHUNK, SpliceFlags::NONBLOCK)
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
