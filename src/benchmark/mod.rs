//! Standalone TCP throughput measurements using Tokio sockets only.

use std::{io, net::SocketAddr, num::NonZeroUsize};

use tokio::{
    net::{TcpListener, TcpStream},
    runtime, signal,
};

use crate::{
    destination::{Destination, Host},
    error::{Error, Result},
    relay::is_connection_closed,
};

use self::session::Benchmark;

mod pattern;
mod session;
mod socks5;

pub(super) enum Mode {
    Server(SocketAddr),
    Client {
        target: Destination,
        socks5: Option<SocketAddr>,
    },
}

pub(super) fn run(mode: Mode, send: Option<NonZeroUsize>) -> Result<()> {
    let runtime = runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|source| Error::Service {
            operation: "initialize benchmark runtime",
            source,
        })?;
    let result = runtime.block_on(async {
        let mut benchmark = Benchmark::new(send);
        tokio::select! {
            result = shutdown() => {
                result?;
                benchmark.report()
            }
            result = execute(mode, &mut benchmark) => result,
        }
    });
    // A cancelled direct connection may still have a blocking DNS lookup in progress.
    runtime.shutdown_background();
    result.map_err(|source| Error::Service {
        operation: "run TCP benchmark",
        source,
    })
}

async fn shutdown() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    signal::ctrl_c().await
}

async fn execute(mode: Mode, benchmark: &mut Benchmark) -> io::Result<()> {
    match mode {
        Mode::Server(address) => {
            let listener = TcpListener::bind(address).await?;
            eprintln!("Listening on {}", listener.local_addr()?);
            loop {
                let result = async {
                    let (stream, peer) = listener.accept().await?;
                    stream.set_nodelay(true)?;
                    eprintln!("Accepted connection from {peer}");
                    benchmark.transfer(stream).await
                }
                .await;
                match result {
                    Ok(()) => {}
                    // Avoid reporting a disconnected session if shutdown arrives while waiting for the next peer.
                    Err(error) if is_connection_closed(&error) => benchmark.reset_meter(),
                    Err(error) => return Err(error),
                }
                eprintln!("Connection closed");
            }
        }
        Mode::Client { target, socks5 } => {
            let mut stream = match socks5 {
                Some(proxy) => TcpStream::connect(proxy).await?,
                None => match &target.host {
                    Host::Ip(ip) => TcpStream::connect((*ip, target.port.get())).await?,
                    Host::Domain(name) => TcpStream::connect((name.as_str(), target.port.get())).await?,
                },
            };
            stream.set_nodelay(true)?;
            if socks5.is_some() {
                socks5::handshake(&mut stream, &target).await?;
            }
            eprintln!("Benchmark connection established");
            benchmark.transfer(stream).await?;
            eprintln!("Connection closed");
            Ok(())
        }
    }
}
