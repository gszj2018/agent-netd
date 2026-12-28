//! Standalone TCP throughput tools and HTTPS download server.

use std::{io, net::SocketAddr, num::NonZeroUsize};

use tokio::{
    net::{TcpListener, TcpStream},
    runtime, signal,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

use crate::{
    destination::{Destination, Host},
    error::{Error, Result},
    relay::is_connection_closed,
};

use self::session::Benchmark;

pub(crate) mod https;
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
        let benchmark = Benchmark::new(send);
        match mode {
            Mode::Server(address) => serve(address, benchmark).await,
            Mode::Client { target, socks5 } => {
                let stop = shutdown();
                tokio::pin!(stop);
                let stream = tokio::select! {
                    result = &mut stop => return result,
                    result = connect(target, socks5) => result?,
                };
                eprintln!("Benchmark connection established");
                benchmark.transfer(stream, None, stop).await?;
                eprintln!("Connection closed");
                Ok(())
            }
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

async fn serve(address: SocketAddr, benchmark: Benchmark) -> io::Result<()> {
    let listener = TcpListener::bind(address).await?;
    let mut sessions = JoinSet::<io::Result<()>>::new();
    let stop = CancellationToken::new();
    let cancel_sessions = stop.drop_guard_ref();
    let signal = shutdown();
    tokio::pin!(signal);
    eprintln!("Listening on {}", listener.local_addr()?);
    loop {
        let accepted = tokio::select! {
            result = &mut signal => {
                result?;
                break;
            }
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                result??;
                continue;
            }
            result = listener.accept() => result,
        };
        let (stream, peer) = match accepted.and_then(|(stream, peer)| {
            stream.set_nodelay(true)?;
            Ok((stream, peer))
        }) {
            Ok(connection) => connection,
            Err(error) if is_connection_closed(&error) => continue,
            Err(error) => return Err(error),
        };
        eprintln!("Accepted connection from {peer}");
        let benchmark = benchmark.clone();
        let stop = stop.clone();
        sessions.spawn(async move {
            let shutdown = async {
                stop.cancelled().await;
                Ok(())
            };
            if !stop.is_cancelled()
                && let Err(error) = benchmark.transfer(stream, Some(peer), shutdown).await
                && !is_connection_closed(&error)
            {
                eprintln!("Connection failed: {peer}");
                return Err(error);
            }
            eprintln!("Connection closed: {peer}");
            Ok(())
        });
    }
    drop(listener);
    // Wake even sessions that have not yet polled their shutdown future.
    drop(cancel_sessions);
    let mut result = Ok(());
    while let Some(joined) = sessions.join_next().await {
        result = result.and(joined.map_err(io::Error::other).flatten());
    }
    result
}

async fn connect(target: Destination, socks5: Option<SocketAddr>) -> io::Result<TcpStream> {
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
    Ok(stream)
}
