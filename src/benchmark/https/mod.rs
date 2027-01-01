//! Standalone HTTPS downloads over the same TCP and TLS backends as the proxy.

use std::{
    convert::Infallible,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
};

use hyper::{
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use tokio::{runtime, signal, task::JoinSet};
use tokio_util::sync::CancellationToken;

use crate::{
    config::runtime::{IoOptimizeConfig, RioConfig},
    destination::DomainName,
    error::{Error, Result},
    provider_auth::executor::Tasks,
    relay::{TransferStats, is_connection_closed},
    tcp::{self, Listener, Service, Session, Stream, tls::Backend},
};

use self::body::{Download, PATH};

mod body;
mod tls;

#[cfg(test)]
#[path = "../../unit_tests/benchmark/https/mod_tests.rs"]
mod tests;

const MAX_CONNECTIONS: u32 = 256;
const MAX_HEADER_BYTES: u32 = 64 * 1024;

pub(crate) fn run(
    listen: SocketAddr,
    domain: DomainName,
    size: u64,
    ca_cert: Option<&Path>,
    h2: bool,
    optimize: bool,
) -> Result<()> {
    let runtime = runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(service_error)?;
    let config = backend_config(optimize);
    #[cfg(windows)]
    if config.enabled {
        return runtime.block_on(serve::<tcp::RioService>(&config, listen, domain, size, ca_cert, h2));
    }
    runtime.block_on(serve::<tcp::TokioService>(&config, listen, domain, size, ca_cert, h2))
}

fn backend_config(optimize: bool) -> IoOptimizeConfig {
    let enabled = cfg!(windows) && optimize;
    IoOptimizeConfig {
        enabled,
        buffer_size: 256 * 1024,
        // TLS uses four buffers per connection and only one request per direction.
        rio: enabled.then_some(RioConfig {
            queue_size: 4096,
            max_buffers: 2048,
            low_watermark: 0,
            depth: 2,
            batch_size: 64,
            completion_budget: 256,
        }),
    }
}

fn service_error(source: io::Error) -> Error {
    Error::Service {
        operation: "run HTTPS benchmark",
        source,
    }
}

fn print_hint(mut output: impl Write, address: SocketAddr, domain: &DomainName) -> io::Result<()> {
    let port = address.port();
    let resolve = match address.ip() {
        IpAddr::V4(ip) => {
            let ip = if ip.is_unspecified() { Ipv4Addr::LOCALHOST } else { ip };
            format!("{domain}:{port}:{ip}")
        }
        IpAddr::V6(ip) => {
            let ip = if ip.is_unspecified() { Ipv6Addr::LOCALHOST } else { ip };
            format!("\"{domain}:{port}:[{ip}]\"")
        }
    };
    writeln!(output, "HTTPS benchmark server is listening on {address}.")?;
    writeln!(output, "To test the download from this machine, run:")?;
    writeln!(
        output,
        "curl --out-null -k --resolve {resolve} https://{domain}:{port}{PATH}"
    )?;
    output.flush()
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

async fn serve<S: Service>(
    config: &IoOptimizeConfig,
    address: SocketAddr,
    domain: DomainName,
    size: u64,
    ca_cert: Option<&Path>,
    h2: bool,
) -> Result<()> {
    let mut service = S::start(config, MAX_CONNECTIONS).await.map_err(service_error)?;
    let mut sessions = JoinSet::new();
    let stop = CancellationToken::new();
    let result = tokio::select! {
        biased;
        signal = shutdown() => signal.map_err(service_error),
        result = async {
            let listener = service.bind(address).await.map_err(service_error)?;
            let local = listener.local_addr().map_err(service_error)?;
            let tls = tls::server_config(&domain, h2, ca_cert)?;
            let download = Download::new(size);
            print_hint(io::stdout().lock(), local, &domain).map_err(service_error)?;
            accept_connections(&mut service, listener, &mut sessions, &stop, tls, download).await.map_err(service_error)
        } => result,
    };
    stop.cancel();
    let shutdown = service.shutdown().await.map_err(service_error);
    let mut result = result.and(shutdown);
    while let Some(joined) = sessions.join_next().await {
        if joined.is_err() {
            result = result.and(Err(service_error(io::Error::other("HTTPS connection task failed"))));
        }
    }
    result
}

async fn accept_connections<S: Service>(
    service: &mut S,
    mut listener: S::Listener,
    sessions: &mut JoinSet<()>,
    stop: &CancellationToken,
    tls: Arc<ServerConfig>,
    download: Download,
) -> io::Result<()> {
    loop {
        let incoming = tokio::select! {
            biased;
            _ = service.stopped() => return Err(io::Error::other("TCP worker stopped")),
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                result.map_err(|_| io::Error::other("HTTPS connection task failed"))?;
                continue;
            }
            result = listener.accept() => result,
        };
        match incoming {
            Ok((stream, _)) if sessions.len() >= MAX_CONNECTIONS as usize => stream.abort(),
            Ok((stream, _)) => {
                sessions.spawn(connection(
                    service.session(&stream),
                    stream,
                    tls.clone(),
                    download.clone(),
                    stop.clone(),
                ));
            }
            Err(error) if is_connection_closed(&error) => continue,
            Err(error) => return Err(error),
        }
    }
}

async fn connection<S: Session>(
    mut session: S,
    mut stream: S::Stream,
    config: Arc<ServerConfig>,
    download: Download,
    stop: CancellationToken,
) {
    let tasks = Tasks::new();
    let http = serve_http::<S::Tls>(&mut stream, config, download, &tasks);
    if let Some(Err(message)) = stop.run_until_cancelled(http).await {
        eprintln!("HTTPS benchmark: {message}");
    }
    tasks.shutdown().await;
    drop(stream);
    if let Err(error) = session.finish(&mut TransferStats::default()).await {
        eprintln!("HTTPS benchmark connection cleanup failed: {error}");
    }
}

async fn serve_http<B: Backend>(
    stream: &mut B::Stream,
    config: Arc<ServerConfig>,
    download: Download,
    tasks: &Tasks,
) -> std::result::Result<(), &'static str> {
    // Direct HTTPS needs the same RIO reservation as CONNECT, but no intervening SOCKS5 reply.
    B::prepare(stream).await.map_err(|_| "TLS preparation failed")?;
    let (tls, h2) = B::accept(stream, config).await.map_err(|_| "TLS handshake failed")?;
    let io = TokioIo::new(tls);
    let service = service_fn(move |request| {
        let response = download.response(request.method(), request.uri().path());
        std::future::ready(Ok::<_, Infallible>(response))
    });
    if h2 {
        http2::Builder::new(tasks.executor())
            .max_concurrent_streams(32)
            .max_header_list_size(MAX_HEADER_BYTES)
            .serve_connection(io, service)
            .await
    } else {
        http1::Builder::new()
            .timer(TokioTimer::new())
            .max_header_size(MAX_HEADER_BYTES as usize)
            .serve_connection(io, service)
            .await
    }
    .map_err(|_| "HTTP connection ended with an error")
}
