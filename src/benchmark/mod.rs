//! Standalone TCP throughput tools and HTTPS download server.

use std::{
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    num::NonZeroUsize,
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use socket2::SockRef;

use crate::{
    destination::{Destination, Host},
    error::{Error, Result},
    relay::is_connection_closed,
};

use self::session::{Benchmark, Counters, Meter, SessionSampler};

pub(crate) mod https;
mod pattern;
mod session;
mod socks5;

const SOCKET_BUFFER_SIZE: usize = 1024 * 1024;

pub(super) enum Mode {
    Server(SocketAddr),
    Client {
        target: Destination,
        socks5: Option<SocketAddr>,
    },
}

pub(super) fn run(mode: Mode, send: Option<NonZeroUsize>) -> Result<()> {
    let benchmark = Benchmark::new(send);
    match mode {
        Mode::Server(address) => serve(address, benchmark),
        Mode::Client { target, socks5 } => client(target, socks5, benchmark),
    }
    .map_err(|source| Error::Service {
        operation: "run TCP benchmark",
        source,
    })
}

fn configure_stream(stream: &TcpStream) -> io::Result<()> {
    let socket = SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.set_send_buffer_size(SOCKET_BUFFER_SIZE)?;
    socket.set_linger(Some(Duration::from_secs(5)))
}

fn serve(address: SocketAddr, benchmark: Benchmark) -> io::Result<()> {
    let listener = TcpListener::bind(address)?;
    eprintln!("Listening on {}", listener.local_addr()?);
    let (register, connections) = mpsc::channel();
    let mut meter = Meter::new(benchmark.send_enabled());
    let accept = thread::Builder::new().spawn(move || accept_connections(listener, benchmark, register))?;
    meter.monitor(connections)?;
    accept
        .join()
        .map_err(|_| io::Error::other("benchmark listener panicked"))?
}

fn accept_connections(
    listener: TcpListener,
    benchmark: Benchmark,
    register: mpsc::Sender<(SocketAddr, Arc<Counters>)>,
) -> io::Result<()> {
    loop {
        let (stream, peer) = match listener.accept() {
            Ok(connection) => connection,
            Err(error) if error.kind() == io::ErrorKind::Interrupted || is_connection_closed(&error) => continue,
            Err(error) => return Err(error),
        };
        eprintln!("Accepted connection from {peer}");
        if let Err(error) = configure_stream(&stream) {
            eprintln!("Connection failed: {peer}: {error}");
            continue;
        }
        let benchmark = benchmark.clone();
        let counters = Arc::new(Counters::default());
        let progress = counters.clone();
        if let Err(error) = thread::Builder::new().spawn(move || {
            let result = benchmark.transfer(stream, &progress);
            progress.finish();
            match result {
                Err(error) if !is_connection_closed(&error) => eprintln!("Connection failed: {peer}: {error}"),
                _ => eprintln!("Connection closed: {peer}"),
            }
        }) {
            eprintln!("Could not start session for {peer}: {error}");
            continue;
        }
        if register.send((peer, counters)).is_err() {
            return Ok(());
        }
    }
}

fn client(target: Destination, socks5: Option<SocketAddr>, benchmark: Benchmark) -> io::Result<()> {
    let mut stream = match socks5 {
        Some(proxy) => TcpStream::connect(proxy)?,
        None => match &target.host {
            Host::Ip(ip) => TcpStream::connect((*ip, target.port.get()))?,
            Host::Domain(name) => TcpStream::connect((name.as_str(), target.port.get()))?,
        },
    };
    configure_stream(&stream)?;
    if socks5.is_some() {
        socks5::handshake(&mut stream, &target)?;
    }
    eprintln!("Benchmark connection established");
    let counters = Arc::new(Counters::default());
    let sampler = SessionSampler::new(counters.clone());
    let show_tx = benchmark.send_enabled();
    let (done, completion) = mpsc::channel();
    let start = Instant::now();
    let session = thread::Builder::new().spawn(move || {
        let result = benchmark.transfer(stream, &counters);
        let _ = done.send(());
        result
    })?;
    sampler.monitor(start, completion, show_tx)?;
    session
        .join()
        .map_err(|_| io::Error::other("benchmark session panicked"))??;
    eprintln!("Connection closed");
    Ok(())
}
