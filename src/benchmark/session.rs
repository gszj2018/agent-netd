use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    num::NonZeroUsize,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError},
    },
    thread,
    time::{Duration, Instant},
};

use super::pattern::Pattern;

#[cfg(test)]
#[path = "../unit_tests/benchmark/session_tests.rs"]
mod tests;

const RECEIVE_SIZE: usize = 1024 * 1024;

#[derive(Clone)]
pub(super) struct Benchmark {
    send: Option<NonZeroUsize>,
    pattern: Arc<Pattern>,
}

impl Benchmark {
    pub(super) fn new(send: Option<NonZeroUsize>) -> Self {
        Self {
            send,
            pattern: Arc::new(Pattern::new(RECEIVE_SIZE.max(send.map_or(0, NonZeroUsize::get)))),
        }
    }

    pub(super) fn send_enabled(&self) -> bool {
        self.send.is_some()
    }

    pub(super) fn transfer(&self, stream: TcpStream, counters: &Counters) -> io::Result<()> {
        let Some(size) = self.send else {
            return self.receive(&stream, &counters.rx);
        };

        // Publish the original result before waking the other direction. After EOF, macOS can reject
        // Shutdown::Both before shutting down the write side, leaving the sender running.
        let result = OnceLock::new();
        let finish = |outcome, other_direction| {
            if result.set(outcome).is_ok() {
                let _ = stream.shutdown(other_direction);
            }
        };
        thread::scope(|scope| {
            thread::Builder::new().spawn_scoped(scope, || {
                finish(self.send(&stream, size.get(), &counters.tx), Shutdown::Read);
            })?;
            finish(self.receive(&stream, &counters.rx), Shutdown::Write);
            Ok::<_, io::Error>(())
        })?;
        result.into_inner().expect("both directions finished")
    }

    fn receive(&self, mut stream: &TcpStream, rx: &AtomicU64) -> io::Result<()> {
        let mut buffer = vec![0; RECEIVE_SIZE];
        let mut offset = 0;
        loop {
            let length = match stream.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(length) => length,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            self.pattern.verify(offset, &buffer[..length])?;
            offset += length as u64;
            rx.store(offset, Ordering::Relaxed);
        }
    }

    fn send(&self, mut stream: &TcpStream, size: usize, tx: &AtomicU64) -> io::Result<()> {
        let mut offset = 0;
        loop {
            let mut block = self.pattern.block(offset, size);
            while !block.is_empty() {
                match stream.write(block) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(length) => {
                        offset += length as u64;
                        tx.store(offset, Ordering::Relaxed);
                        block = &block[length..];
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Counters {
    tx: AtomicU64,
    rx: AtomicU64,
    finished: AtomicBool,
}

impl Counters {
    pub(super) fn finish(&self) {
        self.finished.store(true, Ordering::Release);
    }
}

#[derive(Default, Clone, Copy, PartialEq)]
struct Bytes {
    tx: u64,
    rx: u64,
}

impl Bytes {
    fn write(self, output: &mut impl Write, delta: Self, seconds: f64, show_tx: bool) -> io::Result<()> {
        let mut direction = |label: &str, bytes: u64, total: u64, suffix: &str| {
            let rate = bytes as f64 / seconds;
            write!(
                output,
                "{label}: {:.2} MiB/s  {:.3} Gbit/s  total: {:.2} GiB{suffix}",
                rate / 1_048_576.0,
                rate * 8.0 / 1e9,
                total as f64 / 1_073_741_824.0,
            )
        };
        if show_tx {
            direction("TX", delta.tx, self.tx, " | ")?;
        }
        direction("RX", delta.rx, self.rx, "\n")
    }
}

fn remaining(origin: Instant, start: Instant) -> Duration {
    let deadline = origin + Duration::from_secs(start.duration_since(origin).as_secs() + 1);
    deadline.saturating_duration_since(Instant::now())
}

fn advance(start: &mut Instant, now: Instant) -> f64 {
    let elapsed = now.duration_since(*start);
    *start = now;
    elapsed.max(Duration::from_nanos(1)).as_secs_f64()
}

pub(super) struct SessionSampler {
    counters: Arc<Counters>,
    total: Bytes,
}

impl SessionSampler {
    pub(super) fn new(counters: Arc<Counters>) -> Self {
        Self {
            counters,
            total: Bytes::default(),
        }
    }

    fn sample(&mut self) -> Bytes {
        let tx = self.counters.tx.load(Ordering::Relaxed);
        let rx = self.counters.rx.load(Ordering::Relaxed);
        let delta = Bytes {
            tx: tx - self.total.tx,
            rx: rx - self.total.rx,
        };
        self.total = Bytes { tx, rx };
        delta
    }

    pub(super) fn monitor(mut self, origin: Instant, completion: Receiver<()>, show_tx: bool) -> io::Result<()> {
        let mut start = origin;
        loop {
            let status = completion.recv_timeout(remaining(origin, start));
            let seconds = advance(&mut start, Instant::now());
            let delta = self.sample();
            if delta != Bytes::default() {
                let mut output = io::stdout().lock();
                self.total.write(&mut output, delta, seconds, show_tx)?;
                output.flush()?;
            }
            if status != Err(RecvTimeoutError::Timeout) {
                return Ok(());
            }
        }
    }
}

pub(super) struct Meter {
    start: Instant,
    show_tx: bool,
    sessions: Vec<(u64, SocketAddr, SessionSampler)>,
    rows: Vec<(u64, SocketAddr, Bytes, Bytes)>,
    total: Bytes,
    next_id: u64,
}

impl Meter {
    pub(super) fn new(show_tx: bool) -> Self {
        Self {
            start: Instant::now(),
            show_tx,
            sessions: Vec::new(),
            rows: Vec::new(),
            total: Bytes::default(),
            next_id: 1,
        }
    }

    fn register(&mut self, peer: SocketAddr, counters: Arc<Counters>) {
        self.sessions.push((self.next_id, peer, SessionSampler::new(counters)));
        self.next_id += 1;
    }

    pub(super) fn monitor(&mut self, connections: Receiver<(SocketAddr, Arc<Counters>)>) -> io::Result<()> {
        let origin = self.start;
        loop {
            match connections.recv_timeout(remaining(origin, self.start)) {
                Ok((peer, counters)) => {
                    self.register(peer, counters);
                    if !remaining(origin, self.start).is_zero() {
                        continue;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
            }
            self.report(Instant::now(), io::stdout().lock())?;
        }
    }

    fn report(&mut self, now: Instant, mut output: impl Write) -> io::Result<()> {
        let seconds = advance(&mut self.start, now);
        let mut delta = Bytes::default();
        self.rows.clear();
        self.sessions.retain_mut(|(id, peer, sampler)| {
            // Check completion before sampling so retired sessions include both final counts.
            let finished = sampler.counters.finished.load(Ordering::Acquire);
            let bytes = sampler.sample();
            delta.tx += bytes.tx;
            delta.rx += bytes.rx;
            self.rows.push((*id, *peer, sampler.total, bytes));
            !finished
        });
        if delta == Bytes::default() {
            return Ok(());
        }
        for (id, peer, total, bytes) in &self.rows {
            write!(output, "[#{id} {peer}] ")?;
            total.write(&mut output, *bytes, seconds, self.show_tx)?;
        }
        self.total.tx += delta.tx;
        self.total.rx += delta.rx;
        write!(output, "[TOTAL] ")?;
        self.total.write(&mut output, delta, seconds, self.show_tx)?;
        output.flush()
    }
}
