use std::{
    io::{self, Write},
    num::NonZeroUsize,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{self, Instant, MissedTickBehavior},
};

use super::pattern::Pattern;

#[cfg(test)]
#[path = "../unit_tests/benchmark/session_tests.rs"]
mod tests;

const RECEIVE_SIZE: usize = 1024 * 1024;
const REPORT_INTERVAL: Duration = Duration::from_secs(1);

pub(super) struct Benchmark {
    send: Option<NonZeroUsize>,
    pattern: Pattern,
    buffer: Vec<u8>,
    meter: Meter,
}

impl Benchmark {
    pub(super) fn new(send: Option<NonZeroUsize>) -> Self {
        Self {
            send,
            pattern: Pattern::new(RECEIVE_SIZE.max(send.map_or(0, NonZeroUsize::get))),
            buffer: vec![0; RECEIVE_SIZE],
            meter: Meter::new(),
        }
    }

    pub(super) fn reset_meter(&mut self) {
        self.meter = Meter::new();
    }

    pub(super) async fn transfer(&mut self, mut stream: TcpStream) -> io::Result<()> {
        self.reset_meter();
        let mut timer = time::interval_at(self.meter.start + REPORT_INTERVAL, REPORT_INTERVAL);
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let (mut reader, mut writer) = stream.split();
        let pattern = &self.pattern;
        let send = async {
            let Some(size) = self.send else {
                return std::future::pending().await;
            };
            let mut offset = 0;
            loop {
                writer.write_all(pattern.block(offset, size.get())).await?;
                offset += size.get() as u64;
            }
        };
        // Keep partially written blocks alive across reads and reporting ticks.
        tokio::pin!(send);
        loop {
            tokio::select! {
                result = &mut send => return result,
                _ = timer.tick() => self.meter.report(Instant::now(), io::stdout().lock())?,
                result = reader.read(&mut self.buffer) => {
                    let length = result?;
                    if length == 0 {
                        return self.meter.report(Instant::now(), io::stdout().lock());
                    }
                    pattern.verify(self.meter.total, &self.buffer[..length])?;
                    self.meter.total += length as u64;
                }
            }
        }
    }

    pub(super) fn report(&mut self) -> io::Result<()> {
        self.meter.report(Instant::now(), io::stdout().lock())
    }
}

struct Meter {
    start: Instant,
    reported: u64,
    total: u64,
}

impl Meter {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            reported: 0,
            total: 0,
        }
    }

    fn report(&mut self, now: Instant, mut output: impl Write) -> io::Result<()> {
        let elapsed = now.duration_since(self.start);
        self.start = now;
        if self.reported == self.total {
            return Ok(());
        }
        let rate = (self.total - self.reported) as f64 / elapsed.max(Duration::from_nanos(1)).as_secs_f64();
        writeln!(
            output,
            "RX: {:.2} MiB/s   {:.3} Gbit/s   total: {:.2} GiB",
            rate / 1_048_576.0,
            rate * 8.0 / 1e9,
            self.total as f64 / 1_073_741_824.0
        )
        .map_err(io::Error::other)?;
        self.reported = self.total;
        Ok(())
    }
}
