//! Unbuffered TLS over exclusive, completion-based ciphertext slots.

use std::{
    future::poll_fn,
    io::{self, IoSlice},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker, ready},
};

use rustls::{
    ClientConfig, ServerConfig,
    client::{ClientConnectionData, UnbufferedClientConnection},
    pki_types::ServerName,
    server::{ServerConnectionData, UnbufferedServerConnection},
    unbuffered::{
        ConnectionState, EncodeError, EncodeTlsData, EncryptError, TransmitTlsData, UnbufferedStatus, WriteTraffic,
    },
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use self::window::{Input, Output};

mod transport;
mod window;

#[cfg(test)]
#[path = "../../../unit_tests/tcp/tls/unbuffered/mod_tests.rs"]
mod tests;

pub(in crate::tcp) use transport::TlsTransport;

const MAX_PLAINTEXT: usize = 16384;
const WRITE_BUDGET: usize = 64 * 1024;
const MAX_SEGMENTS: usize = 64;
const READ_BUDGET: usize = 64 * 1024;
const READ_RECORDS: usize = 8;

fn write_limit(capacity: usize) -> usize {
    // Reserve a header, explicit nonce and tag for each default-sized fragment.
    // Tiny slots segment one record through Output's bounded spill buffer.
    const OVERHEAD: usize = 32;
    if capacity <= 2 * OVERHEAD {
        return MAX_PLAINTEXT;
    }
    let full = capacity / (MAX_PLAINTEXT + OVERHEAD);
    let tail = capacity % (MAX_PLAINTEXT + OVERHEAD);
    (full * MAX_PLAINTEXT + tail.saturating_sub(OVERHEAD)).min(WRITE_BUDGET)
}

fn gather<'a>(segments: &'a [IoSlice<'_>], limit: usize, scratch: &'a mut Vec<u8>) -> &'a [u8] {
    let first = &segments[0];
    if first.len() >= limit || segments[1..].iter().all(|part| part.is_empty()) {
        return &first[..limit.min(first.len())];
    }
    scratch.clear();
    let length = segments.iter().fold(0, |n, part| n + part.len().min(limit - n));
    scratch.reserve_exact(length);
    for part in segments {
        scratch.extend_from_slice(&part[..part.len().min(length - scratch.len())]);
        if scratch.len() == length {
            break;
        }
    }
    scratch
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TLS record or buffer state")
}

trait Connection: Send + Unpin + 'static {
    type Data: Send;
    fn records<'c, 'i>(&'c mut self, input: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data>;
    fn handshaking(&self) -> bool;
    fn h2(&self) -> bool;
}

macro_rules! connection {
    ($connection:ty, $data:ty) => {
        impl Connection for $connection {
            type Data = $data;

            fn records<'c, 'i>(&'c mut self, input: &'i mut [u8]) -> UnbufferedStatus<'c, 'i, Self::Data> {
                self.process_tls_records(input)
            }

            fn handshaking(&self) -> bool {
                self.is_handshaking()
            }

            fn h2(&self) -> bool {
                self.alpn_protocol() == Some(b"h2")
            }
        }
    };
}

connection!(UnbufferedClientConnection, ClientConnectionData);
connection!(UnbufferedServerConnection, ServerConnectionData);

pub(in crate::tcp) async fn connect<'a, T: TlsTransport + 'a>(
    io: T,
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
) -> io::Result<TlsStream<'a, T, UnbufferedClientConnection>> {
    if config.enable_early_data {
        return Err(invalid());
    }
    let client = UnbufferedClientConnection::new_with_alpn(config, name, vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .map_err(|_| invalid())?;
    TlsStream::handshake(io, client, false).await
}

pub(in crate::tcp) async fn accept<'a, T: TlsTransport + 'a>(
    io: T,
    config: Arc<ServerConfig>,
) -> io::Result<TlsStream<'a, T, UnbufferedServerConnection>> {
    if config.max_early_data_size != 0 {
        return Err(invalid());
    }
    let server = UnbufferedServerConnection::new(config).map_err(|_| invalid())?;
    TlsStream::handshake(io, server, true).await
}

#[derive(Default)]
struct Plaintext {
    bytes: Vec<u8>,
    offset: usize,
}

impl Plaintext {
    fn deliver(&mut self, payload: &[u8], target: Option<&mut ReadBuf<'_>>) -> io::Result<()> {
        if !self.bytes.is_empty() || payload.len() > MAX_PLAINTEXT {
            return Err(invalid());
        }
        let mut copied = 0;
        if let Some(buf) = target {
            copied = payload.len().min(buf.remaining());
            buf.put_slice(&payload[..copied]);
        }
        self.bytes.extend_from_slice(&payload[copied..]);
        Ok(())
    }

    fn drain(&mut self, target: &mut ReadBuf<'_>) {
        let count = (self.bytes.len() - self.offset).min(target.remaining());
        target.put_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        if self.offset == self.bytes.len() {
            self.bytes.clear();
            self.offset = 0;
        }
    }
}

// Only states borrowing the connection (not the incoming slice) may leave a loan.
enum Step<'c, D> {
    Read,
    Write(WriteTraffic<'c, D>),
    Encode(EncodeTlsData<'c, D>),
    Transmit(TransmitTlsData<'c, D>),
    NeedInput,
    PeerClosed,
    Closed,
}

enum ReadStep {
    Read,
    NeedInput,
    Encoded,
    Closed,
}

struct ReadBatch<'a, 'b> {
    target: &'a mut ReadBuf<'b>,
    start: usize,
    records: usize,
}

impl ReadBatch<'_, '_> {
    fn copied(&self) -> usize {
        self.target.filled().len() - self.start
    }

    fn has_room(&self) -> bool {
        self.target.remaining() != 0 && self.records < READ_RECORDS && self.copied() <= READ_BUDGET - MAX_PLAINTEXT
    }
}

fn control_encoder<D>(mut state: EncodeTlsData<'_, D>) -> impl FnMut(&mut [u8]) -> io::Result<Result<usize, usize>> {
    move |bytes| match state.encode(bytes) {
        Ok(n) => Ok(Ok(n)),
        Err(EncodeError::InsufficientSize(error)) => Ok(Err(error.required_size)),
        Err(EncodeError::AlreadyEncoded) => Err(invalid()),
    }
}

struct Records<C> {
    connection: C,
    input: Input,
    plaintext: Plaintext,
}

struct Core<T, C> {
    io: T,
    records: Records<C>,
    output: Output,
    gather: Vec<u8>,
    peer_closed: bool,
    closing: bool,
}

impl<C: Connection> Records<C> {
    fn decode<'c>(
        connection: &'c mut C,
        plaintext: &mut Plaintext,
        input: &mut [u8],
        mut target: Option<&mut ReadBuf<'_>>,
    ) -> io::Result<(usize, Step<'c, C::Data>)> {
        let UnbufferedStatus { mut discard, state } = connection.records(input);
        let step = match state.map_err(|_| invalid())? {
            ConnectionState::ReadTraffic(mut traffic) => {
                while let Some(record) = traffic.next_record() {
                    let record = record.map_err(|_| invalid())?;
                    discard = discard.checked_add(record.discard).ok_or_else(invalid)?;
                    plaintext.deliver(record.payload, target.as_deref_mut())?;
                }
                Step::Read
            }
            ConnectionState::WriteTraffic(write) => Step::Write(write),
            ConnectionState::EncodeTlsData(encode) => Step::Encode(encode),
            ConnectionState::TransmitTlsData(tx) => Step::Transmit(tx),
            ConnectionState::BlockedHandshake => Step::NeedInput,
            ConnectionState::PeerClosed => Step::PeerClosed,
            ConnectionState::Closed => Step::Closed,
            _ => return Err(invalid()),
        };
        Ok((discard, step))
    }

    // Writers and the control driver only see the prefix left open by the last step.
    fn step(&mut self, io: &mut impl TlsTransport) -> io::Result<Step<'_, C::Data>> {
        let (discard, step) = self.input.access(io, |input| {
            Self::decode(&mut self.connection, &mut self.plaintext, input, None)
        })?;
        self.input.consume(
            io,
            discard,
            matches!(step, Step::Read),
            matches!(step, Step::PeerClosed | Step::Closed),
        )?;
        Ok(step)
    }

    fn read(
        &mut self,
        io: &mut impl TlsTransport,
        output: &mut Output,
        batch: &mut ReadBatch<'_, '_>,
    ) -> io::Result<ReadStep> {
        self.input.offer_all();
        let can_batch = self.input.can_batch();
        let (discard, step) = self.input.access(io, |input| {
            let mut used = 0;
            loop {
                let (count, step) = Self::decode(
                    &mut self.connection,
                    &mut self.plaintext,
                    &mut input[used..],
                    Some(batch.target),
                )?;
                if count > input.len() - used {
                    return Err(invalid());
                }
                used += count;
                let action = match step {
                    Step::Read => {
                        batch.records += 1;
                        if can_batch && used < input.len() && batch.has_room() {
                            continue;
                        }
                        ReadStep::Read
                    }
                    Step::Write(_) => ReadStep::NeedInput,
                    Step::Encode(encode) => {
                        // Do not borrow a send slot inside a receive loan or replay the encoder later.
                        output.buffer(control_encoder(encode))?;
                        ReadStep::Encoded
                    }
                    Step::PeerClosed | Step::Closed => ReadStep::Closed,
                    _ => return Err(invalid()),
                };
                return Ok((used, action));
            }
        })?;
        self.input.consume(
            io,
            discard,
            matches!(step, ReadStep::Read),
            matches!(step, ReadStep::Closed),
        )?;
        Ok(step)
    }
}

impl<T: TlsTransport, C: Connection> Core<T, C> {
    fn poll_input(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Consume completed receives before reporting a later transport failure.
        // When blocked, drive short sends without waiting for them to finish.
        if let Poll::Ready(result) = self.records.input.poll_more(&mut self.io, cx, true) {
            return Poll::Ready(result);
        }
        if let Poll::Ready(Err(error)) = self.output.poll_flush(&mut self.io, cx) {
            return Poll::Ready(Err(error));
        }
        Poll::Pending
    }

    // This future owns the connection, so TransmitTlsData can safely borrow it
    // across completion waits. Dropping it cancels the whole TLS connection.
    async fn control(mut self) -> io::Result<Self> {
        loop {
            match self.records.step(&mut self.io)? {
                // Keep consecutive encodings together until rustls requests transmission.
                Step::Encode(encode) => self.output.append(&mut self.io, control_encoder(encode))?,
                Step::Read => continue,
                Step::Transmit(tx) => {
                    poll_fn(|cx| self.output.poll_flush(&mut self.io, cx)).await?;
                    tx.done();
                }
                Step::PeerClosed | Step::Closed => {
                    if self.records.connection.handshaking() {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    self.peer_closed = true;
                    self.io.stop_receiving();
                    return Ok(self);
                }
                Step::NeedInput | Step::Write(_) => {
                    if !self.records.connection.handshaking() {
                        return Ok(self);
                    }
                    poll_fn(|cx| self.records.input.poll_more(&mut self.io, cx, false)).await?;
                }
            }
        }
    }
}

// Either half can advance a short send or the same control flight. A slot has
// only one native waker, so replacing it must not strand the other half.
#[derive(Default)]
struct Waiters(Mutex<[Option<Waker>; 2]>);

impl Wake for Waiters {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiting = std::mem::take(&mut *self.0.lock().unwrap());
        for waker in waiting.into_iter().flatten() {
            waker.wake();
        }
    }
}

type Control<'a, T, C> = Pin<Box<dyn Future<Output = io::Result<Core<T, C>>> + Send + 'a>>;

#[cfg_attr(
    not(windows),
    expect(unreachable_pub, reason = "public associated type only on Windows")
)]
pub struct TlsStream<'a, T, C> {
    core: Option<Core<T, C>>,
    control: Option<Control<'a, T, C>>,
    read_error: Option<io::Error>,
    waiters: Arc<Waiters>,
    relay: Waker,
    pub(in crate::tcp) h2: bool,
}

impl<'a, T, C> TlsStream<'a, T, C> {
    async fn handshake(io: T, connection: C, downstream: bool) -> io::Result<Self>
    where
        T: TlsTransport + 'a,
        C: Connection,
    {
        if io.capacity() == 0 {
            return Err(invalid());
        }
        let mut core = Core {
            io,
            records: Records {
                connection,
                input: Input::default(),
                plaintext: Plaintext::default(),
            },
            output: Output::default(),
            gather: Vec::new(),
            peer_closed: false,
            closing: false,
        }
        .control()
        .await?;
        if !core.peer_closed {
            core.io.start_traffic(downstream).await?;
            core.records.input.release_consumed(&mut core.io);
        }
        let waiters = Arc::<Waiters>::default();
        Ok(Self {
            h2: core.records.connection.h2(),
            core: Some(core),
            control: None,
            read_error: None,
            relay: Waker::from(waiters.clone()),
            waiters,
        })
    }

    fn poll_io<R>(
        &mut self,
        cx: &mut Context<'_>,
        writer: bool,
        mut operation: impl FnMut(&mut Core<T, C>, &mut Context<'_>) -> Poll<io::Result<Option<R>>>,
    ) -> Poll<io::Result<R>>
    where
        T: TlsTransport + 'a,
        C: Connection,
    {
        let index = usize::from(writer);
        self.waiters.0.lock().unwrap()[index] = Some(cx.waker().clone());
        let cx = &mut Context::from_waker(&self.relay);
        let result = loop {
            if let Some(control) = &mut self.control {
                let result = ready!(control.as_mut().poll(cx));
                self.control = None;
                match result {
                    Ok(core) => self.core = Some(core),
                    Err(error) => break Err(error),
                }
            }
            let Some(core) = &mut self.core else {
                break Err(io::ErrorKind::BrokenPipe.into());
            };
            match ready!(operation(core, cx)) {
                Ok(Some(result)) => break Ok(result),
                Ok(None) => self.control = Some(Box::pin(self.core.take().unwrap().control())),
                Err(error) => break Err(error),
            }
        };
        self.waiters.0.lock().unwrap()[index] = None;
        if result.is_err() {
            self.core = None;
            self.waiters.wake_by_ref();
        }
        Poll::Ready(result)
    }
}

impl<'a, T: TlsTransport + 'a, C: Connection> AsyncRead for TlsStream<'a, T, C> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(error));
        }
        let start = buf.filled().len();
        let mut control_pending = false;
        let result = self.poll_io(cx, false, |core, cx| {
            core.records.plaintext.drain(buf);
            let mut batch = ReadBatch {
                target: buf,
                start,
                records: 0,
            };
            let mut took_extra = false;
            while !core.peer_closed && batch.has_room() {
                // After progress, take at most one completed prefetch. Never wait for input or control I/O.
                if batch.copied() != 0
                    && !core.records.input.has_data()
                    && !core.records.input.try_more(&mut core.io, &mut took_extra)?
                {
                    break;
                }
                if core.records.input.waiting() {
                    ready!(core.poll_input(cx))?;
                }
                match core.records.read(&mut core.io, &mut core.output, &mut batch)? {
                    ReadStep::Read => continue,
                    ReadStep::NeedInput if batch.copied() != 0 => {
                        // The window may end partway through a record.
                        if !core.records.input.try_more(&mut core.io, &mut took_extra)? {
                            break;
                        }
                    }
                    ReadStep::NeedInput => ready!(core.poll_input(cx))?,
                    ReadStep::Encoded if batch.copied() != 0 => {
                        control_pending = true;
                        break;
                    }
                    ReadStep::Encoded => return Poll::Ready(Ok(None)),
                    ReadStep::Closed => {
                        core.peer_closed = true;
                        core.io.stop_receiving();
                    }
                }
            }
            Poll::Ready(Ok(Some(())))
        });
        if control_pending {
            self.control = Some(Box::pin(self.core.take().unwrap().control()));
        }
        match result {
            Poll::Ready(Err(error)) if buf.filled().len() != start => {
                self.read_error = Some(error);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<'a, T: TlsTransport + 'a, C: Connection> AsyncWrite for TlsStream<'a, T, C> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let prefix = &data[..data.len().min(WRITE_BUDGET)];
        self.as_mut().poll_write_vectored(cx, &[IoSlice::new(prefix)])
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        segments: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Some(start) = segments.iter().position(|part| !part.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        let segments = &segments[start..];
        let segments = &segments[..segments.len().min(MAX_SEGMENTS)];
        if self.core.as_ref().is_some_and(|core| core.closing) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.poll_io(cx, true, |core, cx| {
            ready!(core.output.poll_ready(&mut core.io, cx))?;
            let count = core.encrypt(Some(segments))?;
            if count.is_some() {
                core.output.submit(&mut core.io)?;
            }
            Poll::Ready(Ok(count))
        })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(cx, true, |core, cx| {
            core.output.poll_flush(&mut core.io, cx).map_ok(Some)
        })
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(cx, true, |core, cx| {
            ready!(core.output.poll_flush(&mut core.io, cx))?;
            if !core.closing {
                if core.encrypt(None)?.is_none() {
                    return Poll::Ready(Ok(None));
                }
                core.closing = true;
                ready!(core.output.poll_flush(&mut core.io, cx))?;
            }
            core.io.poll_shutdown(cx).map_ok(Some)
        })
    }
}

impl<T: TlsTransport, C: Connection> Core<T, C> {
    fn encrypt(&mut self, segments: Option<&[IoSlice<'_>]>) -> io::Result<Option<usize>> {
        let mut write = match self.records.step(&mut self.io)? {
            Step::Write(write) => write,
            Step::Encode(encode) => {
                self.output.append(&mut self.io, control_encoder(encode))?;
                return Ok(None);
            }
            _ => return Err(invalid()),
        };
        let data = segments.map(|parts| gather(parts, write_limit(self.io.capacity()), &mut self.gather));
        self.output.append(&mut self.io, |bytes| {
            let result = match data {
                Some(data) => write.encrypt(data, bytes),
                None => write.queue_close_notify(bytes),
            };
            match result {
                Ok(n) => Ok(Ok(n)),
                Err(EncryptError::InsufficientSize(error)) => Ok(Err(error.required_size)),
                Err(EncryptError::EncryptExhausted) => Err(invalid()),
            }
        })?;
        Ok(Some(data.map_or(0, <[u8]>::len)))
    }
}
