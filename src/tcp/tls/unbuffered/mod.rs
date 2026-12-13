//! Unbuffered TLS over exclusive, completion-based ciphertext slots.

use std::{
    future::poll_fn,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Wake, Waker, ready},
};

use rustls::{
    ClientConfig, ServerConfig,
    client::{ClientConnectionData, UnbufferedClientConnection},
    pki_types::ServerName,
    server::{ServerConnectionData, UnbufferedServerConnection},
    unbuffered::{ConnectionState, EncodeError, EncryptError, TransmitTlsData, UnbufferedStatus, WriteTraffic},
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
    TlsStream::handshake(io, client).await
}

pub(in crate::tcp) async fn accept<'a, T: TlsTransport + 'a>(
    io: T,
    config: Arc<ServerConfig>,
) -> io::Result<TlsStream<'a, T, UnbufferedServerConnection>> {
    if config.max_early_data_size != 0 {
        return Err(invalid());
    }
    let server = UnbufferedServerConnection::new(config).map_err(|_| invalid())?;
    TlsStream::handshake(io, server).await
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

    fn drain(&mut self, target: &mut ReadBuf<'_>) -> bool {
        let count = (self.bytes.len() - self.offset).min(target.remaining());
        target.put_slice(&self.bytes[self.offset..self.offset + count]);
        self.offset += count;
        if self.offset == self.bytes.len() {
            self.bytes.clear();
            self.offset = 0;
        }
        count != 0
    }
}

// Only states borrowing the connection (not the incoming slice) may leave a loan.
enum Step<'c, D> {
    Read,
    Write(WriteTraffic<'c, D>),
    Encoded,
    Transmit(TransmitTlsData<'c, D>),
    NeedInput,
    PeerClosed,
    Closed,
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
    peer_closed: bool,
    closing: bool,
}

impl<C: Connection> Records<C> {
    fn step(
        &mut self,
        io: &mut impl TlsTransport,
        output: &mut Output,
        mut target: Option<&mut ReadBuf<'_>>,
    ) -> io::Result<Step<'_, C::Data>> {
        let (discard, step) = self.input.access(io, |input| {
            let UnbufferedStatus { mut discard, state } = self.connection.records(input);
            let step = match state.map_err(|_| invalid())? {
                ConnectionState::ReadTraffic(mut traffic) => {
                    while let Some(record) = traffic.next_record() {
                        let record = record.map_err(|_| invalid())?;
                        discard = discard.checked_add(record.discard).ok_or_else(invalid)?;
                        self.plaintext.deliver(record.payload, target.as_deref_mut())?;
                    }
                    Step::Read
                }
                ConnectionState::WriteTraffic(write) => Step::Write(write),
                ConnectionState::EncodeTlsData(encode) => return Ok((discard, Raw::Encode(encode))),
                ConnectionState::TransmitTlsData(tx) => Step::Transmit(tx),
                ConnectionState::BlockedHandshake => Step::NeedInput,
                ConnectionState::PeerClosed => Step::PeerClosed,
                ConnectionState::Closed => Step::Closed,
                _ => return Err(invalid()),
            };
            Ok((discard, Raw::Step(step)))
        })?;
        let step = match step {
            Raw::Step(step) => step,
            Raw::Encode(mut state) => {
                output.append(io, |bytes| match state.encode(bytes) {
                    Ok(n) => Ok(Ok(n)),
                    Err(EncodeError::InsufficientSize(error)) => Ok(Err(error.required_size)),
                    Err(EncodeError::AlreadyEncoded) => Err(invalid()),
                })?;
                Step::Encoded
            }
        };
        self.input.discard(discard, matches!(step, Step::Read))?;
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
            match self.records.step(&mut self.io, &mut self.output, None)? {
                // Keep consecutive encodings together until rustls requests transmission.
                Step::Encoded | Step::Read => continue,
                Step::Transmit(tx) => {
                    poll_fn(|cx| self.output.poll_flush(&mut self.io, cx)).await?;
                    tx.done();
                }
                Step::PeerClosed | Step::Closed => {
                    if self.records.connection.handshaking() {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    self.peer_closed = true;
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

enum Raw<'c, D> {
    Step(Step<'c, D>),
    Encode(rustls::unbuffered::EncodeTlsData<'c, D>),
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
    waiters: Arc<Waiters>,
    pub(in crate::tcp) h2: bool,
}

impl<'a, T, C> TlsStream<'a, T, C> {
    async fn handshake(io: T, connection: C) -> io::Result<Self>
    where
        T: TlsTransport + 'a,
        C: Connection,
    {
        if io.capacity() == 0 {
            return Err(invalid());
        }
        let core = Core {
            io,
            records: Records {
                connection,
                input: Input::default(),
                plaintext: Plaintext::default(),
            },
            output: Output::default(),
            peer_closed: false,
            closing: false,
        }
        .control()
        .await?;
        Ok(Self {
            h2: core.records.connection.h2(),
            core: Some(core),
            control: None,
            waiters: Arc::default(),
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
        let waker = Waker::from(self.waiters.clone());
        let cx = &mut Context::from_waker(&waker);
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
        self.poll_io(cx, false, |core, cx| {
            if core.records.plaintext.drain(buf) || core.peer_closed {
                return Poll::Ready(Ok(Some(())));
            }
            if core.records.input.waiting() {
                ready!(core.poll_input(cx))?;
            }
            core.records.input.offer_all();
            loop {
                match core.records.step(&mut core.io, &mut core.output, Some(buf))? {
                    Step::Read => return Poll::Ready(Ok(Some(()))),
                    Step::Write(_) => ready!(core.poll_input(cx))?,
                    Step::Encoded => return Poll::Ready(Ok(None)),
                    Step::PeerClosed | Step::Closed => {
                        core.peer_closed = true;
                        return Poll::Ready(Ok(Some(())));
                    }
                    _ => return Poll::Ready(Err(invalid())),
                }
            }
        })
    }
}

impl<'a, T: TlsTransport + 'a, C: Connection> AsyncWrite for TlsStream<'a, T, C> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.core.as_ref().is_some_and(|core| core.closing) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.poll_io(cx, true, |core, cx| {
            ready!(core.output.poll_flush(&mut core.io, cx))?;
            // Leave room for the header, AEAD tag and explicit nonce on ordinary
            // slots. Very small slots instead segment a bounded encrypted record.
            let capacity = core.io.capacity();
            let limit = if capacity > 64 { capacity - 32 } else { MAX_PLAINTEXT };
            let count = limit.min(MAX_PLAINTEXT).min(data.len());
            if !core.encrypt(Some(&data[..count]))? {
                return Poll::Ready(Ok(None));
            }
            core.output.submit(&mut core.io)?;
            Poll::Ready(Ok(Some(count)))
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
                if !core.encrypt(None)? {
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
    fn encrypt(&mut self, data: Option<&[u8]>) -> io::Result<bool> {
        let mut write = match self.records.step(&mut self.io, &mut self.output, None)? {
            Step::Write(write) => write,
            Step::Encoded => return Ok(false),
            _ => return Err(invalid()),
        };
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
        Ok(true)
    }
}
