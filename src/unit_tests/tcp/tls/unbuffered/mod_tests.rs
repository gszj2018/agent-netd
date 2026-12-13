use std::{
    io::Write,
    ops::Range,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use rustls::{SupportedProtocolVersion, version};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split},
    task::JoinSet,
    time::timeout,
};

use crate::unit_test_kit::support::tls::{DOMAIN, configs};

use super::*;

const TIMEOUT: Duration = Duration::from_secs(10);

// Model a single native request in each direction. Delivering bytes to the wire
// and reporting their completion are deliberately separate polls.
struct Memory {
    wire: DuplexStream,
    rx: Vec<u8>,
    tx: Vec<u8>,
    reading: Option<Range<usize>>,
    sending: Option<Range<usize>>,
    chunk: usize,
    submitted: Arc<AtomicUsize>,
    completed: usize,
    loans: usize,
    appended: bool,
}

impl Memory {
    fn new(wire: DuplexStream, capacity: usize, chunk: usize) -> Self {
        Self {
            wire,
            rx: vec![0; capacity],
            tx: vec![0; capacity],
            reading: None,
            sending: None,
            chunk,
            submitted: Arc::default(),
            completed: 0,
            loans: 0,
            appended: false,
        }
    }

    fn assert_drained(&self) {
        assert!(self.sending.is_none());
        assert_eq!(self.submitted.load(Ordering::Relaxed), self.completed);
    }
}

impl TlsTransport for Memory {
    fn capacity(&self) -> usize {
        self.rx.len()
    }

    fn poll_receive(&mut self, cx: &mut Context<'_>, range: Range<usize>) -> Poll<io::Result<usize>> {
        assert!(!range.is_empty());
        assert_eq!(self.reading.get_or_insert_with(|| range.clone()), &range);
        self.appended |= range.start != 0;
        let mut buf = ReadBuf::new(&mut self.rx[range]);
        ready!(Pin::new(&mut self.wire).poll_read(cx, &mut buf))?;
        self.reading = None;
        Poll::Ready(Ok(buf.filled().len()))
    }

    fn received<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        assert!(self.reading.is_none());
        Ok(access(&mut self.rx))
    }

    fn outgoing<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        assert!(self.sending.is_none());
        self.loans += 1;
        Ok(access(&mut self.tx))
    }

    fn submit(&mut self, length: usize) -> io::Result<()> {
        assert!((1..=self.capacity()).contains(&length));
        assert!(self.sending.replace(0..length).is_none());
        self.submitted.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let range = self.sending.as_mut().unwrap();
        if Range::is_empty(range) {
            self.completed += 1;
            self.sending = None;
            return Poll::Ready(Ok(()));
        }
        let end = range.end.min(range.start.saturating_add(self.chunk));
        let n = ready!(Pin::new(&mut self.wire).poll_write(cx, &self.tx[range.start..end]))?;
        assert_ne!(n, 0);
        range.start += n;
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.assert_drained();
        Pin::new(&mut self.wire).poll_shutdown(cx)
    }
}

type Client = TlsStream<'static, Memory, UnbufferedClientConnection>;
type Server = TlsStream<'static, Memory, UnbufferedServerConnection>;

async fn pair(version: &'static SupportedProtocolVersion, capacity: usize, chunk: usize) -> (Client, Server) {
    let (client, server) = configs(version);
    let (left, right) = duplex(4096);
    let (client, server) = tokio::join!(
        connect(Memory::new(left, capacity, chunk), client, DOMAIN.try_into().unwrap()),
        accept(Memory::new(right, capacity, chunk), server)
    );
    let (client, server) = (client.unwrap(), server.unwrap());
    assert!(client.h2 && server.h2);
    client.core.as_ref().unwrap().io.assert_drained();
    server.core.as_ref().unwrap().io.assert_drained();
    (client, server)
}

#[tokio::test]
async fn fragmented_handshakes_coalesced_records_and_half_close() {
    timeout(TIMEOUT, async {
        for version in [&version::TLS12, &version::TLS13] {
            for (capacity, chunk) in [(1, 1), (512, 11), (131072, usize::MAX)] {
                let (mut client, mut server) = pair(version, capacity, chunk).await;
                let before = client.core.as_ref().unwrap().io.loans;
                client.write_all(b"first record").await.unwrap();
                client.write_all(b"another").await.unwrap();
                client.flush().await.unwrap();
                let io = &client.core.as_ref().unwrap().io;
                io.assert_drained();
                if capacity > 64 {
                    assert_eq!(io.loans - before, 2);
                } else {
                    assert!(io.loans - before > 19);
                }
                let mut first = [0; 3];
                server.read_exact(&mut first).await.unwrap();
                assert_eq!(&first, b"fir");
                server.write_all(b"ack").await.unwrap();
                server.flush().await.unwrap();
                let mut tail = [0; 16];
                server.read_exact(&mut tail).await.unwrap();
                assert_eq!(&tail, b"st recordanother");
                client.shutdown().await.unwrap();
                assert_eq!(server.read(&mut first).await.unwrap(), 0);
                server.write_all(b"!").await.unwrap();
                server.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"ack!");
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn final_handshake_flight_preserves_the_first_application_records() {
    timeout(TIMEOUT, async {
        let (config, server) = configs(&version::TLS13);
        let (mut wire, remote) = duplex(65536);
        let peer = async {
            // A buffered peer can send Finished and both records in one write.
            let mut client = rustls::ClientConnection::new(config, DOMAIN.try_into().unwrap()).unwrap();
            let mut flight = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut flight).unwrap();
            }
            wire.write_all(&flight).await.unwrap();
            while client.is_handshaking() {
                let mut buf = [0; 4096];
                let n = wire.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                let mut bytes = &buf[..n];
                while !bytes.is_empty() {
                    assert_ne!(client.read_tls(&mut bytes).unwrap(), 0);
                    client.process_new_packets().unwrap();
                }
            }
            flight.clear();
            client.writer().write_all(b"first").unwrap();
            client.writer().write_all(b"second").unwrap();
            while client.wants_write() {
                client.write_tls(&mut flight).unwrap();
            }
            wire.write_all(&flight).await.unwrap();
        };
        let (_, server) = tokio::join!(peer, accept(Memory::new(remote, 65536, usize::MAX), server));
        let mut server = server.unwrap();
        assert!(!server.h2);
        let io = &server.core.as_ref().unwrap().io;
        io.assert_drained();
        assert!(io.loans > io.completed);
        let mut data = [0; 11];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"firstsecond");
    })
    .await
    .unwrap();
}

fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

#[tokio::test]
async fn cancelled_receive_retains_partial_ciphertext_while_writing_and_updating_keys() {
    timeout(TIMEOUT, async {
        let (mut client, mut server) = pair(&version::TLS13, 8192, 7).await;
        client.write_all(b"question").await.unwrap();
        assert!(poll_once(client.flush()).is_pending());
        let mut data = [0; 8];
        for _ in 0..3 {
            assert!(poll_once(server.read(&mut data)).is_pending());
        }
        assert!(server.core.as_ref().unwrap().io.reading.is_some());
        server.write_all(b"answer").await.unwrap();
        server.flush().await.unwrap();
        client.read_exact(&mut data[..6]).await.unwrap();
        assert_eq!(&data[..6], b"answer");
        client.flush().await.unwrap();
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"question");

        let core = client.core.as_mut().unwrap();
        let Step::Write(write) = core.records.step(&mut core.io, &mut core.output, None).unwrap() else {
            panic!("expected traffic keys");
        };
        write.refresh_traffic_keys().unwrap();
        let before = core.io.completed;
        // Cancelling the caller cannot acknowledge the in-flight update or accept
        // its application data. A flush must resume the original control future.
        assert!(poll_once(client.write(b"discard")).is_pending());
        assert!(client.control.is_some());
        client.flush().await.unwrap();
        assert_eq!(client.core.as_ref().unwrap().io.completed, before + 1);
        client.write_all(b"new keys").await.unwrap();
        client.flush().await.unwrap();
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"new keys");
        server.write_all(b"response").await.unwrap();
        server.flush().await.unwrap();
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"response");
    })
    .await
    .unwrap();
}

fn exchange(
    tasks: &mut JoinSet<()>,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    byte: u8,
    expected: u8,
) {
    let (mut read, mut write) = split(stream);
    tasks.spawn(async move {
        write.write_all(&vec![byte; 96 * 1024]).await.unwrap();
        write.shutdown().await.unwrap();
    });
    tasks.spawn(async move {
        let mut payload = Vec::new();
        read.read_to_end(&mut payload).await.unwrap();
        assert_eq!(payload, vec![expected; 96 * 1024]);
    });
}

#[tokio::test]
async fn independent_halves_progress_under_simultaneous_backpressure() {
    timeout(TIMEOUT, async {
        for capacity in [31, 32768] {
            let (client, server) = pair(&version::TLS13, capacity, 257).await;
            let mut tasks = JoinSet::new();
            exchange(&mut tasks, client, 1, 2);
            exchange(&mut tasks, server, 2, 1);
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn handshake_cancellation_and_truncation_are_not_clean_shutdown() {
    timeout(TIMEOUT, async {
        let (config, _) = configs(&version::TLS13);
        let (left, mut right) = duplex(64);
        let io = Memory::new(left, 16, 5);
        let submitted = io.submitted.clone();
        assert!(poll_once(connect(io, config, DOMAIN.try_into().unwrap())).is_pending());
        assert_eq!(submitted.load(Ordering::Relaxed), 1);
        let mut prefix = Vec::new();
        right.read_to_end(&mut prefix).await.unwrap();
        assert_eq!(prefix.len(), 5);

        let (mut client, mut server) = pair(&version::TLS13, 1024, 37).await;
        client.write_all(b"intact").await.unwrap();
        client.flush().await.unwrap();
        client.write_all(&[1; 512]).await.unwrap();
        assert!(poll_once(client.flush()).is_pending());
        drop(client);
        let mut payload = Vec::new();
        let error = server.read_to_end(&mut payload).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(payload, b"intact");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn receive_window_appends_compacts_and_preserves_the_modified_prefix() {
    timeout(TIMEOUT, async {
        let (mut peer, wire) = duplex(65536);
        let mut io = Memory::new(wire, 8, 8);
        let mut input = Input::default();
        for (data, discard) in [(b"12345".as_slice(), 2), (b"678", 1), (b"9", 0)] {
            peer.write_all(data).await.unwrap();
            poll_fn(|cx| input.poll_more(&mut io, cx, false)).await.unwrap();
            input.discard(discard, false).unwrap();
        }
        assert!(io.appended);
        input
            .access(&mut io, |bytes| {
                assert_eq!(bytes, b"456789");
                bytes[0] = b'X';
                Ok(())
            })
            .unwrap();
        assert!(poll_once(poll_fn(|cx| input.poll_more(&mut io, cx, true))).is_pending());
        input
            .access(&mut io, |bytes| {
                assert_eq!(bytes, b"X56789");
                Ok(())
            })
            .unwrap();
        peer.write_all(b"!").await.unwrap();
        poll_fn(|cx| input.poll_more(&mut io, cx, true)).await.unwrap();
        input
            .access(&mut io, |bytes| {
                assert_eq!(bytes, b"X56789!");
                Ok(())
            })
            .unwrap();
        assert!(input.discard(8, false).is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn exhausted_windows_fail_without_republishing_or_spinning() {
    timeout(TIMEOUT, async {
        let (mut peer, wire) = duplex(65536);
        let mut io = Memory::new(wire, 32768, 256);
        let mut input = Input::default();
        peer.write_all(&vec![7; 65535]).await.unwrap();
        for _ in 0..2 {
            poll_fn(|cx| input.poll_more(&mut io, cx, false)).await.unwrap();
        }
        let error = poll_fn(|cx| input.poll_more(&mut io, cx, false)).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(io.reading.is_none());

        let mut output = Output::default();
        output
            .append(&mut io, |bytes| {
                if bytes.len() < 65536 {
                    return Ok(Err(65536));
                }
                bytes.fill(1);
                Ok(Ok(bytes.len()))
            })
            .unwrap();
        for required in [65537, usize::MAX] {
            let error = output.append(&mut io, |_| Ok(Err(required))).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        assert_eq!(io.submitted.load(Ordering::Relaxed), 0);
    })
    .await
    .unwrap();
}
