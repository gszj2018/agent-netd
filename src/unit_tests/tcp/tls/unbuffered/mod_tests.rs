use std::{
    collections::VecDeque,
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
    receive_loans: Arc<AtomicUsize>,
    completed: usize,
    writable_polls: usize,
    loans: usize,
    appended: bool,
    prefetch: bool,
    started: bool,
    held: bool,
    releases: usize,
    // Scripted completions, including a possible refill after the first slot is released.
    completed_reads: VecDeque<Vec<u8>>,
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
            receive_loans: Arc::default(),
            completed: 0,
            writable_polls: 0,
            loans: 0,
            appended: false,
            prefetch: false,
            started: false,
            held: false,
            releases: 0,
            completed_reads: VecDeque::new(),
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

    async fn start_traffic(&mut self, _: bool) -> io::Result<()> {
        self.started = true;
        Ok(())
    }

    fn prefetching(&self) -> bool {
        self.started && self.prefetch
    }

    fn stop_receiving(&mut self) {}

    fn poll_receive(&mut self, cx: &mut Context<'_>, range: Range<usize>) -> Poll<io::Result<usize>> {
        assert!(!range.is_empty());
        if !self.completed_reads.is_empty() {
            return Poll::Ready(Ok(self.try_receive(range)?.unwrap()));
        }
        assert_eq!(self.reading.get_or_insert_with(|| range.clone()), &range);
        self.appended |= range.start != 0;
        let mut buf = ReadBuf::new(&mut self.rx[range]);
        ready!(Pin::new(&mut self.wire).poll_read(cx, &mut buf))?;
        self.reading = None;
        self.held = !buf.filled().is_empty();
        Poll::Ready(Ok(buf.filled().len()))
    }

    fn try_receive(&mut self, range: Range<usize>) -> io::Result<Option<usize>> {
        assert!(self.prefetching() && self.reading.is_none());
        assert_eq!(range.start, 0);
        self.release_received();
        let Some(block) = self.completed_reads.pop_front() else {
            return Ok(None);
        };
        assert!(block.len() <= range.len());
        self.rx[..block.len()].copy_from_slice(&block);
        self.held = !block.is_empty();
        Ok(Some(block.len()))
    }

    fn received<R>(&mut self, access: impl FnOnce(&mut [u8]) -> R) -> io::Result<R> {
        assert!(self.reading.is_none() && self.held);
        self.receive_loans.fetch_add(1, Ordering::Relaxed);
        Ok(access(&mut self.rx))
    }

    fn release_received(&mut self) {
        assert!(self.prefetching() && self.reading.is_none());
        if std::mem::take(&mut self.held) {
            self.releases += 1;
            self.rx.fill(0xcc);
        }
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

    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writable_polls += 1;
        self.poll_sent(cx)
    }

    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(range) = self.sending.as_mut() else {
            return Poll::Ready(Ok(()));
        };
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
    pair_with_wire(version, capacity, chunk, 4096).await
}

async fn pair_with_wire(
    version: &'static SupportedProtocolVersion,
    capacity: usize,
    chunk: usize,
    wire: usize,
) -> (Client, Server) {
    let (client, server) = configs(version);
    let (left, right) = duplex(wire);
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
async fn aggregate_writes_encrypt_a_bounded_prefix_in_one_submission() {
    timeout(TIMEOUT, async {
        for version in [&version::TLS12, &version::TLS13] {
            let (mut client, mut server) = pair(version, 131072, usize::MAX).await;
            assert!(client.is_write_vectored());
            let payload: Vec<_> = (0..WRITE_BUDGET + 1).map(|i| i as u8).collect();
            let header = [0x73; 9];
            let mut expected = payload[..WRITE_BUDGET].to_vec();
            expected.extend_from_slice(&header);
            expected.extend_from_slice(&payload[..MAX_PLAINTEXT]);
            expected.extend_from_slice(&payload[..WRITE_BUDGET]);
            let send = async {
                let before = client.core.as_ref().unwrap().io.completed;
                assert_eq!(client.write_vectored(&[IoSlice::new(&[])]).await.unwrap(), 0);
                assert_eq!(client.write(&payload).await.unwrap(), WRITE_BUDGET);
                let parts = [
                    IoSlice::new(&[]),
                    IoSlice::new(&header),
                    IoSlice::new(&[]),
                    IoSlice::new(&payload[..MAX_PLAINTEXT]),
                ];
                assert_eq!(
                    client.write_vectored(&parts).await.unwrap(),
                    header.len() + MAX_PLAINTEXT
                );
                let parts = [IoSlice::new(&payload[..13]), IoSlice::new(&payload[13..])];
                assert_eq!(client.write_vectored(&parts).await.unwrap(), WRITE_BUDGET);
                client.flush().await.unwrap();
                let io = &client.core.as_ref().unwrap().io;
                io.assert_drained();
                assert_eq!(io.completed - before, 3);
            };
            let mut received = vec![0; expected.len()];
            let (_, result) = tokio::join!(send, server.read_exact(&mut received));
            result.unwrap();
            assert_eq!(received, expected);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vectored_progress_resumes_at_the_segment_limit_and_flush_observes_a_late_failure() {
    timeout(TIMEOUT, async {
        let (mut client, mut server) = pair(&version::TLS13, 131072, usize::MAX).await;
        let bytes: Vec<_> = (0..70u8).collect();
        let mut parts = vec![IoSlice::new(&[]); 80];
        parts.extend(bytes.chunks(1).map(IoSlice::new));
        let first = client.write_vectored(&parts).await.unwrap();
        assert_eq!(first, 64);
        let mut rest = parts.as_mut_slice();
        IoSlice::advance_slices(&mut rest, first);
        assert_eq!(client.write_vectored(rest).await.unwrap(), bytes.len() - first);
        client.flush().await.unwrap();
        let mut received = [0; 70];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received.as_slice(), bytes);

        assert_eq!(client.write(b"accepted").await.unwrap(), 8);
        drop(server);
        assert_eq!(client.flush().await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flush_waits_for_completion_but_only_a_write_after_cancellation_checks_the_slot() {
    timeout(TIMEOUT, async {
        let (mut client, mut server) = pair(&version::TLS13, 32768, usize::MAX).await;
        let io = &server.core.as_ref().unwrap().io;
        let (before, completed) = (io.writable_polls, io.completed);
        server.write_all(b"first").await.unwrap();
        assert!(poll_once(server.flush()).is_pending());
        let io = &server.core.as_ref().unwrap().io;
        assert_eq!(io.writable_polls, before);
        assert_eq!(io.completed, completed);

        server.write_all(b"second").await.unwrap();
        assert_eq!(server.core.as_ref().unwrap().io.writable_polls, before + 1);
        server.flush().await.unwrap();
        server.write_all(b"third").await.unwrap();
        server.flush().await.unwrap();
        let io = &server.core.as_ref().unwrap().io;
        io.assert_drained();
        assert_eq!(io.completed, completed + 3);
        assert_eq!(io.writable_polls, before + 1);
        let mut received = [0; 16];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"firstsecondthird");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn flush_checks_writability_between_spill_chunks_but_not_after_the_last_submission() {
    timeout(TIMEOUT, async {
        let (mut peer, wire) = duplex(64);
        let mut io = Memory::new(wire, 4, usize::MAX);
        let mut output = Output::default();
        let data = b"abcdef";
        output
            .buffer(|dst| {
                if dst.len() < data.len() {
                    return Ok(Err(data.len()));
                }
                dst.copy_from_slice(data);
                Ok(Ok(data.len()))
            })
            .unwrap();
        // Each chunk reaches the wire one poll before its completion is reported.
        assert!(poll_once(poll_fn(|cx| output.poll_flush(&mut io, cx))).is_pending());
        assert_eq!(io.writable_polls, 1);
        assert!(poll_once(poll_fn(|cx| output.poll_flush(&mut io, cx))).is_pending());
        assert_eq!(io.writable_polls, 2);
        poll_fn(|cx| output.poll_flush(&mut io, cx)).await.unwrap();
        io.assert_drained();
        assert_eq!(io.completed, 2);
        assert_eq!(io.writable_polls, 2);
        let mut received = [0; 6];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, data);
    })
    .await
    .unwrap();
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
async fn a_full_read_releases_consumed_ciphertext_but_keeps_unoffered_records() {
    timeout(TIMEOUT, async {
        for version in [&version::TLS12, &version::TLS13] {
            let (mut client, mut server) = pair(version, 32768, usize::MAX).await;
            server.core.as_mut().unwrap().io.prefetch = true;
            client.write_all(b"first").await.unwrap();
            client.write_all(b"second").await.unwrap();
            client.flush().await.unwrap();

            let mut data = [0; 5];
            server.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"first");
            let core = server.core.as_ref().unwrap();
            assert!(core.records.input.has_data() && core.io.held);
            assert_eq!(core.io.releases, 0);

            // The rest of the second record is plaintext, independent of the poisoned slot.
            server.read_exact(&mut data[..1]).await.unwrap();
            assert_eq!(data[0], b's');
            let io = &server.core.as_ref().unwrap().io;
            assert!(!io.held);
            assert_eq!(io.releases, 1);
            server.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"econd");
            assert_eq!(server.core.as_ref().unwrap().io.releases, 1);
        }
    })
    .await
    .unwrap();
}

// Capture real application ciphertext so the tests control native completion boundaries,
// independently of TLS record boundaries and of the duplex stream's read sizes.
async fn ciphertext(client: &mut Client, server: &mut Server, data: &[u8]) -> Vec<u8> {
    assert_eq!(client.write(data).await.unwrap(), data.len());
    let len = client.core.as_ref().unwrap().io.sending.as_ref().unwrap().len();
    client.flush().await.unwrap();
    let mut block = vec![0; len];
    let io = &mut server.core.as_mut().unwrap().io;
    io.wire.read_exact(&mut block).await.unwrap();
    io.prefetch = true;
    block
}

#[tokio::test]
async fn batch_extends_once_across_ready_blocks_and_preserves_a_split_record_on_a_miss() {
    timeout(TIMEOUT, async {
        for version in [&version::TLS12, &version::TLS13] {
            for split in [0, 7] {
                let (mut client, mut server) = pair(version, 32768, usize::MAX).await;
                let mut first = ciphertext(&mut client, &mut server, b"one").await;
                let second = ciphertext(&mut client, &mut server, b"two").await;
                first.extend_from_slice(&second[..split]);
                let third = ciphertext(&mut client, &mut server, b"three").await;
                let io = &mut server.core.as_mut().unwrap().io;
                io.completed_reads.extend([first, second[split..].to_vec(), third]);
                let mut data = [0; 64];
                let n = server.read(&mut data).await.unwrap();
                assert_eq!(&data[..n], b"onetwo");
                assert_eq!(server.core.as_ref().unwrap().io.completed_reads.len(), 1);
                let n = server.read(&mut data).await.unwrap();
                assert_eq!(&data[..n], b"three");
                assert!(server.core.as_ref().unwrap().io.reading.is_none());

                let mut first = ciphertext(&mut client, &mut server, b"four").await;
                let last = ciphertext(&mut client, &mut server, b"five").await;
                first.extend_from_slice(&last[..split]);
                server.core.as_mut().unwrap().io.completed_reads.push_back(first);
                let n = server.read(&mut data).await.unwrap();
                assert_eq!(&data[..n], b"four");
                let core = server.core.as_ref().unwrap();
                assert!(!core.records.input.waiting() && core.io.reading.is_none());
                server.write_all(b"ack").await.unwrap();
                server.flush().await.unwrap();
                client.read_exact(&mut data[..3]).await.unwrap();
                assert_eq!(&data[..3], b"ack");
                assert!(poll_once(server.read(&mut data)).is_pending());
                client
                    .core
                    .as_mut()
                    .unwrap()
                    .io
                    .wire
                    .write_all(&last[split..])
                    .await
                    .unwrap();
                let n = server.read(&mut data).await.unwrap();
                assert_eq!(&data[..n], b"five");
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cross_block_batches_share_record_and_byte_budgets() {
    timeout(TIMEOUT, async {
        let (mut client, mut server) = pair_with_wire(&version::TLS13, 131072, usize::MAX, 131072).await;
        let loans = server.core.as_ref().unwrap().io.receive_loans.clone();
        let mut blocks = [Vec::new(), Vec::new()];
        for byte in 0..10 {
            blocks[usize::from(byte >= 5)].extend(ciphertext(&mut client, &mut server, &[byte]).await);
        }
        server.core.as_mut().unwrap().io.completed_reads.extend(blocks);
        let mut data = vec![0; 2 * READ_BUDGET];
        let before = loans.load(Ordering::Relaxed);
        let n = server.read(&mut data).await.unwrap();
        assert_eq!(&data[..n], &[0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(loans.load(Ordering::Relaxed) - before, 2);
        let n = server.read(&mut data).await.unwrap();
        assert_eq!(&data[..n], &[8, 9]);
        assert_eq!(loans.load(Ordering::Relaxed) - before, 3);

        let first = ciphertext(&mut client, &mut server, &vec![1; 2 * MAX_PLAINTEXT]).await;
        let second = ciphertext(&mut client, &mut server, &vec![2; 3 * MAX_PLAINTEXT]).await;
        server.core.as_mut().unwrap().io.completed_reads.extend([first, second]);
        let before = loans.load(Ordering::Relaxed);
        let n = server.read(&mut data).await.unwrap();
        assert_eq!(n, READ_BUDGET);
        assert_eq!(loans.load(Ordering::Relaxed) - before, 2);
        assert!(data[..2 * MAX_PLAINTEXT].iter().all(|&b| b == 1));
        assert!(data[2 * MAX_PLAINTEXT..n].iter().all(|&b| b == 2));
        let n = server.read(&mut data).await.unwrap();
        assert_eq!(n, MAX_PLAINTEXT);
        assert!(data[..n].iter().all(|&b| b == 2));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn prefetched_key_update_preserves_progress_and_allows_a_reverse_write() {
    timeout(TIMEOUT, async {
        let (mut client, mut server) = pair(&version::TLS13, 32768, usize::MAX).await;
        let first = ciphertext(&mut client, &mut server, b"before").await;
        let core = client.core.as_mut().unwrap();
        let Step::Write(write) = core.records.step(&mut core.io).unwrap() else {
            panic!("expected traffic keys");
        };
        write.refresh_traffic_keys().unwrap();
        assert!(poll_once(client.write(b"discard")).is_pending());
        client.flush().await.unwrap();

        // Only the control flight is in the second completion. The peer sends no more data yet.
        let io = &mut server.core.as_mut().unwrap().io;
        let mut update = vec![0; 4096];
        let len = io.wire.read(&mut update).await.unwrap();
        assert_ne!(len, 0);
        update.truncate(len);
        io.completed_reads.extend([first, update]);
        let mut data = [0; 64];
        let n = server.read(&mut data).await.unwrap();
        assert_eq!(&data[..n], b"before");
        server.write_all(b"ack").await.unwrap();
        server.flush().await.unwrap();
        client.read_exact(&mut data[..3]).await.unwrap();
        assert_eq!(&data[..3], b"ack");
        client.write_all(b"after").await.unwrap();
        client.flush().await.unwrap();
        server.read_exact(&mut data[..5]).await.unwrap();
        assert_eq!(&data[..5], b"after");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn prefetched_errors_and_close_follow_already_delivered_plaintext() {
    timeout(TIMEOUT, async {
        for expected in [
            Some(io::ErrorKind::UnexpectedEof),
            Some(io::ErrorKind::InvalidData),
            None,
        ] {
            let (mut client, mut server) = pair(&version::TLS13, 32768, usize::MAX).await;
            let first = ciphertext(&mut client, &mut server, b"intact").await;
            let io = &mut server.core.as_mut().unwrap().io;
            let mut next = Vec::new();
            match expected {
                Some(io::ErrorKind::UnexpectedEof) => {}
                Some(_) => next.extend_from_slice(&[0xff, 3, 3, 0, 1, 0]),
                None => {
                    client.shutdown().await.unwrap();
                    io.wire.read_to_end(&mut next).await.unwrap();
                }
            }
            io.completed_reads.extend([first, next]);
            let mut data = [0; 64];
            let n = server.read(&mut data).await.unwrap();
            assert_eq!(&data[..n], b"intact");
            assert_eq!(server.read_error.as_ref().map(io::Error::kind), expected);
            match expected {
                Some(kind) => assert_eq!(server.read(&mut data).await.unwrap_err().kind(), kind),
                None => assert_eq!(server.read(&mut data).await.unwrap(), 0),
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_split_record_rejoins_a_full_prefetch_without_losing_the_following_records() {
    timeout(TIMEOUT, async {
        for version in [&version::TLS12, &version::TLS13] {
            let (mut client, mut server) = pair_with_wire(version, 131072, usize::MAX, 131072).await;
            server.core.as_mut().unwrap().io.prefetch = true;
            let payload: Vec<_> = (0..65536).map(|n| (n % 251) as u8).collect();
            let mut received = vec![0; payload.len()];
            client.core.as_mut().unwrap().io.chunk = 13;
            client.write_all(&payload).await.unwrap();
            assert!(poll_once(client.flush()).is_pending());
            assert!(poll_once(server.read(&mut received)).is_pending());
            client.core.as_mut().unwrap().io.chunk = usize::MAX;
            client.flush().await.unwrap();
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reads_batch_only_ready_records_and_preserve_a_later_error() {
    timeout(TIMEOUT, async {
        for version in [&version::TLS12, &version::TLS13] {
            let (mut client, mut server) = pair(version, 32768, usize::MAX).await;
            for byte in 0..10 {
                client.write_all(&[byte; 4]).await.unwrap();
            }
            client.flush().await.unwrap();
            let loans = server.core.as_ref().unwrap().io.receive_loans.clone();
            let before = loans.load(Ordering::Relaxed);
            let mut target = [0; 128];
            let count = server.read(&mut target).await.unwrap();
            assert_eq!(count, 8 * 4);
            assert_eq!(loans.load(Ordering::Relaxed) - before, 1);
            for (index, record) in target[..count].as_chunks::<4>().0.iter().enumerate() {
                assert_eq!(record, &[index as u8; 4]);
            }

            // The read budget left two records in the window. A write must not consume them.
            assert!(server.core.as_ref().unwrap().records.input.has_data());
            server.write_all(b"ack").await.unwrap();
            server.flush().await.unwrap();
            let mut reply = [0; 3];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ack");
            assert_eq!(loans.load(Ordering::Relaxed) - before, 1);

            server.read_exact(&mut target[..1]).await.unwrap();
            assert_eq!(target[0], 8);
            let count = server.read(&mut target).await.unwrap();
            assert_eq!(&target[..count], &[8, 8, 8, 9, 9, 9, 9]);

            client.write_all(b"intact").await.unwrap();
            client.flush().await.unwrap();
            let wire = &mut client.core.as_mut().unwrap().io.wire;
            wire.write_all(&[0xff, 3, 3, 0, 1, 0]).await.unwrap();
            let before = loans.load(Ordering::Relaxed);
            let count = server.read(&mut target).await.unwrap();
            assert_eq!(&target[..count], b"intact");
            assert_eq!(loans.load(Ordering::Relaxed) - before, 1);
            assert_eq!(
                server.read(&mut target).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_client_loan_ends_at_a_partial_record_and_close_follows_its_plaintext() {
    timeout(TIMEOUT, async {
        for version in [&version::TLS12, &version::TLS13] {
            let (mut client, mut server) = pair(version, 32768, usize::MAX).await;
            // Drain any session tickets before measuring the next application flight.
            server.write_all(b"ready").await.unwrap();
            server.flush().await.unwrap();
            let mut data = [0; 32];
            client.read_exact(&mut data[..5]).await.unwrap();
            assert_eq!(&data[..5], b"ready");
            let io = &mut client.core.as_mut().unwrap().io;
            io.prefetch = true;
            let loans = io.receive_loans.clone();
            let before = loans.load(Ordering::Relaxed);
            for part in [b"one".as_slice(), b"two", b"three", b"four"] {
                server.write_all(part).await.unwrap();
            }
            server.shutdown().await.unwrap();

            let n = client.read(&mut data[..7]).await.unwrap();
            assert_eq!(&data[..n], b"onetwot");
            assert_eq!(loans.load(Ordering::Relaxed) - before, 1);
            let n = client.read(&mut data).await.unwrap();
            assert_eq!(&data[..n], b"hreefour");
            assert_eq!(loans.load(Ordering::Relaxed) - before, 2);
            assert_eq!(client.read(&mut data).await.unwrap(), 0);
            assert_eq!(loans.load(Ordering::Relaxed) - before, 2);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn read_driven_key_update_is_sent_once_before_resuming_the_batch() {
    timeout(TIMEOUT, async {
        let (mut client, mut server) = pair(&version::TLS13, 32768, usize::MAX).await;
        let core = server.core.as_mut().unwrap();
        let Step::Write(write) = core.records.step(&mut core.io).unwrap() else {
            panic!("expected traffic keys");
        };
        write.refresh_traffic_keys().unwrap();
        let before = core.io.completed;
        client.write_all(b"one").await.unwrap();
        client.write_all(b"two").await.unwrap();
        client.flush().await.unwrap();

        let mut data = [0; 32];
        assert!(poll_once(server.read(&mut data)).is_pending());
        assert!(server.control.is_some());
        let n = server.read(&mut data).await.unwrap();
        assert_eq!(&data[..n], b"onetwo");
        assert_eq!(server.core.as_ref().unwrap().io.completed - before, 1);
        server.write_all(b"reply").await.unwrap();
        server.flush().await.unwrap();
        client.read_exact(&mut data[..5]).await.unwrap();
        assert_eq!(&data[..5], b"reply");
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
        let mut transport = Memory::new(remote, 65536, usize::MAX);
        transport.prefetch = true;
        let (_, server) = tokio::join!(peer, accept(transport, server));
        let mut server = server.unwrap();
        assert!(!server.h2);
        let io = &server.core.as_ref().unwrap().io;
        io.assert_drained();
        assert!(io.loans > io.completed);
        let mut data = [0; 11];
        server.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"firstsecond");
        assert!(!server.core.as_ref().unwrap().io.held);
    })
    .await
    .unwrap();
}

fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

#[derive(Default)]
struct Signal(AtomicUsize);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[tokio::test]
async fn cached_relay_wakes_the_current_halves_without_an_extra_owner_per_poll() {
    timeout(TIMEOUT, async {
        let (_client, mut server) = pair(&version::TLS13, 32768, usize::MAX).await;
        let old = Arc::<Signal>::default();
        let reader = Arc::<Signal>::default();
        let writer = Arc::<Signal>::default();
        let old_waker = Waker::from(old.clone());
        let read_waker = Waker::from(reader.clone());
        let write_waker = Waker::from(writer.clone());
        let mut read_cx = Context::from_waker(&read_waker);
        let mut write_cx = Context::from_waker(&write_waker);
        let waiters = server.waiters.clone();
        let owners = Arc::strong_count(&waiters);
        let park = |_: &mut Core<Memory, UnbufferedServerConnection>, _: &mut Context<'_>| {
            assert_eq!(Arc::strong_count(&waiters), owners);
            Poll::<io::Result<Option<()>>>::Pending
        };
        assert!(
            server
                .poll_io(&mut Context::from_waker(&old_waker), false, park)
                .is_pending()
        );
        assert!(server.poll_io(&mut read_cx, false, park).is_pending());
        // The transport can wake both halves before returning Pending to the writer.
        assert!(
            server
                .poll_io::<()>(&mut write_cx, true, |_, cx| {
                    assert_eq!(Arc::strong_count(&waiters), owners);
                    cx.waker().wake_by_ref();
                    Poll::Pending
                })
                .is_pending()
        );
        assert_eq!(old.0.load(Ordering::Relaxed), 0);
        assert_eq!(reader.0.load(Ordering::Relaxed), 1);
        assert_eq!(writer.0.load(Ordering::Relaxed), 1);

        // A ready repoll clears only its own registration. Failure wakes the other half.
        assert!(server.poll_io(&mut read_cx, false, park).is_pending());
        assert!(server.poll_io(&mut write_cx, true, park).is_pending());
        assert!(matches!(
            server.poll_io(&mut read_cx, false, |_, _| Poll::Ready(Ok(Some(())))),
            Poll::Ready(Ok(()))
        ));
        server.relay.wake_by_ref();
        assert_eq!(reader.0.load(Ordering::Relaxed), 1);
        assert_eq!(writer.0.load(Ordering::Relaxed), 2);
        assert!(server.poll_io(&mut write_cx, true, park).is_pending());
        assert!(matches!(
            server.poll_io::<()>(&mut read_cx, false, |_, _| Poll::Ready(Err(invalid()))),
            Poll::Ready(Err(_))
        ));
        assert_eq!(reader.0.load(Ordering::Relaxed), 1);
        assert_eq!(writer.0.load(Ordering::Relaxed), 3);
    })
    .await
    .unwrap();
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
        let Step::Write(write) = core.records.step(&mut core.io).unwrap() else {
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
