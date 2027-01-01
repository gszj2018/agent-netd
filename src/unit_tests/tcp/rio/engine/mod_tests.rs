use super::*;

use std::{
    future::poll_fn,
    pin::pin,
    task::{Context, Waker},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    relay::is_connection_closed,
    tcp::{
        ProtocolEncoder, ProtocolRead, ProtocolWrite, Stream, TransferError, protocol::MAX_MESSAGE,
        tls::unbuffered::TlsTransport,
    },
    unit_test_kit::support::{expect_protocol_bytes, rio_settings},
};

use super::super::{
    stream::{RioListener, RioStream},
    tls::slots::RioBuffers,
};

const BUFFER_SIZE: u32 = 16 * 1024;

#[test]
fn successful_sends_must_cover_the_submitted_length() {
    check_send_length(8, 8).unwrap();
    assert_eq!(check_send_length(8, 0).unwrap_err().kind(), io::ErrorKind::WriteZero);
    assert_eq!(check_send_length(8, 7).unwrap_err().kind(), io::ErrorKind::Other);
}

async fn listener_and_worker(slots: u32) -> (RioListener, Worker) {
    let worker = Worker::start(slots, rio_settings(BUFFER_SIZE)).await.unwrap();
    let listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    (listener, worker)
}

// Once the stream is dropped, only the worker owns its I/O state. Unlike Scope::wait,
// this also orders the next worker command after the old connection's retirement.
async fn wait_for_retirement(state: std::sync::Weak<super::super::stream::IoState>) {
    while state.strong_count() != 0 {
        tokio::task::yield_now().await;
    }
}

async fn socket_pairs(listener: &mut RioListener, service: &Client) -> (TcpStream, RioStream, RioStream, TcpStream) {
    let (client, accepted) = tokio::join!(TcpStream::connect(listener.local_addr()), listener.accept());
    let downstream = accepted.unwrap().0;
    let scope = downstream.scope();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (outbound, peer) = tokio::join!(service.connect(&scope, target.local_addr().unwrap()), target.accept());
    (client.unwrap(), downstream, outbound.unwrap(), peer.unwrap().0)
}

#[tokio::test]
async fn worker_can_join_before_live_streams_and_setup_waiters_resume() {
    timeout(Duration::from_secs(5), async {
        let (mut listener, mut worker) = listener_and_worker(1).await;
        let service = worker.client();
        let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr()), listener.accept());
        let _peer = peer.unwrap();
        let mut stream = accepted.unwrap().0;
        let scope = stream.scope();
        let _permit = service.connecting.acquire().await.unwrap();
        let mut connecting = pin!(service.connect(&scope, listener.local_addr()));
        let mut read = pin!(stream.receive_byte());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(connecting.as_mut().poll(&mut cx).is_pending());
        assert!(read.as_mut().poll(&mut cx).is_pending());
        worker.begin_shutdown();
        worker.begin_shutdown();
        worker.stopped().await;
        worker.shutdown().await.unwrap();
        assert!(connecting.await.is_err());
        assert!(read.await.is_err());
        scope.wait().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rio_transfers_after_protocol_io_and_preserves_half_close() {
    timeout(Duration::from_secs(10), async {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.depth = 4;
        settings.queue_size = 16; // Two sockets with four receive and four send requests each.
        let worker = Worker::start(1, settings).await.unwrap();
        let service = worker.client();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (mut client, mut downstream, mut outbound, mut target) = socket_pairs(&mut listener, &service).await;
        // Each exact read must leave the first application bytes in the socket for the pipeline.
        client.write_all(b"handshakeearly").await.unwrap();
        downstream
            .receive_exact(9, |bytes| assert_eq!(bytes, b"handshake"))
            .await
            .unwrap();
        target.write_all(b"okinitial").await.unwrap();
        expect_protocol_bytes(&mut outbound, b"ok").await;
        let request: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
        let response: Vec<u8> = (0..256 * 1024).map(|i| (i % 239) as u8).collect();
        downstream
            .send_encoded(5, |out| {
                out.put_array(*b"re");
                out.put_slice(b"ady");
            })
            .await
            .unwrap();
        outbound
            .send_encoded(8, |out| out.put_array(*b"upstream"))
            .await
            .unwrap();
        let mut transfer = service.transfer(downstream, outbound).await.unwrap();
        let exchange_client = async {
            let mut ready = [0; 5];
            client.read_exact(&mut ready).await.unwrap();
            assert_eq!(&ready, b"ready");
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut data = Vec::new();
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, [b"initial".as_slice(), &response].concat());
        };
        let exchange_target = async {
            let mut upstream = [0; 8];
            target.read_exact(&mut upstream).await.unwrap();
            assert_eq!(&upstream, b"upstream");
            let mut data = Vec::new();
            target.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, [b"early".as_slice(), &request].concat());
            target.write_all(&response).await.unwrap();
            target.shutdown().await.unwrap();
        };
        let (outcome, (), ()) = tokio::join!(transfer.wait(), exchange_client, exchange_target);
        outcome.result.unwrap();
        assert_eq!(outcome.stats.client_to_target, (5 + request.len()) as u64);
        assert_eq!(outcome.stats.target_to_client, (7 + response.len()) as u64);
        drop(listener);
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

async fn exchange(
    client: impl AsyncRead + AsyncWrite + Unpin,
    target: impl AsyncRead + AsyncWrite + Unpin,
    length: usize,
) {
    // Distinguish every block, including swaps separated by a multiple of 64 KiB.
    let request: Vec<u8> = (0u64..).flat_map(u64::to_le_bytes).take(length).collect();
    let response: Vec<u8> = request.iter().map(|byte| !byte).collect();
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut target_read, mut target_write) = tokio::io::split(target);
    let send_client = async {
        client_write.write_all(&request).await.unwrap();
        client_write.shutdown().await.unwrap();
    };
    let send_target = async {
        target_write.write_all(&response).await.unwrap();
        target_write.shutdown().await.unwrap();
    };
    let receive_client = async {
        let mut data = Vec::new();
        client_read.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, response);
    };
    let receive_target = async {
        let mut data = Vec::new();
        target_read.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, request);
    };
    tokio::join!(send_client, send_target, receive_client, receive_target);
}

#[tokio::test]
async fn shared_queue_transfers_concurrent_sessions_with_backpressure() {
    timeout(Duration::from_secs(15), async {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.depth = 8;
        let worker = Worker::start(2, settings).await.unwrap();
        let service = worker.client();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (client_a, downstream_a, outbound_a, target_a) = socket_pairs(&mut listener, &service).await;
        let (client_b, downstream_b, outbound_b, target_b) = socket_pairs(&mut listener, &service).await;
        for socket in [&client_a, &target_a, &client_b, &target_b] {
            socket2::SockRef::from(socket)
                .set_recv_buffer_size(BUFFER_SIZE as usize)
                .unwrap();
        }
        let mut a = service.transfer(downstream_a, outbound_a).await.unwrap();
        let mut b = service.transfer(downstream_b, outbound_b).await.unwrap();
        let (a, b, (), ()) = tokio::join!(
            a.wait(),
            b.wait(),
            exchange(client_a, target_a, 512 * 1024),
            exchange(client_b, target_b, 256 * 1024)
        );
        a.result.unwrap();
        b.result.unwrap();
        assert_eq!(a.stats.client_to_target, 512 * 1024);
        assert_eq!(a.stats.target_to_client, 512 * 1024);
        assert_eq!(b.stats.client_to_target, 256 * 1024);
        assert_eq!(b.stats.target_to_client, 256 * 1024);
        drop(listener);
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn busy_queue_allows_new_connections_cancellation_and_shutdown() {
    async fn run(stop_worker: bool) {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.depth = 8;
        // The second session can afford full depth but starts below the watermark.
        settings.max_buffers = 32;
        settings.low_watermark = 16;
        settings.batch_size = 2;
        settings.completion_budget = 3;
        let worker = Worker::start(2, settings).await.unwrap();
        let service = worker.client();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (mut client, downstream, outbound, mut target) = socket_pairs(&mut listener, &service).await;
        let scope = downstream.scope();
        let mut active = service.transfer(downstream, outbound).await.unwrap();
        client.write_all(b"ready").await.unwrap();
        let mut ready = [0; 5];
        target.read_exact(&mut ready).await.unwrap();
        assert_eq!(&ready, b"ready");
        // A single reverse response must not wait for more completions or a half-close.
        target.write_all(b"!").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'!');

        let traffic = async {
            let data = [42; 4096];
            let mut received = [0; 4096];
            loop {
                client.write_all(&data).await.unwrap();
                target.read_exact(&mut received).await.unwrap();
                assert_eq!(received, data);
            }
        };
        let other = async {
            let (client, downstream, outbound, target) = socket_pairs(&mut listener, &service).await;
            let mut transfer = service.transfer(downstream, outbound).await.unwrap();
            let (outcome, ()) = tokio::join!(transfer.wait(), exchange(client, target, 65537));
            outcome.result.unwrap();
        };
        tokio::select! {
            _ = traffic => unreachable!(),
            () = other => {}
        }
        if stop_worker {
            // Stop with the busy session still open, before the waiter resumes.
            worker.shutdown().await.unwrap();
            assert!(matches!(active.wait().await.result, Err(TransferError::Cancelled)));
        } else {
            active.cancel();
            assert!(matches!(active.wait().await.result, Err(TransferError::Cancelled)));
            worker.shutdown().await.unwrap();
        }
        scope.wait().await;
        drop((client, target, listener));
    }

    for stop_worker in [false, true] {
        timeout(Duration::from_secs(15), run(stop_worker)).await.unwrap();
    }
}

#[tokio::test]
async fn failed_handoff_drains_the_second_streams_protocol_receive() {
    timeout(Duration::from_secs(10), async {
        let (mut listener, worker) = listener_and_worker(1).await;
        let service = worker.client();
        let (client, downstream, mut outbound, mut target) = socket_pairs(&mut listener, &service).await;
        let scope = downstream.scope();
        // Keep the receive pending while the write confirms that the worker processed the requests.
        tokio::select! {
            biased;
            result = outbound.receive_byte() => panic!("unexpected input: {result:?}"),
            () = std::future::ready(()) => {}
        }
        outbound.send_encoded(1, |out| out.put_u8(b'x')).await.unwrap();
        assert_eq!(target.read_u8().await.unwrap(), b'x');
        let mut transfer = service.transfer(downstream, outbound).await.unwrap();
        let outcome = transfer.wait().await;
        assert!(matches!(outcome.result, Err(TransferError::General(e)) if e.kind() == io::ErrorKind::InvalidInput));
        scope.wait().await;
        drop((client, target, listener));
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn completed_unconsumed_reads_reject_handoff_and_release_the_pool() {
    async fn leave_unread_byte(stream: &mut RioStream, peer: &mut TcpStream) {
        struct Completion(tokio::sync::Notify);
        impl std::task::Wake for Completion {
            fn wake(self: Arc<Self>) {
                self.0.notify_one();
            }
        }

        // Wait for the worker's completion without polling the cancelled read again.
        let completion = Arc::new(Completion(tokio::sync::Notify::new()));
        let waker = Waker::from(completion.clone());
        assert!(
            pin!(stream.receive_byte())
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        peer.write_all(b"!").await.unwrap();
        completion.0.notified().await;
    }

    timeout(Duration::from_secs(10), async {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.max_buffers = 4;
        let worker = Worker::start(1, settings).await.unwrap();
        let service = worker.client();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (client, downstream, mut outbound, mut target) = socket_pairs(&mut listener, &service).await;
        let scope = downstream.scope();
        leave_unread_byte(&mut outbound, &mut target).await;
        let mut transfer = service.transfer(downstream, outbound).await.unwrap();
        assert!(matches!(
            transfer.wait().await.result,
            Err(TransferError::General(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
        scope.wait().await;
        drop((client, target));

        // Reserving both pairs requires all registrations from the failed transfer to be reusable.
        let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr()), listener.accept());
        let mut peer = peer.unwrap();
        let mut stream = accepted.unwrap().0;
        let scope = stream.scope();
        leave_unread_byte(&mut stream, &mut peer).await;
        assert!(matches!(
            stream.io.prepare_tls(&stream.lease).await,
            Err(TransferError::General(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
        assert_eq!(stream.receive_byte().await.unwrap(), b'!');
        stream.io.prepare_tls(&stream.lease).await.unwrap();
        leave_unread_byte(&mut stream, &mut peer).await;
        assert!(matches!(
            RioBuffers::new(&mut stream).await,
            Err(TransferError::General(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
        assert_eq!(stream.receive_byte().await.unwrap(), b'!');
        drop(RioBuffers::new(&mut stream).await.unwrap());
        let state = Arc::downgrade(&stream.io);
        drop((stream, peer, listener));
        scope.wait().await;
        wait_for_retirement(state).await;
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_released_tls_view_cannot_transfer_its_draining_socket() {
    timeout(Duration::from_secs(5), async {
        let (mut listener, worker) = listener_and_worker(1).await;
        let service = worker.client();
        let (mut client, mut downstream, outbound, _target) = socket_pairs(&mut listener, &service).await;
        let state = Arc::downgrade(&downstream.io);
        downstream.io.prepare_tls(&downstream.lease).await.unwrap();
        drop(RioBuffers::new(&mut downstream).await.unwrap());
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        let mut transfer = service.transfer(downstream, outbound).await.unwrap();
        assert!(matches!(
            transfer.wait().await.result,
            Err(TransferError::General(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
        assert_ne!(state.strong_count(), 0);
        client.shutdown().await.unwrap();
        wait_for_retirement(state).await;
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancellation_drains_completions_and_releases_session_capacity() {
    timeout(Duration::from_secs(10), async {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.depth = 8;
        settings.max_buffers = 4;
        let worker = Worker::start(1, settings).await.unwrap();
        let service = worker.client();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        for _ in 0..2 {
            let (mut client, downstream, outbound, mut target) = socket_pairs(&mut listener, &service).await;
            let scope = downstream.scope();
            // Both pairs are leased. A third connection fails, but handoff needs no more buffers.
            let extra = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let error = service.connect(&scope, extra.local_addr().unwrap()).await.unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(windows_sys::Win32::Networking::WinSock::WSAENOBUFS)
            );
            let mut transfer = service.transfer(downstream, outbound).await.unwrap();
            client.write_all(b"partial").await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            target.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"partial");
            // EOF confirms the forward send completion was dequeued before cancellation.
            transfer.cancel();
            let outcome = transfer.wait().await;
            assert!(matches!(outcome.result, Err(TransferError::Cancelled)));
            assert!(
                pin!(scope.wait())
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
        }
        let (client, downstream, outbound, target) = socket_pairs(&mut listener, &service).await;
        let scope = downstream.scope();
        let abandoned = service.transfer(downstream, outbound).await.unwrap();
        drop(abandoned);
        scope.wait().await;
        drop((client, target, listener));
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn connection_closure_ends_both_directions() {
    timeout(Duration::from_secs(10), async {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.depth = 8;
        let worker = Worker::start(1, settings).await.unwrap();
        let service = worker.client();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        for downstream_closed in [false, true] {
            let (client, downstream, outbound, target) = socket_pairs(&mut listener, &service).await;
            let scope = downstream.scope();
            let mut transfer = service.transfer(downstream, outbound).await.unwrap();
            let (mut sender, mut receiver) = if downstream_closed {
                (target, client)
            } else {
                (client, target)
            };
            sender.write_all(b"delivered").await.unwrap();
            sender.shutdown().await.unwrap();
            let mut data = Vec::new();
            receiver.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"delivered");
            receiver.set_zero_linger().unwrap();
            drop(receiver);
            let outcome = transfer.wait().await;
            let error = outcome.result.unwrap_err();
            assert!(
                matches!(&error, TransferError::General(e) if is_connection_closed(e)),
                "{error:?}"
            );
            assert!(
                pin!(scope.wait())
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
        }
        drop(listener);
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn protocol_io_switches_to_ciphertext_slots_after_cancelled_reads() {
    timeout(Duration::from_secs(20), async {
        let (mut listener, worker) = listener_and_worker(1).await;
        let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr()), listener.accept());
        let mut peer = peer.unwrap();
        let (mut stream, _) = accepted.unwrap();
        let scope = stream.scope();
        stream.send_encoded(4, |out| out.put_array(*b"head")).await.unwrap();
        stream
            .send_encoded(6, |out| {
                out.put_u8(b'a');
                out.put_slice(b"bc");
                out.put_u8(b'd');
                out.put_slice(b"ef");
            })
            .await
            .unwrap();
        let mut message = [0; 10];
        peer.read_exact(&mut message).await.unwrap();
        assert_eq!(&message, b"headabcdef");
        for _ in 0..3 {
            tokio::select! {
                biased;
                result = stream.receive_byte() => panic!("unexpected input: {result:?}"),
                () = std::future::ready(()) => {}
            }
        }
        peer.write_all(b"!bodytls").await.unwrap();
        assert_eq!(stream.receive_byte().await.unwrap(), b'!');
        let mut decoded = 0;
        stream
            .receive_exact(4, |bytes| {
                decoded += 1;
                assert_eq!(bytes, b"body");
            })
            .await
            .unwrap();
        assert_eq!(decoded, 1);
        stream.io.prepare_tls(&stream.lease).await.unwrap();
        let mut slots = RioBuffers::new(&mut stream).await.unwrap();
        let mut received = Vec::new();
        while received.len() < 3 {
            let limit = 3 - received.len();
            let count = poll_fn(|cx| slots.poll_receive(cx, limit)).await.unwrap();
            assert_ne!(count, 0);
            slots
                .received(|bytes| received.extend_from_slice(&bytes[..count]))
                .unwrap();
        }
        assert_eq!(received, b"tls");
        for byte in b"ok" {
            slots.outgoing(|bytes| bytes[0] = *byte).unwrap();
            slots.submit(1).unwrap();
            poll_fn(|cx| slots.poll_sent(cx)).await.unwrap();
        }
        poll_fn(|cx| slots.poll_shutdown(cx)).await.unwrap();
        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"ok");
        peer.shutdown().await.unwrap();
        assert_eq!(poll_fn(|cx| slots.poll_receive(cx, 1)).await.unwrap(), 0);
        drop(slots);
        drop((stream, peer, listener));
        scope.wait().await;
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_preparation_reserves_the_last_pair_and_drains_before_and_after_activation() {
    timeout(Duration::from_secs(10), async {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.max_buffers = 4;
        settings.low_watermark = 4;
        let worker = Worker::start(1, settings).await.unwrap();
        let mut listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr();
        let (peer, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let stream = accepted.unwrap().0;
        let scope = stream.scope();
        stream.io.prepare_tls(&stream.lease).await.unwrap();
        let (_other, rejected) = tokio::join!(TcpStream::connect(address), listener.accept());
        assert!(pool::resource_shortage(&rejected.unwrap_err()));
        let state = Arc::downgrade(&stream.io);
        drop((stream, peer));
        scope.wait().await;
        wait_for_retirement(state).await;

        for eof in [false, true] {
            let (peer, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
            let mut peer = peer.unwrap();
            let mut stream = accepted.unwrap().0;
            let scope = stream.scope();
            if eof {
                peer.shutdown().await.unwrap();
                assert_eq!(
                    stream.receive_byte().await.unwrap_err().kind(),
                    io::ErrorKind::UnexpectedEof
                );
            } else {
                peer.write_all(b"!\x01\x02\x03\x04\x05").await.unwrap();
                assert_eq!(stream.receive_byte().await.unwrap(), b'!');
            }
            stream.send_encoded(6, |out| out.put_array(*b"method")).await.unwrap();
            stream.io.prepare_tls(&stream.lease).await.unwrap();
            stream.send_encoded(2, |out| out.put_array(*b"ok")).await.unwrap();
            let mut view = RioBuffers::new(&mut stream).await.unwrap();
            let mut reply = [0; 8];
            peer.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"methodok");
            if eof {
                assert_eq!(poll_fn(|cx| view.poll_receive(cx, 1)).await.unwrap(), 0);
            } else {
                for expected in 1..=5 {
                    assert_eq!(poll_fn(|cx| view.poll_receive(cx, 1)).await.unwrap(), 1);
                    view.received(|bytes| assert_eq!(bytes[0], expected)).unwrap();
                    view.release_received();
                }
                let mut cx = Context::from_waker(Waker::noop());
                assert!(view.poll_receive(&mut cx, 64).is_pending());
            }
            drop(view);
            scope.wait().await;
            let state = Arc::downgrade(&stream.io);
            drop((stream, peer));
            wait_for_retirement(state).await;
        }
        drop(listener);
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn request_queue_failure_returns_both_ordinary_buffers() {
    use std::time::Instant;

    use super::{
        super::resources::{CompletionQueue, Event, NativeRequest, registered_socket, update_connect_context},
        connection::Connection,
        pool::BufferPool,
    };

    let mut settings = rio_settings(BUFFER_SIZE);
    settings.max_buffers = 4;
    settings.depth = 4;
    settings.queue_size = 4; // One RQ would need eight slots, independently of the pool limit.
    let api = Api::load().unwrap();
    let mut pool = BufferPool::new(api, settings);
    let port = Arc::new(CompletionPort::new().unwrap());
    let mut cq = CompletionQueue::new(api, port.clone(), settings.queue_size).unwrap();
    let (commands, _receiver) = mpsc::channel(1);
    let client = Client {
        control: Arc::new(Control {
            port: port.clone(),
            wake_pending: AtomicBool::new(false),
            wake_failed: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
        }),
        commands,
        connecting: Arc::new(Semaphore::new(1)),
        buffer_size: settings.buffer_size,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = registered_socket(socket2::Domain::IPV4).unwrap();
    let request = NativeRequest::connect(port.clone(), &socket, listener.local_addr().unwrap()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match port.wait(1000).unwrap() {
            Event::Native { token, result } => {
                assert_eq!(token, request.token());
                request.complete(Some(&socket), result).unwrap();
                break;
            }
            Event::Timeout if Instant::now() < deadline => continue,
            _ => panic!("expected ConnectEx completion"),
        }
    }
    update_connect_context(&socket).unwrap();
    let ticket = client.scope().ticket().unwrap();
    let result = Connection::new(&mut cq, &mut pool, settings.depth, 1, socket, &client, ticket);
    assert_eq!(
        result.err().unwrap().raw_os_error(),
        Some(windows_sys::Win32::Networking::WinSock::WSAENOBUFS)
    );
    let _pairs = [pool.connection().unwrap(), pool.connection().unwrap()];
}

#[tokio::test]
async fn drop_completes_the_final_write_without_waiting_for_a_silent_read() {
    timeout(Duration::from_secs(10), async {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.max_buffers = 4;
        let worker = Worker::start(1, settings).await.unwrap();
        let mut listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        for _ in 0..3 {
            let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr()), listener.accept());
            let mut peer = peer.unwrap();
            let mut stream = accepted.unwrap().0;
            let scope = stream.scope();
            assert!(
                pin!(stream.receive_byte())
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            stream
                .send_encoded(10, |out| {
                    out.put_array(*b"last");
                    out.put_slice(b" reply");
                })
                .await
                .unwrap();
            let state = Arc::downgrade(&stream.io);
            drop(stream);
            scope.close();
            scope.wait().await;
            let mut bytes = Vec::new();
            peer.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"last reply");
            assert_ne!(state.strong_count(), 0);
            peer.write_all(b"discarded after FIN").await.unwrap();
            peer.shutdown().await.unwrap();
            wait_for_retirement(state).await;
        }
        drop(listener);
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn draining_connections_keep_their_buffers_until_eof_or_service_stop() {
    timeout(Duration::from_secs(5), async {
        let mut settings = rio_settings(BUFFER_SIZE);
        settings.max_buffers = 4;
        let worker = Worker::start(1, settings).await.unwrap();
        let mut listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let address = listener.local_addr();
        let mut held = Vec::new();
        for _ in 0..2 {
            let (peer, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
            let mut peer = peer.unwrap();
            let stream = accepted.unwrap().0;
            let state = Arc::downgrade(&stream.io);
            let scope = stream.scope();
            drop(stream);
            scope.close();
            scope.wait().await;
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            held.push((peer, state));
        }
        let (_peer, rejected) = tokio::join!(TcpStream::connect(address), listener.accept());
        assert!(pool::resource_shortage(&rejected.unwrap_err()));
        let (mut peer, state) = held.pop().unwrap();
        peer.shutdown().await.unwrap();
        wait_for_retirement(state).await;
        let (peer, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let _peer = peer.unwrap();
        let refused = accepted.unwrap().0;
        let state = Arc::downgrade(&refused.io);
        refused.abort();
        wait_for_retirement(state).await;
        // The remaining silent peer must not delay service shutdown until the read deadline.
        worker.shutdown().await.unwrap();
        assert_eq!(held[0].1.strong_count(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordinary_io_reuses_fixed_buffers_across_different_operation_sizes() {
    timeout(Duration::from_secs(10), async {
        let worker = Worker::start(1, rio_settings(1024)).await.unwrap();
        let service = worker.client();
        let scope = service.scope();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (stream, peer) = tokio::join!(service.connect(&scope, target.local_addr().unwrap()), target.accept());
        let mut stream = stream.unwrap();
        let mut peer = peer.unwrap().0;
        let payload: Vec<u8> = (0..2 * BUFFER_SIZE as usize + 3).map(|i| (i % 251) as u8).collect();
        let exchange_stream = async {
            stream.send_encoded(5, |out| out.put_array(*b"first")).await.unwrap();
            for message in payload.chunks(MAX_MESSAGE) {
                stream
                    .send_encoded(message.len(), |out| out.put_slice(message))
                    .await
                    .unwrap();
            }
            stream.send_encoded(4, |out| out.put_array(*b"last")).await.unwrap();
            poll_fn(|cx| stream.io.poll_shutdown(cx, &stream.lease.control))
                .await
                .unwrap();
            expect_protocol_bytes(&mut stream, &payload).await;
            assert_eq!(
                stream.receive_byte().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        };
        let exchange_peer = async {
            let mut bytes = Vec::new();
            peer.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, [b"first".as_slice(), &payload, b"last"].concat());
            peer.write_all(&payload).await.unwrap();
            peer.shutdown().await.unwrap();
        };
        tokio::join!(exchange_stream, exchange_peer);
        drop(stream);
        scope.wait().await;
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordinary_streams_share_queue_and_recover_scope_resources() {
    timeout(Duration::from_secs(10), async {
        let worker = Worker::start(1, rio_settings(BUFFER_SIZE)).await.unwrap();
        let service = worker.client();
        let scope = service.scope();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut pairs = Vec::new();
        for index in 0..4 {
            let (stream, peer) = tokio::join!(service.connect(&scope, target.local_addr().unwrap()), target.accept());
            let mut stream = stream.unwrap();
            if index == 0 {
                // Keep a pending receive while creating additional request queues.
                assert!(
                    timeout(Duration::from_millis(20), stream.receive_exact(16, |_| ()))
                        .await
                        .is_err()
                );
                assert!(matches!(
                    stream.io.prepare_tls(&stream.lease).await,
                    Err(TransferError::General(e)) if e.kind() == io::ErrorKind::InvalidInput
                ));
            }
            pairs.push((stream, peer.unwrap().0));
        }
        let (mut stream, mut peer) = pairs.pop().unwrap();
        stream.io.prepare_tls(&stream.lease).await.unwrap();
        let mut slots = RioBuffers::new(&mut stream).await.unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(slots.poll_receive(&mut cx, 3).is_pending());
        slots.outgoing(|bytes| bytes[..3].copy_from_slice(b"one")).unwrap();
        slots.submit(3).unwrap();
        let mut first = [0; 3];
        peer.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"one");
        peer.write_all(b"two").await.unwrap();
        poll_fn(|cx| slots.poll_sent(cx)).await.unwrap();
        let mut received = Vec::new();
        while received.len() < 3 {
            let count = poll_fn(|cx| slots.poll_receive(cx, 3 - received.len())).await.unwrap();
            assert_ne!(count, 0);
            slots
                .received(|bytes| received.extend_from_slice(&bytes[..count]))
                .unwrap();
        }
        assert_eq!(received, b"two");
        drop(slots);
        drop((stream, peer));
        for (stream, peer) in &mut pairs {
            assert!(
                timeout(Duration::from_millis(20), stream.receive_exact(16, |_| ()))
                    .await
                    .is_err()
            );
            peer.write_all(b"response").await.unwrap();
            expect_protocol_bytes(stream, b"res").await;
            peer.shutdown().await.unwrap();
            expect_protocol_bytes(stream, b"ponse").await;
            assert_eq!(
                stream.receive_byte().await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
            // EOF on read leaves the opposite direction usable, even with several RQs.
            let payload = vec![42; 2 * BUFFER_SIZE as usize + 3];
            let send = async {
                for message in payload.chunks(MAX_MESSAGE) {
                    stream
                        .send_encoded(message.len(), |out| out.put_slice(message))
                        .await
                        .unwrap();
                }
                poll_fn(|cx| stream.io.poll_shutdown(cx, &stream.lease.control))
                    .await
                    .unwrap();
            };
            let receive = async {
                let mut received = Vec::new();
                peer.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, payload);
            };
            tokio::join!(send, receive);
        }
        scope.close();
        scope.wait().await;
        drop(pairs);
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
