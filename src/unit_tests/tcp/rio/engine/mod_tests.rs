use super::*;

use std::{
    future::poll_fn,
    io::IoSlice,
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
    tcp::{ProtocolRead, ProtocolWrite, tls::unbuffered::TlsTransport},
    unit_test_kit::support::expect_protocol_bytes,
};

use super::super::{
    stream::{RioListener, RioStream},
    tls::slots::RioBuffers,
};

const BUFFER_SIZE: u32 = 16 * 1024;
const QUEUE_SIZE: u32 = 10_000;

async fn listener_and_worker(slots: u32) -> (RioListener, Worker) {
    let worker = Worker::start(slots, BUFFER_SIZE, QUEUE_SIZE).await.unwrap();
    let listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    (listener, worker)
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
async fn rio_transfers_after_protocol_io_and_preserves_half_close() {
    timeout(Duration::from_secs(10), async {
        let (mut listener, worker) = listener_and_worker(1).await;
        let service = worker.client();
        let (mut client, mut downstream, mut outbound, mut target) = socket_pairs(&mut listener, &service).await;
        // An abandoned larger read may complete before the exact protocol read.
        // Its unconsumed suffix must be transferred in order, not discarded.
        assert!(
            timeout(
                Duration::from_millis(20),
                downstream.receive(14, |_| panic!("unexpected data"))
            )
            .await
            .is_err()
        );
        client.write_all(b"handshakeearly").await.unwrap();
        downstream
            .receive_exact(9, |bytes| assert_eq!(bytes, b"handshake"))
            .await
            .unwrap();
        downstream
            .send_segments(&mut [IoSlice::new(b"re"), IoSlice::new(b"ady")])
            .await
            .unwrap();
        downstream.flush_protocol().await.unwrap();
        let mut ready = [0; 5];
        client.read_exact(&mut ready).await.unwrap();
        assert_eq!(&ready, b"ready");
        outbound.send_segments(&mut [IoSlice::new(b"upstream")]).await.unwrap();
        outbound.flush_protocol().await.unwrap();
        let mut upstream = [0; 8];
        target.read_exact(&mut upstream).await.unwrap();
        assert_eq!(&upstream, b"upstream");
        target.write_all(b"okinitial").await.unwrap();
        expect_protocol_bytes(&mut outbound, b"ok").await;
        let request: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
        let response: Vec<u8> = (0..256 * 1024).map(|i| (i % 239) as u8).collect();
        let mut transfer = service.transfer(downstream, outbound).await.unwrap();
        let exchange_client = async {
            client.write_all(&request).await.unwrap();
            client.shutdown().await.unwrap();
            let mut data = Vec::new();
            client.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, [b"initial".as_slice(), &response].concat());
        };
        let exchange_target = async {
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
    let request: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
    let response: Vec<u8> = (0..length).map(|i| (i % 239) as u8).collect();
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
        let (mut listener, worker) = listener_and_worker(2).await;
        let service = worker.client();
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
async fn cancellation_drains_completions_and_releases_session_capacity() {
    timeout(Duration::from_secs(10), async {
        let (mut listener, worker) = listener_and_worker(1).await;
        let service = worker.client();
        for _ in 0..2 {
            let (mut client, downstream, outbound, mut target) = socket_pairs(&mut listener, &service).await;
            let scope = downstream.scope();
            let mut transfer = service.transfer(downstream, outbound).await.unwrap();
            client.write_all(b"partial").await.unwrap();
            client.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            target.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"partial");
            // EOF confirms the forward send completion was dequeued before cancellation.
            transfer.cancel();
            let outcome = transfer.wait().await;
            outcome.result.unwrap();
            assert_eq!(outcome.stats.client_to_target, 7);
            assert_eq!(outcome.stats.target_to_client, 0);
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
async fn connection_closure_ends_both_directions_with_completed_counts() {
    timeout(Duration::from_secs(10), async {
        let (mut listener, worker) = listener_and_worker(1).await;
        let service = worker.client();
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
            assert!(is_connection_closed(&error), "{error:?}");
            assert_eq!(outcome.stats.client_to_target, if downstream_closed { 0 } else { 9 });
            assert_eq!(outcome.stats.target_to_client, if downstream_closed { 9 } else { 0 });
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
async fn protocol_fields_span_tiny_buffers_and_switch_to_ciphertext_slots() {
    timeout(Duration::from_secs(20), async {
        for capacity in [1, 4, BUFFER_SIZE] {
            let worker = Worker::start(1, capacity, QUEUE_SIZE).await.unwrap();
            let mut listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr()), listener.accept());
            let mut peer = peer.unwrap();
            let (mut stream, _) = accepted.unwrap();
            let scope = stream.scope();
            let mut encoded = 0;
            stream
                .send_encoded(4, |bytes| {
                    encoded += 1;
                    bytes.copy_from_slice(b"head");
                    Ok(bytes.len())
                })
                .await
                .unwrap();
            stream
                .send_segments(&mut [
                    IoSlice::new(b"a"),
                    IoSlice::new(b"bc"),
                    IoSlice::new(b"d"),
                    IoSlice::new(b"ef"),
                ])
                .await
                .unwrap();
            stream.flush_protocol().await.unwrap();
            assert_eq!(encoded, 1);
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
            let mut slots = RioBuffers::new(stream).unwrap();
            let mut offset = 0;
            let mut received = Vec::new();
            while received.len() < 3 {
                let end = slots.capacity().min(3);
                let count = poll_fn(|cx| slots.poll_receive(cx, offset..end)).await.unwrap();
                assert_ne!(count, 0);
                offset += count;
                slots
                    .received(|bytes| {
                        received.extend_from_slice(&bytes[offset - count..offset]);
                        assert_eq!(&bytes[..offset], &received[received.len() - offset..]);
                    })
                    .unwrap();
                if offset == end {
                    offset = 0;
                }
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
            assert_eq!(poll_fn(|cx| slots.poll_receive(cx, 0..1)).await.unwrap(), 0);
            drop((slots, peer, listener));
            scope.wait().await;
            worker.shutdown().await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordinary_io_reuses_fixed_buffers_across_different_operation_sizes() {
    timeout(Duration::from_secs(10), async {
        let worker = Worker::start(1, BUFFER_SIZE, QUEUE_SIZE).await.unwrap();
        let service = worker.client();
        let scope = service.scope();
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (stream, peer) = tokio::join!(service.connect(&scope, target.local_addr().unwrap()), target.accept());
        let mut stream = stream.unwrap();
        let mut peer = peer.unwrap().0;
        let payload: Vec<u8> = (0..2 * BUFFER_SIZE as usize + 3).map(|i| (i % 251) as u8).collect();
        let exchange_stream = async {
            stream.send_segments(&mut [IoSlice::new(b"first")]).await.unwrap();
            stream.flush_protocol().await.unwrap();
            let (first, rest) = payload.split_at(3);
            stream
                .send_segments(&mut [IoSlice::new(first), IoSlice::new(rest)])
                .await
                .unwrap();
            stream.send_segments(&mut [IoSlice::new(b"last")]).await.unwrap();
            poll_fn(|cx| stream.io.poll_shutdown(cx, &stream.lease.control))
                .await
                .unwrap();
            expect_protocol_bytes(&mut stream, first).await;
            expect_protocol_bytes(&mut stream, rest).await;
            stream.receive(1, |bytes| assert!(bytes.is_empty())).await.unwrap();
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
        let worker = Worker::start(1, BUFFER_SIZE, QUEUE_SIZE).await.unwrap();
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
                    timeout(Duration::from_millis(20), stream.receive(16, |_| ()))
                        .await
                        .is_err()
                );
                assert!(RioBuffers::new(&mut stream).is_err());
            }
            pairs.push((stream, peer.unwrap().0));
        }
        let (stream, mut peer) = pairs.pop().unwrap();
        let mut slots = RioBuffers::new(stream).unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(slots.poll_receive(&mut cx, 0..3).is_pending());
        slots.outgoing(|bytes| bytes[..3].copy_from_slice(b"one")).unwrap();
        slots.submit(3).unwrap();
        let mut first = [0; 3];
        peer.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"one");
        peer.write_all(b"two").await.unwrap();
        poll_fn(|cx| slots.poll_sent(cx)).await.unwrap();
        let mut offset = 0;
        while offset < 3 {
            let count = poll_fn(|cx| slots.poll_receive(cx, offset..3)).await.unwrap();
            assert_ne!(count, 0);
            offset += count;
        }
        slots.received(|bytes| assert_eq!(&bytes[..3], b"two")).unwrap();
        drop((slots, peer));
        for (stream, peer) in &mut pairs {
            assert!(
                timeout(Duration::from_millis(20), stream.receive(16, |_| ()))
                    .await
                    .is_err()
            );
            peer.write_all(b"response").await.unwrap();
            expect_protocol_bytes(stream, b"res").await;
            peer.shutdown().await.unwrap();
            expect_protocol_bytes(stream, b"ponse").await;
            stream.receive(1, |bytes| assert!(bytes.is_empty())).await.unwrap();
            // EOF on read leaves the opposite direction usable, even with several RQs.
            let payload = vec![42; 2 * BUFFER_SIZE as usize + 3];
            let send = async {
                stream.send_segments(&mut [IoSlice::new(&payload)]).await.unwrap();
                stream.flush_protocol().await.unwrap();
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
