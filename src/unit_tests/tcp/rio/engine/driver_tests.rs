use super::*;
use std::{
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::{Semaphore, oneshot},
    time::timeout,
};

use crate::{
    tcp::{
        ProtocolEncoder, ProtocolWrite, Stream,
        rio::{resources::CompletionPort, tls::slots::RioBuffers},
        tls::unbuffered::TlsTransport,
    },
    unit_test_kit::support::rio_settings,
};

// Keep native completion processing under test control. Even an immediately successful send
// remains in flight until dequeued, so expiry never depends on the host TCP send buffer size.
async fn connected() -> (Engine, RioStream, tokio::net::TcpStream) {
    let mut settings = rio_settings(1024);
    settings.max_buffers = 4;
    let control = Arc::new(Control {
        port: Arc::new(CompletionPort::new().unwrap()),
        wake_pending: AtomicBool::new(false),
        wake_failed: AtomicBool::new(false),
        stopping: AtomicBool::new(false),
    });
    let (commands, receiver) = mpsc::channel(1);
    let mut engine = Engine::new(Api::load().unwrap(), control.clone(), settings, receiver).unwrap();
    let client = Client {
        control,
        commands,
        connecting: Arc::new(Semaphore::new(1)),
        buffer_size: settings.buffer_size,
    };
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (result, reply) = oneshot::channel();
    let ticket = client.scope().ticket().unwrap();
    let permit = client.connecting.clone().acquire_owned().await.unwrap();
    engine.connect(target.local_addr().unwrap(), client, ticket, permit, result);
    let Event::Native { token, result } = engine.control.port.wait(3000).unwrap() else {
        panic!("expected ConnectEx completion");
    };
    engine.complete_native(token, result).unwrap();
    let stream = reply.await.unwrap().unwrap().delivered();
    (engine, stream, target.accept().await.unwrap().0)
}

async fn dequeue_one(engine: &mut Engine) {
    while engine.process_completions(1).unwrap().count == 0 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn expiry_and_stop_retire_pending_writes_and_reads_only_after_completion() {
    timeout(Duration::from_secs(15), async {
        for reads in [false, true] {
            for stop in [false, true] {
                let (mut engine, mut stream, mut peer) = connected().await;
                let id = stream.lease.id;
                let scope = stream.scope();
                stream.send_encoded(4, |out| out.put_array(*b"tail")).await.unwrap();
                if stop {
                    engine.process_control().unwrap(); // Handoff with a native write already in flight.
                }
                drop(stream);
                scope.close();
                engine.process_control().unwrap();
                scope.wait().await;
                let write_deadline = engine.connections[&id].deadline().unwrap();
                let deadline = if reads {
                    dequeue_one(&mut engine).await;
                    let deadline = engine.connections[&id].deadline().unwrap();
                    assert!(deadline >= write_deadline);
                    for _ in 0..2 {
                        peer.write_all(b"discard").await.unwrap();
                        dequeue_one(&mut engine).await;
                        assert_eq!(engine.connections[&id].deadline(), Some(deadline));
                    }
                    deadline
                } else {
                    write_deadline
                };
                let _spare = engine.pool.connection().unwrap();
                if stop {
                    engine.control.stop();
                    engine.process_control().unwrap();
                } else {
                    engine.expire(deadline);
                }
                assert!(engine.deadlines.0.is_empty());
                assert!(engine.connections[&id].pending());
                assert!(engine.pool.connection().is_err());
                dequeue_one(&mut engine).await;
                assert!(engine.connections.is_empty());
                let _reused = engine.pool.connection().unwrap();
            }
        }
    })
    .await
    .unwrap();
}

fn control_reply<T>(engine: &mut Engine, request: impl Future<Output = T>) -> T {
    let mut request = pin!(request);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(request.as_mut().poll(&mut cx).is_pending());
    engine.process_control().unwrap();
    let Poll::Ready(result) = request.poll(&mut cx) else {
        panic!("worker did not answer TLS request");
    };
    result
}

#[tokio::test]
async fn tls_handoff_drains_both_ciphertext_slots_and_reuses_prefetch_storage() {
    timeout(Duration::from_secs(10), async {
        for silent in [false, true] {
            let (mut engine, mut stream, mut peer) = connected().await;
            let scope = stream.scope();
            let id = stream.lease.id;
            control_reply(&mut engine, stream.io.prepare_tls(&stream.lease)).unwrap();
            let mut view = control_reply(&mut engine, RioBuffers::new(&mut stream)).unwrap();
            if silent {
                // A TLS stop is not a native EOF. The outstanding prefetch must become the drain read.
                view.stop_receiving();
            } else {
                peer.write_all(b"a").await.unwrap();
                dequeue_one(&mut engine).await;
                assert_eq!(view.try_receive(1).unwrap(), Some(1));
                // Keep the first slot in the view and the second in the worker's received queue.
                peer.write_all(b"b").await.unwrap();
                dequeue_one(&mut engine).await;
            }
            for bytes in [b"one", b"two"] {
                view.outgoing(|output| output[..3].copy_from_slice(bytes)).unwrap();
                view.submit(3).unwrap();
                if silent && bytes == b"one" {
                    engine.process_control().unwrap();
                }
            }
            drop(view);
            scope.close();
            if !silent {
                engine.process_control().unwrap();
            }
            // In the silent case the first completion, not the control wakeup, sees the handoff.
            dequeue_one(&mut engine).await;
            scope.wait().await;
            dequeue_one(&mut engine).await;
            let mut reply = Vec::new();
            peer.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"onetwo");
            assert!(engine.pool.connection().is_err());
            peer.write_all(b"x").await.unwrap();
            dequeue_one(&mut engine).await;
            assert!(engine.connections[&id].pending());
            if silent {
                stream.abort();
                engine.process_control().unwrap();
                assert!(engine.deadlines.0.is_empty());
            } else {
                peer.shutdown().await.unwrap();
            }
            dequeue_one(&mut engine).await;
            assert!(engine.connections.is_empty());
            assert!(engine.deadlines.0.is_empty());
            let _reused = [engine.pool.connection().unwrap(), engine.pool.connection().unwrap()];
        }
    })
    .await
    .unwrap();
}

#[test]
fn drain_deadlines_replace_expire_and_cancel_independently() {
    let now = Instant::now();
    let mut deadlines = Deadlines::default();
    let early = now + Duration::from_micros(1500);
    let late = now + Duration::from_secs(2);
    for id in 1..=3 {
        deadlines.update(id, None, Some(early));
    }
    deadlines.update(1, Some(early), Some(late));
    deadlines.update(2, Some(early), None);
    assert_eq!(deadlines.wait_ms(now), 2);
    assert_eq!(deadlines.pop_expired(now), None);
    assert_eq!(deadlines.wait_ms(early), 0);
    assert_eq!(deadlines.pop_expired(early), Some(3));
    assert_eq!(deadlines.pop_expired(early), None);
    assert_eq!(deadlines.wait_ms(early), 1000);
    assert_eq!(deadlines.pop_expired(late), Some(1));
    assert_eq!(deadlines.pop_expired(late), None);
}

#[test]
fn a_transfer_run_preserves_both_sockets_in_order_and_stops_at_the_first_foreign_record() {
    let records = [17, 23, 17, 17, 31, 23].map(|socket| RIORESULT {
        SocketContext: socket,
        ..Default::default()
    });
    let run = transfer_run(records[0], &records[1..], [17, 23]);
    assert!(run.map(|record| record.SocketContext).eq([17, 23, 17, 17]));
}

#[test]
fn short_batches_continue_until_the_record_budget_is_exhausted() {
    let mut settings = rio_settings(1024);
    settings.batch_size = 4;
    settings.completion_budget = 7;
    let mut batches = [(4, 4), (3, 1), (2, 2)].into_iter();
    drain_completions(settings, |limit| {
        let (expected_limit, count) = batches.next().unwrap();
        assert_eq!(limit, expected_limit);
        Ok(Batch {
            count,
            yield_now: false,
        })
    })
    .unwrap();
    assert!(batches.next().is_none());
}

#[test]
fn an_empty_queue_or_control_wakeup_ends_the_round() {
    for (count, yield_now) in [(0, false), (3, true)] {
        let mut batches = [
            Batch {
                count: 1,
                yield_now: false,
            },
            Batch { count, yield_now },
        ]
        .into_iter();
        drain_completions(rio_settings(1024), |_| Ok(batches.next().unwrap())).unwrap();
        assert!(batches.next().is_none());
    }
}

#[test]
fn a_later_dequeue_error_ends_the_round() {
    let mut calls = 0;
    let error = drain_completions(rio_settings(1024), |_| {
        calls += 1;
        if calls > 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Batch {
            count: 1,
            yield_now: false,
        })
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(calls, 2);
}
