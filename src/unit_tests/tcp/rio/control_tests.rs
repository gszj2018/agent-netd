use super::*;

use std::{
    fs,
    future::poll_fn,
    io::IoSlice,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::{net::TcpListener, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{
    audit::{AuditLog, SessionContext},
    config::{load_config, runtime::RuntimeConfig},
    socks5,
    tcp::{ProtocolWrite, Session},
    unit_test_kit::support::{rio_settings, sample_config, sample_policy, write_config_file},
};

use super::super::{
    RioConnector, RioSession,
    engine::Worker,
    resources::{Api, RegisteredBuffer},
    stream::IoState,
};

// No native worker: the test chooses precisely when each published request completes.
fn controlled_client() -> (Client, mpsc::Receiver<Command>) {
    let (commands, receiver) = mpsc::channel(1);
    let client = Client {
        control: Arc::new(Control {
            port: Arc::new(CompletionPort::new().unwrap()),
            wake_pending: AtomicBool::new(false),
            wake_failed: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
        }),
        commands,
        connecting: Arc::new(Semaphore::new(1)),
        buffer_size: 64,
    };
    (client, receiver)
}

fn controlled_stream(client: &Client, id: usize) -> (RioStream, RegisteredBuffer) {
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), client.buffer_size).unwrap();
    let io = Arc::new(IoState::new(client.buffer_size, buffer.share()));
    let lease = Lease::new(id, client.control.clone());
    let address = "127.0.0.1:0".parse().unwrap();
    (
        RioStream::new(lease, client.scope(), address, address, io).delivered(),
        buffer,
    )
}

fn controlled_session(client: Client) -> RioSession {
    RioSession {
        connector: RioConnector {
            scope: client.scope(),
            client,
        },
        active: None,
    }
}

#[tokio::test]
async fn transfer_distinguishes_a_reset_during_either_write_from_a_relay_reset() {
    for failing in [None, Some(0), Some(1)] {
        let (client, mut commands) = controlled_client();
        let (mut left, _left_buffer) = controlled_stream(&client, 1);
        let (mut right, _right_buffer) = controlled_stream(&client, 2);
        let states = [left.io.clone(), right.io.clone()];
        let closed = [left.lease.close.clone(), right.lease.close.clone()];
        let mut cx = Context::from_waker(Waker::noop());
        for stream in [&mut left, &mut right] {
            let mut slices = [IoSlice::new(b"reply")];
            assert!(matches!(
                pin!(stream.send_segments(&mut slices)).poll(&mut cx),
                Poll::Ready(Ok(()))
            ));
        }
        let mut session = controlled_session(client);
        session.track_downstream(&left);
        let mut stats = TransferStats::default();
        let mut handoff = pin!(session.transfer(left, right, &mut stats));
        assert!(handoff.as_mut().poll(&mut cx).is_pending());
        for state in &states {
            assert_eq!(state.take_requests().write, Some(5));
        }
        if let Some(index) = failing {
            states[index].fail(io::ErrorKind::ConnectionReset.into());
            assert!(
                matches!(handoff.poll(&mut cx), Poll::Ready(Err(TransferError::Handoff(e))) if e.kind() == io::ErrorKind::ConnectionReset)
            );
            assert!(closed.iter().all(|signal| signal.get() == CloseRequest::Drain));
            assert!(commands.is_empty());
        } else {
            states[1].sent();
            assert!(handoff.as_mut().poll(&mut cx).is_pending());
            assert!(commands.is_empty());
            states[0].sent();
            assert!(handoff.as_mut().poll(&mut cx).is_pending());
            let Command::Transfer { result, .. } = commands.try_recv().unwrap() else {
                panic!("missing transfer command");
            };
            let outcome = TransferResult {
                result: Err(TransferError::General(io::ErrorKind::ConnectionReset.into())),
                stats: TransferStats::default(),
            };
            assert!(result.send(Ok(outcome)).is_ok());
            assert!(
                matches!(handoff.poll(&mut cx), Poll::Ready(Err(TransferError::General(e))) if e.kind() == io::ErrorKind::ConnectionReset)
            );
        }
    }
}

fn session_config(root: &std::path::Path) -> Arc<RuntimeConfig> {
    let mut main = sample_config();
    main["policy"]["file"] = root.join("policy.yaml").to_str().unwrap().into();
    let mut policy = sample_policy();
    policy["udp"]["enabled"] = true.into();
    write_config_file(&root.join("config.yaml"), &yaml_serde::to_string(&main).unwrap());
    write_config_file(&root.join("policy.yaml"), &yaml_serde::to_string(&policy).unwrap());
    load_config(&root.join("config.yaml")).unwrap().into_config()
}

fn serve(
    client: Client,
    stream: RioStream,
    config: Arc<RuntimeConfig>,
    audit: AuditLog,
    stop: CancellationToken,
    slots: Arc<Semaphore>,
) -> impl Future<Output = ()> {
    let tcp = controlled_session(client);
    let context = SessionContext {
        session_id: 1,
        generation: config.generation,
        client: stream.peer_addr(),
    };
    socks5::serve(stream, context, config, audit, stop, slots, tcp)
}

#[tokio::test]
async fn udp_control_read_observes_a_late_reply_failure_and_releases_the_association() {
    timeout(Duration::from_secs(5), async {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let config = session_config(&root);
        let path = root.join("audit.log");
        let (audit, writer) = AuditLog::start(fs::File::create(&path).unwrap());
        let stop = CancellationToken::new();
        let (client, _commands) = controlled_client();
        let (stream, _buffer) = controlled_stream(&client, 1);
        let io = stream.io.clone();
        let slots = Arc::new(Semaphore::new(1));
        let mut session = pin!(serve(client, stream, config, audit, stop, slots.clone()));
        let mut packet = &[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0][..];
        loop {
            let requests = poll_fn(|cx| {
                assert!(session.as_mut().poll(cx).is_pending());
                let requests = io.take_requests();
                if requests.read.is_some() || requests.write.is_some() {
                    Poll::Ready(requests)
                } else {
                    Poll::Pending
                }
            })
            .await;
            if packet.is_empty() {
                assert_eq!(requests.write, Some(10));
                assert_eq!(requests.read, Some(1));
                assert_eq!(slots.available_permits(), 0);
                break;
            }
            if let Some(length) = requests.write {
                assert_eq!(length, 2);
                io.sent();
            }
            let (field, rest) = packet.split_at(requests.read.unwrap() as usize);
            packet = rest;
            let mut input = RegisteredBuffer::new(Api::load().unwrap(), 64).unwrap();
            input.bytes_mut()[..field.len()].copy_from_slice(field);
            io.received(Some((input.share(), 0..field.len())));
        }
        io.fail(io::ErrorKind::BrokenPipe.into());
        session.await;
        assert_eq!(slots.available_permits(), 1);
        writer.await.unwrap().unwrap();
        let records = fs::read_to_string(path).unwrap();
        let end: serde_json::Value = serde_json::from_str(records.lines().last().unwrap()).unwrap();
        assert_eq!(end["event"], "end");
        assert_eq!(end["result"], "io_error");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn terminal_reply_hands_off_before_end_and_late_failure_does_not_rewrite_the_outcome() {
    timeout(Duration::from_secs(5), async {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let config = session_config(&root);
        for (reply_ready, stopping) in [(true, false), (true, true), (false, true)] {
            let (client, _commands) = controlled_client();
            let (stream, _buffer) = controlled_stream(&client, 1);
            let io = stream.io.clone();
            let close = stream.lease.close.clone();
            let scope = stream.scope();
            let ticket = scope.ticket().unwrap();
            let path = root.join("audit.log");
            let (audit, writer) = AuditLog::start(fs::File::create(&path).unwrap());
            let stop = CancellationToken::new();
            let slots = Arc::new(Semaphore::new(1));
            let mut session = pin!(serve(client, stream, config.clone(), audit, stop.clone(), slots));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(session.as_mut().poll(&mut cx).is_pending());
            assert_eq!(io.take_requests().read, Some(2));
            // After the first poll a ready terminal reply wins even when cancellation is also ready.
            if reply_ready {
                let mut input = RegisteredBuffer::new(Api::load().unwrap(), 64).unwrap();
                input.bytes_mut()[..2].copy_from_slice(&[5, 0]);
                io.received(Some((input.share(), 0..2)));
            }
            if stopping {
                stop.cancel();
            }
            // End must wait for the worker to accept responsibility, not for a send completion.
            assert!(session.as_mut().poll(&mut cx).is_pending());
            assert_eq!(close.get(), CloseRequest::Drain);
            assert!(scope.closing());
            assert_eq!(io.begin_drain().unwrap(), reply_ready.then_some(2));
            io.fail(io::ErrorKind::BrokenPipe.into());
            drop(ticket);
            session.await;
            writer.await.unwrap().unwrap();
            let record: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(record["event"], "end");
            assert_eq!(
                record["result"],
                if reply_ready {
                    "no_acceptable_method"
                } else {
                    "shutdown"
                }
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_accept_and_connect_are_drained_on_shutdown() {
    timeout(Duration::from_secs(10), async {
        let worker = Worker::start(1, rio_settings(16 * 1024)).await.unwrap();
        let mut listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let service = worker.client();
        assert!(timeout(Duration::from_millis(20), listener.accept()).await.is_err());
        // The cancelled wait remains owned by the listener. Closing it cancels AcceptEx.
        drop(listener);
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let scope = service.scope();
        let ticket = scope.ticket().unwrap();
        let permit = service.connecting.clone().acquire_owned().await.unwrap();
        let pending = service
            .request(|result| Command::Connect {
                address: target.local_addr().unwrap(),
                client: service.clone(),
                ticket,
                permit,
                result,
            })
            .await
            .unwrap();
        drop(pending);
        scope.close();
        scope.wait().await;
        drop(service.connecting.acquire().await.unwrap());
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
