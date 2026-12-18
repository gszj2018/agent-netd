use super::*;

use std::{
    future::Future,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Wake,
};

use crate::tcp::rio::resources::{Api, CompletionPort, RegisteredBuffer};

fn control() -> Control {
    Control {
        port: Arc::new(CompletionPort::new().unwrap()),
        wake_pending: AtomicBool::new(false),
        wake_failed: AtomicBool::new(false),
        stopping: AtomicBool::new(false),
    }
}

fn state_with_buffer(capacity: u32) -> (IoState, RegisteredBuffer, Arc<BufferSlot>) {
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), capacity).unwrap();
    let slot = buffer.share();
    (IoState::new(capacity, slot.clone()), buffer, slot)
}

#[test]
fn tls_preparation_distinguishes_a_delayed_write_error_from_reservation_exhaustion() {
    for write_fails in [true, false] {
        let control = Arc::new(control());
        let lease = Lease::new(1, control.clone());
        let (stream, _buffer, _) = state_with_buffer(64);
        let mut cx = Context::from_waker(Waker::noop());
        let write = stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"ok")], &control);
        assert!(matches!(write, Poll::Ready(Ok(2))));
        let mut prepare = pin!(stream.prepare_tls(&lease));
        assert!(prepare.as_mut().poll(&mut cx).is_pending());
        assert_eq!(stream.take_requests().write, Some(2));
        if write_fails {
            stream.fail(io::ErrorKind::OutOfMemory.into());
            assert!(
                matches!(prepare.poll(&mut cx), Poll::Ready(Err(TransferError::Handoff(e))) if e.kind() == io::ErrorKind::OutOfMemory)
            );
            assert!(stream.take_requests().tls.is_none());
        } else {
            stream.sent();
            assert!(prepare.as_mut().poll(&mut cx).is_pending());
            let Some(TlsRequest::Prepare(result)) = stream.take_requests().tls else {
                panic!("missing TLS reservation");
            };
            result.send(Err(io::ErrorKind::OutOfMemory.into())).unwrap();
            assert!(
                matches!(prepare.poll(&mut cx), Poll::Ready(Err(TransferError::General(e))) if e.kind() == io::ErrorKind::OutOfMemory)
            );
            let reply = stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"failure")], &control);
            assert!(matches!(reply, Poll::Ready(Ok(7))));
        }
    }
}

#[test]
fn tls_requests_wait_for_protocol_completion_before_reserving_or_detaching() {
    let control = Arc::new(control());
    let lease = Lease::new(1, control.clone());
    let (stream, _buffer, slot) = state_with_buffer(64);
    let mut cx = Context::from_waker(Waker::noop());
    let write = |cx: &mut Context<'_>| {
        let result = stream.poll_write_vectored(cx, &[IoSlice::new(b"ok")], &control);
        assert!(matches!(result, Poll::Ready(Ok(2))));
    };
    write(&mut cx);
    let mut prepare = pin!(stream.prepare_tls(&lease));
    assert!(prepare.as_mut().poll(&mut cx).is_pending());
    let requests = stream.take_requests();
    assert!(requests.tls.is_none());
    assert_eq!(requests.write, Some(2));
    stream.sent();
    assert!(prepare.as_mut().poll(&mut cx).is_pending());
    let Some(TlsRequest::Prepare(result)) = stream.take_requests().tls else {
        panic!("missing TLS reservation");
    };
    result.send(Ok(())).unwrap();
    assert!(matches!(prepare.poll(&mut cx), Poll::Ready(Ok(()))));

    write(&mut cx);
    assert_eq!(stream.take_requests().write, Some(2));
    let mut activate = pin!(stream.activate_tls(&lease));
    assert!(activate.as_mut().poll(&mut cx).is_pending());
    assert!(stream.take_requests().tls.is_none());
    assert!(Arc::ptr_eq(stream.lock().write_buffer.as_ref().unwrap(), &slot));
    stream.fail(io::ErrorKind::BrokenPipe.into());
    assert!(
        matches!(activate.poll(&mut cx), Poll::Ready(Err(TransferError::Handoff(e))) if e.kind() == io::ErrorKind::BrokenPipe)
    );
    assert!(stream.take_requests().tls.is_none());
}

#[test]
fn cancelled_preparation_closes_the_lease_even_after_the_worker_replied() {
    let control = Arc::new(control());
    let lease = Lease::new(1, control.clone());
    let (stream, _buffer, _) = state_with_buffer(64);
    {
        let mut prepare = pin!(stream.prepare_tls(&lease));
        assert!(
            prepare
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let Some(TlsRequest::Prepare(result)) = stream.take_requests().tls else {
            panic!("missing TLS preparation");
        };
        control.wake_pending.store(false, Ordering::Release);
        result.send(Ok(())).unwrap();
        // Cancel before the ready future observes success.
    }
    assert_eq!(lease.close.get(), CloseRequest::Abort);
    assert!(control.wake_pending.load(Ordering::Acquire));
}

#[test]
fn cancelled_tls_switch_revokes_the_ordinary_slot_and_drops_the_reply() {
    let control = Arc::new(control());
    let lease = Lease::new(1, control.clone());
    let (stream, _buffer, slot) = state_with_buffer(64);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pin!(stream.activate_tls(&lease)).poll(&mut cx).is_pending());
    let Some(TlsRequest::Activate { write, result, .. }) = stream.take_requests().tls else {
        panic!("missing TLS activation");
    };
    assert!(result.is_closed());
    assert_eq!(lease.close.get(), CloseRequest::Abort);
    assert!(Arc::ptr_eq(&write, &slot));
    assert!(matches!(stream.poll_chunk(&mut cx, 1, &control), Poll::Ready(Err(_))));
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"!")], &control),
        Poll::Ready(Err(_))
    ));
}

#[test]
fn drain_claims_only_unsubmitted_writes_and_releases_unconsumed_input() {
    let control = control();
    for submitted in [false, true] {
        let (state, _write, _) = state_with_buffer(8);
        let mut read = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(state.poll_chunk(&mut cx, 4, &control).is_pending());
        assert_eq!(state.take_requests().read, Some(4));
        state.received(Some((read.share(), 0..4)));
        assert!(!read.reclaim());
        assert!(matches!(
            state.poll_write_vectored(&mut cx, &[IoSlice::new(b"ok")], &control),
            Poll::Ready(Ok(2))
        ));
        if submitted {
            assert_eq!(state.take_requests().write, Some(2));
        }
        assert_eq!(state.begin_drain().unwrap(), (!submitted).then_some(2));
        assert!(read.reclaim());
        assert!(matches!(state.poll_chunk(&mut cx, 1, &control), Poll::Ready(Err(_))));
        assert!(matches!(
            IoState::poll_writable(&mut state.lock(), &mut cx),
            Poll::Ready(Err(_))
        ));
    }
}

#[test]
fn pending_write_does_not_accept_a_cancelled_callers_slice() {
    let control = control();
    let (stream, _buffer, slot) = state_with_buffer(4);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"first chunk")], &control),
        Poll::Ready(Ok(4))
    ));
    assert!(
        stream
            .poll_write_vectored(&mut cx, &[IoSlice::new(b"abandoned")], &control)
            .is_pending()
    );
    assert!(stream.poll_flush(&mut cx).is_pending());
    assert_eq!(stream.take_requests().write, Some(4));
    slot.with_bytes(|bytes| assert_eq!(bytes, b"firs"));
    assert!(stream.poll_flush(&mut cx).is_pending());
    stream.sent();
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"new")], &control),
        Poll::Ready(Ok(3))
    ));
    assert_eq!(stream.take_requests().write, Some(3));
    slot.with_bytes(|bytes| assert_eq!(&bytes[..3], b"new"));
    stream.sent();
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    assert!(stream.poll_shutdown(&mut cx, &control).is_pending());
    assert!(stream.take_requests().shutdown);
    stream.shut_down();
    assert!(matches!(stream.poll_shutdown(&mut cx, &control), Poll::Ready(Ok(()))));
    assert!(
        matches!(stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"closed")], &control), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe)
    );
}

#[test]
fn vectored_write_accepts_one_bounded_prefix_and_respects_pending_writes() {
    let control = control();
    let (stream, _buffer, slot) = state_with_buffer(4);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"")], &control),
        Poll::Ready(Ok(0))
    ));
    assert!(stream.take_requests().write.is_none());
    let bufs = [IoSlice::new(b"ab"), IoSlice::new(b""), IoSlice::new(b"cdef")];
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &bufs, &control),
        Poll::Ready(Ok(4))
    ));
    assert_eq!(stream.take_requests().write, Some(4));
    slot.with_bytes(|bytes| assert_eq!(bytes, b"abcd"));
    assert!(
        stream
            .poll_write_vectored(&mut cx, &[IoSlice::new(b"cancel"), IoSlice::new(b"led")], &control)
            .is_pending()
    );
    assert!(stream.take_requests().write.is_none());
    slot.with_bytes(|bytes| assert_eq!(bytes, b"abcd"));
    assert!(stream.poll_flush(&mut cx).is_pending());
    stream.sent();
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"ef")], &control),
        Poll::Ready(Ok(2))
    ));
    assert_eq!(stream.take_requests().write, Some(2));
    slot.with_bytes(|bytes| assert_eq!(&bytes[..2], b"ef"));
    stream.sent();
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
}

#[test]
fn exact_read_limits_each_request_to_capacity_and_the_remaining_field() {
    let control = control();
    let (stream, _write, _) = state_with_buffer(4);
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 4).unwrap();
    let slot = buffer.share();
    let mut cx = Context::from_waker(Waker::noop());
    let mut read = pin!(stream.receive(5, true, &control, |bytes| assert_eq!(bytes, b"abcde")));
    for (limit, data) in [(4, &b"abc"[..]), (2, &b"de"[..])] {
        assert!(read.as_mut().poll(&mut cx).is_pending());
        assert_eq!(stream.take_requests().read, Some(limit));
        slot.with_bytes_mut(|bytes| bytes[..data.len()].copy_from_slice(data));
        stream.received(Some((slot.clone(), 0..data.len())));
    }
    assert!(matches!(read.poll(&mut cx), Poll::Ready(Ok(()))));
}

#[test]
fn cancelled_read_preserves_unconsumed_result_for_transfer() {
    let control = control();
    let (stream, _write_buffer, _) = state_with_buffer(8);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        pin!(stream.receive(8, false, &control, |_| ()))
            .poll(&mut cx)
            .is_pending()
    );
    assert_eq!(stream.take_requests().read, Some(8));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
    buffer.bytes_mut().copy_from_slice(b"abcdefgh");
    stream.received(Some((buffer.share(), 0..8)));
    let smaller = stream.receive(3, true, &control, |bytes| assert_eq!(bytes, b"abc"));
    assert!(matches!(pin!(smaller).poll(&mut cx), Poll::Ready(Ok(()))));
    let Prefix::Bytes {
        buffer: slot,
        remaining,
    } = stream.take_prefix().unwrap()
    else {
        panic!("missing receive suffix")
    };
    drop(buffer);
    slot.with_bytes(|bytes| assert_eq!(&bytes[remaining], b"defgh"));
}

#[derive(Default)]
struct Signal(AtomicBool);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[test]
fn cancelled_protocol_reads_replace_the_waker_and_keep_completed_bytes_and_eof() {
    let control = control();
    let (stream, _write_buffer, _) = state_with_buffer(8);
    let old = Arc::new(Signal::default());
    let latest = Arc::new(Signal::default());
    let wait = |signal: &Arc<Signal>| {
        let waker = Waker::from(signal.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(
            pin!(stream.receive(1, true, &control, |bytes| bytes[0]))
                .poll(&mut cx)
                .is_pending()
        );
    };
    wait(&old);
    assert_eq!(stream.take_requests().read, Some(1));
    wait(&latest);
    assert!(stream.take_requests().read.is_none());
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
    buffer.bytes_mut()[0] = 42;
    let address = buffer.bytes_mut().as_ptr() as usize;
    stream.received(Some((buffer.share(), 0..1)));
    assert!(!old.0.load(Ordering::Acquire));
    assert!(latest.0.load(Ordering::Acquire));
    let mut cx = Context::from_waker(Waker::noop());
    let read = stream.receive(1, true, &control, |bytes| {
        assert_eq!(bytes.as_ptr() as usize, address);
        assert!(stream.state.try_lock().is_ok());
        bytes[0]
    });
    assert!(matches!(pin!(read).poll(&mut cx), Poll::Ready(Ok(42))));
    wait(&old);
    assert_eq!(stream.take_requests().read, Some(1));
    stream.received(None);
    for _ in 0..2 {
        let read = stream.receive(1, true, &control, |bytes| bytes[0]);
        assert!(matches!(pin!(read).poll(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof));
    }
    assert!(stream.take_requests().read.is_none());
}

#[test]
fn encoding_uses_the_idle_slot_and_never_publishes_after_failure() {
    let control = control();
    let (stream, _buffer, slot) = state_with_buffer(8);
    let address = slot.with_bytes(|bytes| bytes.as_ptr() as usize);
    let mut cx = Context::from_waker(Waker::noop());
    let write = stream.encode(3, &control, |bytes| {
        assert_eq!(bytes.as_ptr() as usize, address);
        assert!(stream.state.try_lock().is_ok());
        bytes.copy_from_slice(b"abc");
        Ok(3)
    });
    assert!(matches!(pin!(write).poll(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(stream.take_requests().write, Some(3));
    assert!(
        pin!(stream.encode(3, &control, |_| panic!("busy slot")))
            .poll(&mut cx)
            .is_pending()
    );
    stream.sent();
    let short = stream.encode(3, &control, |bytes| {
        bytes[0] = 1;
        Ok(1)
    });
    assert!(matches!(pin!(short).poll(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::InvalidData));
    assert!(stream.take_requests().write.is_none());
    let failed = stream.encode(1, &control, |bytes| {
        stream.fail(io::ErrorKind::ConnectionReset.into());
        bytes[0] = 2;
        Ok(1)
    });
    assert!(matches!(pin!(failed).poll(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset));
    assert!(stream.take_requests().write.is_none());
    slot.with_bytes(|bytes| assert_eq!(bytes.as_ptr() as usize, address));
}

#[test]
fn encoder_unwind_returns_the_allocation_without_publishing_or_poisoning_locks() {
    let control = control();
    let (stream, _buffer, slot) = state_with_buffer(4);
    let result = std::panic::catch_unwind(|| {
        let write = stream.encode(2, &control, |_| panic!("encoder failed"));
        let _ = pin!(write).poll(&mut Context::from_waker(Waker::noop()));
    });
    assert!(result.is_err());
    assert!(stream.take_requests().write.is_none());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"next")], &control),
        Poll::Ready(Ok(4))
    ));
    slot.with_bytes(|bytes| assert_eq!(bytes, b"next"));
}

#[test]
fn completed_read_remains_available_after_failure_and_deregistration() {
    let control = control();
    let (stream, _write_buffer, _) = state_with_buffer(8);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stream.poll_chunk(&mut cx, 8, &control).is_pending());
    assert_eq!(stream.take_requests().read, Some(8));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
    buffer.bytes_mut()[..4].copy_from_slice(b"data");
    stream.received(Some((buffer.share(), 0..4)));
    let first = stream.receive(2, true, &control, |bytes| assert_eq!(bytes, b"da"));
    assert!(matches!(pin!(first).poll(&mut cx), Poll::Ready(Ok(()))));
    stream.fail(io::ErrorKind::ConnectionReset.into());
    drop(buffer);
    let rest = stream.receive(8, false, &control, |bytes| assert_eq!(bytes, b"ta"));
    assert!(matches!(pin!(rest).poll(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(
        pin!(stream.receive(1, true, &control, |bytes| bytes[0])).poll(&mut cx),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
}

#[test]
fn control_reads_progress_while_a_write_is_queued_or_in_flight() {
    for read_first in [true, false] {
        let control = control();
        let (stream, _write, _) = state_with_buffer(8);
        let mut cx = Context::from_waker(Waker::noop());
        let send = stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"ok")], &control);
        assert!(matches!(send, Poll::Ready(Ok(2))));
        if !read_first {
            assert_eq!(stream.take_requests().write, Some(2));
        }
        let mut read = pin!(stream.receive(1, true, &control, |bytes| bytes[0]));
        assert!(read.as_mut().poll(&mut cx).is_pending());
        let requests = stream.take_requests();
        assert_eq!(requests.read, Some(1));
        assert_eq!(requests.write, read_first.then_some(2));
        if read_first {
            stream.received(None);
            stream.fail(io::ErrorKind::BrokenPipe.into());
            assert!(matches!(read.poll(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof));
            let handoff = pin!(stream.prepare_handoff()).poll(&mut cx);
            assert!(matches!(handoff, Poll::Ready(Err(HandoffFailure(e))) if e.kind() == io::ErrorKind::BrokenPipe));
        } else {
            stream.sent();
            assert!(read.as_mut().poll(&mut cx).is_pending());
            let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
            buffer.bytes_mut()[0] = 42;
            stream.received(Some((buffer.share(), 0..1)));
            assert!(matches!(read.poll(&mut cx), Poll::Ready(Ok(42))));
        }
    }
}

#[test]
fn send_failure_wakes_a_silent_control_read_or_precedes_its_first_poll() {
    for waiting in [false, true] {
        let control = control();
        let (stream, _write, _) = state_with_buffer(8);
        let signal = Arc::new(Signal::default());
        let waker = Waker::from(signal.clone());
        let mut cx = Context::from_waker(&waker);
        let send = stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"reply")], &control);
        assert!(matches!(send, Poll::Ready(Ok(5))));
        assert_eq!(stream.take_requests().write, Some(5));
        let mut read = pin!(stream.receive(1, true, &control, |bytes| bytes[0]));
        if waiting {
            assert!(read.as_mut().poll(&mut cx).is_pending());
            assert_eq!(stream.take_requests().read, Some(1));
        }
        stream.fail(io::ErrorKind::ConnectionReset.into());
        assert_eq!(signal.0.load(Ordering::Acquire), waiting);
        assert!(matches!(read.poll(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset));
    }
}

#[test]
fn asynchronous_send_failure_reaches_flush_and_later_writes() {
    let control = control();
    let (stream, _buffer, _) = state_with_buffer(8);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"da"), IoSlice::new(b"ta")], &control),
        Poll::Ready(Ok(4))
    ));
    assert!(stream.take_requests().write.is_some());
    stream.fail(io::Error::from(io::ErrorKind::ConnectionReset));
    assert!(
        matches!(stream.poll_flush(&mut cx), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset)
    );
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"ne"), IoSlice::new(b"xt")], &control),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
}
