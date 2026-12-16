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
    assert!(lease.closed.load(Ordering::Acquire));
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
    assert!(lease.closed.load(Ordering::Acquire));
    assert!(Arc::ptr_eq(&write, &slot));
    assert!(matches!(
        stream.poll_chunk(&mut cx, 0..1, &control),
        Poll::Ready(Err(_))
    ));
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"!")], &control),
        Poll::Ready(Err(_))
    ));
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
fn cancelled_read_preserves_unconsumed_result_for_transfer() {
    let control = control();
    let (stream, _write_buffer, _) = state_with_buffer(8);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        pin!(stream.receive(8, false, &control, |_| ()))
            .poll(&mut cx)
            .is_pending()
    );
    assert_eq!(stream.take_requests().read, Some(0..8));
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
    assert_eq!(stream.take_requests().read, Some(0..1));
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
    assert_eq!(stream.take_requests().read, Some(0..1));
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
    assert!(stream.poll_chunk(&mut cx, 2..8, &control).is_pending());
    assert_eq!(stream.take_requests().read, Some(2..8));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
    buffer.bytes_mut()[2..6].copy_from_slice(b"data");
    stream.received(Some((buffer.share(), 2..6)));
    stream.fail(io::ErrorKind::ConnectionReset.into());
    drop(buffer);
    let first = stream.receive(2, true, &control, |bytes| assert_eq!(bytes, b"da"));
    assert!(matches!(pin!(first).poll(&mut cx), Poll::Ready(Ok(()))));
    let rest = stream.receive(8, false, &control, |bytes| assert_eq!(bytes, b"ta"));
    assert!(matches!(pin!(rest).poll(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(
        pin!(stream.receive(1, true, &control, |bytes| bytes[0])).poll(&mut cx),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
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
