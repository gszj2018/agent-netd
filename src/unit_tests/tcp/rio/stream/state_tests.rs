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

use crate::tcp::{
    ProtocolEncoder,
    rio::resources::{Api, CompletionPort, RegisteredBuffer},
};

fn control() -> Control {
    Control {
        port: Arc::new(CompletionPort::new().unwrap()),
        wake_pending: AtomicBool::new(false),
        wake_failed: AtomicBool::new(false),
        stopping: AtomicBool::new(false),
    }
}

fn state_with_buffer() -> (IoState, RegisteredBuffer, Arc<BufferSlot>) {
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 1024).unwrap();
    let slot = buffer.share();
    (IoState::new(buffer.capacity(), slot.clone()), buffer, slot)
}

#[test]
fn tls_preparation_distinguishes_a_delayed_write_error_from_reservation_exhaustion() {
    for write_fails in [true, false] {
        let control = Arc::new(control());
        let lease = Lease::new(1, control.clone());
        let (stream, _buffer, _) = state_with_buffer();
        let mut cx = Context::from_waker(Waker::noop());
        let write = stream.send_encoded(2, &control, |out| out.put_array(*b"ok"));
        assert!(matches!(pin!(write).poll(&mut cx), Poll::Ready(Ok(()))));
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
            let reply = stream.send_encoded(7, &control, |out| out.put_array(*b"failure"));
            assert!(matches!(pin!(reply).poll(&mut cx), Poll::Ready(Ok(()))));
        }
    }
}

#[test]
fn tls_requests_wait_for_protocol_completion_before_reserving_or_detaching() {
    let control = Arc::new(control());
    let lease = Lease::new(1, control.clone());
    let (stream, _buffer, slot) = state_with_buffer();
    let mut cx = Context::from_waker(Waker::noop());
    let write = |cx: &mut Context<'_>| {
        let write = stream.send_encoded(2, &control, |out| out.put_array(*b"ok"));
        assert!(matches!(pin!(write).poll(cx), Poll::Ready(Ok(()))));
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
    let (stream, _buffer, _) = state_with_buffer();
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
    let (stream, _buffer, slot) = state_with_buffer();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pin!(stream.activate_tls(&lease)).poll(&mut cx).is_pending());
    let Some(TlsRequest::Activate { write, result }) = stream.take_requests().tls else {
        panic!("missing TLS activation");
    };
    assert!(result.is_closed());
    assert_eq!(lease.close.get(), CloseRequest::Abort);
    assert!(Arc::ptr_eq(&write, &slot));
    assert!(matches!(stream.poll_chunk(&mut cx, 1, &control), Poll::Ready(Err(_))));
    assert!(matches!(
        pin!(stream.send_encoded(1, &control, |_| panic!("detached slot"))).poll(&mut cx),
        Poll::Ready(Err(_))
    ));
}

#[test]
fn drain_claims_only_unsubmitted_writes_and_releases_unconsumed_input() {
    let control = control();
    for submitted in [false, true] {
        let (state, _write, _) = state_with_buffer();
        let mut read = RegisteredBuffer::new(Api::load().unwrap(), state.buffer_size).unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(state.poll_chunk(&mut cx, 4, &control).is_pending());
        assert_eq!(state.take_requests().read, Some(4));
        state.received(Some((read.share(), 0..4)));
        assert!(!read.reclaim());
        assert!(matches!(
            pin!(state.send_encoded(2, &control, |out| out.put_array(*b"ok"))).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
        if submitted {
            assert_eq!(state.take_requests().write, Some(2));
        }
        assert_eq!(state.begin_drain().unwrap(), (!submitted).then_some(2));
        assert!(read.reclaim());
        assert!(matches!(state.poll_chunk(&mut cx, 1, &control), Poll::Ready(Err(_))));
        assert!(matches!(state.poll_writable(&mut cx), Poll::Ready(Err(_))));
    }
}

#[test]
fn cancelling_a_waiting_write_preserves_the_pending_message_and_allows_reuse() {
    let control = control();
    let (stream, _buffer, slot) = state_with_buffer();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    let first = stream.send_encoded(5, &control, |out| out.put_array(*b"first"));
    assert!(matches!(pin!(first).poll(&mut cx), Poll::Ready(Ok(()))));
    let waiting = stream.send_encoded(3, &control, |_| panic!("slot is still busy"));
    assert!(pin!(waiting).poll(&mut cx).is_pending());
    assert!(stream.poll_flush(&mut cx).is_pending());
    assert_eq!(stream.take_requests().write, Some(5));
    slot.with_bytes(|bytes| assert_eq!(&bytes[..5], b"first"));
    assert!(stream.poll_flush(&mut cx).is_pending());
    stream.sent();
    assert!(stream.take_requests().write.is_none());
    assert!(matches!(
        pin!(stream.send_encoded(3, &control, |out| out.put_array(*b"new"))).poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.take_requests().write, Some(3));
    slot.with_bytes(|bytes| assert_eq!(&bytes[..3], b"new"));
    stream.sent();
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    assert!(stream.poll_shutdown(&mut cx, &control).is_pending());
    assert!(stream.take_requests().shutdown);
    stream.shut_down();
    assert!(matches!(stream.poll_shutdown(&mut cx, &control), Poll::Ready(Ok(()))));
    let closed = stream.send_encoded(1, &control, |_| panic!("closed slot"));
    assert!(matches!(pin!(closed).poll(&mut cx), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe));
}

#[test]
fn message_length_checks_allow_one_full_message_in_the_minimum_slot() {
    let control = control();
    let (stream, _buffer, slot) = state_with_buffer();
    let mut cx = Context::from_waker(Waker::noop());
    let empty = stream.send_encoded(0, &control, |_| panic!("empty message"));
    assert!(matches!(pin!(empty).poll(&mut cx), Poll::Ready(Ok(()))));
    let oversized = stream.send_encoded(514, &control, |_| panic!("oversized message"));
    assert!(matches!(pin!(oversized).poll(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::InvalidInput));
    assert!(stream.take_requests().write.is_none());
    let message = [0x5a; 513];
    let send = stream.send_encoded(message.len(), &control, |out| out.put_slice(&message));
    assert!(matches!(pin!(send).poll(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(stream.take_requests().write, Some(513));
    slot.with_bytes(|bytes| assert_eq!(&bytes[..message.len()], &message));
    assert!(stream.poll_flush(&mut cx).is_pending());
    stream.sent();
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
}

#[test]
fn encoder_unwind_returns_the_direct_slot_without_publishing_partial_bytes() {
    let control = control();
    let (stream, mut buffer, slot) = state_with_buffer();
    let result = std::panic::catch_unwind(|| {
        let write = stream.send_encoded(4, &control, |out| {
            out.put_array(*b"ab");
            panic!("encoder failed");
        });
        let _ = pin!(write).poll(&mut Context::from_waker(Waker::noop()));
    });
    assert!(result.is_err());
    assert!(stream.take_requests().write.is_none());
    // The partial prefix in the registered allocation distinguishes direct encoding from a staging copy.
    slot.with_bytes(|bytes| assert_eq!(&bytes[..2], b"ab"));
    let write = stream.send_encoded(1, &control, |out| out.put_u8(b'!'));
    assert!(matches!(
        pin!(write).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.take_requests().write, Some(1));
    slot.with_bytes(|bytes| assert_eq!(bytes[0], b'!'));
    stream.sent();
    drop((stream, slot));
    assert!(buffer.reclaim());
}

#[test]
fn close_during_encoding_revokes_publication_but_keeps_the_loan_alive() {
    let control = control();
    let (stream, mut buffer, _) = state_with_buffer();
    let write = stream.send_encoded(4, &control, |out| {
        assert!(stream.state.try_lock().is_ok());
        stream.fail(io::ErrorKind::ConnectionReset.into());
        assert!(!buffer.reclaim());
        out.put_slice(b"data");
    });
    let result = pin!(write).poll(&mut Context::from_waker(Waker::noop()));
    assert!(matches!(result, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset));
    assert!(stream.take_requests().write.is_none());
    assert!(buffer.reclaim());
}

#[test]
fn exact_read_requests_only_the_remaining_field_after_a_short_read() {
    let control = control();
    let (stream, _write, _) = state_with_buffer();
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), stream.buffer_size).unwrap();
    let slot = buffer.share();
    let mut cx = Context::from_waker(Waker::noop());
    let mut read = pin!(stream.receive_exact(5, &control, |bytes| assert_eq!(bytes, b"abcde")));
    for (limit, data) in [(5, &b"abc"[..]), (2, &b"de"[..])] {
        assert!(read.as_mut().poll(&mut cx).is_pending());
        assert_eq!(stream.take_requests().read, Some(limit));
        slot.access(|bytes| bytes[..data.len()].copy_from_slice(data));
        stream.received(Some((slot.clone(), 0..data.len())));
    }
    assert!(matches!(read.poll(&mut cx), Poll::Ready(Ok(()))));
}

#[test]
fn cancelled_read_blocks_handoff_until_ordinary_reads_consume_the_result() {
    let control = Arc::new(control());
    let lease = Lease::new(1, control.clone());
    let (stream, _write_buffer, _) = state_with_buffer();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        pin!(stream.receive_exact(8, &control, |_| ()))
            .poll(&mut cx)
            .is_pending()
    );
    let rejected = || {
        assert_eq!(
            stream.detach_for_transfer().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        )
    };
    rejected();
    assert_eq!(stream.take_requests().read, Some(8));
    rejected();
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), stream.buffer_size).unwrap();
    buffer.bytes_mut()[..8].copy_from_slice(b"abcdefgh");
    stream.received(Some((buffer.share(), 0..8)));
    rejected();
    let smaller = stream.receive_exact(3, &control, |bytes| assert_eq!(bytes, b"abc"));
    assert!(matches!(pin!(smaller).poll(&mut cx), Poll::Ready(Ok(()))));
    rejected();
    assert!(matches!(
        pin!(stream.prepare_tls(&lease)).poll(&mut cx),
        Poll::Ready(Err(TransferError::General(error))) if error.kind() == io::ErrorKind::InvalidInput
    ));
    assert!(stream.take_requests().tls.is_none());
    assert_eq!(lease.close.get(), CloseRequest::Open);
    let rest = stream.receive_exact(5, &control, |bytes| assert_eq!(bytes, b"defgh"));
    assert!(matches!(pin!(rest).poll(&mut cx), Poll::Ready(Ok(()))));
    assert!(buffer.reclaim());
    stream.detach_for_transfer().unwrap();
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
    let (stream, _write_buffer, _) = state_with_buffer();
    let old = Arc::new(Signal::default());
    let latest = Arc::new(Signal::default());
    let wait = |signal: &Arc<Signal>| {
        let waker = Waker::from(signal.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(
            pin!(stream.receive_exact(1, &control, |bytes| bytes[0]))
                .poll(&mut cx)
                .is_pending()
        );
    };
    wait(&old);
    assert_eq!(stream.take_requests().read, Some(1));
    wait(&latest);
    assert!(stream.take_requests().read.is_none());
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), stream.buffer_size).unwrap();
    buffer.bytes_mut()[0] = 42;
    let address = buffer.bytes_mut().as_ptr() as usize;
    stream.received(Some((buffer.share(), 0..1)));
    assert!(!old.0.load(Ordering::Acquire));
    assert!(latest.0.load(Ordering::Acquire));
    let mut cx = Context::from_waker(Waker::noop());
    let read = stream.receive_exact(1, &control, |bytes| {
        assert_eq!(bytes.as_ptr() as usize, address);
        assert!(stream.state.try_lock().is_ok());
        bytes[0]
    });
    assert!(matches!(pin!(read).poll(&mut cx), Poll::Ready(Ok(42))));
    wait(&old);
    assert_eq!(stream.take_requests().read, Some(1));
    stream.received(None);
    for _ in 0..2 {
        let read = stream.receive_exact(1, &control, |bytes| bytes[0]);
        assert!(matches!(pin!(read).poll(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof));
    }
    assert!(stream.take_requests().read.is_none());
}

#[test]
fn decoder_unwind_returns_the_allocation_and_preserves_the_unread_suffix() {
    let control = control();
    let (stream, _write, _) = state_with_buffer();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stream.poll_chunk(&mut cx, 4, &control).is_pending());
    assert_eq!(stream.take_requests().read, Some(4));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), stream.buffer_size).unwrap();
    buffer.bytes_mut()[..4].copy_from_slice(b"data");
    stream.received(Some((buffer.share(), 0..4)));
    let result = std::panic::catch_unwind(|| {
        let read = stream.receive_exact(2, &control, |_| panic!("decoder failed"));
        let _ = pin!(read).poll(&mut Context::from_waker(Waker::noop()));
    });
    assert!(result.is_err());
    let rest = stream.receive_exact(2, &control, |bytes| assert_eq!(bytes, b"ta"));
    assert!(matches!(pin!(rest).poll(&mut cx), Poll::Ready(Ok(()))));
    assert!(buffer.reclaim());
}

#[test]
fn completed_read_remains_available_after_failure_and_deregistration() {
    let control = control();
    let (stream, _write_buffer, _) = state_with_buffer();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stream.poll_chunk(&mut cx, 8, &control).is_pending());
    assert_eq!(stream.take_requests().read, Some(8));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), stream.buffer_size).unwrap();
    buffer.bytes_mut()[..4].copy_from_slice(b"data");
    stream.received(Some((buffer.share(), 0..4)));
    let first = stream.receive_exact(2, &control, |bytes| assert_eq!(bytes, b"da"));
    assert!(matches!(pin!(first).poll(&mut cx), Poll::Ready(Ok(()))));
    stream.fail(io::ErrorKind::ConnectionReset.into());
    drop(buffer);
    let rest = stream.receive_exact(2, &control, |bytes| assert_eq!(bytes, b"ta"));
    assert!(matches!(pin!(rest).poll(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(
        pin!(stream.receive_exact(1, &control, |bytes| bytes[0])).poll(&mut cx),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
}

#[test]
fn control_reads_progress_while_a_write_is_queued_or_in_flight() {
    for read_first in [true, false] {
        let control = control();
        let (stream, _write, _) = state_with_buffer();
        let mut cx = Context::from_waker(Waker::noop());
        let send = stream.send_encoded(2, &control, |out| out.put_array(*b"ok"));
        assert!(matches!(pin!(send).poll(&mut cx), Poll::Ready(Ok(()))));
        if !read_first {
            assert_eq!(stream.take_requests().write, Some(2));
        }
        let mut read = pin!(stream.receive_exact(1, &control, |bytes| bytes[0]));
        assert!(read.as_mut().poll(&mut cx).is_pending());
        let requests = stream.take_requests();
        assert_eq!(requests.read, Some(1));
        assert_eq!(requests.write, read_first.then_some(2));
        if read_first {
            stream.received(None);
            stream.fail(io::ErrorKind::BrokenPipe.into());
            assert!(matches!(read.poll(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof));
            let handoff = pin!(stream.prepare_handoff()).poll(&mut cx);
            assert!(
                matches!(handoff, Poll::Ready(Err(TransferError::Handoff(e))) if e.kind() == io::ErrorKind::BrokenPipe)
            );
        } else {
            stream.sent();
            assert!(read.as_mut().poll(&mut cx).is_pending());
            let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), stream.buffer_size).unwrap();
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
        let (stream, _write, _) = state_with_buffer();
        let signal = Arc::new(Signal::default());
        let waker = Waker::from(signal.clone());
        let mut cx = Context::from_waker(&waker);
        let send = stream.send_encoded(5, &control, |out| out.put_array(*b"reply"));
        assert!(matches!(pin!(send).poll(&mut cx), Poll::Ready(Ok(()))));
        assert_eq!(stream.take_requests().write, Some(5));
        let mut read = pin!(stream.receive_exact(1, &control, |bytes| bytes[0]));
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
    let (stream, _buffer, _) = state_with_buffer();
    let mut cx = Context::from_waker(Waker::noop());
    let send = stream.send_encoded(4, &control, |out| out.put_array(*b"data"));
    assert!(matches!(pin!(send).poll(&mut cx), Poll::Ready(Ok(()))));
    assert!(stream.take_requests().write.is_some());
    stream.fail(io::Error::from(io::ErrorKind::ConnectionReset));
    assert!(
        matches!(stream.poll_flush(&mut cx), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset)
    );
    let next = stream.send_encoded(4, &control, |_| panic!("failed slot"));
    assert!(
        matches!(pin!(next).poll(&mut cx), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset)
    );
}
