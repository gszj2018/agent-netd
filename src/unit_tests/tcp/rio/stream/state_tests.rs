use super::*;

use std::sync::{Arc, atomic::AtomicBool};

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
fn pending_write_does_not_accept_a_cancelled_callers_slice() {
    let control = control();
    let (stream, _buffer, slot) = state_with_buffer(4);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(
        stream.poll_write(&mut cx, b"first chunk", &control),
        Poll::Ready(Ok(4))
    ));
    assert!(stream.poll_write(&mut cx, b"abandoned", &control).is_pending());
    assert!(stream.poll_flush(&mut cx).is_pending());
    assert_eq!(stream.take_requests().write, Some(4));
    slot.with_bytes(|bytes| assert_eq!(bytes, b"firs"));
    assert!(stream.poll_flush(&mut cx).is_pending());
    stream.sent();
    assert!(matches!(
        stream.poll_write(&mut cx, b"new", &control),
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
        matches!(stream.poll_write(&mut cx, b"closed", &control), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe)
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
        stream.poll_write(&mut cx, b"ef", &control),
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
    let mut old = [0; 8];
    assert!(
        stream
            .poll_read(&mut cx, &mut ReadBuf::new(&mut old), &control)
            .is_pending()
    );
    assert_eq!(stream.take_requests().read, Some(8));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
    buffer.bytes_mut().copy_from_slice(b"abcdefgh");
    stream.received(Some((buffer.share(), 8)));
    let mut smaller = [0; 3];
    let mut buf = ReadBuf::new(&mut smaller);
    assert!(matches!(
        stream.poll_read(&mut cx, &mut buf, &control),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"abc");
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

#[test]
fn vectored_read_scatters_a_cancelled_result_and_preserves_the_scalar_suffix() {
    let control = control();
    let (stream, _write_buffer, _) = state_with_buffer(8);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        stream.poll_read_vectored(&mut cx, &mut [IoSliceMut::new(&mut [])], &control),
        Poll::Ready(Ok(0))
    ));
    assert!(stream.take_requests().read.is_none());
    let mut old_a = [0; 5];
    let mut old_b = [0; 5];
    assert!(
        stream
            .poll_read_vectored(
                &mut cx,
                &mut [IoSliceMut::new(&mut old_a), IoSliceMut::new(&mut old_b)],
                &control,
            )
            .is_pending()
    );
    assert_eq!(stream.take_requests().read, Some(8));
    let mut first = [0; 1];
    let mut second = [0; 2];
    let mut bufs = [
        IoSliceMut::new(&mut first),
        IoSliceMut::new(&mut []),
        IoSliceMut::new(&mut second),
    ];
    assert!(stream.poll_read_vectored(&mut cx, &mut bufs, &control).is_pending());
    assert!(stream.take_requests().read.is_none());
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
    buffer.bytes_mut().copy_from_slice(b"abcdefgh");
    stream.received(Some((buffer.share(), 8)));
    assert!(matches!(
        stream.poll_read_vectored(&mut cx, &mut bufs, &control),
        Poll::Ready(Ok(3))
    ));
    assert_eq!(&first, b"a");
    assert_eq!(&second, b"bc");
    assert_eq!(old_a, [0; 5]);
    assert_eq!(old_b, [0; 5]);
    let mut next = [0; 1];
    let mut buf = ReadBuf::new(&mut next);
    assert!(matches!(
        stream.poll_read(&mut cx, &mut buf, &control),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"d");
    let Prefix::Bytes {
        buffer: slot,
        remaining,
    } = stream.take_prefix().unwrap()
    else {
        panic!("missing receive suffix")
    };
    drop(buffer);
    slot.with_bytes(|bytes| assert_eq!(&bytes[remaining], b"efgh"));
}

#[test]
fn completed_read_remains_available_after_failure_and_deregistration() {
    let control = control();
    let (stream, _write_buffer, _) = state_with_buffer(8);
    let mut cx = Context::from_waker(Waker::noop());
    let mut bytes = [0; 8];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(stream.poll_read(&mut cx, &mut output, &control).is_pending());
    assert_eq!(stream.take_requests().read, Some(8));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 8).unwrap();
    buffer.bytes_mut()[..4].copy_from_slice(b"data");
    stream.received(Some((buffer.share(), 4)));
    stream.fail(io::ErrorKind::ConnectionReset.into());
    drop(buffer);
    let mut first = [0; 1];
    let mut second = [0; 1];
    assert!(matches!(
        stream.poll_read_vectored(
            &mut cx,
            &mut [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)],
            &control,
        ),
        Poll::Ready(Ok(2))
    ));
    assert_eq!(&first, b"d");
    assert_eq!(&second, b"a");
    assert!(matches!(
        stream.poll_read(&mut cx, &mut output, &control),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"ta");
    assert!(matches!(
        stream.poll_read_vectored(&mut cx, &mut [IoSliceMut::new(&mut first)], &control),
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
    assert!(
        matches!(stream.poll_write(&mut cx, b"next", &control), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset)
    );
    assert!(matches!(
        stream.poll_write_vectored(&mut cx, &[IoSlice::new(b"ne"), IoSlice::new(b"xt")], &control),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
}
