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

#[test]
fn pending_write_does_not_accept_a_cancelled_callers_slice() {
    let control = control();
    let stream = IoState::new(4);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stream.poll_write(&mut cx, b"old!", &control).is_pending());
    let requests = stream.take_requests();
    assert_eq!(requests.prepare_write, Some(4));
    assert!(requests.write.is_none());
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 4).unwrap();
    let slot = buffer.share();
    stream.prepared(slot.clone());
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
fn cancelled_read_preserves_unconsumed_result_for_transfer() {
    let control = control();
    let stream = IoState::new(8);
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
fn cancelled_preparation_does_not_block_transfer() {
    let control = control();
    let stream = IoState::new(8);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stream.poll_write(&mut cx, b"abandoned", &control).is_pending());
    assert!(matches!(stream.poll_flush(&mut cx), Poll::Ready(Ok(()))));
    assert!(matches!(stream.take_prefix().unwrap(), Prefix::Empty));
    let requests = stream.take_requests();
    assert!(requests.prepare_write.is_none());
    assert!(requests.write.is_none());
}

#[test]
fn completed_read_remains_available_after_failure_and_deregistration() {
    let control = control();
    let stream = IoState::new(8);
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
    assert!(matches!(
        stream.poll_read(&mut cx, &mut output, &control),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"data");
    assert!(matches!(
        stream.poll_read(&mut cx, &mut output, &control),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset
    ));
}

#[test]
fn asynchronous_send_failure_reaches_flush_and_later_writes() {
    let control = control();
    let stream = IoState::new(8);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(stream.poll_write(&mut cx, b"data", &control).is_pending());
    assert_eq!(stream.take_requests().prepare_write, Some(4));
    let mut buffer = RegisteredBuffer::new(Api::load().unwrap(), 4).unwrap();
    stream.prepared(buffer.share());
    assert!(matches!(
        stream.poll_write(&mut cx, b"data", &control),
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
}
