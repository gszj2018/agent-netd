use super::*;

use std::sync::{Arc, atomic::AtomicBool};

use crate::tcp::rio::resources::CompletionPort;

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
    assert!(matches!(
        stream.poll_write(&mut cx, b"first chunk", &control),
        Poll::Ready(Ok(4))
    ));
    assert!(stream.poll_write(&mut cx, b"abandoned", &control).is_pending());
    assert!(stream.poll_flush(&mut cx).is_pending());
    let request = stream.take_requests();
    assert_eq!(request.write.unwrap().as_slice(), b"firs");
    assert!(stream.poll_flush(&mut cx).is_pending());
    stream.sent();
    assert!(matches!(
        stream.poll_write(&mut cx, b"new", &control),
        Poll::Ready(Ok(3))
    ));
    let request = stream.take_requests();
    assert_eq!(request.write.unwrap().as_slice(), b"new");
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
    stream.received(copy_bytes(b"abcdefgh").unwrap());
    let mut smaller = [0; 3];
    let mut buf = ReadBuf::new(&mut smaller);
    assert!(matches!(
        stream.poll_read(&mut cx, &mut buf, &control),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(buf.filled(), b"abc");
    let Prefix::Bytes { bytes, offset } = stream.take_prefix().unwrap() else {
        panic!("missing receive suffix")
    };
    assert_eq!(&bytes[offset..], b"defgh");
}

#[test]
fn asynchronous_send_failure_reaches_flush_and_later_writes() {
    let control = control();
    let stream = IoState::new(8);
    let mut cx = Context::from_waker(Waker::noop());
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
