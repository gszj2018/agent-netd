use std::{
    sync::atomic::{AtomicBool, Ordering},
    task::Wake,
};

use crate::tcp::rio::resources::{Api, RegisteredBuffer};

use super::*;

#[derive(Default)]
struct Signal(AtomicBool);

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

fn buffer() -> RegisteredBuffer {
    RegisteredBuffer::new(Api::load().unwrap(), 32).unwrap()
}

fn with_borrowed_prefix(writes: [Arc<BufferSlot>; 2]) -> Traffic {
    let prefix = Prefix::Bytes {
        buffer: buffer().share(),
        remaining: 2..5,
    };
    let traffic = Traffic::new(prefix, writes);
    let Poll::Ready(Ok(Some(chunk))) = traffic.poll_receive(None) else {
        panic!("expected ordinary input before the first prefetch");
    };
    assert_eq!((chunk.index, chunk.range), (0, 2..5));
    traffic
}

#[test]
fn a_second_write_can_queue_but_not_overtake_an_in_flight_send_or_satisfy_flush() {
    let mut buffers = [buffer(), buffer()];
    let slots = buffers.each_mut().map(RegisteredBuffer::share);
    let traffic = Traffic::new(Prefix::Empty, slots.clone());
    let signal = Arc::new(Signal::default());
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    for (index, slot) in slots.iter().enumerate() {
        assert!(matches!(traffic.poll_write(&mut cx, false), Poll::Ready(Ok(()))));
        let output = traffic.outgoing().unwrap();
        assert!(Arc::ptr_eq(&output, slot));
        output.access(|bytes| {
            assert!(traffic.0.try_lock().is_ok());
            bytes[0] = index as u8;
        });
        let needs_wake = traffic.submit(index as u32 + 1).unwrap();
        assert_eq!(needs_wake, index == 0);
        if index == 0 {
            assert_eq!(traffic.take(false, true).1, Some((0, 1)));
        }
    }
    assert!(traffic.poll_write(&mut cx, false).is_pending());
    assert!(traffic.poll_write(&mut cx, true).is_pending());
    assert!(traffic.take(false, false).1.is_none());
    traffic.sent(0, slots[0].clone());
    assert!(signal.0.swap(false, Ordering::Acquire));
    assert_eq!(traffic.take(false, true).1, Some((1, 2)));
    assert!(matches!(traffic.poll_write(&mut cx, false), Poll::Ready(Ok(()))));
    assert!(traffic.poll_write(&mut cx, true).is_pending());
    traffic.sent(1, slots[1].clone());
    assert!(signal.0.load(Ordering::Acquire));
    assert!(matches!(traffic.poll_write(&mut cx, true), Poll::Ready(Ok(()))));
    traffic
        .outgoing()
        .unwrap()
        .access(|_| traffic.fail(&io::ErrorKind::ConnectionReset.into()));
    assert_eq!(traffic.submit(1).unwrap_err().kind(), io::ErrorKind::ConnectionReset);
}

#[test]
fn only_an_outstanding_claim_in_the_same_direction_can_replace_a_wake() {
    let mut writes = [buffer(), buffer()];
    let mut reads = [buffer(), buffer()];
    let slots = writes.each_mut().map(RegisteredBuffer::share);
    let traffic = with_borrowed_prefix(slots.clone());
    assert_eq!(traffic.take(true, true), (Some(1), None));
    assert!(traffic.submit(3).unwrap());
    assert_eq!(traffic.take(false, true), (None, Some((0, 3))));

    // Return the protocol slot after completion, while only the send is claimed.
    traffic.received(Some(Received {
        index: 1,
        buffer: reads[1].share(),
        range: 0..1,
    }));
    assert_eq!(traffic.take(true, false), (None, None));
    assert!(traffic.release(0));
    assert_eq!(traffic.take(true, false), (Some(0), None));
    traffic.sent(0, slots[0].clone());
    assert_eq!(traffic.take(false, true), (None, None));
    assert!(traffic.submit(4).unwrap());
    assert_eq!(traffic.take(false, true), (None, Some((1, 4))));

    // A second publication after take, even before native submission, needs no extra wake.
    assert!(!traffic.submit(5).unwrap());
    traffic.sent(1, slots[1].clone());
    assert_eq!(traffic.take(false, true), (None, Some((0, 5))));
    traffic.sent(0, slots[0].clone());
    traffic.received(None);
    let Poll::Ready(Ok(Some(chunk))) = traffic.poll_receive(None) else {
        panic!("expected the data before EOF");
    };
    let index = chunk.index;
    drop(chunk);
    assert!(!traffic.release(index));
    assert_eq!(traffic.take(true, true), (None, None));
    assert!(matches!(traffic.poll_receive(None), Poll::Ready(Ok(None))));
}

#[test]
fn failure_after_take_retires_suppressed_work_and_wakes_both_halves() {
    let mut writes = [buffer(), buffer()];
    let traffic = with_borrowed_prefix(writes.each_mut().map(RegisteredBuffer::share));
    assert!(traffic.submit(3).unwrap());
    assert_eq!(traffic.take(true, true), (Some(1), Some((0, 3))));
    assert!(!traffic.release(0));
    assert!(!traffic.submit(5).unwrap());
    let reader = Arc::new(Signal::default());
    let writer = Arc::new(Signal::default());
    let (rx, tx) = (Waker::from(reader.clone()), Waker::from(writer.clone()));
    assert!(traffic.poll_receive(None).is_pending());
    assert!(traffic.0.lock().unwrap().reader.is_none());
    assert!(traffic.poll_receive(Some(&rx)).is_pending());
    assert!(traffic.poll_receive(None).is_pending());
    assert!(traffic.poll_write(&mut Context::from_waker(&tx), true).is_pending());
    traffic.fail(&io::ErrorKind::ConnectionReset.into());
    assert!(reader.0.load(Ordering::Acquire) && writer.0.load(Ordering::Acquire));
    assert!(matches!(traffic.poll_receive(Some(&rx)), Poll::Ready(Err(_))));
    assert!(matches!(
        traffic.poll_write(&mut Context::from_waker(&tx), true),
        Poll::Ready(Err(_))
    ));
}

#[test]
fn prefetch_is_bounded_by_consumption_and_completed_input_precedes_failure() {
    let mut writes = [buffer(), buffer()];
    let mut reads = [buffer(), buffer()];
    let traffic = with_borrowed_prefix(writes.each_mut().map(RegisteredBuffer::share));
    assert_eq!(traffic.take(true, false).0, Some(1));
    assert!(traffic.take(true, false).0.is_none());
    assert!(!traffic.release(0));
    assert!(traffic.poll_receive(Some(Waker::noop())).is_pending());
    for index in [1, 0] {
        reads[index].bytes_mut()[0] = index as u8;
        traffic.received(Some(Received {
            index,
            buffer: reads[index].share(),
            range: 0..1,
        }));
        if index == 1 {
            assert_eq!(traffic.take(true, false).0, Some(0));
        }
    }
    assert!(traffic.take(true, false).0.is_none());
    traffic.fail(&io::ErrorKind::ConnectionReset.into());
    drop(reads);
    for expected in [1, 0] {
        let Poll::Ready(Ok(Some(chunk))) = traffic.poll_receive(None) else {
            panic!("missing input")
        };
        assert_eq!(chunk.index, expected);
        chunk.buffer.access(|bytes| assert_eq!(bytes[0], expected as u8));
    }
    assert!(
        matches!(traffic.poll_receive(None), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset)
    );
}
