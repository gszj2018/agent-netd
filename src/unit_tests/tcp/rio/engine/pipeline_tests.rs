use super::*;

const DEEP_PIPELINE: usize = 256;

fn pump(flow: &mut Flow) -> Vec<(usize, Operation, bool)> {
    let mut submitted = Vec::new();
    flow.pump(|slot, operation, defer| {
        submitted.push((slot, operation, defer));
        Ok(())
    })
    .unwrap();
    submitted
}

fn receives<const N: usize>(flow: &mut Flow) -> [usize; N] {
    let submitted: [_; N] = pump(flow).try_into().unwrap();
    submitted.map(|(slot, operation, _)| {
        assert_eq!(operation, Operation::Receive);
        slot
    })
}

fn send_and_receive(flow: &mut Flow, ready: usize, length: u32) -> usize {
    let [(slot, operation, false), (next, Operation::Receive, false)] = pump(flow)[..] else {
        panic!("expected a send followed by a receive");
    };
    assert_eq!(slot, ready);
    assert_eq!(operation, Operation::Send { offset: 0, length });
    assert_ne!(next, slot);
    next
}

fn complete(flow: &mut Flow, slot: usize, send: bool, count: u32) -> io::Result<()> {
    let request = Request {
        direction: 0,
        slot,
        send,
    };
    let completion = RIORESULT {
        BytesTransferred: count,
        ..Default::default()
    };
    let operation = flow.retire(request, 16384, &completion)?;
    flow.advance(slot, operation, count)
}

#[test]
fn receive_can_finish_before_send_and_short_suffixes_take_priority() {
    let mut flow = Flow::new(1);
    let [first] = receives(&mut flow);
    complete(&mut flow, first, false, 16384).unwrap();
    let second = send_and_receive(&mut flow, first, 16384);
    complete(&mut flow, second, false, 11).unwrap();
    assert!(pump(&mut flow).is_empty());
    for (count, offset, length) in [(1024, 1024, 15360), (4096, 5120, 11264)] {
        complete(&mut flow, first, true, count).unwrap();
        assert!(flow.needs_immediate_pump());
        assert_eq!(pump(&mut flow), [(first, Operation::Send { offset, length }, false)]);
    }
    complete(&mut flow, first, true, 11264).unwrap();
    send_and_receive(&mut flow, second, 11);
}

#[test]
fn handoff_sends_only_the_unconsumed_range_from_the_original_read_buffer() {
    use crate::{tcp::rio::resources::Api, unit_test_kit::support::rio_settings};

    let mut pool = BufferPool::new(Api::load().unwrap(), rio_settings(16));
    let mut pair = pool.connection().unwrap();
    pair[0].bytes_mut()[..9].copy_from_slice(b"abcde1234");
    let original = pair[0].bytes_mut().as_ptr();
    let mut pipeline = Pipeline::new(pair, Vec::new(), TransferPrefix::Bytes(5..9));
    let [
        (slot, Operation::Send { offset: 0, length: 4 }, false),
        (_, Operation::Receive, false),
    ] = pump(&mut pipeline.flow)[..]
    else {
        panic!("expected a prefix and a receive");
    };
    let bytes = pipeline.buffers[slot].bytes_mut();
    assert_eq!(bytes.as_ptr(), original);
    assert_eq!(&bytes[..4], b"1234");
}

#[test]
fn prefix_and_eof_wait_for_both_completions_in_either_order() {
    for send_first in [false, true] {
        let mut flow = Flow::new(1);
        flow.prefix(17);
        let [
            (prefix, Operation::Send { offset: 0, length: 17 }, false),
            (receive, Operation::Receive, false),
        ] = pump(&mut flow)[..]
        else {
            panic!("expected the prefix send followed by a receive");
        };
        for send in [send_first, !send_first] {
            assert!(!flow.should_shutdown());
            let (slot, count) = if send { (prefix, 17) } else { (receive, 0) };
            complete(&mut flow, slot, send, count).unwrap();
            assert!(pump(&mut flow).is_empty());
        }
        assert!(flow.should_shutdown());
        flow.shut_down = true;
        assert!(!flow.should_shutdown());
    }
}

#[test]
fn receive_batches_trigger_at_the_depth_or_free_slot_limit() {
    let mut flow = Flow::new(3);
    let [
        (_, Operation::Receive, true),
        (second, Operation::Receive, true),
        (third, Operation::Receive, false),
    ] = pump(&mut flow)[..]
    else {
        panic!("expected only the last initial receive to trigger execution");
    };
    // Leave the head pending so ready data fills the slots without starting sends.
    complete(&mut flow, second, false, 12).unwrap();
    complete(&mut flow, third, false, 13).unwrap();
    let [(fourth, Operation::Receive, true), (fifth, Operation::Receive, false)] = pump(&mut flow)[..] else {
        panic!("expected a two-receive refill");
    };
    complete(&mut flow, fourth, false, 14).unwrap();
    complete(&mut flow, fifth, false, 15).unwrap();
    assert!(matches!(pump(&mut flow)[..], [(_, Operation::Receive, false)]));
    assert!(pump(&mut flow).is_empty());

    // Keep the head pending across two rounds so only two slots remain for three receive vacancies.
    let mut flow = Flow::new(5);
    let [_, second, third, fourth, _] = receives(&mut flow);
    for slot in [second, third, fourth] {
        complete(&mut flow, slot, false, 16).unwrap();
    }
    for slot in receives::<3>(&mut flow) {
        complete(&mut flow, slot, false, 16).unwrap();
    }
    assert_eq!((flow.depth - flow.receiving, flow.free.len()), (3, 2));
    assert!(matches!(
        pump(&mut flow)[..],
        [(_, Operation::Receive, true), (_, Operation::Receive, false)]
    ));
}

#[test]
fn partial_submission_failure_only_drains_accepted_requests() {
    let mut flow = Flow::new(2);
    flow.prefix(13);
    let mut accepted = Vec::new();
    let error = flow
        .pump(|slot, operation, defer| {
            // The prefix send is immediate, the first receive deferred, and the triggering receive fails.
            assert_eq!(defer, accepted.len() == 1);
            if accepted.len() == 2 {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            accepted.push(Request {
                direction: 0,
                slot,
                send: matches!(operation, Operation::Send { .. }),
            });
            Ok(())
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!((flow.receiving, flow.sending), (1, 1));
    let cancelled = RIORESULT {
        Status: 995,
        ..Default::default()
    };
    for request in accepted {
        flow.retire(request, 16384, &cancelled).unwrap();
        assert!(flow.retire(request, 16384, &cancelled).is_err());
    }
    assert_eq!((flow.receiving, flow.sending), (0, 0));
}

#[test]
fn failed_send_trigger_leaves_only_accepted_sends_in_flight() {
    let mut flow = Flow::new(3);
    let [a, b, c] = receives(&mut flow);
    for slot in [a, b, c] {
        complete(&mut flow, slot, false, 17).unwrap();
    }
    let mut attempts = Vec::new();
    let error = flow
        .pump(|slot, operation, defer| {
            assert!(matches!(operation, Operation::Send { .. }));
            attempts.push((slot, defer));
            if slot == c {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            Ok(())
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(attempts, [(a, true), (b, true), (c, false)]);
    assert_eq!((flow.sending, flow.receiving), (2, 0));
    let cancelled = RIORESULT {
        Status: 995,
        ..Default::default()
    };
    for slot in [b, a] {
        let request = Request {
            direction: 0,
            slot,
            send: true,
        };
        flow.retire(request, 16384, &cancelled).unwrap();
    }
    assert_eq!(flow.sending, 0);
}

#[test]
fn invalid_completions_do_not_retire_the_pending_operation() {
    let mut flow = Flow::new(1);
    let [slot] = receives(&mut flow);
    let capacity = flow.slots.len();
    let idle = (0..capacity).find(|&index| index != slot).unwrap();
    assert!(complete(&mut flow, idle, false, 42).is_err());
    assert!(complete(&mut flow, capacity, false, 42).is_err());
    assert!(complete(&mut flow, slot, true, 42).is_err());
    assert!(complete(&mut flow, slot, false, 16385).is_err());
    complete(&mut flow, slot, false, 42).unwrap();
    send_and_receive(&mut flow, slot, 42);
    assert!(complete(&mut flow, slot, true, 43).is_err());
    assert_eq!(
        complete(&mut flow, slot, true, 0).unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
}

#[test]
fn saturated_flow_resumes_on_out_of_order_completion_and_drains_before_shutdown() {
    let mut flow = Flow::new(DEEP_PIPELINE as u32);
    let sends = receives::<DEEP_PIPELINE>(&mut flow);
    let pending = sends.map(|slot| {
        complete(&mut flow, slot, false, 100).unwrap();
        let next = send_and_receive(&mut flow, slot, 100);
        assert!(!sends.contains(&next));
        next
    });
    let (&ready, remaining_receives) = pending.split_first().unwrap();
    complete(&mut flow, ready, false, 17).unwrap();
    assert!(pump(&mut flow).is_empty());
    let (&last, remaining_sends) = sends.split_last().unwrap();
    complete(&mut flow, last, true, 100).unwrap();
    let next = send_and_receive(&mut flow, ready, 17);
    for slot in remaining_receives.iter().copied().chain([next]) {
        complete(&mut flow, slot, false, 0).unwrap();
        assert!(pump(&mut flow).is_empty());
    }
    complete(&mut flow, ready, true, 17).unwrap();
    for &slot in remaining_sends.iter().rev() {
        assert!(!flow.should_shutdown());
        complete(&mut flow, slot, true, 100).unwrap();
        assert!(pump(&mut flow).is_empty());
    }
    assert!(flow.should_shutdown());
}

#[test]
fn repeated_saturation_only_reuses_buffers_after_their_sends_complete() {
    let mut flow = Flow::new(2);
    let mut pending = receives::<2>(&mut flow);
    for _ in 0..4 {
        let [first, second] = pending;
        complete(&mut flow, first, false, 17).unwrap();
        let a = send_and_receive(&mut flow, first, 17);
        complete(&mut flow, second, false, 31).unwrap();
        let b = send_and_receive(&mut flow, second, 31);
        assert_ne!(a, b);
        assert!(!pending.contains(&a) && !pending.contains(&b));

        // The next receives are already posted, so neither send completion should submit more work.
        for (slot, length) in [(second, 31), (first, 17)] {
            complete(&mut flow, slot, true, length).unwrap();
            assert!(pump(&mut flow).is_empty());
        }
        pending = [a, b];
    }
    for slot in pending {
        complete(&mut flow, slot, false, 0).unwrap();
        assert!(pump(&mut flow).is_empty());
    }
    assert!(flow.should_shutdown());
}

#[test]
fn short_send_fails_even_if_a_later_send_already_completed() {
    let mut flow = Flow::new(2);
    let [first, second] = receives(&mut flow);
    complete(&mut flow, first, false, 50).unwrap();
    send_and_receive(&mut flow, first, 50);
    complete(&mut flow, second, false, 60).unwrap();
    send_and_receive(&mut flow, second, 60);
    complete(&mut flow, second, true, 60).unwrap();
    assert!(complete(&mut flow, first, true, 47).is_err());
    assert!(pump(&mut flow).is_empty());
}

#[test]
fn cancellation_retires_each_accepted_request_without_reusing_slots() {
    let mut flow = Flow::new(3);
    let [a, b, c] = receives(&mut flow);
    let [d, e, f] = [a, b, c].map(|slot| {
        complete(&mut flow, slot, false, 77).unwrap();
        send_and_receive(&mut flow, slot, 77)
    });
    // Cancellation interrupts a batch after a receive became ready but before its send was posted.
    complete(&mut flow, d, false, 77).unwrap();
    assert!(!flow.needs_immediate_pump());
    for (slot, send, status) in [
        (c, true, 0),
        (f, false, 995),
        (a, true, 995),
        (b, true, 0),
        (e, false, 0),
    ] {
        assert!(flow.receiving > 0 || flow.sending > 0);
        let request = Request {
            slot,
            direction: 0,
            send,
        };
        let record = RIORESULT {
            Status: status,
            BytesTransferred: 77,
            ..Default::default()
        };
        flow.retire(request, 16384, &record).unwrap();
    }
    assert_eq!(flow.sending, 0);
    assert_eq!(flow.receiving, 0);
}

#[test]
fn later_receives_wait_for_the_gap_and_resume_in_submission_order_under_backpressure() {
    let mut flow = Flow::new(2);
    let [a, b] = receives(&mut flow);
    complete(&mut flow, b, false, 22).unwrap();
    let [c] = receives(&mut flow);
    complete(&mut flow, c, false, 33).unwrap();
    let [d] = receives(&mut flow);
    complete(&mut flow, d, false, 44).unwrap();
    assert!(pump(&mut flow).is_empty());

    complete(&mut flow, a, false, 11).unwrap();
    assert_eq!(
        pump(&mut flow),
        [
            (a, Operation::Send { offset: 0, length: 11 }, true),
            (b, Operation::Send { offset: 0, length: 22 }, false),
        ]
    );
    complete(&mut flow, b, true, 22).unwrap();
    let next = send_and_receive(&mut flow, c, 33);
    complete(&mut flow, next, false, 0).unwrap();
    assert!(pump(&mut flow).is_empty());
    complete(&mut flow, a, true, 11).unwrap();
    assert_eq!(pump(&mut flow), [(d, Operation::Send { offset: 0, length: 44 }, false)]);
    for (slot, length) in [(d, 44), (c, 33)] {
        assert!(!flow.should_shutdown());
        complete(&mut flow, slot, true, length).unwrap();
        assert!(pump(&mut flow).is_empty());
    }
    assert!(flow.should_shutdown());
}

#[test]
fn batched_receives_refill_a_low_window_and_send_the_closed_gap_in_order() {
    let mut flow = Flow::new(4);
    let [first, second, third, fourth] = receives(&mut flow);
    complete(&mut flow, second, false, 12).unwrap();
    assert!(!flow.needs_immediate_pump());
    complete(&mut flow, first, false, 11).unwrap();
    assert!(flow.needs_immediate_pump());
    let submitted = pump(&mut flow);
    assert_eq!(submitted[0], (first, Operation::Send { offset: 0, length: 11 }, true));
    assert_eq!(submitted[1], (second, Operation::Send { offset: 0, length: 12 }, false));
    let [(_, Operation::Receive, true), (_, Operation::Receive, false)] = submitted[2..] else {
        panic!("expected both receives to be replenished");
    };
    complete(&mut flow, fourth, false, 0).unwrap();
    assert!(flow.needs_immediate_pump());
    assert!(pump(&mut flow).is_empty());
    complete(&mut flow, third, false, 13).unwrap();
    assert!(flow.needs_immediate_pump());
    assert_eq!(
        pump(&mut flow),
        [(third, Operation::Send { offset: 0, length: 13 }, false)]
    );
}

#[test]
fn early_eof_stops_replenishment_but_waits_for_earlier_data_and_later_receives() {
    let mut flow = Flow::new(4);
    let [first, second, eof, last] = receives(&mut flow);
    complete(&mut flow, eof, false, 0).unwrap();
    assert!(pump(&mut flow).is_empty());
    assert!(!flow.should_shutdown());
    complete(&mut flow, second, false, 18).unwrap();
    assert!(pump(&mut flow).is_empty());
    complete(&mut flow, first, false, 17).unwrap();
    assert_eq!(
        pump(&mut flow),
        [
            (first, Operation::Send { offset: 0, length: 17 }, true),
            (second, Operation::Send { offset: 0, length: 18 }, false),
        ]
    );
    complete(&mut flow, second, true, 18).unwrap();
    complete(&mut flow, first, true, 17).unwrap();
    assert!(pump(&mut flow).is_empty());
    assert!(!flow.should_shutdown());
    complete(&mut flow, last, false, 0).unwrap();
    assert!(pump(&mut flow).is_empty());
    assert!(flow.should_shutdown());
}

#[test]
fn data_beyond_an_ordered_eof_is_never_forwarded() {
    let mut flow = Flow::new(2);
    let [first, second] = receives(&mut flow);
    complete(&mut flow, first, false, 0).unwrap();
    assert!(pump(&mut flow).is_empty());
    complete(&mut flow, second, false, 7).unwrap();
    assert!(flow.pump(|_, _, _| panic!("unexpected submission after EOF")).is_err());
}

#[test]
fn contexts_distinguish_direction_slot_operation_and_socket() {
    let sockets = [23, 71];
    assert!(Request::decode(&RIORESULT::default(), sockets).is_err());
    for direction in 0..2 {
        for slot in 0..2 * DEEP_PIPELINE {
            for send in [false, true] {
                let request = Request { direction, slot, send };
                let socket = if send { 1 - direction } else { direction };
                let mut record = RIORESULT {
                    SocketContext: sockets[socket] as u64,
                    RequestContext: request.context() as u64,
                    ..Default::default()
                };
                assert_eq!(Request::decode(&record, sockets).unwrap(), request);
                record.SocketContext = sockets[1 - socket] as u64;
                assert!(Request::decode(&record, sockets).is_err());
            }
        }
    }
}
