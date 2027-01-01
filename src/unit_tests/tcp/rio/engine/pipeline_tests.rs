use super::*;

const MAX_SLOTS: usize = 512;

fn pump(flow: &mut Flow) -> Vec<(usize, Operation, bool)> {
    let mut submitted = Vec::new();
    flow.pump(|slot, operation, defer| {
        submitted.push((slot, operation, defer));
        Ok(())
    })
    .unwrap();
    assert_eq!(flow.free.len() + flow.ordered.len() + flow.sending, flow.slots.len());
    assert!(flow.receiving <= flow.ordered.len());
    submitted
}

fn receives<const N: usize>(flow: &mut Flow) -> [usize; N] {
    let submitted: [_; N] = pump(flow).try_into().unwrap();
    for (index, &(_, operation, defer)) in submitted.iter().enumerate() {
        assert_eq!(operation, Operation::Receive);
        assert_eq!(defer, index + 1 < N);
    }
    submitted.map(|(slot, _, _)| slot)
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
fn all_slots_can_receive_then_send_and_only_completed_sends_release_slots() {
    fn exercise<const N: usize>() {
        let mut flow = Flow::new(N);
        let mut pending = receives::<N>(&mut flow);
        assert!(pending.contains(&(N - 1)));
        for _ in 0..3 {
            assert_eq!((flow.receiving, flow.sending), (N, 0));
            // Hold the head back. No later completion may send or make space for another receive.
            for &slot in pending[1..].iter().rev() {
                complete(&mut flow, slot, false, slot as u32 + 1).unwrap();
            }
            assert!(pump(&mut flow).is_empty());
            let first = pending[0];
            complete(&mut flow, first, false, first as u32 + 1).unwrap();
            let sends = pump(&mut flow);
            assert_eq!(sends.len(), N);
            for (index, &slot) in pending.iter().enumerate() {
                assert_eq!(sends[index], (slot, Operation::Send(slot as u32 + 1), index + 1 < N));
            }
            assert_eq!((flow.receiving, flow.sending), (0, N));
            assert!(pump(&mut flow).is_empty());

            // Refill each freed slot immediately, in the opposite order to the sends.
            pending.reverse();
            for &slot in &pending {
                complete(&mut flow, slot, true, slot as u32 + 1).unwrap();
                assert_eq!(receives::<1>(&mut flow), [slot]);
            }
        }
        for slot in pending {
            complete(&mut flow, slot, false, 0).unwrap();
        }
        assert!(pump(&mut flow).is_empty());
        assert!(flow.should_shutdown());
    }
    exercise::<2>();
    exercise::<3>();
    exercise::<MAX_SLOTS>();
}

#[test]
fn handoff_uses_every_leased_slot_unless_protocol_eof_was_already_observed() {
    use crate::{tcp::rio::resources::Api, unit_test_kit::support::rio_settings};

    let mut settings = rio_settings(1024);
    settings.depth = 3;
    settings.max_buffers = 6;
    let mut pool = BufferPool::new(Api::load().unwrap(), settings);
    let pairs = [pool.connection().unwrap(), pool.connection().unwrap()];
    for ((pair, extra), eof) in pairs.into_iter().zip(pool.extensions().unwrap()).zip([false, true]) {
        let mut pipeline = Pipeline::new(pair, extra, eof);
        if !eof {
            for slot in receives::<3>(&mut pipeline.flow) {
                complete(&mut pipeline.flow, slot, false, 0).unwrap();
            }
        }
        assert!(pump(&mut pipeline.flow).is_empty());
        assert!(pipeline.flow.should_shutdown());
        pipeline.release(&mut pool);
    }
}

#[test]
fn send_and_eof_wait_for_all_completions_in_either_order() {
    for send_first in [false, true] {
        let mut flow = Flow::new(2);
        let [first, eof] = receives(&mut flow);
        complete(&mut flow, first, false, 17).unwrap();
        assert!(flow.needs_immediate_pump());
        assert_eq!(pump(&mut flow), [(first, Operation::Send(17), false)]);
        if send_first {
            complete(&mut flow, first, true, 17).unwrap();
            assert!(!flow.should_shutdown());
            let [last] = receives(&mut flow);
            complete(&mut flow, eof, false, 0).unwrap();
            assert!(pump(&mut flow).is_empty());
            assert!(!flow.should_shutdown());
            complete(&mut flow, last, false, 0).unwrap();
        } else {
            complete(&mut flow, eof, false, 0).unwrap();
            assert!(pump(&mut flow).is_empty());
            assert!(!flow.should_shutdown());
            complete(&mut flow, first, true, 17).unwrap();
        }
        assert!(pump(&mut flow).is_empty());
        assert!(flow.should_shutdown());
        flow.shut_down = true;
        assert!(!flow.should_shutdown());
    }
}

#[test]
fn a_pump_triggers_sends_before_independently_triggering_the_refill() {
    let mut flow = Flow::new(6);
    let [a, b, c, d, gap, last] = receives(&mut flow);
    for slot in [a, b, last] {
        complete(&mut flow, slot, false, 17).unwrap();
    }
    assert_eq!(
        pump(&mut flow),
        [(a, Operation::Send(17), true), (b, Operation::Send(17), false)]
    );
    for slot in [a, b] {
        complete(&mut flow, slot, true, 17).unwrap();
    }
    complete(&mut flow, d, false, 19).unwrap();
    assert!(!flow.needs_immediate_pump());
    complete(&mut flow, c, false, 18).unwrap();
    assert!(flow.needs_immediate_pump());
    let [
        (first, Operation::Send(18), true),
        (second, Operation::Send(19), false),
        (x, Operation::Receive, true),
        (y, Operation::Receive, false),
    ] = pump(&mut flow)[..]
    else {
        panic!("expected two independent batches");
    };
    assert_eq!([first, second], [c, d]);
    assert_ne!(x, y);
    assert!([a, b].contains(&x) && [a, b].contains(&y));
    complete(&mut flow, gap, false, 20).unwrap();
    assert_eq!(
        pump(&mut flow),
        [(gap, Operation::Send(20), true), (last, Operation::Send(17), false)]
    );
}

#[test]
fn immediate_refill_requires_free_space_and_at_most_a_quarter_still_receiving() {
    for (slots, threshold) in [(3, 0), (7, 1), (8, 2)] {
        let mut flow = Flow::new(slots);
        let initial = pump(&mut flow);
        for &(slot, _, _) in &initial[..slots - threshold - 1] {
            complete(&mut flow, slot, false, 33).unwrap();
        }
        pump(&mut flow);
        let first = initial[0].0;
        complete(&mut flow, first, true, 33).unwrap();
        assert!(!flow.needs_immediate_pump());
        let next = initial[slots - threshold - 1].0;
        complete(&mut flow, next, false, 34).unwrap();
        assert!(flow.needs_immediate_pump());
        assert_eq!(
            pump(&mut flow),
            [(next, Operation::Send(34), false), (first, Operation::Receive, false)]
        );
        complete(&mut flow, first, false, 35).unwrap();
        assert!(!flow.needs_immediate_pump());
    }
}

#[test]
fn failed_deferred_or_triggering_submission_drains_only_accepted_requests() {
    for send in [false, true] {
        for fail_at in [1, 2] {
            let mut flow = Flow::new(3);
            if send {
                for slot in receives::<3>(&mut flow) {
                    complete(&mut flow, slot, false, 13).unwrap();
                }
            }
            let mut accepted = Vec::new();
            let error = flow
                .pump(|slot, operation, defer| {
                    assert_eq!(matches!(operation, Operation::Send(_)), send);
                    assert_eq!(defer, accepted.len() < 2);
                    if accepted.len() == fail_at {
                        return Err(io::ErrorKind::ConnectionReset.into());
                    }
                    accepted.push(Request {
                        direction: 0,
                        slot,
                        send,
                    });
                    Ok(())
                })
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            assert_eq!(flow.receiving + flow.sending, fail_at);
            let cancelled = RIORESULT {
                Status: 995,
                ..Default::default()
            };
            for request in accepted.into_iter().rev() {
                flow.retire(request, 16384, &cancelled).unwrap();
                assert!(flow.retire(request, 16384, &cancelled).is_err());
            }
            assert_eq!((flow.receiving, flow.sending), (0, 0));
        }
    }
}

#[test]
fn invalid_completions_do_not_retire_the_pending_operation() {
    let mut flow = Flow::new(2);
    assert!(complete(&mut flow, 0, false, 42).is_err());
    let [slot, _] = receives(&mut flow);
    assert!(complete(&mut flow, 2, false, 42).is_err());
    assert!(complete(&mut flow, slot, true, 42).is_err());
    assert!(complete(&mut flow, slot, false, 16385).is_err());
    complete(&mut flow, slot, false, 42).unwrap();
    assert_eq!(pump(&mut flow), [(slot, Operation::Send(42), false)]);
    assert!(complete(&mut flow, slot, true, 43).is_err());
    assert_eq!(
        complete(&mut flow, slot, true, 0).unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
}

#[test]
fn short_send_fails_even_if_a_later_send_already_completed() {
    let mut flow = Flow::new(2);
    let [first, second] = receives(&mut flow);
    complete(&mut flow, first, false, 50).unwrap();
    assert_eq!(pump(&mut flow), [(first, Operation::Send(50), false)]);
    complete(&mut flow, second, false, 60).unwrap();
    assert_eq!(pump(&mut flow), [(second, Operation::Send(60), false)]);
    complete(&mut flow, second, true, 60).unwrap();
    let error = complete(&mut flow, first, true, 47).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(flow.sending, 0);
    assert_eq!(flow.free, [second]);
}

#[test]
fn cancellation_retires_each_accepted_request_without_reusing_slots() {
    let mut flow = Flow::new(6);
    let [a, b, c, d, e, f] = receives(&mut flow);
    for slot in [a, b, c] {
        complete(&mut flow, slot, false, 77).unwrap();
    }
    pump(&mut flow);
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
    assert_eq!((flow.sending, flow.receiving), (0, 0));
    assert!(flow.free.is_empty());
}

#[test]
fn early_eof_stops_replenishment_but_waits_for_earlier_data_and_later_receives() {
    let mut flow = Flow::new(4);
    let [first, second, eof, last] = receives(&mut flow);
    complete(&mut flow, eof, false, 0).unwrap();
    assert!(flow.needs_immediate_pump());
    assert!(pump(&mut flow).is_empty());
    assert!(!flow.should_shutdown());
    complete(&mut flow, second, false, 18).unwrap();
    assert!(pump(&mut flow).is_empty());
    complete(&mut flow, first, false, 17).unwrap();
    assert_eq!(
        pump(&mut flow),
        [(first, Operation::Send(17), true), (second, Operation::Send(18), false)]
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
    for data_first in [false, true] {
        let mut flow = Flow::new(2);
        let [first, second] = receives(&mut flow);
        let (eof, data) = ((first, 0), (second, 7));
        let [a, b] = if data_first { [data, eof] } else { [eof, data] };
        complete(&mut flow, a.0, false, a.1).unwrap();
        assert!(pump(&mut flow).is_empty());
        complete(&mut flow, b.0, false, b.1).unwrap();
        let error = flow
            .pump(|_, _, _| panic!("unexpected submission after EOF"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn contexts_distinguish_direction_slot_operation_and_socket() {
    let sockets = [23, 71];
    assert!(Request::decode(&RIORESULT::default(), sockets).is_err());
    for direction in 0..2 {
        for slot in 0..MAX_SLOTS {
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
