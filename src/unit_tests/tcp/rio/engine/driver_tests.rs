use super::*;
use crate::unit_test_kit::support::rio_settings;

#[test]
fn a_transfer_run_preserves_both_sockets_in_order_and_stops_at_the_first_foreign_record() {
    let records = [17, 23, 17, 17, 31, 23].map(|socket| RIORESULT {
        SocketContext: socket,
        ..Default::default()
    });
    let run = transfer_run(records[0], &records[1..], [17, 23]);
    assert!(run.map(|record| record.SocketContext).eq([17, 23, 17, 17]));
}

#[test]
fn short_batches_continue_until_the_record_budget_is_exhausted() {
    let mut settings = rio_settings(1024);
    settings.batch_size = 4;
    settings.completion_budget = 7;
    let mut batches = [(4, 4), (3, 1), (2, 2)].into_iter();
    drain_completions(settings, |limit| {
        let (expected_limit, count) = batches.next().unwrap();
        assert_eq!(limit, expected_limit);
        Ok(Batch {
            count,
            yield_now: false,
        })
    })
    .unwrap();
    assert!(batches.next().is_none());
}

#[test]
fn an_empty_queue_or_control_wakeup_ends_the_round() {
    for (count, yield_now) in [(0, false), (3, true)] {
        let mut batches = [
            Batch {
                count: 1,
                yield_now: false,
            },
            Batch { count, yield_now },
        ]
        .into_iter();
        drain_completions(rio_settings(1024), |_| Ok(batches.next().unwrap())).unwrap();
        assert!(batches.next().is_none());
    }
}

#[test]
fn a_later_dequeue_error_ends_the_round() {
    let mut calls = 0;
    let error = drain_completions(rio_settings(1024), |_| {
        calls += 1;
        if calls > 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Batch {
            count: 1,
            yield_now: false,
        })
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(calls, 2);
}
