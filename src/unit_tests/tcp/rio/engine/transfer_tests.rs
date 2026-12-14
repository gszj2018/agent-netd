use super::*;

#[test]
fn pump_batches_coalesce_each_direction_and_flush_urgent_and_trailing_work() {
    let mut batch = PumpBatch::default();
    assert!(!batch.schedule(1, false));
    assert!(!batch.schedule(0, false));
    assert!(batch.schedule(1, true));
    assert!(batch.take().eq([1, 0]));
    assert!(!batch.schedule(0, false));
    assert!(batch.take().eq([0]));
    assert!(batch.take().next().is_none());

    assert!((0..PUMP_BATCH_SIZE).any(|_| batch.schedule(1, false)));
    assert!(batch.take().eq([1]));
}

#[test]
fn accounting_counts_only_successful_sends_and_saturates_per_direction() {
    let mut stats = TransferStats::default();
    for (direction, send, status, count) in [
        (0, false, 0, 500),
        (0, true, 0, 150),
        (0, true, 995, 50),
        (1, false, 0, 700),
        (1, true, 0, 300),
        (0, true, 0, 50),
    ] {
        let completion = RIORESULT {
            Status: status,
            BytesTransferred: count,
            ..Default::default()
        };
        account(&mut stats, direction, send, &completion);
    }
    assert_eq!(stats.client_to_target, 200);
    assert_eq!(stats.target_to_client, 300);
    stats.client_to_target = u64::MAX - 1;
    let completion = RIORESULT {
        BytesTransferred: 50,
        ..Default::default()
    };
    account(&mut stats, 0, true, &completion);
    assert_eq!(stats.client_to_target, u64::MAX);
    assert_eq!(stats.target_to_client, 300);
}
