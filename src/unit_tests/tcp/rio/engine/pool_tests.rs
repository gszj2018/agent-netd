use super::*;

use crate::unit_test_kit::support::rio_settings;

fn pool(max_buffers: usize, low_watermark: usize) -> BufferPool {
    let mut settings = rio_settings(1024);
    settings.max_buffers = max_buffers;
    settings.low_watermark = low_watermark;
    settings.depth = 4;
    BufferPool::new(Api::load().unwrap(), settings)
}

#[test]
fn a_retired_loan_keeps_its_data_and_capacity_until_the_last_reader_releases_it() {
    let mut pool = pool(4, 0);
    let active = pool.connection().unwrap();
    let [mut read, mut write] = pool.connection().unwrap();
    read.bytes_mut().fill(0xa5);
    write.bytes_mut().fill(0x5a);
    let completed = read.share();
    completed.access(|bytes| {
        pool.release([read, write]);
        assert!(pool.connection().is_err());
        assert_eq!(bytes[0], 0xa5);
    });
    // Returning the callback loan does not revoke an unread result held by the old stream.
    assert_eq!(pool.available(), 1);
    completed.with_bytes(|bytes| assert_eq!(bytes.last(), Some(&0xa5)));
    drop(completed);
    let mut next = pool.connection().unwrap();
    for buffer in &mut next {
        assert!(buffer.bytes_mut().iter().all(|&byte| byte == 0));
    }
    pool.release(next);
    pool.release(active);
    assert_eq!(pool.available(), 4);
}

#[test]
fn a_second_connection_pair_can_use_the_last_two_slots_and_clears_them_before_reuse() {
    let mut shared = pool(4, 4);
    let downstream = shared.connection().unwrap();
    let mut dirty = shared.connection().unwrap();
    for block in &mut dirty {
        block.bytes_mut().fill(0x5a);
    }
    shared.release(dirty);
    let mut extra = shared.connection().unwrap();
    for block in &mut extra {
        assert!(block.bytes_mut().iter().all(|byte| *byte == 0));
    }
    assert!(resource_shortage(&shared.connection().err().unwrap()));
    shared.release(extra);
    shared.release(downstream);
    assert_eq!(shared.available(), 4);
}

#[test]
fn two_slots_need_no_extension_and_three_need_one_more_per_direction() {
    for (depth, capacity, extra) in [(2, 8, 0), (3, 5, 0), (3, 6, 1)] {
        let mut pool = pool(capacity, 0);
        pool.settings.depth = depth;
        let _sockets = [pool.connection().unwrap(), pool.connection().unwrap()];
        let extensions = pool.extensions().unwrap();
        assert!(extensions.iter().all(|buffers| buffers.len() == extra));
        assert_eq!(pool.available(), capacity - 4 - 2 * extra);
        assert_eq!(pool.created, 4 + 2 * extra);
    }
}

#[test]
fn transfers_count_idle_and_unregistered_capacity_and_recover_after_pressure() {
    let mut pool = pool(24, 8);
    let mut sessions = Vec::new();
    for _ in 0..2 {
        let sockets = [pool.connection().unwrap(), pool.connection().unwrap()];
        // The second transfer starts exactly at the watermark.
        let extensions = pool.extensions().unwrap();
        assert!(extensions.iter().all(|buffers| buffers.len() == 2));
        sessions.push((sockets, extensions));
    }
    let last = [pool.connection().unwrap(), pool.connection().unwrap()];
    assert_eq!(pool.available(), 4);
    let high_water = pool.created;
    assert!(pool.extensions().unwrap().iter().all(Vec::is_empty));
    let (sockets, extensions) = sessions.pop().unwrap();
    pool.release(sockets.into_iter().flatten());
    pool.release(extensions.into_iter().flatten());
    pool.release(last.into_iter().flatten());
    let _next = [pool.connection().unwrap(), pool.connection().unwrap()];
    let restored = pool.extensions().unwrap();
    assert!(restored.iter().all(|buffers| buffers.len() == 2));
    assert_eq!(pool.created, high_water);
}

#[test]
fn partial_growth_preserves_every_successful_registration_for_the_next_lease() {
    let mut pool = pool(8, 0);
    let _sockets = [pool.connection().unwrap(), pool.connection().unwrap()];
    let mut registered = 0;
    let error = pool
        .prepare(4, |api, capacity| {
            if registered == 3 {
                return Err(io::Error::from_raw_os_error(WSAENOBUFS));
            }
            registered += 1;
            RegisteredBuffer::new(api, capacity)
        })
        .unwrap_err();
    assert!(resource_shortage(&error));
    assert_eq!(pool.available(), 4);
    let extensions = pool.extensions().unwrap();
    assert!(extensions.iter().all(|buffers| buffers.len() == 2));
    assert_eq!(pool.available(), 0);
}

#[test]
fn a_disabled_watermark_still_requires_a_complete_symmetric_lease() {
    let mut pool = pool(7, 0);
    let _sockets = [pool.connection().unwrap(), pool.connection().unwrap()];
    assert!(pool.extensions().unwrap().iter().all(Vec::is_empty));
    let _ordinary = pool.connection().unwrap();
    assert_eq!(pool.available(), 1);
    assert_eq!(pool.connection().err().unwrap().raw_os_error(), Some(WSAENOBUFS));
    assert_eq!(pool.available(), 1);
}
