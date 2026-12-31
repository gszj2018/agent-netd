use super::*;

#[test]
fn broken_report_output_is_not_a_peer_disconnect() {
    struct BrokenOutput;

    impl Write for BrokenOutput {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let counters = Arc::new(Counters::default());
    let mut meter = Meter::new(false);
    meter.register("127.0.0.1:1001".parse().unwrap(), counters.clone());
    counters.rx.store(1 << 30, Ordering::Relaxed);
    let mut output = Vec::new();
    meter.report(meter.start + Duration::from_secs(1), &mut output).unwrap();
    let rx = "RX: 1024.00 MiB/s  8.590 Gbit/s  total: 1.00 GiB";
    assert_eq!(
        std::str::from_utf8(&output).unwrap(),
        format!("[#1 127.0.0.1:1001] {rx}\n[TOTAL] {rx}\n")
    );

    counters.rx.fetch_add(1, Ordering::Relaxed);
    let error = meter
        .report(meter.start + Duration::from_secs(1), BrokenOutput)
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn reports_duplex_windows_and_keeps_totals_after_sessions_finish() {
    let mut meter = Meter::new(true);
    let first = Arc::new(Counters::default());
    let second = Arc::new(Counters::default());
    meter.register("127.0.0.1:1001".parse().unwrap(), first.clone());
    meter.register("127.0.0.1:1002".parse().unwrap(), second.clone());
    let start = meter.start;
    let mut output = Vec::new();

    first.tx.store(1 << 30, Ordering::Relaxed);
    first.rx.store(1 << 29, Ordering::Relaxed);
    second.tx.store(1 << 29, Ordering::Relaxed);
    second.rx.store(1 << 29, Ordering::Relaxed);
    second.finish();
    meter.report(start + Duration::from_secs(2), &mut output).unwrap();
    let lines: Vec<_> = std::str::from_utf8(&output).unwrap().lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("[#1 127.0.0.1:1001] TX: 512.00 MiB/s"));
    assert!(lines[0].contains("RX: 256.00 MiB/s"));
    assert!(lines[1].starts_with("[#2 127.0.0.1:1002] TX: 256.00 MiB/s"));
    assert!(lines[2].starts_with("[TOTAL] TX: 768.00 MiB/s"));
    assert!(lines[2].contains("RX: 512.00 MiB/s  4.295 Gbit/s  total: 1.00 GiB"));

    output.clear();
    meter.report(start + Duration::from_secs(3), &mut output).unwrap();
    assert!(output.is_empty());
    first.rx.store(1 << 30, Ordering::Relaxed);
    meter.report(start + Duration::from_millis(3500), &mut output).unwrap();
    let lines: Vec<_> = std::str::from_utf8(&output).unwrap().lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("RX: 1024.00 MiB/s"));
    assert!(lines[1].starts_with("[TOTAL] TX: 0.00 MiB/s  0.000 Gbit/s  total: 1.50 GiB"));
    assert!(lines[1].ends_with("RX: 1024.00 MiB/s  8.590 Gbit/s  total: 1.50 GiB"));

    output.clear();
    first.finish();
    meter.report(start + Duration::from_millis(4500), &mut output).unwrap();
    assert!(output.is_empty());
    assert!(meter.sessions.is_empty());
}
