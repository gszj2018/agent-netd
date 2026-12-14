use super::*;

#[test]
fn reports_only_new_bytes_over_actual_window_time() {
    let mut meter = Meter::new();
    let start = meter.start;
    let mut output = Vec::new();
    meter.total = 1 << 30;
    meter.report(start + Duration::from_secs(2), &mut output).unwrap();
    let first = std::str::from_utf8(&output).unwrap();
    assert!(first.contains("512.00 MiB/s"));
    assert!(first.contains("4.295 Gbit/s"));
    assert!(first.contains("1.00 GiB"));

    output.clear();
    meter.report(start + Duration::from_secs(3), &mut output).unwrap();
    assert!(output.is_empty());
    meter.total += 1 << 29;
    meter.report(start + Duration::from_millis(3500), &mut output).unwrap();
    let last = std::str::from_utf8(&output).unwrap();
    assert!(last.contains("1024.00 MiB/s"));
    assert!(last.contains("1.50 GiB"));
}
