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

    let mut meter = Meter::new(None);
    meter.total = 1024;
    let error = meter.report(meter.start + REPORT_INTERVAL, BrokenOutput).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(error.downcast::<io::Error>().unwrap().kind(), io::ErrorKind::BrokenPipe);
}

#[test]
fn reports_only_new_bytes_over_actual_window_time() {
    let mut meter = Meter::new(None);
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
