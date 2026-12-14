use super::*;

#[test]
fn unaligned_blocks_cross_periods_and_verify_with_different_read_boundaries() {
    let pattern = Pattern::new(PERIOD + 17);
    let mut bytes = Vec::new();
    for length in [3, PERIOD - 4, PERIOD + 17, 23] {
        bytes.extend_from_slice(pattern.block(bytes.len() as u64, length));
    }
    assert_eq!(&bytes[..8], &[0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[PERIOD - 4..PERIOD + 5], &[255, 63, 0, 0, 0, 0, 0, 0, 1]);
    let mut offset = 0;
    for fragment in bytes.chunks(1003) {
        pattern.verify(offset, fragment).unwrap();
        offset += fragment.len() as u64;
    }
}

#[test]
fn corruption_reports_first_absolute_offset_and_values() {
    let pattern = Pattern::new(32);
    let offset = (1u64 << 32) - 3;
    let mut bytes = pattern.block(offset, 21).to_vec();
    bytes[7] = 0x89;
    bytes[10] = 0xff;
    let error = pattern.verify(offset, &bytes).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(
        error
            .to_string()
            .contains("offset 4294967300: expected 0x01, received 0x89")
    );
}
