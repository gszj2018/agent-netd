use super::*;

#[test]
fn short_sends_resume_at_the_remaining_registered_range() {
    let (offset, length) = remaining_send(0, 16384, 1024).unwrap();
    assert_eq!((offset, length), (1024, 15360));
    let (offset, length) = remaining_send(offset, length, 4096).unwrap();
    assert_eq!((offset, length), (5120, 11264));
    assert_eq!(remaining_send(offset, length, length), None);
}
