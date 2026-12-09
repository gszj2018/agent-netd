use super::*;

#[test]
fn activation_metadata_belongs_to_current_process() {
    let pid = std::process::id().to_string();
    assert_eq!(activation_count(None, None).unwrap(), 0);
    assert_eq!(activation_count(Some(pid.clone().into()), Some("1".into())).unwrap(), 1);
    assert_eq!(activation_count(Some(pid.clone().into()), Some("0".into())).unwrap(), 0);
    let other = std::process::id().wrapping_add(1).to_string();
    assert_eq!(activation_count(Some(other.into()), Some("1".into())).unwrap(), 0);
    assert!(activation_count(Some(pid.clone().into()), None).is_err());
    assert!(activation_count(Some(pid.into()), Some("invalid".into())).is_err());
    assert!(activation_count(None, Some("1".into())).is_err());
    assert!(activation_count(Some("0".into()), Some("1".into())).is_err());
}
