use super::*;

#[test]
fn rejects_ambiguous_header_values() {
    for value in ["", " with-space", "with-space ", "a\rb", "a\nb", "a\0b", "a\tb"] {
        assert!(!valid_header_value(value));
    }
    assert!(valid_header_value("fictional-key"));
    assert!(!valid_header_value(&"a".repeat(MAX_HEADER_VALUE_BYTES + 1)));
}
