use hyper::header::HeaderName;

#[cfg(test)]
#[path = "../unit_tests/config/validation_tests.rs"]
mod tests;

const MAX_HEADER_VALUE_BYTES: usize = 8192;

pub(super) fn valid_reference(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) fn valid_header_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_HEADER_VALUE_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

pub(super) fn header_name(name: &str) -> Option<HeaderName> {
    if name.len() > 256 {
        return None;
    }
    HeaderName::from_bytes(name.as_bytes()).ok()
}

pub(super) fn forbidden_header(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "content-encoding"
            | "expect"
            | "via"
            | "forwarded"
    ) || name.starts_with("proxy-")
        || name.starts_with("x-forwarded-")
}
