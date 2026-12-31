use futures_util::StreamExt;
use tokio::io::AsyncReadExt;

use super::*;

#[test]
fn requests_require_object_with_integer_id_and_method() {
    let request = parse_request(r#"{"id":18446744073709551615,"method":"reload"}"#).unwrap();
    assert_eq!(request.id, u64::MAX);
    assert_eq!(request.method, "reload");
    for line in [
        r#"{"id":-1,"method":"reload"}"#,
        r#"{"id":"1","method":"reload"}"#,
        r#"{"id":1.0,"method":"reload"}"#,
        r#"{"id":null,"method":"reload"}"#,
        r#"{"id":18446744073709551616,"method":"reload"}"#,
        r#"{"id":1,"id":2,"method":"reload"}"#,
        r#"{"method":"reload"}"#,
        r#"[1,"reload"]"#,
        r#"{"id":1,"method":"reload""#,
    ] {
        assert_eq!(parse_request(line).unwrap_err(), None, "{line}");
    }
    for line in [
        r#"{"id":7}"#,
        r#"{"id":7,"method":null}"#,
        r#"{"id":7,"method":"reload","path":"other"}"#,
    ] {
        assert_eq!(parse_request(line).unwrap_err(), Some(7));
    }
}

#[test]
fn responses_require_matching_id_and_one_valid_outcome() {
    assert_eq!(parse_response(r#"{"id":3,"result":{"generation":2}}"#, 3), Some(Ok(2)));
    assert_eq!(
        parse_response(
            r#"{"id":18446744073709551615,"result":{"generation":18446744073709551615}}"#,
            u64::MAX
        ),
        Some(Ok(u64::MAX))
    );
    assert_eq!(
        parse_response(r#"{"id":3,"error":{"code":"busy","message":"busy"}}"#, 3),
        Some(Err(Code::Busy))
    );
    for line in [
        r#"{"id":4,"result":{"generation":2}}"#,
        r#"{"id":3,"result":{"generation":0}}"#,
        r#"{"id":3,"result":{"generation":2},"extra":true}"#,
        r#"{"id":3,"result":{"generation":2,"extra":true}}"#,
        r#"[3,{"generation":2}]"#,
        r#"{"id":3,"id":3,"result":{"generation":2}}"#,
        r#"{"id":3,"result":{"generation":2},"error":{"code":"busy","message":"busy"}}"#,
        r#"{"id":null,"error":{"code":"invalid_request","message":"error"}}"#,
        r#"{"id":4,"error":{"code":"busy","message":"error"}}"#,
        r#"{"id":3,"error":{"code":"unknown","message":"error"}}"#,
        r#"{"id":3,"error":{"code":"busy","message":false}}"#,
        r#"{"id":3}"#,
    ] {
        assert_eq!(parse_response(line, 3), None, "{line}");
    }
}

#[tokio::test]
async fn framing_handles_partial_reads_and_multiple_lines() {
    let mut input = framed((&b"one\r"[..]).chain(&b"\ntwo\nlast"[..]));
    for expected in ["one", "two", "last"] {
        assert_eq!(input.next().await.unwrap().unwrap(), expected);
    }
    assert!(input.next().await.is_none());

    let line = "x".repeat(MAX_MESSAGE_BYTES);
    let data = format!("{line}\n{line}\r\n");
    let mut input = framed(data.as_bytes());
    assert_eq!(input.next().await.unwrap().unwrap(), line);
    assert!(matches!(
        input.next().await,
        Some(Err(LinesCodecError::MaxLineLengthExceeded))
    ));
}
