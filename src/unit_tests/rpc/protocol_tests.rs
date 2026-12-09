use super::*;
use tokio::io::BufReader;

#[test]
fn requests_require_object_with_integer_id_and_method() {
    let request = parse_request(br#"{"id":18446744073709551615,"method":"reload"}"#).unwrap();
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
        assert_eq!(parse_request(line.as_bytes()).unwrap_err(), None, "{line}");
    }
    for line in [
        r#"{"id":7}"#,
        r#"{"id":7,"method":null}"#,
        r#"{"id":7,"method":"reload","path":"other"}"#,
    ] {
        assert_eq!(parse_request(line.as_bytes()).unwrap_err(), Some(7));
    }
    assert!(parse_request(b"\xff").is_err());
}

#[test]
fn responses_require_matching_id_and_one_valid_outcome() {
    assert_eq!(parse_response(br#"{"id":3,"result":{"generation":2}}"#, 3), Ok(Ok(2)));
    assert_eq!(
        parse_response(br#"{"id":3,"error":{"code":"busy","message":"busy"}}"#, 3),
        Ok(Err(Code::Busy))
    );
    for line in [
        r#"{"id":4,"result":{"generation":2}}"#,
        r#"{"id":3,"result":{"generation":0}}"#,
        r#"{"id":3,"result":[2]}"#,
        r#"[3,{"generation":2}]"#,
        r#"{"id":3,"id":3,"result":{"generation":2}}"#,
        r#"{"id":3,"result":{"generation":2},"error":{"code":"busy","message":"busy"}}"#,
        r#"{"id":null,"error":{"code":"invalid_request","message":"error"}}"#,
        r#"{"id":3,"error":{"code":"unknown","message":"error"}}"#,
        r#"{"id":3}"#,
    ] {
        assert!(parse_response(line.as_bytes(), 3).is_err(), "{line}");
    }
}

#[tokio::test]
async fn framing_handles_partial_reads_and_multiple_lines() {
    let mut input = BufReader::with_capacity(3, &b"one\r\ntwo\ntruncated"[..]);
    for expected in [b"one", b"two"] {
        let Frame::Line(line) = read_frame(&mut input).await.unwrap() else {
            panic!("expected line")
        };
        assert_eq!(&line, expected);
    }
    assert!(matches!(read_frame(&mut input).await.unwrap(), Frame::Invalid));
    assert!(matches!(read_frame(&mut input).await.unwrap(), Frame::Eof));
    for length in [MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES + 1] {
        let mut data = vec![b'x'; length];
        data.push(b'\n');
        let mut input = BufReader::with_capacity(17, &data[..]);
        match read_frame(&mut input).await.unwrap() {
            Frame::Line(line) => assert_eq!(line.len(), MAX_MESSAGE_BYTES),
            Frame::Invalid => assert!(length > MAX_MESSAGE_BYTES),
            Frame::Eof => panic!("unexpected EOF"),
        }
    }
}
