use super::*;

use crate::unit_test_kit::support::ProtocolIo;

#[tokio::test]
async fn exact_fields_retry_interruptions_and_decode_once_without_reading_ahead() {
    let mut stream = ProtocolIo::new(b"abcdefgpayload", 3);
    stream.read_error = Some(ErrorKind::Interrupted);
    let mut calls = 0;
    let value = stream
        .receive_exact(7, |bytes| {
            calls += 1;
            assert_eq!(bytes, b"abcdefg");
            bytes[6]
        })
        .await
        .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(value, b'g');
    assert_eq!(stream.reads, [7, 7, 4, 1]);
    assert_eq!(stream.receive(5, |bytes| bytes.to_vec()).await.unwrap(), b"pay");
    assert_eq!(stream.receive_byte().await.unwrap(), b'l');
    assert_eq!(stream.input, b"oad");
}

#[tokio::test]
async fn zero_length_and_oversized_fields_do_not_consume_input_or_publish_output() {
    let mut stream = ProtocolIo::new(b"data", 2);
    stream
        .receive_exact(0, |bytes| assert!(bytes.is_empty()))
        .await
        .unwrap();
    stream.send_encoded(0, |bytes| Ok(bytes.len())).await.unwrap();
    let error = stream
        .receive_exact(usize::MAX, |_| panic!("unexpected decode"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let error = stream
        .send_encoded(usize::MAX, |_| panic!("unexpected encode"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert!(stream.reads.is_empty());
    assert_eq!(stream.input, b"data");
    stream.flush_protocol().await.unwrap();
    assert!(stream.frames[0].writes.is_empty());
}

#[tokio::test]
async fn errors_and_truncation_do_not_decode_a_partial_field() {
    let mut stream = ProtocolIo::new(b"abc", 2);
    stream.read_error = Some(ErrorKind::ConnectionReset);
    assert_eq!(
        stream.receive_byte().await.unwrap_err().kind(),
        ErrorKind::ConnectionReset
    );
    let error = stream
        .receive_exact(4, |_| panic!("unexpected decode"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
    assert_eq!(
        stream.receive_byte().await.unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );
    stream.receive(3, |bytes| assert!(bytes.is_empty())).await.unwrap();
}

#[tokio::test]
async fn short_segment_writes_advance_across_empty_slices_and_retry_interruptions() {
    let mut stream = ProtocolIo::new(b"", 3);
    stream.write_error = Some(ErrorKind::Interrupted);
    stream
        .send_segments(&mut [
            IoSlice::new(b""),
            IoSlice::new(b"ab"),
            IoSlice::new(b""),
            IoSlice::new(b"cdef"),
            IoSlice::new(b"g"),
            IoSlice::new(b""),
        ])
        .await
        .unwrap();
    assert!(stream.frames.is_empty());
    stream.flush_protocol().await.unwrap();
    assert_eq!(stream.frames[0].bytes, b"abcdefg");
    let mut stalled = ProtocolIo::new(b"", 0);
    stalled.send_segments(&mut [IoSlice::new(b"")]).await.unwrap();
    let error = stalled.send_segments(&mut [IoSlice::new(b"data")]).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WriteZero);
}

#[tokio::test]
async fn complete_encoder_runs_once_and_never_sends_incomplete_fields() {
    let mut stream = ProtocolIo::new(b"", 1);
    let error = stream
        .send_encoded(4, |bytes| {
            bytes[..2].copy_from_slice(b"ab");
            Ok(2)
        })
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    let error = stream
        .send_encoded(4, |_| Err(ErrorKind::InvalidInput.into()))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let mut calls = 0;
    stream.write_error = Some(ErrorKind::Interrupted);
    stream
        .send_encoded(4, |bytes| {
            calls += 1;
            bytes.copy_from_slice(b"data");
            Ok(bytes.len())
        })
        .await
        .unwrap();
    stream.flush_protocol().await.unwrap();
    assert_eq!(calls, 1);
    assert_eq!(stream.frames[0].bytes, b"data");
    stream.write_error = Some(ErrorKind::BrokenPipe);
    let error = stream.send_segments(&mut [IoSlice::new(b"next")]).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
}
