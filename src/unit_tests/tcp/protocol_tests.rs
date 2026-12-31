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
    assert!(stream.reads.iter().all(|range| range.end <= 7));
    assert_eq!(stream.input, b"payload");
    assert_eq!(stream.receive_byte().await.unwrap(), b'p');
    assert_eq!(stream.input, b"ayload");
}

#[tokio::test]
async fn zero_length_and_oversized_fields_do_not_consume_input() {
    let mut stream = ProtocolIo::new(b"data", 2);
    stream
        .receive_exact(0, |bytes| assert!(bytes.is_empty()))
        .await
        .unwrap();
    let error = stream
        .receive_exact(usize::MAX, |_| panic!("unexpected decode"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert!(stream.reads.is_empty());
    assert_eq!(stream.input, b"data");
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
}

#[tokio::test]
async fn short_segment_writes_advance_across_empty_slices_and_retry_interruptions() {
    fn fields<'a>(out: &mut impl ProtocolEncoder<'a>) {
        out.put_slice(&[]);
        out.put_u8(b'a');
        out.put_slice(b"bc");
        out.put_slice(&[]);
        out.put_u16(0x6465);
        out.put_slice(b"fg");
        out.put_array(*b"hi");
    }

    let mut contiguous = [0; 9];
    ContiguousEncoder::encode(&mut contiguous, fields);
    assert_eq!(&contiguous, b"abcdefghi");
    let mut packet = vec![0xff];
    fields(&mut packet);
    assert_eq!(&packet[1..], contiguous);
    assert_eq!(packet[0], 0xff);

    let mut stream = ProtocolIo::new(b"", 3);
    stream.write_error = Some(ErrorKind::Interrupted);
    let mut calls = 0;
    stream
        .send_encoded(contiguous.len(), |out| {
            calls += 1;
            fields(out);
        })
        .await
        .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(stream.output, contiguous);
    let mut stalled = ProtocolIo::new(b"", 0);
    stalled.send_encoded(0, |_| panic!("unexpected encode")).await.unwrap();
    let error = stalled
        .send_encoded(514, |_| panic!("unexpected encode"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let error = stalled
        .send_encoded(4, |out| out.put_array(*b"data"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WriteZero);
}

#[tokio::test]
async fn single_segment_retries_interruptions_and_propagates_write_errors() {
    let mut stream = ProtocolIo::new(b"", 1);
    stream.write_error = Some(ErrorKind::Interrupted);
    stream.send_encoded(4, |out| out.put_array(*b"data")).await.unwrap();
    assert_eq!(stream.output, b"data");
    stream.write_error = Some(ErrorKind::BrokenPipe);
    let error = stream.send_encoded(4, |out| out.put_array(*b"next")).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    assert_eq!(stream.output, b"data");
}
