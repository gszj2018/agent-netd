use super::*;

struct Exchange<'a> {
    reply: &'a [u8],
    request: Vec<u8>,
}

impl Read for Exchange<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reply.read(buf)
    }
}

impl Write for Exchange<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.request.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn exchange<'a>(target: &str, reply: &'a [u8]) -> (io::Result<()>, Vec<u8>, &'a [u8]) {
    let target = Destination::parse_endpoint(target).unwrap();
    let mut stream = Exchange {
        reply,
        request: Vec::new(),
    };
    let result = handshake(&mut stream, &target);
    (result, stream.request, stream.reply)
}

#[test]
fn connect_encodes_each_target_and_preserves_payload_after_bound_address() {
    for (target, address) in [
        ("127.0.0.1:9000", vec![1, 127, 0, 0, 1]),
        ("[::1]:9000", vec![4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        ("test:9000", vec![3, 4, b't', b'e', b's', b't']),
    ] {
        let mut reply = vec![5, 0, 5, 0, 0];
        reply.extend_from_slice(&address);
        reply.extend_from_slice(&[0, 0, 42, 43]);
        let (result, request, remaining) = exchange(target, &reply);
        result.unwrap();
        let mut expected = vec![5, 1, 0, 5, 1, 0];
        expected.extend_from_slice(&address);
        expected.extend_from_slice(&9000u16.to_be_bytes());
        assert_eq!(request, expected);
        assert_eq!(remaining, [42, 43]);
    }
}

#[test]
fn rejects_authentication_failures_and_invalid_or_truncated_replies() {
    for method in [&[5][..], &[5, 2], &[5, 255], &[4, 0]] {
        let (result, request, _) = exchange("test:9000", method);
        assert!(result.is_err());
        assert_eq!(request, [5, 1, 0]);
    }
    for response in [
        &[4, 0, 0, 1, 0, 0, 0, 0, 0, 0][..],
        &[5, 0, 1, 1, 0, 0, 0, 0, 0, 0],
        &[5, 2, 0, 1, 0, 0, 0, 0, 0, 0],
        &[5, 0, 0],
        &[5, 0, 0, 9],
        &[5, 0, 0, 3],
        &[5, 0, 0, 3, 1, b'!', 0, 0],
        &[5, 0, 0, 1, 127, 0, 0, 1, 0],
    ] {
        let reply = [&[5, 0][..], response].concat();
        let (result, _, _) = exchange("test:9000", &reply);
        assert!(result.is_err(), "{response:?}");
    }
}
