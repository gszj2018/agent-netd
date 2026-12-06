use super::*;

#[test]
fn maps_structured_connect_errors_to_replies() {
    for (kind, reply) in [
        (io::ErrorKind::ConnectionRefused, Reply::ConnectionRefused),
        (io::ErrorKind::HostUnreachable, Reply::HostUnreachable),
        (io::ErrorKind::NetworkUnreachable, Reply::NetworkUnreachable),
        (io::ErrorKind::Other, Reply::GeneralFailure),
    ] {
        assert_eq!(Reply::from_io(&io::Error::from(kind)), reply);
    }
}
