use ::tokio::io::DuplexStream;

use crate::unit_test_kit::support::ProtocolIo;

use super::macros::tokio_protocol;

tokio_protocol!(DuplexStream);
tokio_protocol!(ProtocolIo<'_>);
