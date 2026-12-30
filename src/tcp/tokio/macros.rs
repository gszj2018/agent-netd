// Opt in only the Tokio stream and the in-memory protocol fixtures.
macro_rules! tokio_protocol {
    ($stream:ty) => {
        const _: () = {
            use ::std::io::{self, IoSlice};
            use ::tokio_util::io::write_all_vectored;
            use $crate::tcp::{ProtocolRead, ProtocolWrite, tokio::receive_exact};

            impl ProtocolRead for $stream {
                async fn receive_exact<T: Send>(
                    &mut self,
                    length: usize,
                    decode: impl FnOnce(&[u8]) -> T + Send,
                ) -> io::Result<T> {
                    receive_exact(self, length, decode).await
                }
            }

            impl ProtocolWrite for $stream {
                async fn send_segments(&mut self, segments: &mut [IoSlice<'_>]) -> io::Result<()> {
                    write_all_vectored(self, segments).await
                }
            }
        };
    };
}

pub(super) use tokio_protocol;
