// Opt in only the Tokio stream and the in-memory protocol fixtures.
macro_rules! tokio_protocol {
    ($stream:ty) => {
        const _: () = {
            use ::std::io::{self, IoSlice};
            use ::tokio_util::io::write_all_vectored;
            use $crate::tcp::{
                ProtocolRead, ProtocolWrite,
                tokio::{receive, send_buffered},
            };

            impl ProtocolRead for $stream {
                async fn receive<T: Send>(
                    &mut self,
                    limit: usize,
                    decode: impl FnOnce(&[u8]) -> T + Send,
                ) -> io::Result<T> {
                    receive(self, limit, false, decode).await
                }

                async fn receive_exact<T: Send>(
                    &mut self,
                    length: usize,
                    decode: impl FnOnce(&[u8]) -> T + Send,
                ) -> io::Result<T> {
                    receive(self, length, true, decode).await
                }
            }

            impl ProtocolWrite for $stream {
                async fn send_encoded(
                    &mut self,
                    length: usize,
                    encode: impl FnOnce(&mut [u8]) -> io::Result<usize> + Send,
                ) -> io::Result<()> {
                    send_buffered(self, length, encode).await
                }

                async fn send_segments(&mut self, segments: &mut [IoSlice<'_>]) -> io::Result<()> {
                    write_all_vectored(self, segments).await
                }
            }
        };
    };
}

pub(super) use tokio_protocol;
