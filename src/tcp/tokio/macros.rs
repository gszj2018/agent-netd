// Opt in only the Tokio stream and the in-memory protocol fixtures.
macro_rules! tokio_protocol {
    ($stream:ty) => {
        const _: () = {
            use ::std::io;
            use $crate::tcp::{
                ProtocolEncoder, ProtocolRead, ProtocolWrite,
                tokio::{receive_exact, send_encoded},
            };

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
                async fn send_encoded<'data>(
                    &'data mut self,
                    length: usize,
                    encode: impl FnOnce(&mut ProtocolEncoder<'_, 'data>) + Send,
                ) -> io::Result<()> {
                    send_encoded(self, length, encode).await
                }
            }
        };
    };
}

pub(super) use tokio_protocol;
