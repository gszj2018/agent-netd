// Retry transient Tokio operations, not terminal errors stored by a completion backend.
macro_rules! retry {
    ($operation:expr) => {
        loop {
            match $operation {
                Err(error) if error.kind() == ::std::io::ErrorKind::Interrupted => continue,
                result => break result,
            }
        }
    };
}

// Opt in only the Tokio stream and the in-memory protocol fixtures.
macro_rules! tokio_protocol {
    ($stream:ty) => {
        const _: () = {
            use ::std::io::{self, IoSlice};
            use ::tokio::io::AsyncWriteExt;
            use $crate::tcp::{
                ProtocolRead, ProtocolWrite,
                protocol::Segments,
                tokio::{macros::retry, receive, send_buffered},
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
                    let mut segments = Segments(segments);
                    while let Some(bufs) = segments.remaining() {
                        let count = retry!(self.write_vectored(bufs).await)?;
                        segments.advance(count)?;
                    }
                    Ok(())
                }

                async fn flush_protocol(&mut self) -> io::Result<()> {
                    retry!(self.flush().await)
                }

                async fn shutdown_protocol(&mut self) -> io::Result<()> {
                    retry!(self.shutdown().await)
                }
            }
        };
    };
}

pub(super) use {retry, tokio_protocol};
