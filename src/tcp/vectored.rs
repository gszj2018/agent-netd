//! Complete vectored I/O over asynchronous streams.

use std::{
    future::poll_fn,
    io::{self, ErrorKind, IoSlice, IoSliceMut},
    pin::Pin,
};

use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::AsyncReadVectored;

#[cfg(test)]
#[path = "../unit_tests/tcp/vectored_tests.rs"]
mod tests;

/// Fill every buffer in order, advancing the descriptors as data is read.
/// As with `read_exact`, cancellation may leave partial progress.
pub async fn read_exact_vectored<R: AsyncReadVectored + Unpin + ?Sized>(
    reader: &mut R,
    mut bufs: &mut [IoSliceMut<'_>],
) -> io::Result<()> {
    while let Some(buf) = bufs.first() {
        if buf.is_empty() {
            bufs = &mut bufs[1..];
            continue;
        }
        match poll_fn(|cx| Pin::new(&mut *reader).poll_read_vectored(cx, bufs)).await {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(count) => IoSliceMut::advance_slices(&mut bufs, count),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Write every buffer in order, advancing the descriptors as data is accepted.
/// Does not flush the writer; cancellation may leave partial progress.
pub async fn write_all_vectored<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    mut bufs: &mut [IoSlice<'_>],
) -> io::Result<()> {
    while let Some(buf) = bufs.first() {
        if buf.is_empty() {
            bufs = &mut bufs[1..];
            continue;
        }
        match writer.write_vectored(bufs).await {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(count) => IoSlice::advance_slices(&mut bufs, count),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
