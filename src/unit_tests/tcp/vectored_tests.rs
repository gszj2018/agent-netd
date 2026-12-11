use super::*;

use std::{
    io::{Read, Write},
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, ReadBuf};

impl AsyncReadVectored for &[u8] {}

struct ShortReader<'a> {
    input: &'a [u8],
    interrupt: bool,
}

impl AsyncRead for ShortReader<'_> {
    fn poll_read(self: Pin<&mut Self>, _cx: &mut Context<'_>, _buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        panic!("expected a vectored read")
    }
}

impl AsyncReadVectored for ShortReader<'_> {
    fn poll_read_vectored(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        if std::mem::take(&mut self.interrupt) {
            return Poll::Ready(Err(ErrorKind::Interrupted.into()));
        }
        let mut chunk = &self.input[..self.input.len().min(3)];
        let count = chunk.read_vectored(bufs)?;
        self.input = &self.input[count..];
        Poll::Ready(Ok(count))
    }
}

struct ShortWriter {
    output: Vec<u8>,
    limit: usize,
    interrupt: bool,
}

impl AsyncWrite for ShortWriter {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, _bytes: &[u8]) -> Poll<io::Result<usize>> {
        panic!("expected a vectored write")
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if std::mem::take(&mut self.interrupt) {
            return Poll::Ready(Err(ErrorKind::Interrupted.into()));
        }
        let mut chunk = [0; 3];
        let count = (&mut chunk[..self.limit]).write_vectored(bufs)?;
        self.output.extend_from_slice(&chunk[..count]);
        Poll::Ready(Ok(count))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn exact_vectored_read_advances_across_short_reads_and_interruptions() {
    let mut reader = ShortReader {
        input: b"abcdefgpayload",
        interrupt: true,
    };
    let mut first = [0; 2];
    let mut second = [0; 4];
    let mut third = [0; 1];
    read_exact_vectored(
        &mut reader,
        &mut [
            IoSliceMut::new(&mut []),
            IoSliceMut::new(&mut first),
            IoSliceMut::new(&mut []),
            IoSliceMut::new(&mut second),
            IoSliceMut::new(&mut third),
            IoSliceMut::new(&mut []),
        ],
    )
    .await
    .unwrap();
    assert_eq!(&first, b"ab");
    assert_eq!(&second, b"cdef");
    assert_eq!(&third, b"g");
    assert_eq!(reader.input, b"payload");
}

#[tokio::test]
async fn exact_vectored_read_supports_scalar_readers_and_reports_eof() {
    let mut reader = b"abcde".as_slice();
    let mut first = [0; 2];
    let mut second = [0; 4];
    let error = read_exact_vectored(
        &mut reader,
        &mut [
            IoSliceMut::new(&mut first),
            IoSliceMut::new(&mut []),
            IoSliceMut::new(&mut second),
        ],
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
    assert_eq!(&first, b"ab");
    assert_eq!(&second[..3], b"cde");
    assert_eq!(second[3], 0);
    read_exact_vectored(&mut reader, &mut [IoSliceMut::new(&mut [])])
        .await
        .unwrap();
}

#[tokio::test]
async fn complete_vectored_write_advances_across_short_writes_and_interruptions() {
    let mut writer = ShortWriter {
        output: Vec::new(),
        limit: 3,
        interrupt: true,
    };
    write_all_vectored(
        &mut writer,
        &mut [
            IoSlice::new(b""),
            IoSlice::new(b"ab"),
            IoSlice::new(b""),
            IoSlice::new(b"cdef"),
            IoSlice::new(b"g"),
            IoSlice::new(b""),
        ],
    )
    .await
    .unwrap();
    assert_eq!(writer.output, b"abcdefg");
}

#[tokio::test]
async fn complete_vectored_write_reports_write_zero_only_for_nonempty_input() {
    let mut writer = ShortWriter {
        output: Vec::new(),
        limit: 0,
        interrupt: false,
    };
    write_all_vectored(&mut writer, &mut [IoSlice::new(b"")]).await.unwrap();
    let error = write_all_vectored(&mut writer, &mut [IoSlice::new(b"data")])
        .await
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WriteZero);
    assert!(writer.output.is_empty());
}
