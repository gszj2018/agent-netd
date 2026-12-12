use std::{
    io::{self, IoSlice, IoSliceMut, Read, Write},
    mem,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, BufWriter, DuplexStream, ReadBuf};
use yaml_serde::Value;

use crate::tcp::AsyncReadVectored;

pub(crate) fn config_root() -> &'static str {
    if cfg!(windows) { "C:/agent-netd" } else { "/agent-netd" }
}

pub(crate) fn sample_config() -> Value {
    let mut config: Value = yaml_serde::from_str(include_str!("../../configs/config.yaml")).unwrap();
    config["policy"]["file"] = format!("{}/policy.yaml", config_root()).into();
    config["optimize"]["io"]["queue_size"] = 10_000.into();
    config
}

pub(crate) fn sample_policy() -> Value {
    yaml_serde::from_str(include_str!("../../configs/policy.yaml")).unwrap()
}

impl AsyncReadVectored for DuplexStream {}
impl AsyncReadVectored for BufWriter<DuplexStream> {}

pub(crate) struct WrittenFrame {
    pub(crate) bytes: Vec<u8>,
    pub(crate) writes: Vec<usize>,
}

/// In-memory protocol peer with a deterministic per-operation byte limit.
pub(crate) struct ProtocolIo<'a> {
    pub(crate) input: &'a [u8],
    pub(crate) frames: Vec<WrittenFrame>,
    pub(crate) vectored_reads: Vec<usize>,
    limit: usize,
    pending: Vec<u8>,
    writes: Vec<usize>,
}

impl<'a> ProtocolIo<'a> {
    pub(crate) fn new(input: &'a [u8], limit: usize) -> Self {
        assert!(limit > 0);
        Self {
            input,
            frames: Vec::new(),
            vectored_reads: Vec::new(),
            limit,
            pending: Vec::new(),
            writes: Vec::new(),
        }
    }
}

impl AsyncRead for ProtocolIo<'_> {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        assert!(self.pending.is_empty(), "protocol read before flushing writes");
        let count = self.input.len().min(self.limit).min(buf.remaining());
        buf.put_slice(&self.input[..count]);
        self.input = &self.input[count..];
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadVectored for ProtocolIo<'_> {
    fn poll_read_vectored(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
    ) -> Poll<io::Result<usize>> {
        assert!(self.pending.is_empty(), "protocol read before flushing writes");
        self.vectored_reads.push(bufs.len());
        let mut chunk = &self.input[..self.input.len().min(self.limit)];
        let count = chunk.read_vectored(bufs)?;
        self.input = &self.input[count..];
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for ProtocolIo<'_> {
    fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let count = bytes.len().min(self.limit);
        self.pending.extend_from_slice(&bytes[..count]);
        self.writes.push(1);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let bytes = mem::take(&mut self.pending);
        let writes = mem::take(&mut self.writes);
        self.frames.push(WrittenFrame { bytes, writes });
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut bytes = vec![0; self.limit];
        let count = bytes.as_mut_slice().write_vectored(bufs)?;
        self.pending.extend_from_slice(&bytes[..count]);
        self.writes.push(bufs.len());
        Poll::Ready(Ok(count))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}
