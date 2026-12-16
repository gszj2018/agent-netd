use std::{
    fs,
    io::{self, IoSlice, Write},
    mem,
    path::Path,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use yaml_serde::Value;

pub(crate) mod tls;

pub(crate) async fn expect_protocol_bytes(reader: &mut impl crate::tcp::ProtocolRead, expected: &[u8]) {
    for field in expected.chunks(256) {
        reader
            .receive_exact(field.len(), |bytes| assert_eq!(bytes, field))
            .await
            .unwrap();
    }
}

pub(crate) fn config_root() -> &'static str {
    if cfg!(windows) { "C:/agent-netd" } else { "/agent-netd" }
}

pub(crate) fn sample_config() -> Value {
    let mut config: Value = yaml_serde::from_str(include_str!("../../configs/config.yaml")).unwrap();
    config["policy"]["file"] = format!("{}/policy.yaml", config_root()).into();
    config["optimize"]["io"]["rio"]["queue_size"] = 10_000.into();
    config
}

pub(crate) fn io_config(enabled: bool, buffer_size: u32) -> crate::config::runtime::IoOptimizeConfig {
    crate::config::runtime::IoOptimizeConfig {
        enabled,
        buffer_size,
        rio: enabled.then_some(crate::config::runtime::RioConfig {
            queue_size: 10_000,
            max_buffers: 128,
            low_watermark: 0,
            depth: 1,
            batch_size: 64,
            completion_budget: 256,
        }),
    }
}

#[cfg(windows)]
pub(crate) fn rio_settings(buffer_size: u32) -> crate::config::platform::RioSettings {
    crate::config::platform::rio_settings(&io_config(true, buffer_size), 1).unwrap()
}

pub(crate) fn sample_policy() -> Value {
    yaml_serde::from_str(include_str!("../../configs/policy.yaml")).unwrap()
}

pub(crate) fn write_config_file(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

pub(crate) struct WrittenFrame {
    pub(crate) bytes: Vec<u8>,
    pub(crate) writes: Vec<usize>,
}

/// In-memory protocol peer with a deterministic per-operation byte limit.
pub(crate) struct ProtocolIo<'a> {
    pub(crate) input: &'a [u8],
    pub(crate) frames: Vec<WrittenFrame>,
    pub(crate) reads: Vec<usize>,
    pub(crate) read_error: Option<io::ErrorKind>,
    pub(crate) write_error: Option<io::ErrorKind>,
    limit: usize,
    pending: Vec<u8>,
    writes: Vec<usize>,
}

impl<'a> ProtocolIo<'a> {
    pub(crate) fn new(input: &'a [u8], limit: usize) -> Self {
        Self {
            input,
            frames: Vec::new(),
            reads: Vec::new(),
            read_error: None,
            write_error: None,
            limit,
            pending: Vec::new(),
            writes: Vec::new(),
        }
    }
}

impl AsyncRead for ProtocolIo<'_> {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        assert!(self.pending.is_empty(), "protocol read before flushing writes");
        self.reads.push(buf.remaining());
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(error.into()));
        }
        let count = self.input.len().min(self.limit).min(buf.remaining());
        buf.put_slice(&self.input[..count]);
        self.input = &self.input[count..];
        Poll::Ready(Ok(()))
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
        if let Some(error) = self.write_error.take() {
            return Poll::Ready(Err(error.into()));
        }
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
