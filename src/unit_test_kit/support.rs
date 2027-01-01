use std::{
    fs,
    io::{self, IoSlice, Write},
    ops::Range,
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
    // Tests opting into credentials or TLS supply their own paths.
    let fields = config.as_mapping_mut().unwrap();
    fields.remove("secrets");
    fields.remove("provider_auth");
    config["server"]["listen"] = "127.0.0.1:1080".into();
    config["policy"]["file"] = format!("{}/policy.yaml", config_root()).into();
    let io = &mut config["optimize"]["io"];
    io["enabled"] = yaml_serde::from_str("[splice]").unwrap();
    io["rio"] = yaml_serde::from_str(
        "{queue_size: 10000, max_buffers: 128, low_watermark: 0, depth: 2, batch_size: 64, completion_budget: 256}",
    )
    .unwrap();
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
            depth: 2,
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
    let mut policy: Value = yaml_serde::from_str(include_str!("../../configs/policy.yaml")).unwrap();
    let fields = policy.as_mapping_mut().unwrap();
    fields.remove("upstream");
    fields.remove("provider_auth");
    policy["acl"] = yaml_serde::from_str("{default: deny}").unwrap();
    policy["udp"]["enabled"] = false.into();
    policy
}

pub(crate) fn write_config_file(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// In-memory protocol peer with a deterministic per-operation byte limit.
pub(crate) struct ProtocolIo<'a> {
    pub(crate) input: &'a [u8],
    pub(crate) output: Vec<u8>,
    pub(crate) gathered: Vec<(Range<usize>, Vec<usize>)>,
    pub(crate) written_before_byte: Vec<usize>,
    pub(crate) reads: Vec<Range<usize>>,
    pub(crate) read_error: Option<io::ErrorKind>,
    pub(crate) write_error: Option<io::ErrorKind>,
    limit: usize,
}

impl<'a> ProtocolIo<'a> {
    pub(crate) fn new(input: &'a [u8], limit: usize) -> Self {
        Self {
            input,
            output: Vec::new(),
            gathered: Vec::new(),
            written_before_byte: Vec::new(),
            reads: Vec::new(),
            read_error: None,
            write_error: None,
            limit,
        }
    }
}

impl crate::tcp::Stream for ProtocolIo<'static> {
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn abort(self) {}
}

impl AsyncRead for ProtocolIo<'_> {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let start = self.written_before_byte.len();
        self.reads.push(start..start + buf.remaining());
        if let Some(error) = self.read_error.take() {
            return Poll::Ready(Err(error.into()));
        }
        let count = self.input.len().min(self.limit).min(buf.remaining());
        // Track protocol dependencies by byte offset, independent of short reads and retries.
        let written = self.output.len();
        self.written_before_byte.extend(std::iter::repeat_n(written, count));
        buf.put_slice(&self.input[..count]);
        self.input = &self.input[count..];
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ProtocolIo<'_> {
    fn poll_write(mut self: Pin<&mut Self>, _cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let count = bytes.len().min(self.limit);
        self.output.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
        if bufs.len() > 1 && count == bufs.iter().map(|buf| buf.len()).sum::<usize>() {
            let start = self.output.len();
            // Record addresses, not references, so callers can check that live credential fields were borrowed.
            let addresses = bufs
                .iter()
                .filter(|buf| !buf.is_empty())
                .map(|buf| buf.as_ptr().addr())
                .collect();
            self.gathered.push((start..start + count, addresses));
        }
        self.output.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}
