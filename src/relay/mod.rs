//! Relay modes, transfer statistics and generic bidirectional copying.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional_with_sizes};

pub(crate) mod udp;

#[cfg(test)]
#[path = "../unit_tests/relay/mod_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    TransparentTcp,
    ProviderHttps,
}

/// Exact directional payload totals for completed sessions within the `u64` range, not proof of peer delivery.
/// Count transparent TCP writes, payloads of successfully sent UDP datagrams, or body data handed to HTTP.
/// Other outcomes are best effort: either total may be incomplete or zero.
#[derive(Default, Debug, serde::Serialize)]
pub struct TransferStats {
    pub client_to_target: u64,
    pub target_to_client: u64,
}

pub(crate) fn is_connection_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted
    )
}

/// Copy both directions using `buffer_size` bytes per direction.
/// Tokio reports both totals only when the copy completes successfully.
///
/// # Panics
///
/// Panics if `buffer_size` is zero.
pub async fn transfer<A, B>(
    client: &mut A,
    target: &mut B,
    stats: &mut TransferStats,
    buffer_size: usize,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    (stats.client_to_target, stats.target_to_client) =
        copy_bidirectional_with_sizes(client, target, buffer_size, buffer_size).await?;
    Ok(())
}
