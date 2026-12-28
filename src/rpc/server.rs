//! RPC connection lifecycle and request dispatch.

use std::sync::Arc;

use futures_util::TryStreamExt;
use tokio_util::{codec::LinesCodecError, sync::CancellationToken};

use crate::config::reload::{Coordinator, ReloadError};

use super::{
    Stream,
    protocol::{Code, Response, framed, parse_request, write_message},
};

pub(crate) async fn serve(stream: Box<dyn Stream>, coordinator: Arc<Coordinator>, stop: CancellationToken) {
    if let Some(Err(error)) = stop.run_until_cancelled(serve_connection(stream, &coordinator)).await {
        match error {
            LinesCodecError::Io(error) => {
                tracing::debug!(kind = ?error.kind(), os_error = error.raw_os_error(), "RPC connection ended with I/O error");
            }
            LinesCodecError::MaxLineLengthExceeded => tracing::debug!("RPC message exceeded the length limit"),
        }
    }
}

async fn serve_connection(stream: impl Stream, coordinator: &Coordinator) -> Result<(), LinesCodecError> {
    let mut stream = framed(stream);
    while let Some(line) = stream.try_next().await? {
        let (response, close) = match parse_request(&line) {
            Err(id) => (Response::failure(id, Code::InvalidRequest), id.is_none()),
            Ok(request) if request.method != "reload" => {
                (Response::failure(Some(request.id), Code::MethodNotFound), false)
            }
            Ok(request) => {
                let response = match coordinator.request().await {
                    Ok(generation) => Response::success(request.id, generation),
                    Err(error) => Response::failure(
                        Some(request.id),
                        match error {
                            ReloadError::Busy => Code::Busy,
                            ReloadError::Failed => Code::ReloadFailed,
                            ReloadError::ShuttingDown => Code::ShuttingDown,
                        },
                    ),
                };
                (response, false)
            }
        };
        if let Response::Failure(failure) = &response {
            tracing::debug!(id = ?failure.id, code = ?failure.error.code, "RPC request rejected");
        }
        write_message(&mut stream, &response).await?;
        if close {
            break;
        }
    }
    Ok(())
}
