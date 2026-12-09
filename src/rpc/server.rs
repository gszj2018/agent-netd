//! RPC connection lifecycle and request dispatch.

use std::{io, sync::Arc};

use tokio::{io::BufReader, sync::watch};

use crate::config::reload::{Coordinator, ReloadError};

use super::{
    Stream,
    protocol::{Code, Frame, Response, parse_request, read_frame, write_message},
};

pub(crate) async fn serve(stream: Box<dyn Stream>, coordinator: Arc<Coordinator>, mut stop: watch::Receiver<bool>) {
    let result = tokio::select! {
        biased;
        _ = stop.wait_for(|stopped| *stopped) => return,
        result = serve_connection(stream, &coordinator) => result,
    };
    if let Err(error) = result {
        tracing::debug!(kind = ?error.kind(), os_error = error.raw_os_error(), "RPC connection ended with I/O error");
    }
}

async fn serve_connection(stream: impl Stream, coordinator: &Coordinator) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    loop {
        let (response, close) = match read_frame(&mut stream).await? {
            Frame::Eof => return Ok(()),
            Frame::Invalid => (Response::failure(None, Code::InvalidRequest), true),
            Frame::Line(line) => match parse_request(&line) {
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
            },
        };
        if let Response::Failure(failure) = &response {
            tracing::debug!(id = ?failure.id, code = ?failure.error.code, "RPC request rejected");
        }
        write_message(stream.get_mut(), &response).await?;
        if close {
            return Ok(());
        }
    }
}
