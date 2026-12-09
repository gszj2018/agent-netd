//! Local management RPC over a bidirectional byte stream.

use std::{io, net::SocketAddr, path::PathBuf, sync::Arc};

use tokio::{
    io::{AsyncRead, AsyncWrite, BufReader},
    sync::watch,
};

use crate::{
    config::reload::{Coordinator, ReloadError},
    error::{Error, Result},
};

use self::protocol::{Code, Frame, Request, Response, parse_request, parse_response, read_frame, write_message};

mod protocol;
#[cfg(target_os = "linux")]
mod systemd;
pub(super) mod transport;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RpcEndpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
    NamedPipe(String),
    Systemd,
}

pub(super) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub(super) async fn serve(stream: Box<dyn Stream>, coordinator: Arc<Coordinator>, mut stop: watch::Receiver<bool>) {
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

pub(super) fn reload(endpoint: RpcEndpoint) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|source| Error::Service {
            operation: "initialize RPC client runtime",
            source,
        })?;
    let generation = runtime.block_on(async {
        let stream = transport::connect(endpoint).await.map_err(|source| Error::Service {
            operation: "connect RPC endpoint",
            source,
        })?;
        call_reload(stream).await
    })?;
    println!("Configuration reloaded; generation {generation}.");
    Ok(())
}

async fn call_reload(mut stream: impl Stream) -> Result<u64> {
    const ID: u64 = 1;
    // Once sending starts, a failed exchange cannot tell us whether the server
    // committed the transaction. Never retry automatically.
    let unknown = || Error::Rpc("reload result unknown: invalid or incomplete RPC exchange");
    write_message(
        &mut stream,
        &Request {
            id: ID,
            method: "reload".into(),
        },
    )
    .await
    .map_err(|_| unknown())?;
    let Frame::Line(line) = read_frame(&mut BufReader::new(stream)).await.map_err(|_| unknown())? else {
        return Err(unknown());
    };
    parse_response(&line, ID)
        .map_err(|_| unknown())?
        .map_err(|code| Error::Rpc(code.message()))
}
