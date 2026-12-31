//! Bounded JSON Lines framing and request/response validation.

use std::io;

use futures_util::SinkExt;
use serde::{Deserialize, Serialize};
use tokio_util::codec::{Framed, LinesCodec, LinesCodecError};

use super::Stream;

#[cfg(test)]
#[path = "../unit_tests/rpc/protocol_tests.rs"]
mod tests;

const MAX_MESSAGE_BYTES: usize = 8 * 1024;

pub(super) fn framed<T>(stream: T) -> Framed<T, LinesCodec> {
    Framed::new(stream, LinesCodec::new_with_max_length(MAX_MESSAGE_BYTES))
}

pub(super) async fn write_message(
    stream: &mut Framed<impl Stream, LinesCodec>,
    message: &impl Serialize,
) -> Result<(), LinesCodecError> {
    let line = serde_json::to_string(message).map_err(io::Error::from)?;
    stream.send(line).await
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) id: u64,
    pub(super) method: String,
}

#[derive(Deserialize)]
struct RequestId {
    id: u64,
}

pub(super) fn parse_request(line: &str) -> Result<Request, Option<u64>> {
    if !line.trim_start().starts_with('{') {
        return Err(None);
    }
    serde_json::from_str(line).map_err(|_| serde_json::from_str::<RequestId>(line).ok().map(|request| request.id))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Code {
    MethodNotFound,
    InvalidRequest,
    Busy,
    ReloadFailed,
    ShuttingDown,
}

impl Code {
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::MethodNotFound => "Method not found",
            Self::InvalidRequest => "Invalid request",
            Self::Busy => "Configuration reload is already in progress",
            Self::ReloadFailed => "Configuration reload failed",
            Self::ShuttingDown => "Service is shutting down",
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub(super) enum Response {
    Success { id: u64, result: Generation },
    Failure { id: Option<u64>, error: FailureDetails },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Generation {
    generation: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FailureDetails {
    pub(super) code: Code,
    message: String,
}

impl Response {
    pub(super) fn success(id: u64, generation: u64) -> Self {
        Self::Success {
            id,
            result: Generation { generation },
        }
    }

    pub(super) fn failure(id: Option<u64>, code: Code) -> Self {
        Self::Failure {
            id,
            error: FailureDetails {
                code,
                message: code.message().into(),
            },
        }
    }
}

pub(super) fn parse_response(line: &str, id: u64) -> Option<Result<u64, Code>> {
    match serde_json::from_str(line).ok()? {
        Response::Success { id: actual, result } if actual == id && result.generation != 0 => {
            Some(Ok(result.generation))
        }
        Response::Failure { id: actual, error } if actual == Some(id) => Some(Err(error.code)),
        _ => None,
    }
}
