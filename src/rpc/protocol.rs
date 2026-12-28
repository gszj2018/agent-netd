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
#[serde(untagged)]
pub(super) enum Response {
    Success(Success),
    Failure(Failure),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Success {
    pub(super) id: u64,
    pub(super) result: Generation,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Generation {
    pub(super) generation: u64,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Failure {
    pub(super) id: Option<u64>,
    pub(super) error: FailureDetails,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FailureDetails {
    pub(super) code: Code,
    message: String,
}

impl Response {
    pub(super) fn success(id: u64, generation: u64) -> Self {
        Self::Success(Success {
            id,
            result: Generation { generation },
        })
    }

    pub(super) fn failure(id: Option<u64>, code: Code) -> Self {
        Self::Failure(Failure {
            id,
            error: FailureDetails {
                code,
                message: code.message().into(),
            },
        })
    }
}

pub(super) fn parse_response(line: &str, id: u64) -> Result<Result<u64, Code>, ()> {
    let value: serde_json::Value = serde_json::from_str(line).map_err(|_| ())?;
    if !value.is_object() || !(value["result"].is_object() || value["error"].is_object()) {
        return Err(());
    }
    match serde_json::from_str(line).map_err(|_| ())? {
        Response::Success(response) if response.id == id && response.result.generation != 0 => {
            Ok(Ok(response.result.generation))
        }
        Response::Failure(response) if response.id == Some(id) => Ok(Err(response.error.code)),
        _ => Err(()),
    }
}
