//! Bounded JSON Lines framing and request/response validation.

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(test)]
#[path = "../unit_tests/rpc/protocol_tests.rs"]
mod tests;

const MAX_MESSAGE_BYTES: usize = 8 * 1024;

#[derive(Debug)]
pub(super) enum Frame {
    Eof,
    Invalid,
    Line(Vec<u8>),
}

pub(super) async fn read_frame(reader: &mut (impl AsyncBufRead + Unpin)) -> std::io::Result<Frame> {
    let mut line = Vec::new();
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return Ok(if line.is_empty() { Frame::Eof } else { Frame::Invalid });
        }
        let newline = buffer.iter().position(|byte| *byte == b'\n');
        let length = newline.unwrap_or(buffer.len());
        if length > MAX_MESSAGE_BYTES - line.len() {
            return Ok(Frame::Invalid);
        }
        line.extend_from_slice(&buffer[..length]);
        reader.consume(length + usize::from(newline.is_some()));
        if newline.is_some() {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(Frame::Line(line));
        }
    }
}

pub(super) async fn write_message(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(message).map_err(std::io::Error::other)?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(std::io::Error::other("RPC message too large"));
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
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

pub(super) fn parse_request(line: &[u8]) -> Result<Request, Option<u64>> {
    if std::str::from_utf8(line).is_err() || line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(None);
    }
    serde_json::from_slice(line).map_err(|_| serde_json::from_slice::<RequestId>(line).ok().map(|request| request.id))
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

pub(super) fn parse_response(line: &[u8], id: u64) -> Result<Result<u64, Code>, ()> {
    std::str::from_utf8(line).map_err(|_| ())?;
    let value: serde_json::Value = serde_json::from_slice(line).map_err(|_| ())?;
    if !value.is_object() || !(value["result"].is_object() || value["error"].is_object()) {
        return Err(());
    }
    match serde_json::from_slice(line).map_err(|_| ())? {
        Response::Success(response) if response.id == id && response.result.generation != 0 => {
            Ok(Ok(response.result.generation))
        }
        Response::Failure(response) if response.id == Some(id) => Ok(Err(response.error.code)),
        _ => Err(()),
    }
}
