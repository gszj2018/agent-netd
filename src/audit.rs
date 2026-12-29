//! Single-writer audit channel. Only structured, non-secret fields enter the queue.

use std::{
    io::{self, Write},
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use tokio::{
    sync::mpsc,
    task::{self, JoinHandle},
};

use crate::{
    acl::AccessDecision,
    destination::Host,
    outbound::Route,
    relay::{RelayMode, TransferStats},
    socks5::Command,
};

#[cfg(test)]
#[path = "unit_tests/audit_tests.rs"]
mod tests;

const QUEUE_CAPACITY: usize = 256;

#[derive(Clone, Copy, Serialize)]
pub struct SessionContext {
    pub session_id: u64,
    pub generation: u64,
    pub client: SocketAddr,
}

#[derive(Clone, Serialize)]
pub struct Target {
    #[serde(rename = "type")]
    kind: &'static str,
    host: String,
    port: u16,
}

impl Target {
    pub fn new(host: &Host, port: u16) -> Self {
        let (kind, host) = match host {
            Host::Domain(name) => ("domain", name.to_string()),
            Host::Ip(ip) => (if ip.is_ipv4() { "ipv4" } else { "ipv6" }, ip.to_string()),
        };
        Self { kind, host, port }
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Completed,
    ConnectionClosed,
    Denied,
    UnsupportedCommand,
    InvalidRequest,
    NoAcceptableMethod,
    ConnectFailed,
    AuditUnavailable,
    IoError,
    Shutdown,
    ResourceLimit,
    TlsError,
    HttpError,
    Cancelled,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpDirection {
    Request,
    Response,
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Decision {
        command: Command,
        target: Target,
        acl: AccessDecision,
        mode: Option<RelayMode>,
        route: Option<Route>,
    },
    UdpAssociation {
        bound: SocketAddr,
    },
    UdpDecision {
        request_id: u64,
        target: Target,
        acl: AccessDecision,
        route: Option<Route>,
    },
    UdpDatagram {
        request_id: Option<u64>,
        direction: UdpDirection,
        target: Option<Target>,
        route: Option<Route>,
        result: Outcome,
        bytes: usize,
    },
    HttpDecision {
        request_id: u64,
        target: Target,
        route: Route,
        allowed: bool,
        result: Option<Outcome>,
    },
    HttpResponse {
        request_id: u64,
        status: u16,
        result: Outcome,
    },
    HttpEnd {
        request_id: u64,
        status: Option<u16>,
        result: Outcome,
        duration_ms: u128,
    },
    End {
        command: Option<Command>,
        target: Option<Target>,
        result: Outcome,
        duration_ms: u128,
        bytes: Option<TransferStats>,
    },
}

#[derive(Serialize)]
struct Record {
    timestamp_unix_ms: u128,
    #[serde(flatten)]
    context: SessionContext,
    #[serde(flatten)]
    event: Event,
}

#[derive(Clone)]
pub struct AuditLog {
    sender: mpsc::Sender<Record>,
    enabled: bool,
}

impl AuditLog {
    pub fn start(writer: impl Write + Send + 'static) -> (Self, JoinHandle<io::Result<()>>) {
        let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
        let task = task::spawn_blocking(move || write_records(writer, receiver));
        (Self { sender, enabled: true }, task)
    }

    /// Capture the recording policy for a newly admitted SOCKS5 control session.
    pub fn for_session(&self, enabled: bool) -> Self {
        Self {
            sender: self.sender.clone(),
            enabled,
        }
    }

    pub async fn record(&self, context: SessionContext, event: Event) -> bool {
        if !self.enabled {
            return true;
        }
        let record = Record {
            timestamp_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            context,
            event,
        };
        if self.sender.send(record).await.is_err() {
            tracing::error!(
                session_id = context.session_id,
                generation = context.generation,
                "Audit record could not be queued"
            );
            return false;
        }
        true
    }

    pub fn is_available(&self) -> bool {
        !self.enabled || !self.sender.is_closed()
    }
}

fn write_records(mut writer: impl Write, mut receiver: mpsc::Receiver<Record>) -> io::Result<()> {
    let mut line = Vec::new();
    while let Some(record) = receiver.blocking_recv() {
        line.clear();
        let result = serde_json::to_writer(&mut line, &record)
            .map_err(io::Error::from)
            .and_then(|()| {
                line.push(b'\n');
                writer.write_all(&line)
            });
        if let Err(error) = result {
            receiver.close();
            let mut lost = 1u64;
            while receiver.blocking_recv().is_some() {
                lost = lost.saturating_add(1);
            }
            tracing::error!(kind = ?error.kind(), lost_records = lost, "Audit writer failed");
            return Err(error);
        }
    }
    if let Err(error) = writer.flush() {
        tracing::error!(kind = ?error.kind(), "Audit flush failed");
        return Err(error);
    }
    Ok(())
}
