//! Downstream session lifecycle and CONNECT dispatch.

use std::{sync::Arc, time::Instant};

use tokio::{net::TcpStream, sync::watch};

use crate::{
    audit::{AuditLog, Event, Outcome, SessionContext, Target},
    config::runtime::RuntimeConfig,
    destination::Destination,
    outbound::{self, ConnectError, SelectedRoute},
    relay::{self, RelayMode, TransferStats},
};

use self::{
    protocol::{HandshakeError, handshake, send_reply},
    reply::Reply,
};

pub(crate) mod address;
mod protocol;
pub mod reply;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Connect,
    Bind,
    UdpAssociate,
    Unknown,
}

pub async fn serve(
    mut client: TcpStream,
    context: SessionContext,
    config: Arc<RuntimeConfig>,
    audit: AuditLog,
    mut force_stop: watch::Receiver<bool>,
) {
    let start = Instant::now();
    let mut session = Session {
        context,
        config,
        command: None,
        target: None,
        stats: TransferStats::default(),
    };
    let outcome = tokio::select! {
        biased;
        _ = force_stop.wait_for(|stop| *stop) => Outcome::Shutdown,
        outcome = session.run(&mut client, &audit) => outcome,
    };
    drop(client);
    audit
        .record(
            context,
            Event::End {
                command: session.command,
                target: session.target,
                result: outcome,
                duration_ms: start.elapsed().as_millis(),
                bytes: session.stats,
            },
        )
        .await;
}

struct Session {
    context: SessionContext,
    config: Arc<RuntimeConfig>,
    command: Option<Command>,
    target: Option<Target>,
    stats: TransferStats,
}

impl Session {
    async fn run(&mut self, client: &mut TcpStream, audit: &AuditLog) -> Outcome {
        let request = match handshake(client).await {
            Ok(request) => request,
            Err(HandshakeError::NoAcceptableMethod) => return Outcome::NoAcceptableMethod,
            Err(HandshakeError::InvalidMessage) => {
                self.diagnose(Outcome::InvalidRequest);
                return Outcome::InvalidRequest;
            }
            Err(HandshakeError::Io(error)) => {
                self.diagnose_io("handshake", &error);
                return Outcome::IoError;
            }
        };
        self.command = Some(request.command);
        self.target = Some(Target::new(&request.host, request.port));
        if request.command != Command::Connect {
            return self
                .reject(client, Reply::CommandNotSupported, Outcome::UnsupportedCommand)
                .await;
        }
        let Ok(target) = Destination::new(request.host, request.port) else {
            return self
                .reject(client, Reply::GeneralFailure, Outcome::InvalidRequest)
                .await;
        };
        let acl = self.config.acl.decide(&target.host);
        let route = acl
            .allowed
            .then(|| outbound::select_route(&self.config.upstream, &target.host));
        let logged = audit
            .record(
                self.context,
                Event::Decision {
                    command: request.command,
                    target: Target::new(&target.host, target.port.get()),
                    acl,
                    mode: acl.allowed.then_some(RelayMode::TransparentTcp),
                    route: route.map(SelectedRoute::kind),
                },
            )
            .await;
        let Some(route) = route else {
            return self.reject(client, Reply::NotAllowed, Outcome::Denied).await;
        };
        if !logged || !audit.is_available() {
            return self
                .reject(client, Reply::GeneralFailure, Outcome::AuditUnavailable)
                .await;
        }

        let connected = match outbound::connect(&target, route).await {
            Ok(connected) => connected,
            Err(error) => {
                match &error {
                    ConnectError::Io(error) => self.diagnose_io("connect", error),
                    error => {
                        tracing::debug!(session_id = self.context.session_id, generation = self.context.generation, stage = "connect", result = ?error, "Upstream SOCKS5 connection failed")
                    }
                }
                return self.reject(client, error.reply(), Outcome::ConnectFailed).await;
            }
        };
        let mut target_stream = connected.stream;
        if let Err(error) = send_reply(client, Reply::Succeeded, connected.bound.as_ref()).await {
            self.diagnose_io("reply", &error);
            return Outcome::IoError;
        }
        match relay::transfer(client, &mut target_stream, &mut self.stats).await {
            Ok(()) => Outcome::Completed,
            Err(error) => {
                self.diagnose_io("relay", &error);
                Outcome::IoError
            }
        }
    }

    async fn reject(&self, client: &mut TcpStream, reply: Reply, outcome: Outcome) -> Outcome {
        if let Err(error) = send_reply(client, reply, None).await {
            self.diagnose_io("reply", &error);
        }
        outcome
    }

    fn diagnose(&self, outcome: Outcome) {
        tracing::debug!(session_id = self.context.session_id, generation = self.context.generation, result = ?outcome, "SOCKS5 session event");
    }

    fn diagnose_io(&self, stage: &'static str, error: &std::io::Error) {
        tracing::debug!(session_id = self.context.session_id, generation = self.context.generation, stage, kind = ?error.kind(), "SOCKS5 session I/O failed");
    }
}
