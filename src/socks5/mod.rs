//! Downstream session lifecycle and command dispatch.

use std::{sync::Arc, time::Instant};

use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::{
    audit::{AuditLog, Event, Outcome, SessionContext, Target},
    config::runtime::RuntimeConfig,
    destination::{Destination, Endpoint, Host},
    outbound::{self, ConnectError, SelectedRoute},
    provider_auth::session::ProviderSession,
    relay::{self, RelayMode, TransferStats},
    tcp::{self, Stream, TransferError, tls::Backend},
};

use self::{
    protocol::{HandshakeError, handshake, send_reply},
    reply::Reply,
};

pub(crate) mod address;
mod protocol;
pub mod reply;
pub(crate) mod udp;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    Connect,
    Bind,
    UdpAssociate,
    Unknown,
}

pub async fn serve<S: tcp::Session>(
    client: S::Stream,
    context: SessionContext,
    config: Arc<RuntimeConfig>,
    audit: AuditLog,
    force_stop: CancellationToken,
    udp_slots: Arc<Semaphore>,
    mut tcp: S,
) {
    tcp.track_downstream(&client);
    let start = Instant::now();
    let mut session = Session {
        context,
        config,
        command: None,
        target: None,
        stats: TransferStats::default(),
        provider: None,
        tcp,
    };
    let outcome = force_stop
        .run_until_cancelled(session.run(client, &audit, &udp_slots))
        .await
        .unwrap_or(Outcome::Shutdown);
    if let Some(provider) = session.provider.take() {
        provider.finish(&mut session.stats, outcome).await;
    }
    if let Err(error) = session.tcp.finish(&mut session.stats).await {
        session.diagnose_io("TCP cleanup", &error);
    }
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

struct Session<S: tcp::Session> {
    context: SessionContext,
    config: Arc<RuntimeConfig>,
    command: Option<Command>,
    target: Option<Target>,
    stats: TransferStats,
    provider: Option<ProviderSession>,
    tcp: S,
}

impl<S: tcp::Session> Session<S> {
    async fn run(&mut self, mut client: S::Stream, audit: &AuditLog, udp_slots: &Semaphore) -> Outcome {
        let request = match handshake(&mut client).await {
            Ok(request) => request,
            Err(HandshakeError::NoAcceptableMethod) => return Outcome::NoAcceptableMethod,
            Err(HandshakeError::InvalidMessage) => return self.with_diagnose(Outcome::InvalidRequest),
            Err(HandshakeError::Io(error)) => return self.with_diagnose_io("handshake", &error, Outcome::IoError),
        };
        self.command = Some(request.command);
        self.target = Some(Target::new(&request.host, request.port));
        if request.command == Command::UdpAssociate && self.config.udp_enabled {
            return self
                .associate(
                    &mut client,
                    audit,
                    udp_slots,
                    Endpoint {
                        host: request.host,
                        port: request.port,
                    },
                )
                .await;
        }
        if request.command != Command::Connect {
            return self
                .reject(&mut client, Reply::CommandNotSupported, Outcome::UnsupportedCommand)
                .await;
        }
        let Ok(target) = Destination::new(request.host, request.port) else {
            return self
                .reject(&mut client, Reply::GeneralFailure, Outcome::InvalidRequest)
                .await;
        };
        let acl = self.config.acl.decide(&target.host);
        let provider_domain = match &target.host {
            Host::Domain(domain) if acl.allowed && self.config.provider_auth.target(domain).is_some() => Some(domain),
            _ => None,
        };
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
                    mode: acl.allowed.then_some(if provider_domain.is_some() {
                        RelayMode::ProviderHttps
                    } else {
                        RelayMode::TransparentTcp
                    }),
                    route: route.as_ref().map(SelectedRoute::kind),
                },
            )
            .await;
        let Some(route) = route else {
            return self.reject(&mut client, Reply::NotAllowed, Outcome::Denied).await;
        };
        if !logged || !audit.is_available() {
            return self
                .reject(&mut client, Reply::GeneralFailure, Outcome::AuditUnavailable)
                .await;
        }

        if let Some(domain) = provider_domain {
            let tls = &self.config.static_config.provider_tls;
            let (Some(authority), Some(_)) = (&tls.authority, &tls.upstream_client) else {
                return self.reject(&mut client, Reply::GeneralFailure, Outcome::TlsError).await;
            };
            let server = match authority.server_config(domain).await {
                Ok(server) => server,
                Err(_) => return self.reject(&mut client, Reply::GeneralFailure, Outcome::TlsError).await,
            };
            match S::Tls::prepare(&mut client).await {
                Ok(()) => {}
                Err(TransferError::Cancelled) => return Outcome::Shutdown,
                Err(TransferError::Handoff(error)) => {
                    return self.with_diagnose_io("handshake", &error, Outcome::IoError);
                }
                Err(TransferError::General(error)) => {
                    let outcome = if error.kind() == std::io::ErrorKind::OutOfMemory {
                        Outcome::ResourceLimit
                    } else {
                        self.with_diagnose_io("tls_prepare", &error, Outcome::IoError)
                    };
                    return self.reject(&mut client, Reply::GeneralFailure, outcome).await;
                }
            }
            if let Err(error) = send_reply(&mut client, Reply::Succeeded, None).await {
                return self.with_diagnose_io("reply", &error, Outcome::IoError);
            }
            let provider = self.provider.insert(ProviderSession::new(
                self.config.clone(),
                target,
                route,
                self.context,
                audit.clone(),
            ));
            return provider.run::<S::Tls>(&mut client, server).await;
        }

        let connected = match outbound::connect(&target, &route, self.tcp.connector()).await {
            Ok(connected) => connected,
            Err(error) => {
                match &error {
                    ConnectError::Io(error) => self.diagnose_io("connect", error),
                    error => {
                        tracing::debug!(session_id = self.context.session_id, generation = self.context.generation, stage = "connect", result = ?error, "Upstream SOCKS5 connection failed")
                    }
                }
                return self.reject(&mut client, error.reply(), Outcome::ConnectFailed).await;
            }
        };
        if let Err(error) = send_reply(&mut client, Reply::Succeeded, connected.bound.as_ref()).await {
            return self.with_diagnose_io("reply", &error, Outcome::IoError);
        }
        match self.tcp.transfer(client, connected.stream, &mut self.stats).await {
            Ok(()) => Outcome::Completed,
            Err(TransferError::Cancelled) => Outcome::Shutdown,
            Err(TransferError::Handoff(error)) => self.with_diagnose_io("handoff", &error, Outcome::IoError),
            Err(TransferError::General(error)) if relay::is_connection_closed(&error) => Outcome::ConnectionClosed,
            Err(TransferError::General(error)) => self.with_diagnose_io("relay", &error, Outcome::IoError),
        }
    }

    async fn associate(
        &mut self,
        client: &mut S::Stream,
        audit: &AuditLog,
        slots: &Semaphore,
        request: Endpoint,
    ) -> Outcome {
        let Some(source) = relay::udp::client_source(self.context.client, &request) else {
            return self.reject(client, Reply::NotAllowed, Outcome::InvalidRequest).await;
        };
        let Ok(_permit) = slots.try_acquire() else {
            return self.reject(client, Reply::GeneralFailure, Outcome::ResourceLimit).await;
        };
        if !audit.is_available() {
            return self
                .reject(client, Reply::GeneralFailure, Outcome::AuditUnavailable)
                .await;
        }
        let association = async { relay::udp::Association::bind(client.local_addr()?, source).await }.await;
        let association = match association {
            Ok(association) => association,
            Err(error) => {
                self.diagnose_io("udp_bind", &error);
                return self.reject(client, Reply::from_io(&error), Outcome::IoError).await;
            }
        };
        let bound = match association.bound() {
            Ok(bound) => bound,
            Err(error) => {
                self.diagnose_io("udp_bound", &error);
                return self.reject(client, Reply::GeneralFailure, Outcome::IoError).await;
            }
        };
        if !audit.record(self.context, Event::UdpAssociation { bound }).await || !audit.is_available() {
            return self
                .reject(client, Reply::GeneralFailure, Outcome::AuditUnavailable)
                .await;
        }
        if let Err(error) = send_reply(client, Reply::Succeeded, Some(&bound.into())).await {
            return self.with_diagnose_io("udp_reply", &error, Outcome::IoError);
        }
        association
            .run(
                client,
                self.tcp.connector(),
                &self.config,
                self.context,
                audit,
                &mut self.stats,
            )
            .await
    }

    async fn reject(&self, client: &mut S::Stream, reply: Reply, outcome: Outcome) -> Outcome {
        match send_reply(client, reply, None).await {
            Ok(()) => outcome,
            Err(error) => self.with_diagnose_io("reply", &error, outcome),
        }
    }

    fn with_diagnose(&self, outcome: Outcome) -> Outcome {
        tracing::debug!(session_id = self.context.session_id, generation = self.context.generation, result = ?outcome, "SOCKS5 session event");
        outcome
    }

    fn diagnose_io(&self, stage: &'static str, error: &std::io::Error) {
        tracing::debug!(session_id = self.context.session_id, generation = self.context.generation, stage, kind = ?error.kind(), "SOCKS5 session I/O failed");
    }

    fn with_diagnose_io(&self, stage: &'static str, error: &std::io::Error, outcome: Outcome) -> Outcome {
        self.diagnose_io(stage, error);
        outcome
    }
}
