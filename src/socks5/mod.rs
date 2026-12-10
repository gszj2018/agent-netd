//! Downstream session lifecycle and command dispatch.

use std::{sync::Arc, time::Instant};

use tokio::{
    net::TcpStream,
    sync::{Semaphore, watch},
};

use crate::{
    audit::{AuditLog, Event, Outcome, SessionContext, Target},
    config::runtime::RuntimeConfig,
    destination::{Destination, Endpoint, Host},
    outbound::{self, ConnectError, SelectedRoute},
    provider_auth::session::ProviderSession,
    relay::{self, RelayMode, TransferStats},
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

pub async fn serve(
    mut client: TcpStream,
    context: SessionContext,
    config: Arc<RuntimeConfig>,
    audit: AuditLog,
    mut force_stop: watch::Receiver<bool>,
    udp_slots: Arc<Semaphore>,
) {
    let start = Instant::now();
    let mut session = Session {
        context,
        config,
        command: None,
        target: None,
        stats: TransferStats::default(),
        provider: None,
    };
    let outcome = tokio::select! {
        biased;
        _ = force_stop.wait_for(|stop| *stop) => Outcome::Shutdown,
        outcome = session.run(&mut client, &audit, &udp_slots) => outcome,
    };
    drop(client);
    if let Some(provider) = session.provider.take() {
        provider.finish(&mut session.stats, outcome).await;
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

struct Session {
    context: SessionContext,
    config: Arc<RuntimeConfig>,
    command: Option<Command>,
    target: Option<Target>,
    stats: TransferStats,
    provider: Option<ProviderSession>,
}

impl Session {
    async fn run(&mut self, client: &mut TcpStream, audit: &AuditLog, udp_slots: &Semaphore) -> Outcome {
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
        if request.command == Command::UdpAssociate && self.config.udp_enabled {
            return self
                .associate(
                    client,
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
                .reject(client, Reply::CommandNotSupported, Outcome::UnsupportedCommand)
                .await;
        }
        let Ok(target) = Destination::new(request.host, request.port) else {
            return self
                .reject(client, Reply::GeneralFailure, Outcome::InvalidRequest)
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
            return self.reject(client, Reply::NotAllowed, Outcome::Denied).await;
        };
        if !logged || !audit.is_available() {
            return self
                .reject(client, Reply::GeneralFailure, Outcome::AuditUnavailable)
                .await;
        }

        if let Some(domain) = provider_domain {
            let tls = &self.config.static_config.provider_tls;
            let (Some(authority), Some(_)) = (&tls.authority, &tls.upstream_client) else {
                return self.reject(client, Reply::GeneralFailure, Outcome::TlsError).await;
            };
            let server = match authority.server_config(domain).await {
                Ok(server) => server,
                Err(_) => return self.reject(client, Reply::GeneralFailure, Outcome::TlsError).await,
            };
            if let Err(error) = send_reply(client, Reply::Succeeded, None).await {
                self.diagnose_io("reply", &error);
                return Outcome::IoError;
            }
            let provider = self.provider.insert(ProviderSession::new(
                self.config.clone(),
                target,
                route,
                self.context,
                audit.clone(),
            ));
            return provider.run(client, server).await;
        }

        let connected = match outbound::connect(&target, &route).await {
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
        match relay::transfer_tcp(
            client,
            &mut target_stream,
            &mut self.stats,
            &self.config.static_config.optimize.io,
        )
        .await
        {
            Ok(()) => Outcome::Completed,
            Err(error) => {
                self.diagnose_io("relay", &error);
                Outcome::IoError
            }
        }
    }

    async fn associate(
        &mut self,
        client: &mut TcpStream,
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
            self.diagnose_io("udp_reply", &error);
            return Outcome::IoError;
        }
        association
            .run(client, &self.config, self.context, audit, &mut self.stats)
            .await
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
