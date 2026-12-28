//! A single authorized Provider HTTP session and its upstream client.

use std::{
    convert::Infallible,
    error::Error,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use hyper::{
    Request, Response, StatusCode, Version,
    body::Incoming,
    server::conn::{http1, http2},
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use tokio::sync::{Semaphore, mpsc};

use crate::{
    audit::{AuditLog, Event, Outcome, SessionContext, Target},
    config::runtime::RuntimeConfig,
    destination::{Destination, Host},
    outbound::{Route, SelectedRoute},
    relay::TransferStats,
    tcp::{TransferError, tls::Backend},
};

use super::{
    body::{Completion, ProxyBody, RequestGuard},
    connector::{self, HttpsClient},
    executor::Tasks,
    http::{prepare_request, prepare_response},
};

pub(crate) struct ProviderSession {
    tasks: Tasks,
    completed: mpsc::UnboundedReceiver<Completion>,
    pending_completion: Option<Completion>,
    state: Arc<State>,
}

struct State {
    context: SessionContext,
    config: Arc<RuntimeConfig>,
    target: Destination,
    route: Route,
    audit: AuditLog,
    client: HttpsClient,
    next_id: AtomicU64,
    slots: Arc<Semaphore>,
    completed: mpsc::UnboundedSender<Completion>,
    sent: Arc<AtomicU64>,
    received: Arc<AtomicU64>,
}

impl ProviderSession {
    pub(crate) fn new(
        config: Arc<RuntimeConfig>,
        target: Destination,
        route: SelectedRoute,
        context: SessionContext,
        audit: AuditLog,
    ) -> Self {
        let tasks = Tasks::new();
        let route_kind = route.kind();
        let client = connector::client(&config, target.clone(), route, tasks.executor());
        let slots = Arc::new(Semaphore::new(
            config.static_config.limits.max_http_streams_per_connection as usize,
        ));
        let (sender, completed) = mpsc::unbounded_channel();
        Self {
            tasks,
            completed,
            pending_completion: None,
            state: Arc::new(State {
                context,
                config,
                target,
                route: route_kind,
                audit,
                client,
                next_id: AtomicU64::new(0),
                slots,
                completed: sender,
                sent: Arc::new(AtomicU64::new(0)),
                received: Arc::new(AtomicU64::new(0)),
            }),
        }
    }

    pub(crate) async fn run<B: Backend>(&mut self, client: &mut B::Stream, server: Arc<ServerConfig>) -> Outcome {
        let (tls, h2) = match B::accept(client, server).await {
            Ok(tls) => tls,
            Err(TransferError::Cancelled) => return Outcome::Shutdown,
            Err(TransferError::Handoff(error)) => {
                tracing::debug!(
                    session_id = self.state.context.session_id,
                    stage = "reply",
                    kind = ?error.kind(),
                    "SOCKS5 session I/O failed"
                );
                return Outcome::IoError;
            }
            Err(TransferError::General(_)) => {
                tracing::debug!(
                    session_id = self.state.context.session_id,
                    "Provider TLS handshake failed"
                );
                return Outcome::TlsError;
            }
        };
        let io = TokioIo::new(tls);
        let state = self.state.clone();
        let service = service_fn(move |request| {
            let state = state.clone();
            async move { Ok::<_, Infallible>(state.handle(request).await) }
        });
        let limits = &self.state.config.static_config.limits;
        let connection = async {
            if h2 {
                http2::Builder::new(self.tasks.executor())
                    .max_concurrent_streams(limits.max_http_streams_per_connection)
                    .max_header_list_size(limits.max_http_header_bytes)
                    .serve_connection(io, service)
                    .await
            } else {
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .max_header_size(limits.max_http_header_bytes as usize)
                    .serve_connection(io, service)
                    .await
            }
        };
        tokio::pin!(connection);
        loop {
            tokio::select! {
                result = &mut connection => return match result {
                    Ok(()) => Outcome::Completed,
                    Err(error) if is_connection_closed(&error) => Outcome::ConnectionClosed,
                    Err(error) => {
                        tracing::debug!(
                            session_id = self.state.context.session_id,
                            %error,
                            "Provider HTTP connection failed"
                        );
                        Outcome::HttpError
                    }
                },
                Some(completion) = self.completed.recv() => {
                    let pending = self.pending_completion.insert(completion);
                    self.state.audit.record(self.state.context, pending.event(false)).await;
                    self.pending_completion = None;
                }
            }
        }
    }

    pub(crate) async fn finish(mut self, stats: &mut TransferStats, outcome: Outcome) {
        self.tasks.shutdown().await;
        let shutdown = matches!(outcome, Outcome::Shutdown);
        if let Some(completion) = self.pending_completion.take() {
            self.state
                .audit
                .record(self.state.context, completion.event(shutdown))
                .await;
        }
        while let Ok(completion) = self.completed.try_recv() {
            self.state
                .audit
                .record(self.state.context, completion.event(shutdown))
                .await;
        }
        stats.client_to_target = self.state.sent.load(Ordering::Relaxed);
        stats.target_to_client = self.state.received.load(Ordering::Relaxed);
    }
}

impl State {
    async fn handle(&self, mut request: Request<Incoming>) -> Response<ProxyBody> {
        let version = request.version();
        // Completed records retain their permits until the session drains them,
        // bounding the completion queue even during audit backpressure.
        let permit = self
            .slots
            .clone()
            .acquire_owned()
            .await
            .expect("session semaphore is never closed");
        let Ok(previous) = self
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        else {
            return error_response(StatusCode::SERVICE_UNAVAILABLE, version);
        };
        let mut guard = RequestGuard::new(previous + 1, self.completed.clone(), permit);
        let Host::Domain(domain) = &self.target.host else {
            unreachable!()
        };
        let provider = self
            .config
            .provider_auth
            .target(domain)
            .expect("authorized Provider destination");
        let max_header_bytes = self.config.static_config.limits.max_http_header_bytes;
        let validation = prepare_request(&mut request, &self.target, provider, max_header_bytes);
        let rejection = validation.err().map(|status| {
            let outcome = if status == StatusCode::FORBIDDEN {
                Outcome::Denied
            } else {
                Outcome::InvalidRequest
            };
            (status, outcome)
        });
        let logged = self
            .audit
            .record(
                self.context,
                Event::HttpDecision {
                    request_id: guard.id,
                    target: Target::new(&self.target.host, self.target.port.get()),
                    route: self.route,
                    allowed: rejection.is_none(),
                    result: rejection.map(|(_, result)| result),
                },
            )
            .await;
        if let Some((status, result)) = rejection {
            return self.fail(guard, status, version, result).await;
        }
        if !logged || !self.audit.is_available() {
            return self
                .fail(
                    guard,
                    StatusCode::SERVICE_UNAVAILABLE,
                    version,
                    Outcome::AuditUnavailable,
                )
                .await;
        }
        let request = request.map(|body| ProxyBody::incoming(body, self.sent.clone(), None));
        let mut response = match self.client.request(request).await {
            Ok(response) => response,
            Err(error) => {
                let outcome = if error.is_connect() {
                    Outcome::ConnectFailed
                } else {
                    Outcome::HttpError
                };
                tracing::debug!(session_id = self.context.session_id, request_id = guard.id, result = ?outcome, "Provider upstream request failed");
                return self.fail(guard, StatusCode::BAD_GATEWAY, version, outcome).await;
            }
        };
        if let Err(status) = prepare_response(&mut response, version, max_header_bytes) {
            return self.fail(guard, status, version, Outcome::HttpError).await;
        }
        guard.status = Some(response.status().as_u16());
        self.response_event(&guard, Outcome::Completed).await;
        response.map(|body| ProxyBody::incoming(body, self.received.clone(), Some(guard)))
    }

    async fn response_event(&self, guard: &RequestGuard, result: Outcome) {
        self.audit
            .record(
                self.context,
                Event::HttpResponse {
                    request_id: guard.id,
                    status: guard.status.unwrap(),
                    result,
                },
            )
            .await;
    }

    async fn fail(
        &self,
        mut guard: RequestGuard,
        status: StatusCode,
        version: Version,
        result: Outcome,
    ) -> Response<ProxyBody> {
        guard.status = Some(status.as_u16());
        self.response_event(&guard, result).await;
        guard.finish(result);
        error_response(status, version)
    }
}

fn is_connection_closed(error: &hyper::Error) -> bool {
    // A nested I/O error may come from the upstream response body instead of the downstream connection.
    let Some(error) = error.source().and_then(|source| source.downcast_ref::<io::Error>()) else {
        return false;
    };
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
    )
}

fn error_response(status: StatusCode, version: Version) -> Response<ProxyBody> {
    let mut response = Response::new(ProxyBody::empty());
    *response.status_mut() = status;
    *response.version_mut() = version;
    response
}
