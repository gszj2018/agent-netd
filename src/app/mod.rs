//! SOCKS5 listener, session supervision and ordered shutdown.

use std::{io, sync::Arc};

use tokio::{runtime, sync::Semaphore, task::JoinSet, time::Instant};
use tokio_util::sync::CancellationToken;

use crate::{
    audit::{AuditLog, SessionContext},
    config::{ConfigCandidate, reload::Coordinator, runtime::RuntimeConfig},
    error::{Error, Result},
    rpc::{
        self,
        transport::{Listener as RpcListener, PreparedEndpoint},
    },
    socks5,
    tcp::{self, Listener, Service, Stream},
};

use self::accept::{ACCEPT_BACKOFF, AcceptErrorAction, classify_accept_error, wait_for_accept_retry};

mod accept;

pub(super) fn serve(candidate: ConfigCandidate, endpoint: Option<PreparedEndpoint>) -> Result<()> {
    let runtime = runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|source| Error::Service {
            operation: "initialize runtime",
            source,
        })?;
    let result = runtime.block_on(async {
        let signals = ShutdownSignals::new().map_err(|source| Error::Service {
            operation: "register shutdown signals",
            source,
        })?;
        #[cfg(windows)]
        if candidate.config().static_config.optimize.io.enabled {
            return serve_with::<tcp::RioService>(candidate, endpoint, signals).await;
        }
        serve_with::<tcp::TokioService>(candidate, endpoint, signals).await
    });
    // All network sessions and the audit writer have been joined. A system DNS call
    // belonging to a cancelled session may still be running; do not wait on it at process exit.
    runtime.shutdown_background();
    result
}

async fn serve_with<S: Service>(
    candidate: ConfigCandidate,
    endpoint: Option<PreparedEndpoint>,
    signals: ShutdownSignals,
) -> Result<()> {
    let static_config = &candidate.config().static_config;
    let tcp_service = S::start(&static_config.optimize.io, static_config.limits.max_connections)
        .await
        .map_err(|source| Error::Service {
            operation: "initialize TCP service",
            source,
        })?;
    let listeners = async {
        let listener = tcp_service.bind(static_config.listen).await.map_err(|source| Error::Service {
            operation: "bind SOCKS5 listener",
            source,
        })?;
        tracing::info!(listen = %static_config.listen, generation = candidate.config().generation, "SOCKS5 listener ready");
        let rpc_listener = match endpoint {
            Some(endpoint) => {
                let listener = RpcListener::bind(endpoint).await.map_err(|source| Error::Service {
                    operation: "bind RPC listener",
                    source,
                })?;
                tracing::info!("RPC listener ready");
                Some(listener)
            }
            None => None,
        };
        Ok::<_, Error>((listener, rpc_listener))
    }.await;
    let (listener, rpc_listener) = match listeners {
        Ok(listeners) => listeners,
        Err(error) => {
            if let Err(source) = tcp_service.shutdown().await {
                tracing::error!(kind = ?source.kind(), os_error = source.raw_os_error(), "TCP worker shutdown failed");
            }
            return Err(error);
        }
    };
    let config = candidate.into_config();
    let (audit, writer) = AuditLog::start(io::stdout());
    let result = run(listener, rpc_listener, config, audit, signals, tcp_service).await;
    let log_result = writer
        .await
        .map_err(|_| Error::Audit)
        .and_then(|result| result.map_err(|_| Error::Audit));
    result.and(log_result)
}

async fn run<S: Service>(
    mut listener: S::Listener,
    mut rpc_listener: Option<RpcListener>,
    config: Arc<RuntimeConfig>,
    audit: AuditLog,
    mut signals: ShutdownSignals,
    mut tcp_service: S,
) -> Result<()> {
    let max_connections = config.static_config.limits.max_connections as usize;
    let udp_slots = Arc::new(Semaphore::new(
        config.static_config.limits.max_udp_associations as usize,
    ));
    let force_stop = CancellationToken::new();
    let mut sessions = JoinSet::new();
    let mut session_id = 0u64;
    let mut accept_retry_at = None;
    let coordinator = Arc::new(Coordinator::new(config));
    let mut reload_worker = tokio::spawn({
        let coordinator = coordinator.clone();
        async move { coordinator.run().await }
    });
    let mut worker_finished = false;
    let mut rpc_sessions = JoinSet::new();
    let mut rpc_retry_at = None;
    let result = loop {
        tokio::select! {
            biased;
            signal = signals.wait() => match signal {
                Signal::Shutdown => break Ok(()),
                #[cfg(unix)]
                Signal::Reload => coordinator.signal(),
            },
            _ = tcp_service.stopped() => {
                tracing::error!("TCP worker stopped unexpectedly");
                break Err(Error::Service { operation: "supervise TCP service", source: io::Error::other("TCP worker stopped") });
            }
            result = &mut reload_worker => {
                worker_finished = true;
                tracing::error!(panicked = result.is_err(), "Reload worker stopped unexpectedly");
                break Err(Error::Service { operation: "supervise reload worker", source: io::Error::other("reload worker stopped") });
            }
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                report_session_join(result);
            }
            Some(result) = rpc_sessions.join_next(), if !rpc_sessions.is_empty() => {
                if let Err(error) = result {
                    tracing::error!(panicked = error.is_panic(), "RPC connection task failed");
                }
            }
            incoming = async {
                wait_for_accept_retry(rpc_retry_at).await;
                rpc_listener.as_mut().unwrap().accept().await
            }, if rpc_listener.is_some() => {
                rpc_retry_at = None;
                match incoming {
                    Ok(stream) => {
                        rpc_sessions.spawn(rpc::server::serve(stream, coordinator.clone(), force_stop.clone()));
                    }
                    Err(source) => match classify_accept_error(&source) {
                        AcceptErrorAction::Retry => continue,
                        AcceptErrorAction::Backoff => {
                            rpc_retry_at = Some(Instant::now() + ACCEPT_BACKOFF);
                            tracing::warn!(kind = ?source.kind(), os_error = source.raw_os_error(), "RPC accept failed; backing off");
                        }
                        AcceptErrorAction::Fatal => break Err(Error::Service { operation: "accept RPC connection", source }),
                    },
                }
            }
            incoming = async {
                wait_for_accept_retry(accept_retry_at).await;
                listener.accept().await
            } => {
                accept_retry_at = None;
                match incoming {
                    Ok((client, peer)) => {
                        if sessions.len() >= max_connections {
                            client.abort();
                            tracing::warn!("SOCKS5 connection limit reached");
                            continue;
                        }
                        let Some(next_id) = session_id.checked_add(1) else {
                            client.abort();
                            break Err(Error::Service {
                                operation: "allocate session ID",
                                source: io::Error::other("session ID space exhausted"),
                            });
                        };
                        session_id = next_id;
                        let config = coordinator.snapshot();
                        let context = SessionContext { session_id, generation: config.generation, client: peer };
                        let session_audit = audit.for_session(config.static_config.logging.access.enabled);
                        let tcp = tcp_service.session(&client);
                        sessions.spawn(socks5::serve(
                            client, context, config, session_audit, force_stop.clone(), udp_slots.clone(), tcp,
                        ));
                    }
                    Err(source) => match classify_accept_error(&source) {
                        AcceptErrorAction::Retry => continue,
                        AcceptErrorAction::Backoff => {
                            accept_retry_at = Some(Instant::now() + ACCEPT_BACKOFF);
                            tracing::warn!(kind = ?source.kind(), os_error = source.raw_os_error(), backoff_secs = ACCEPT_BACKOFF.as_secs(), "SOCKS5 accept failed; backing off");
                        }
                        AcceptErrorAction::Fatal => break Err(Error::Service { operation: "accept SOCKS5 connection", source }),
                    },
                }
            }
        }
    };
    coordinator.close();
    drop(listener);
    tracing::info!(
        remaining = sessions.len(),
        "SOCKS5 listener stopped; cancelling sessions"
    );
    if let Some(listener) = rpc_listener {
        drop(listener);
        tracing::info!("RPC listener stopped");
    }
    force_stop.cancel();
    let tcp_result = tcp_service.shutdown().await.map_err(|source| {
        tracing::error!(kind = ?source.kind(), os_error = source.raw_os_error(), "TCP worker shutdown failed");
        Error::Service {
            operation: "join TCP worker",
            source,
        }
    });
    drain(&mut sessions).await;
    while let Some(result) = rpc_sessions.join_next().await {
        if let Err(error) = result {
            tracing::error!(panicked = error.is_panic(), "RPC connection task failed");
        }
    }
    // A blocking file read cannot be forcibly cancelled. Wait for the worker
    // to finish and discard any candidate not published before close().
    let reload_result = if worker_finished {
        Ok(())
    } else {
        reload_worker.await.map_err(|_| Error::Service {
            operation: "join reload worker",
            source: io::Error::other("reload worker failed"),
        })
    };
    drop(audit);
    tracing::info!("SOCKS5 sessions stopped");
    result.and(reload_result).and(tcp_result)
}

async fn drain(sessions: &mut JoinSet<()>) {
    while let Some(result) = sessions.join_next().await {
        report_session_join(result);
    }
}

fn report_session_join(result: std::result::Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        tracing::error!(panicked = error.is_panic(), "SOCKS5 session task failed");
    }
}

enum Signal {
    Shutdown,
    #[cfg(unix)]
    Reload,
}

struct ShutdownSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    hangup: tokio::signal::unix::Signal,
    #[cfg(windows)]
    interrupt: tokio::signal::windows::CtrlC,
}

impl ShutdownSignals {
    fn new() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
                hangup: signal(SignalKind::hangup())?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                interrupt: tokio::signal::windows::ctrl_c()?,
            })
        }
    }

    async fn wait(&mut self) -> Signal {
        #[cfg(unix)]
        tokio::select! {
            biased;
            _ = self.interrupt.recv() => Signal::Shutdown,
            _ = self.terminate.recv() => Signal::Shutdown,
            _ = self.hangup.recv() => Signal::Reload,
        }
        #[cfg(windows)]
        {
            self.interrupt.recv().await;
            Signal::Shutdown
        }
    }
}
