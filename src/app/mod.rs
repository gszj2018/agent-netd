//! SOCKS5 listener, session supervision and ordered shutdown.

use std::{io, sync::Arc};

use tokio::{
    net::TcpListener,
    runtime,
    sync::{Semaphore, watch},
    task::JoinSet,
    time::Instant,
};

use crate::{
    audit::{AuditLog, SessionContext},
    config::{ConfigCandidate, runtime::RuntimeConfig},
    error::{Error, Result},
    socks5,
};

use self::accept::{ACCEPT_BACKOFF, AcceptErrorAction, classify_accept_error, wait_for_accept_retry};

mod accept;

pub(super) fn serve(candidate: ConfigCandidate) -> Result<()> {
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
        let listener = TcpListener::bind(candidate.config().static_config.listen)
            .await
            .map_err(|source| Error::Service {
                operation: "bind SOCKS5 listener",
                source,
            })?;
        let config = candidate.into_config();
        let (audit, writer) = AuditLog::start(io::stdout());
        let result = run(listener, config, audit, signals).await;
        let log_result = writer
            .await
            .map_err(|_| Error::Audit)
            .and_then(|result| result.map_err(|_| Error::Audit));
        result.and(log_result)
    });
    // All network sessions and the audit writer have been joined. A system DNS call
    // belonging to a cancelled session may still be running; do not wait on it at process exit.
    runtime.shutdown_background();
    result
}

async fn run(
    listener: TcpListener,
    config: Arc<RuntimeConfig>,
    audit: AuditLog,
    mut signals: ShutdownSignals,
) -> Result<()> {
    let max_connections = config.static_config.limits.max_connections as usize;
    let udp_slots = Arc::new(Semaphore::new(
        config.static_config.limits.max_udp_associations as usize,
    ));
    let (force_stop, stop_receiver) = watch::channel(false);
    let mut sessions = JoinSet::new();
    let mut session_id = 0u64;
    let mut accept_retry_at = None;
    tracing::info!(listen = %config.static_config.listen, generation = config.generation, "SOCKS5 listener ready");
    let result = loop {
        tokio::select! {
            biased;
            () = signals.wait() => break Ok(()),
            Some(result) = sessions.join_next(), if !sessions.is_empty() => {
                report_session_join(result);
            }
            incoming = async {
                wait_for_accept_retry(accept_retry_at).await;
                listener.accept().await
            } => {
                accept_retry_at = None;
                match incoming {
                    Ok((client, peer)) => {
                        if sessions.len() >= max_connections {
                            tracing::warn!("SOCKS5 connection limit reached");
                            continue;
                        }
                        let Some(next_id) = session_id.checked_add(1) else {
                            break Err(Error::Service {
                                operation: "allocate session ID",
                                source: io::Error::other("session ID space exhausted"),
                            });
                        };
                        session_id = next_id;
                        let context = SessionContext { session_id, generation: config.generation, client: peer };
                        let session_audit = audit.for_session(config.static_config.logging.access.enabled);
                        sessions.spawn(socks5::serve(client, context, config.clone(), session_audit, stop_receiver.clone(), udp_slots.clone()));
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
    drop(listener);
    tracing::info!(
        remaining = sessions.len(),
        "SOCKS5 listener stopped; cancelling sessions"
    );
    force_stop.send_replace(true);
    drain(&mut sessions).await;
    drop(audit);
    tracing::info!("SOCKS5 sessions stopped");
    result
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

struct ShutdownSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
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
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                interrupt: tokio::signal::windows::ctrl_c()?,
            })
        }
    }

    async fn wait(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = self.interrupt.recv() => {},
            _ = self.terminate.recv() => {},
        }
        #[cfg(windows)]
        {
            self.interrupt.recv().await;
        }
    }
}
