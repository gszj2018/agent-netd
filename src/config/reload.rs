//! Serialize explicit reloads and publish complete snapshots.

use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use tokio::sync::{Notify, oneshot};

use crate::error::Error;

use super::{prepare_reload, runtime::RuntimeConfig};

#[cfg(test)]
#[path = "../unit_tests/config/reload_tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReloadError {
    Busy,
    Failed,
    ShuttingDown,
}

type Outcome = std::result::Result<u64, ReloadError>;

enum Trigger {
    Rpc(oneshot::Sender<Outcome>),
    #[cfg(unix)]
    Signal,
}

impl Trigger {
    fn source(&self) -> &'static str {
        match self {
            Self::Rpc(_) => "rpc",
            #[cfg(unix)]
            Self::Signal => "sighup",
        }
    }

    fn respond(self, outcome: Outcome) {
        match self {
            Self::Rpc(reply) => {
                let _ = reply.send(outcome);
            }
            #[cfg(unix)]
            Self::Signal => {}
        }
    }
}

#[derive(Default)]
struct State {
    queued: Option<Trigger>,
    running: bool,
    #[cfg(unix)]
    pending_signal: bool,
    closed: bool,
}

/// Shared configuration snapshots and reload admission state. The mutex protects
/// only short bookkeeping and the publication point, never file I/O or an await.
/// The worker owns transactions.
pub(crate) struct Coordinator {
    config: ArcSwap<RuntimeConfig>,
    state: Mutex<State>,
    ready: Notify,
}

impl Coordinator {
    pub(crate) fn new(config: Arc<RuntimeConfig>) -> Self {
        Self {
            config: ArcSwap::from(config),
            state: Mutex::new(State::default()),
            ready: Notify::new(),
        }
    }

    pub(crate) fn snapshot(&self) -> Arc<RuntimeConfig> {
        self.config.load_full()
    }

    pub(crate) async fn request(&self) -> Outcome {
        let reply = self.admit()?;
        reply.await.unwrap_or(Err(ReloadError::ShuttingDown))
    }

    fn admit(&self) -> std::result::Result<oneshot::Receiver<Outcome>, ReloadError> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err(ReloadError::ShuttingDown);
        }
        if state.running || state.queued.is_some() {
            return Err(ReloadError::Busy);
        }
        let (reply, receiver) = oneshot::channel();
        state.queued = Some(Trigger::Rpc(reply));
        self.ready.notify_one();
        Ok(receiver)
    }

    #[cfg(unix)]
    pub(crate) fn signal(&self) {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return;
        }
        if state.running || state.queued.is_some() {
            state.pending_signal = true;
        } else {
            state.queued = Some(Trigger::Signal);
            self.ready.notify_one();
        }
    }

    pub(crate) fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        if let Some(trigger) = state.queued.take() {
            trigger.respond(Err(ReloadError::ShuttingDown));
        }
        self.ready.notify_one();
    }

    pub(crate) async fn run(&self) {
        loop {
            let trigger = {
                let mut state = self.state.lock().unwrap();
                if state.closed {
                    return;
                }
                let trigger = state.queued.take();
                state.running = trigger.is_some();
                trigger
            };
            let Some(trigger) = trigger else {
                self.ready.notified().await;
                continue;
            };
            let current = self.snapshot();
            let previous = current.generation;
            let candidate = tokio::task::spawn_blocking(move || prepare_reload(&current)).await;
            let source = trigger.source();
            let mut state = self.state.lock().unwrap();
            let outcome = if state.closed {
                tracing::info!(
                    source,
                    generation = previous,
                    "Configuration reload cancelled during shutdown"
                );
                Err(ReloadError::ShuttingDown)
            } else {
                match candidate {
                    Ok(Ok(candidate)) => {
                        let generation = candidate.generation;
                        self.config.store(candidate);
                        tracing::info!(source, generation, "Configuration reload committed");
                        Ok(generation)
                    }
                    Ok(Err(error)) => {
                        report_failure(source, previous, &error);
                        Err(ReloadError::Failed)
                    }
                    Err(_) => {
                        tracing::error!(source, generation = previous, "Configuration reload worker failed");
                        Err(ReloadError::Failed)
                    }
                }
            };
            trigger.respond(outcome);
            state.running = false;
            #[cfg(unix)]
            if !state.closed && std::mem::take(&mut state.pending_signal) {
                state.queued = Some(Trigger::Signal);
            }
        }
    }
}

fn report_failure(source: &str, generation: u64, error: &Error) {
    // Do not log policy parser source text: it can include placeholders or
    // unexpected input supplied by an administrator.
    match error {
        Error::Yaml { role, .. } => {
            tracing::warn!(source, generation, %role, "Configuration reload rejected: invalid YAML");
        }
        _ => tracing::warn!(source, generation, %error, "Configuration reload rejected"),
    }
}
