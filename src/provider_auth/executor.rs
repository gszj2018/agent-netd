//! Connection tasks are owned by the enclosing SOCKS5 session.

use std::{
    future::Future,
    sync::{Arc, Mutex, Weak},
};

use hyper::rt::Executor;
use tokio::task::JoinSet;

#[derive(Clone)]
pub(super) struct SessionExecutor(Weak<Mutex<Option<JoinSet<()>>>>);

impl<F> Executor<F> for SessionExecutor
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, future: F) {
        if let Some(tasks) = self.0.upgrade() {
            let mut state = tasks.lock().unwrap();
            let Some(tasks) = state.as_mut() else { return };
            while let Some(result) = tasks.try_join_next() {
                if result.is_err() {
                    tracing::warn!("Provider connection task failed");
                }
            }
            tasks.spawn(future);
        }
    }
}

pub(super) struct Tasks(Arc<Mutex<Option<JoinSet<()>>>>);

impl Tasks {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(Some(JoinSet::new()))))
    }

    pub(super) fn executor(&self) -> SessionExecutor {
        SessionExecutor(Arc::downgrade(&self.0))
    }

    pub(super) async fn shutdown(self) {
        // Retire the executor before awaiting task cancellation. No task may
        // spawn another connection after the set has been retired.
        let mut tasks = self.0.lock().unwrap().take().unwrap();
        drop(self);
        tasks.abort_all();
        while let Some(result) = tasks.join_next().await {
            if result.is_err_and(|error| error.is_panic()) {
                tracing::warn!("Provider connection task panicked");
            }
        }
    }
}
