//! Service-level RIO worker lifecycle and assembly of the native engine and command channel.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::config::platform::rio_completion_capacity;

use self::driver::Engine;
use super::{
    control::{Client, Control, stopped_error},
    resources::{Api, CompletionPort},
};

mod connection;
mod driver;
mod transfer;

#[cfg(test)]
#[path = "../../../unit_tests/tcp/rio/engine/mod_tests.rs"]
mod tests;

pub(super) struct Worker {
    client: Client,
    done: oneshot::Receiver<()>,
    finished: bool,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
}

impl Worker {
    pub(super) async fn start(max_connections: u32, buffer_size: u32) -> io::Result<Self> {
        if !(1..=i32::MAX as u32).contains(&buffer_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid RIO buffer capacity",
            ));
        }
        let capacity = rio_completion_capacity(max_connections)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid RIO completion queue capacity"))?;
        let api = Api::load()?;
        let control = Arc::new(Control {
            port: Arc::new(CompletionPort::new()?),
            wake_pending: AtomicBool::new(false),
            wake_failed: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
        });
        let (commands, receiver) = mpsc::channel(max_connections as usize);
        let (ready, started) = oneshot::channel();
        let (done, finished) = oneshot::channel();
        let thread = thread::Builder::new().name("agent-netd-rio".into()).spawn({
            let control = control.clone();
            move || {
                let result = match Engine::new(api, control.clone(), capacity, buffer_size, receiver) {
                    Ok(engine) => {
                        if ready.send(Ok(())).is_ok() {
                            engine.run()
                        } else {
                            Ok(())
                        }
                    }
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        Ok(())
                    }
                };
                control.stopping.store(true, Ordering::Release);
                let _ = done.send(());
                result
            }
        })?;
        let worker = Self {
            client: Client {
                control,
                commands,
                connecting: Arc::new(Semaphore::new(max_connections as usize)),
                buffer_size,
            },
            done: finished,
            finished: false,
            thread: Some(thread),
        };
        match started.await {
            Ok(Ok(())) => Ok(worker),
            startup => {
                let error = match startup {
                    Ok(Err(error)) => error,
                    _ => stopped_error(),
                };
                let _ = worker.shutdown().await;
                Err(error)
            }
        }
    }

    pub(super) fn client(&self) -> Client {
        self.client.clone()
    }

    pub(super) async fn stopped(&mut self) {
        if !self.finished {
            let _ = (&mut self.done).await;
            self.finished = true;
        }
    }

    pub(super) async fn shutdown(mut self) -> io::Result<()> {
        self.client.control.stop();
        self.client.connecting.close();
        self.stopped().await;
        // The worker has finished processing and dropping its engine before signaling done.
        self.thread
            .take()
            .unwrap()
            .join()
            .map_err(|_| io::Error::other("RIO worker panicked"))?
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.client.control.stop();
            self.client.connecting.close();
        }
    }
}
