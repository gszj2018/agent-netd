use std::io;

use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};

pub(super) struct Listener {
    name: String,
    waiting: NamedPipeServer,
}

impl Listener {
    pub(super) fn bind(name: String) -> io::Result<Self> {
        let waiting = options().first_pipe_instance(true).create(&name)?;
        Ok(Self { name, waiting })
    }

    pub(super) async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        self.waiting.connect().await?;
        // Keep the namespace owned continuously: create the next listening
        // instance before transferring the connected instance to its task.
        let next = options().create(&self.name)?;
        Ok(std::mem::replace(&mut self.waiting, next))
    }
}

fn options() -> ServerOptions {
    let mut options = ServerOptions::new();
    // The Windows default security descriptor is intentional. The caller
    // must deploy the service under a trusted local account.
    options.pipe_mode(PipeMode::Byte).reject_remote_clients(true);
    options
}
