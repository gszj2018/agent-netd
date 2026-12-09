//! Single-call RPC reload client.

use tokio::io::BufReader;

use crate::error::{Error, Result};

use super::{
    RpcEndpoint, Stream,
    protocol::{Frame, Request, parse_response, read_frame, write_message},
    transport,
};

pub(crate) fn reload(endpoint: RpcEndpoint) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|source| Error::Service {
            operation: "initialize RPC client runtime",
            source,
        })?;
    let generation = runtime.block_on(async {
        let stream = transport::connect(endpoint).await.map_err(|source| Error::Service {
            operation: "connect RPC endpoint",
            source,
        })?;
        call_reload(stream).await
    })?;
    println!("Configuration reloaded; generation {generation}.");
    Ok(())
}

async fn call_reload(mut stream: impl Stream) -> Result<u64> {
    const ID: u64 = 1;
    // Once sending starts, a failed exchange cannot tell us whether the server
    // committed the transaction. Never retry automatically.
    let unknown = || Error::Rpc("reload result unknown: invalid or incomplete RPC exchange");
    write_message(
        &mut stream,
        &Request {
            id: ID,
            method: "reload".into(),
        },
    )
    .await
    .map_err(|_| unknown())?;
    let Frame::Line(line) = read_frame(&mut BufReader::new(stream)).await.map_err(|_| unknown())? else {
        return Err(unknown());
    };
    parse_response(&line, ID)
        .map_err(|_| unknown())?
        .map_err(|code| Error::Rpc(code.message()))
}
