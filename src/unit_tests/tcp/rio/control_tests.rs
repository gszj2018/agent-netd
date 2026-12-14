use super::*;

use std::time::Duration;

use tokio::{net::TcpListener, time::timeout};

use crate::unit_test_kit::support::rio_settings;

use super::super::engine::Worker;

#[tokio::test]
async fn cancelled_accept_and_connect_are_drained_on_shutdown() {
    timeout(Duration::from_secs(10), async {
        let worker = Worker::start(1, rio_settings(16 * 1024)).await.unwrap();
        let mut listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let service = worker.client();
        assert!(timeout(Duration::from_millis(20), listener.accept()).await.is_err());
        // The cancelled wait remains owned by the listener. Closing it cancels AcceptEx.
        drop(listener);
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let scope = service.scope();
        let ticket = scope.ticket().unwrap();
        let permit = service.connecting.clone().acquire_owned().await.unwrap();
        let pending = service
            .request(|result| Command::Connect {
                address: target.local_addr().unwrap(),
                client: service.clone(),
                ticket,
                permit,
                result,
            })
            .await
            .unwrap();
        drop(pending);
        scope.close();
        scope.wait().await;
        drop(service.connecting.acquire().await.unwrap());
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
