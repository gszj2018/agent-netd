use super::*;

use std::{
    pin::pin,
    task::{Context, Waker},
    time::Duration,
};

use tokio::{net::TcpStream, time::timeout};

use crate::unit_test_kit::support::io_config;

impl RioService {
    pub(in crate::tcp) fn standalone_connector(&self) -> RioConnector {
        let client = self.0.client();
        RioConnector {
            scope: client.scope(),
            client,
        }
    }
}

#[tokio::test]
async fn finishing_a_session_retires_both_downstream_and_outbound_tickets() {
    timeout(Duration::from_secs(5), async {
        let service = RioService::start(&io_config(true, 16 * 1024), 1).await.unwrap();
        let mut listener = service.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr()), listener.accept());
        let _peer = peer.unwrap();
        let (downstream, _) = accepted.unwrap();
        let mut session = service.session(&downstream);
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (outbound, accepted) = tokio::join!(
            session.connector().connect(target.local_addr().unwrap()),
            target.accept()
        );
        let _target_peer = accepted.unwrap();
        let outbound = outbound.unwrap();
        // Both streams are still live: closing the shared scope must abort both connections.
        session.finish(&mut TransferStats::default()).await.unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        for stream in [&downstream, &outbound] {
            let scope = stream.scope();
            assert!(scope.closing());
            assert!(pin!(scope.wait()).poll(&mut cx).is_ready());
        }
        drop((downstream, outbound, listener));
        service.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
