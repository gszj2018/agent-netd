use std::{future::poll_fn, time::Duration};

use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};

use crate::{tcp::rio::engine::Worker, unit_test_kit::support::rio_settings};

use super::*;

#[tokio::test]
async fn releasing_the_last_handshake_slot_allows_two_prefetches_without_another_view_read() {
    timeout(Duration::from_secs(10), async {
        let worker = Worker::start(1, rio_settings(64)).await.unwrap();
        let mut listener = worker.client().bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (peer, accepted) = tokio::join!(TcpStream::connect(listener.local_addr()), listener.accept());
        let mut peer = peer.unwrap();
        let mut stream = accepted.unwrap().0;
        let scope = stream.scope();
        let mut view = RioBuffers::new(&mut stream).unwrap();
        peer.write_all(b"!").await.unwrap();
        assert_eq!(poll_fn(|cx| view.poll_receive(cx, 0..1)).await.unwrap(), 1);
        view.start_traffic(true).await.unwrap();
        view.received(|bytes| assert_eq!(bytes[0], b'!')).unwrap();
        view.release_received();
        view.release_received();
        assert!(view.input.is_none());

        // Observe the worker's queue directly: a view read would release the old slot itself.
        let traffic = view.traffic.as_ref().unwrap();
        peer.write_all(b"a").await.unwrap();
        let first = poll_fn(|cx| traffic.poll_receive(Some(cx.waker())))
            .await
            .unwrap()
            .unwrap();
        peer.write_all(b"b").await.unwrap();
        let second = poll_fn(|cx| traffic.poll_receive(Some(cx.waker())))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((first.index, second.index), (1, 0));
        first.buffer.access(|bytes| assert_eq!(&bytes[..first.length], b"a"));
        second.buffer.access(|bytes| assert_eq!(&bytes[..second.length], b"b"));
        drop((first, second, view));
        scope.wait().await;
        drop((stream, peer, listener));
        worker.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}
