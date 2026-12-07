use super::*;
use std::collections::VecDeque;

struct Frames(VecDeque<Frame<Bytes>>);

impl Body for Frames {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Poll::Ready(self.0.pop_front().map(Ok))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }
}

#[tokio::test]
async fn forwards_data_and_discards_trailers_with_completion() {
    let (sender, mut receiver) = mpsc::unbounded_channel();
    let slots = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = slots.clone().acquire_owned().await.unwrap();
    let mut guard = RequestGuard::new(1, sender, permit);
    guard.status = Some(200);
    let counter = Arc::new(AtomicU64::new(0));
    let mut trailers = hyper::HeaderMap::new();
    trailers.insert(
        "x-test-trailer",
        hyper::header::HeaderValue::from_static("fictional-value"),
    );
    let mut proxy = ProxyBody {
        inner: Frames(VecDeque::from([
            Frame::data(Bytes::from_static(b"data")),
            Frame::trailers(trailers),
        ]))
        .boxed_unsync(),
        counter: Some(counter.clone()),
        completion: Some(guard),
    };
    assert_eq!(
        proxy.frame().await.unwrap().unwrap().into_data().unwrap(),
        b"data".as_slice()
    );
    assert!(receiver.try_recv().is_err());
    assert!(proxy.frame().await.is_none());
    assert_eq!(counter.load(Ordering::Relaxed), 4);
    let completion = receiver.try_recv().unwrap();
    assert!(matches!(
        completion.event(false),
        Event::HttpEnd {
            request_id: 1,
            status: Some(200),
            result: Outcome::Completed,
            ..
        }
    ));
    assert_eq!(slots.available_permits(), 0);
    drop(completion);
    assert_eq!(slots.available_permits(), 1);
}
