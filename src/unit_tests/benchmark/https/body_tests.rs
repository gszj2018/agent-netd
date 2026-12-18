use http_body_util::BodyExt;

use super::*;

#[tokio::test]
async fn download_restarts_each_response_and_ends_at_the_requested_byte() {
    for size in [1, 65536, 65539, 131077] {
        let download = Download::new(size);
        let expected: Vec<_> = (0..16384u32)
            .cycle()
            .flat_map(u32::to_le_bytes)
            .take(size as usize)
            .collect();
        for _ in 0..2 {
            let response = download.response(&Method::GET, "/benchmark.bin");
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[CONTENT_LENGTH], size.to_string());
            assert_eq!(response.headers()[CONTENT_TYPE], "application/octet-stream");
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes, expected);
        }
    }
}

#[tokio::test]
async fn maximum_size_streams_one_cycle_at_a_time() {
    let size = 16_u64 << 30;
    let response = Download::new(size).response(&Method::GET, PATH);
    assert_eq!(response.headers()[CONTENT_LENGTH], "17179869184");
    let mut body = response.into_body();
    assert_eq!(body.size_hint().exact(), Some(size));
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(first.len(), 65536);
    assert_eq!(body.size_hint().exact(), Some(size - 65536));
    assert!(!body.is_end_stream());
}

#[test]
fn only_get_on_the_exact_path_serves_data() {
    let download = Download::new(100);
    for method in [Method::GET, Method::POST] {
        let response = download.response(&method, "/benchmark.bin/");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(response.body().is_end_stream());
    }
    for method in [Method::HEAD, Method::POST] {
        let response = download.response(&method, PATH);
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers()[ALLOW], "GET");
        assert!(response.body().is_end_stream());
    }
}
