use crate::{
    config::{ConfigCandidate, load_config},
    unit_test_kit::support::{sample_config, sample_policy, write_config_file},
};

use super::*;

fn fixture() -> ConfigCandidate {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut main = sample_config();
    main["policy"]["file"] = root.join("policy.yaml").to_str().unwrap().into();
    main["secrets"]["file"] = root.join("secrets.yaml").to_str().unwrap().into();
    main["provider_auth"]["ca"]["cert_file"] = root.join("ca.crt").to_str().unwrap().into();
    main["provider_auth"]["ca"]["key_file"] = root.join("ca.key").to_str().unwrap().into();
    let mut policy = sample_policy();
    policy["provider_auth"]["targets"] = yaml_serde::from_str(
        "api.example.com: {auth: {kind: bearer}, mapping: {placeholder: demo, unusable: invalid_bearer}}\n\
         custom.example.com: {auth: {kind: header, header: x-api-key}, mapping: {placeholder: demo}}",
    )
    .unwrap();
    for (name, content) in [
        ("config.yaml", yaml_serde::to_string(&main).unwrap()),
        ("policy.yaml", yaml_serde::to_string(&policy).unwrap()),
        (
            "secrets.yaml",
            "api_keys: {demo: {value: fictional-key}, invalid_bearer: {value: 'fictional key'}}\nupstream_auths: {}"
                .into(),
        ),
    ] {
        write_config_file(&root.join(name), &content);
    }
    load_config(&root.join("config.yaml")).unwrap()
}

fn bearer_target(candidate: &ConfigCandidate) -> (Destination, &ProviderTarget) {
    let domain = DomainName::parse("api.example.com").unwrap();
    let provider = candidate.config().provider_auth.target(&domain).unwrap();
    (Destination::new(Host::Domain(domain), 443).unwrap(), provider)
}

#[test]
fn binds_target_and_maps_only_configured_credential() {
    let candidate = fixture();
    for (domain, header, placeholder, expected) in [
        (
            "api.example.com",
            "authorization",
            "bEaReR placeholder",
            "Bearer fictional-key",
        ),
        ("custom.example.com", "x-api-key", "placeholder", "fictional-key"),
    ] {
        let target = Destination::parse_endpoint(&format!("{domain}:8443")).unwrap();
        let provider = candidate
            .config()
            .provider_auth
            .target(&DomainName::parse(domain).unwrap())
            .unwrap();
        let host = format!("{}.:8443", domain.to_ascii_uppercase());
        let mut request = Request::builder()
            .uri("/v1/messages?x=1")
            .header("host", &host)
            .header(header, placeholder)
            .header("connection", "x-local")
            .header("x-local", "ignored")
            .header("proxy-authorization", "fictional-proxy")
            .body(())
            .unwrap();
        prepare_request(&mut request, &target, provider, 65536).unwrap();
        assert_eq!(
            request.uri().to_string(),
            format!("https://{domain}:8443/v1/messages?x=1")
        );
        assert!(!request.headers().contains_key(header::HOST));
        assert_eq!(request.headers()[header], expected);
        assert!(request.headers()[header].is_sensitive());
        assert!(!request.headers().contains_key("x-local"));
        assert!(!request.headers().contains_key("proxy-authorization"));
        let mut no_credential = Request::builder()
            .uri("/")
            .header("host", format!("{domain}:8443"))
            .body(())
            .unwrap();
        prepare_request(&mut no_credential, &target, provider, 65536).unwrap();
        assert!(!no_credential.headers().contains_key(header));
    }
}

#[test]
fn rejects_wrong_authority_protocol_and_credentials() {
    let candidate = fixture();
    let (target, provider) = bearer_target(&candidate);
    for (authority, uri, version) in [
        ("other.example.com", "/", Version::HTTP_11),
        ("bad host", "/", Version::HTTP_11),
        ("api.example.com:8443", "/", Version::HTTP_11),
        ("user@api.example.com", "/", Version::HTTP_11),
        ("api.example.com:65536", "/", Version::HTTP_11),
        ("api.example.com:invalid", "/", Version::HTTP_11),
        ("api.example.com", "https://api.example.com/", Version::HTTP_11),
        ("api.example.com", "https://other.example.com/", Version::HTTP_2),
    ] {
        let mut request = Request::builder()
            .uri(uri)
            .version(version)
            .header("host", authority)
            .body(())
            .unwrap();
        assert_eq!(
            prepare_request(&mut request, &target, provider, 65536),
            Err(StatusCode::BAD_REQUEST)
        );
    }
    for credential in [
        b"Basic abc".as_slice(),
        b"Bearer",
        b"Bearer unknown",
        b"Bearer placeholder extra",
        b"Bearer \xff",
        b"Bearer unusable",
    ] {
        let mut request = Request::builder()
            .uri("/")
            .header("host", "api.example.com")
            .header("authorization", credential)
            .body(())
            .unwrap();
        assert_eq!(
            prepare_request(&mut request, &target, provider, 65536),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(request.headers()[header::AUTHORIZATION].as_bytes(), credential);
    }
    let mut duplicate = Request::builder()
        .uri("/")
        .header("host", "api.example.com")
        .header("authorization", "Bearer placeholder")
        .header("authorization", "Bearer placeholder")
        .body(())
        .unwrap();
    assert_eq!(
        prepare_request(&mut duplicate, &target, provider, 65536),
        Err(StatusCode::FORBIDDEN)
    );
    let mut grpc = Request::builder()
        .uri("https://api.example.com/service/method")
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc+proto")
        .body(())
        .unwrap();
    assert_eq!(
        prepare_request(&mut grpc, &target, provider, 65536),
        Err(StatusCode::UNSUPPORTED_MEDIA_TYPE)
    );
    let mut h2 = Request::builder()
        .uri("https://api.example.com/v1")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    prepare_request(&mut h2, &target, provider, 65536).unwrap();
    assert_eq!(h2.uri(), "https://api.example.com/v1");
    assert!(!h2.headers().contains_key(header::HOST));
}

#[test]
fn rejects_tunnels_and_connection_nominated_fields_before_injection() {
    let candidate = fixture();
    let domain = "api.example.com";
    let (target, provider) = bearer_target(&candidate);
    for builder in [
        Request::builder().method(Method::CONNECT),
        Request::builder().header("upgrade", "websocket"),
        Request::builder().header("connection", "keep-alive, Host"),
        Request::builder().header("connection", "content-length"),
        Request::builder().header("connection", "transfer-encoding"),
        Request::builder().header("connection", "Upgrade"),
    ] {
        let mut request = builder
            .header("host", domain)
            .header("authorization", "Bearer placeholder")
            .body(())
            .unwrap();
        assert_eq!(
            prepare_request(&mut request, &target, provider, 65536),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(request.headers()[header::AUTHORIZATION], "Bearer placeholder");
    }
    for (domain, name, value) in [
        (domain, "Authorization", "Bearer placeholder"),
        ("custom.example.com", "X-Api-Key", "placeholder"),
    ] {
        let target = Destination::parse_endpoint(&format!("{domain}:443")).unwrap();
        let provider = candidate
            .config()
            .provider_auth
            .target(&DomainName::parse(domain).unwrap())
            .unwrap();
        let mut request = Request::builder()
            .header("host", domain)
            .header(name, value)
            .header("connection", "keep-alive")
            .header("connection", format!("x-local, {name}"))
            .body(())
            .unwrap();
        assert_eq!(
            prepare_request(&mut request, &target, provider, 65536),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(request.headers()[name], value);
    }
}

#[test]
fn rejects_ambiguous_framing_in_both_directions() {
    let candidate = fixture();
    let (target, provider) = bearer_target(&candidate);
    for fields in [
        &[("content-length", "3"), ("transfer-encoding", "chunked")][..],
        &[("content-length", "3"), ("content-length", "3")],
        &[("transfer-encoding", "gzip")],
        &[("transfer-encoding", "gzip, chunked")],
        &[("transfer-encoding", "chunked"), ("transfer-encoding", "chunked")],
        &[("connection", "keep-alive, bad name")],
        &[("connection", "keep-alive,")],
        &[("connection", "caf\u{e9}")],
    ] {
        let mut request = Request::builder().header("host", "api.example.com");
        let mut response = Response::builder();
        for &(name, value) in fields {
            // Preserve non-ASCII field bytes for the proxy's own validation.
            request = request.header(name, value.as_bytes());
            response = response.header(name, value.as_bytes());
        }
        assert_eq!(
            prepare_request(&mut request.body(()).unwrap(), &target, provider, 65536),
            Err(StatusCode::BAD_REQUEST),
            "{fields:?}"
        );
        assert_eq!(
            prepare_response(&mut response.body(()).unwrap(), Version::HTTP_2, 65536),
            Err(StatusCode::BAD_GATEWAY),
            "{fields:?}"
        );
    }
}

#[test]
fn request_and_response_header_limits_are_inclusive() {
    let candidate = fixture();
    let (target, provider) = bearer_target(&candidate);
    let mut request = Request::get("/").header("host", "api.example.com").body(()).unwrap();
    let limit = ("GET".len() + "/".len() + "host: api.example.com\r\n".len()) as u32;
    assert_eq!(
        prepare_request(&mut request, &target, provider, limit - 1),
        Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
    );
    prepare_request(&mut request, &target, provider, limit).unwrap();
    let mut response = Response::builder().header("x-test", "value").body(()).unwrap();
    let limit = ("200".len() + "x-test: value\r\n".len()) as u32;
    assert_eq!(
        prepare_response(&mut response, Version::HTTP_2, limit - 1),
        Err(StatusCode::BAD_GATEWAY)
    );
    prepare_response(&mut response, Version::HTTP_2, limit).unwrap();
    assert_eq!(response.version(), Version::HTTP_2);
    assert_eq!(response.headers()["x-test"], "value");
}

#[test]
fn strips_hop_by_hop_fields_but_preserves_end_to_end_metadata() {
    let candidate = fixture();
    let (target, provider) = bearer_target(&candidate);
    let mut request = Request::builder().header("host", "api.example.com").body(()).unwrap();
    let mut response = Response::builder().status(201).body(()).unwrap();
    for headers in [request.headers_mut(), response.headers_mut()] {
        headers.insert("transfer-encoding", HeaderValue::from_static("Chunked"));
        headers.insert("trailer", HeaderValue::from_static("x-checksum"));
        headers.insert("connection", HeaderValue::from_static("keep-alive, X-Local"));
        headers.insert("x-local", HeaderValue::from_static("private"));
        headers.insert("x-request-id", HeaderValue::from_static("preserved"));
    }
    prepare_request(&mut request, &target, provider, 65536).unwrap();
    prepare_response(&mut response, Version::HTTP_2, 65536).unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    for headers in [request.headers(), response.headers()] {
        assert_eq!(headers["x-request-id"], "preserved");
        for field in ["connection", "x-local", "trailer", "transfer-encoding"] {
            assert!(!headers.contains_key(field), "{field}");
        }
    }
}
