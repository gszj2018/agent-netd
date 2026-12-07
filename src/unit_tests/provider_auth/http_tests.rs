use super::*;
use crate::{
    config::{load_config, runtime::RuntimeConfig},
    unit_test_kit::support::{sample_config, sample_policy},
};
use std::{fs, sync::Arc};

fn fixture() -> Arc<RuntimeConfig> {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut main = sample_config();
    main["policy"]["file"] = root.join("policy.yaml").to_str().unwrap().into();
    main["secrets"]["file"] = root.join("secrets.yaml").to_str().unwrap().into();
    main["provider_auth"]["ca"]["cert_file"] = root.join("ca.crt").to_str().unwrap().into();
    main["provider_auth"]["ca"]["key_file"] = root.join("ca.key").to_str().unwrap().into();
    let mut policy = sample_policy();
    policy["provider_auth"]["targets"] = yaml_serde::from_str("api.example.com: {auth: {kind: bearer}, mapping: {placeholder: demo}}\ncustom.example.com: {auth: {kind: header, header: x-api-key}, mapping: {placeholder: demo}}").unwrap();
    for (name, content) in [
        ("config.yaml", yaml_serde::to_string(&main).unwrap()),
        ("policy.yaml", yaml_serde::to_string(&policy).unwrap()),
        (
            "secrets.yaml",
            "api_keys: {demo: {value: fictional-key}}\nupstream_auths: {}".into(),
        ),
    ] {
        let path = root.join(name);
        fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    load_config(&root.join("config.yaml")).unwrap().into_config()
}

#[test]
fn binds_target_and_maps_only_configured_credential() {
    let config = fixture();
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
        let provider = config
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
    let config = fixture();
    let target = Destination::parse_endpoint("api.example.com:443").unwrap();
    let provider = config
        .provider_auth
        .target(&DomainName::parse("api.example.com").unwrap())
        .unwrap();
    for (authority, uri, version) in [
        ("other.example.com", "/", Version::HTTP_11),
        ("api.example.com:8443", "/", Version::HTTP_11),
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
    for credential in ["Basic abc", "Bearer", "Bearer unknown", "Bearer placeholder extra"] {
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
