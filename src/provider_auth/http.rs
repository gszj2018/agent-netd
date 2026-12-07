//! HTTP target binding, credential mapping and hop-by-hop field handling.

use hyper::{
    HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
    header::{self, HeaderName, HeaderValue},
    http::uri::Authority,
};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::{
    config::runtime::{ProviderAuth, ProviderTarget},
    destination::{Destination, DomainName, Host},
};

#[cfg(test)]
#[path = "../unit_tests/provider_auth/http_tests.rs"]
mod tests;

pub(super) fn target_authority(target: &Destination) -> Authority {
    let Host::Domain(domain) = &target.host else {
        unreachable!("Provider target must be a domain")
    };
    let value = if target.port.get() == 443 {
        domain.to_string()
    } else {
        format!("{}:{}", domain, target.port)
    };
    value.parse().expect("validated destination authority")
}

pub(super) fn matches_authority(authority: &Authority, target: &Destination) -> bool {
    // A missing port is HTTPS's default port, not the CONNECT port.
    if authority.as_str().contains('@') || (authority.as_str().contains(':') && authority.port_u16().is_none()) {
        return false;
    }
    DomainName::parse(authority.host()).is_ok_and(|domain| target.host == Host::Domain(domain))
        && authority.port_u16().unwrap_or(443) == target.port.get()
}

pub(super) fn prepare_request<B>(
    request: &mut Request<B>,
    target: &Destination,
    provider: &ProviderTarget,
    max_header_bytes: u32,
) -> Result<(), StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    let uri = request.uri();
    let headers = request.headers();
    if !header_size_allowed(
        headers,
        uri.to_string().len() + request.method().as_str().len(),
        max_header_bytes,
    ) {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    if request.method() == Method::CONNECT || headers.contains_key(header::UPGRADE) || !uri.path().starts_with('/') {
        return Err(bad);
    }
    let mut hosts = headers.get_all(header::HOST).iter();
    let host = hosts
        .next()
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|value| value.parse::<Authority>().ok())
                .ok_or(bad)
        })
        .transpose()?;
    if hosts.next().is_some() || host.as_ref().is_some_and(|host| !matches_authority(host, target)) {
        return Err(bad);
    }
    match request.version() {
        Version::HTTP_11 if host.is_some() && uri.scheme().is_none() && uri.authority().is_none() => {}
        Version::HTTP_2
            if uri.scheme_str() == Some("https")
                && uri
                    .authority()
                    .is_some_and(|authority| matches_authority(authority, target)) => {}
        _ => return Err(bad),
    }
    if headers.get_all(header::CONTENT_TYPE).iter().any(|value| {
        value
            .to_str()
            .is_ok_and(|value| value.trim_start().to_ascii_lowercase().starts_with("application/grpc"))
    }) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let credential = HeaderName::from_bytes(provider.auth().header_name().as_bytes()).map_err(|_| bad)?;
    let headers = request.headers_mut();
    sanitize_headers(headers, Some(&credential))?;
    let credential_value = mapped_credential(headers, provider, &credential)?;
    if let Some(value) = credential_value {
        headers.insert(credential, value);
    }
    let authority = target_authority(target);
    headers.insert(
        header::HOST,
        HeaderValue::from_str(authority.as_str()).map_err(|_| bad)?,
    );
    let path = request.uri().path_and_query().ok_or(bad)?.clone();
    *request.uri_mut() = Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()
        .map_err(|_| bad)?;
    // The high-level client selects the actual wire protocol after ALPN.
    *request.version_mut() = Version::HTTP_11;
    request.extensions_mut().clear();
    Ok(())
}

fn mapped_credential(
    headers: &HeaderMap,
    provider: &ProviderTarget,
    credential: &HeaderName,
) -> Result<Option<HeaderValue>, StatusCode> {
    let denied = StatusCode::FORBIDDEN;
    let mut values = headers.get_all(credential).iter();
    let Some(value) = values.next() else { return Ok(None) };
    if values.next().is_some() {
        return Err(denied);
    }
    let value = std::str::from_utf8(value.as_bytes()).map_err(|_| denied)?;
    let placeholder = match provider.auth() {
        ProviderAuth::Bearer => {
            let (scheme, token) = value.split_once(' ').ok_or(denied)?;
            let token = token.trim_start_matches(' ');
            if !scheme.eq_ignore_ascii_case("bearer") || !valid_bearer_token(token) {
                return Err(denied);
            }
            token
        }
        ProviderAuth::Header { .. } => value,
    };
    let key = provider.api_key(placeholder).ok_or(denied)?.value().expose_secret();
    let mut value = match provider.auth() {
        ProviderAuth::Bearer => {
            if !valid_bearer_token(key) {
                return Err(denied);
            }
            let value = Zeroizing::new(format!("Bearer {key}"));
            HeaderValue::from_str(&value)
        }
        ProviderAuth::Header { .. } => HeaderValue::from_bytes(key.as_bytes()),
    }
    .map_err(|_| denied)?;
    value.set_sensitive(true);
    Ok(Some(value))
}

fn valid_bearer_token(token: &str) -> bool {
    let base = token.trim_end_matches('=');
    !base.is_empty()
        && base
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
}

pub(super) fn prepare_response<B>(
    response: &mut Response<B>,
    version: Version,
    max_header_bytes: u32,
) -> Result<(), StatusCode> {
    if response.status().is_informational() || !header_size_allowed(response.headers(), 3, max_header_bytes) {
        return Err(StatusCode::BAD_GATEWAY);
    }
    sanitize_headers(response.headers_mut(), None).map_err(|_| StatusCode::BAD_GATEWAY)?;
    response.extensions_mut().clear();
    *response.version_mut() = version;
    Ok(())
}

fn header_size_allowed(headers: &HeaderMap, initial: usize, max: u32) -> bool {
    headers.iter().fold(initial, |size, (name, value)| {
        size.saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len())
            .saturating_add(4)
    }) <= max as usize
}

fn sanitize_headers(headers: &mut HeaderMap, credential: Option<&HeaderName>) -> Result<(), StatusCode> {
    let bad = StatusCode::BAD_REQUEST;
    if headers.contains_key(header::CONTENT_LENGTH) && headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(bad);
    }
    let mut encodings = headers.get_all(header::TRANSFER_ENCODING).iter();
    if let Some(encoding) = encodings.next()
        && (!encoding.as_bytes().eq_ignore_ascii_case(b"chunked") || encodings.next().is_some())
    {
        return Err(bad);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    if lengths.next().is_some() && lengths.next().is_some() {
        return Err(bad);
    }
    let mut nominated = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        for name in value.to_str().map_err(|_| bad)?.split(',') {
            let name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| bad)?;
            if credential == Some(&name) {
                return Err(StatusCode::FORBIDDEN);
            }
            if matches!(
                name.as_str(),
                "host" | "content-length" | "transfer-encoding" | "upgrade"
            ) {
                return Err(bad);
            }
            nominated.push(name);
        }
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "expect",
    ] {
        headers.remove(name);
    }
    Ok(())
}
