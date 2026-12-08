use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use axum::{
    body::Body,
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, Method, StatusCode,
    header::{
        AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, COOKIE, SET_COOKIE, TRANSFER_ENCODING, VARY,
    },
};
use http_body::{Body as _, Frame, SizeHint};
use ic_bn_lib::http::cache::{Cache, CacheError, CacheStatus, KeyExtractor, KeyExtractorUriRange};
use tracing::warn;

use crate::routing::{
    CanisterId, RequestCtx,
    error_cause::ErrorCause,
    middleware::{
        cors::{X_OC_API_KEY, X_OC_JWT},
        validate::authority_port,
    },
};

/// Request headers that carry the client's credentials,
/// so the canister's response to such a request might be specific to that client.
const CREDENTIAL_HEADERS: [HeaderName; 4] = [AUTHORIZATION, COOKIE, X_OC_JWT, X_OC_API_KEY];

/// Checks if the request carries the client's credentials
fn has_credentials(headers: &HeaderMap) -> bool {
    CREDENTIAL_HEADERS.iter().any(|x| headers.contains_key(x))
}

/// Returns the names of the directives in the `Cache-Control` header value.
/// Commas inside of quoted strings (e.g. `private="set-cookie, foo"`) don't separate directives.
/// Returns `None` if a quoted string isn't terminated.
fn cache_control_directives(v: &str) -> Option<Vec<&str>> {
    fn name(directive: &str) -> &str {
        directive.split('=').next().unwrap_or_default().trim()
    }

    let mut names = vec![];
    let (mut start, mut quoted, mut escaped) = (0, false, false);

    for (i, c) in v.bytes().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                quoted = false;
            }
        } else if c == b'"' {
            quoted = true;
        } else if c == b',' {
            names.push(name(&v[start..i]));
            start = i + 1;
        }
    }

    if quoted {
        return None;
    }

    names.push(name(&v[start..]));
    Some(names)
}

/// Checks if the response can be stored in the shared cache, i.e. served to other clients.
///
/// These rules apply even if `Cache-Control` is otherwise disregarded:
/// - Responses that set cookies are never stored
/// - `Cache-Control: private` responses are meant for a single client
/// - `Cache-Control: s-maxage` responses aren't stored since the cache can't honor the shared TTL
/// - `Vary` responses depend on request headers that are not a part of the cache key
/// - Responses to requests with credentials are stored only if they're explicitly marked as
///   shareable with `Cache-Control: public`. They're served only to the requests with credentials
///   too, see [`KeyExtractorCanister`].
///
/// If `Cache-Control` is obeyed, then `no-store` & `no-cache` responses aren't stored either.
/// The cache itself checks them too, but it looks only at the first recognized directive of the
/// first header, so e.g. `max-age=60, no-store` would be stored for 60 seconds.
fn is_shared_cacheable(headers: &HeaderMap, credentials: bool, obey_cache_control: bool) -> bool {
    if headers.contains_key(SET_COOKIE) || headers.contains_key(VARY) {
        return false;
    }

    let mut public = false;
    for v in headers.get_all(CACHE_CONTROL) {
        // We can't tell if it's private if we can't parse it
        let Some(directives) = v.to_str().ok().and_then(cache_control_directives) else {
            return false;
        };

        for name in directives {
            if name.eq_ignore_ascii_case("private") || name.eq_ignore_ascii_case("s-maxage") {
                return false;
            }

            if obey_cache_control
                && (name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("no-cache"))
            {
                return false;
            }

            if name.eq_ignore_ascii_case("public") {
                public = true;
            }
        }
    }

    !credentials || public
}

/// Cache key extractor that adds the resolved canister, verification mode and whether the
/// request carries credentials to the URI key.
///
/// The canister can be resolved from sources other than the URI (e.g. `Referer` header),
/// so the URI alone is not enough to identify the response.
///
/// The requests with credentials get their own entries, so that they're never answered with
/// a response produced for an anonymous request and vice versa.
#[derive(Clone, Debug)]
pub struct KeyExtractorCanister;

impl KeyExtractor for KeyExtractorCanister {
    type Key = (
        [u8; 20],
        Option<CanisterId>,
        Option<bool>,
        bool,
        Option<u16>,
    );

    fn extract<T>(&self, req: &Request<T>) -> Result<Self::Key, CacheError> {
        Ok((
            KeyExtractorUriRange.extract(req)?,
            req.extensions().get::<CanisterId>().copied(),
            req.extensions().get::<Arc<RequestCtx>>().map(|x| x.verify),
            has_credentials(req.headers()),
            // The URI key has no port, but the canister gets it in Host
            authority_port(req.uri(), req.headers()),
        ))
    }
}

pub async fn middleware(
    State(cache): State<Arc<Cache<KeyExtractorCanister>>>,
    request: Request,
    next: Next,
) -> Result<impl IntoResponse, ErrorCause> {
    let url = request.uri().to_string();

    let response = cache
        .process_request(request, next)
        .await
        .map_err(|e| ErrorCause::Other(e.to_string()))?;

    // Log edge cases when we get entries with negative TTL (caching issues)
    if let Some(CacheStatus::Hit(v) | CacheStatus::Miss(v)) =
        response.extensions().get::<CacheStatus>()
        && *v < 0
    {
        warn!("Caching TTL is < 0: {v} (URL {url})");
    }

    Ok(response)
}

/// Body that hides the exact size of the inner body
struct UnsizedBody(Body);

impl http_body::Body for UnsizedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.0).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        hint.set_lower(self.0.size_hint().lower());
        hint
    }
}

/// Keeps the responses that must not be shared (see [`is_shared_cacheable`]) out of the cache.
/// Must run right inside of the cache layer.
///
/// The cache can't be told to skip a particular response, but it never stores the ones with an
/// unknown body size, so the body of such responses is wrapped to hide its size.
/// The `Content-Length` header is then set explicitly, so the client gets the same response.
///
/// The state is whether the cache obeys `Cache-Control`.
pub async fn shared_cacheable_middleware(
    State(obey_cache_control): State<bool>,
    request: Request,
    next: Next,
) -> Response {
    // Only GET responses are cached
    if request.method() != Method::GET {
        return next.run(request).await;
    }

    let credentials = has_credentials(request.headers());
    let response = next.run(request).await;

    // Only successful responses are cached
    if !response.status().is_success()
        || is_shared_cacheable(response.headers(), credentials, obey_cache_control)
    {
        return response;
    }

    let (mut parts, body) = response.into_parts();
    if let Some(size) = body.size_hint().exact()
        && parts.status != StatusCode::NO_CONTENT
        && !parts.headers.contains_key(CONTENT_LENGTH)
        && !parts.headers.contains_key(TRANSFER_ENCODING)
    {
        parts.headers.insert(CONTENT_LENGTH, size.into());
    }

    Response::from_parts(parts, Body::new(UnsizedBody(body)))
}

#[cfg(test)]
mod test {
    use std::{net::SocketAddr, str::FromStr, sync::Mutex};

    use async_trait::async_trait;
    use axum::{Router, body::to_bytes};
    use candid::{CandidType, Decode, Encode};
    use http::{
        HeaderValue, Uri,
        header::{CONTENT_TYPE, HOST},
    };
    use http_body_util::{BodyExt, Full};
    use ic_bn_lib::{
        http::{ClientHttp, Error as HttpError, headers::X_FORWARDED_HOST, server::conn::ConnInfo},
        ic_agent::agent::ReplyResponse,
        ic_transport_types::{Envelope, EnvelopeContent, QueryResponse},
        network::Addr,
        tasks::TaskManager,
    };
    use ic_http_certification::HttpResponse as CanisterResponse;
    use serde::Deserialize;
    use tower::Service;

    use super::*;
    use crate::test::{generate_response, setup_test_router_with_http_client};

    fn headers(v: &[(HeaderName, &'static str)]) -> HeaderMap {
        v.iter()
            .map(|(k, v)| (k.clone(), HeaderValue::from_static(v)))
            .collect()
    }

    /// The fields of the canister's `http_request` argument that we're interested in
    #[derive(CandidType, Deserialize)]
    struct CanisterRequest {
        url: String,
        headers: Vec<(String, String)>,
    }

    /// Fake IC that records the `http_request` queries and answers them.
    /// The headers of the canister's response depend on the path.
    #[derive(Debug, Default)]
    struct CanisterClient {
        /// URL & Host header of each request
        requests: Mutex<Vec<(String, Option<String>)>>,
    }

    impl CanisterClient {
        fn calls(&self, url: &str) -> usize {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|x| x.0 == url)
                .count()
        }

        fn hosts(&self, url: &str) -> Vec<Option<String>> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|x| x.0 == url)
                .map(|x| x.1.clone())
                .collect()
        }
    }

    #[async_trait]
    impl ClientHttp<Full<Bytes>> for CanisterClient {
        async fn execute(&self, req: Request<Full<Bytes>>) -> Result<Response, HttpError> {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let envelope: Envelope = serde_cbor::from_slice(&body).unwrap();
            let EnvelopeContent::Query { arg, .. } = envelope.content.into_owned() else {
                return Ok(generate_response(16));
            };

            let request = Decode!(&arg, CanisterRequest).unwrap();
            let host = request
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.clone());
            self.requests
                .lock()
                .unwrap()
                .push((request.url.clone(), host));

            let headers = match request.url.as_str() {
                "/set-cookie" => vec![("set-cookie", "session=secret")],
                "/private" => vec![("cache-control", "private, max-age=60")],
                "/vary" => vec![("vary", "accept-language")],
                "/public" => vec![("cache-control", "public, max-age=60")],
                "/public-no-store" => vec![("cache-control", "public, max-age=60, no-store")],
                "/max-age-no-store" => vec![("cache-control", "max-age=60, no-store")],
                _ => vec![],
            };

            let response = CanisterResponse::builder()
                .with_headers(
                    headers
                        .into_iter()
                        .map(|(k, v)| (k.into(), v.into()))
                        .collect(),
                )
                .with_body(b"hello".to_vec())
                .build();

            let reply = QueryResponse::Replied {
                reply: ReplyResponse {
                    arg: Encode!(&response).unwrap(),
                },
                signatures: vec![],
            };

            Ok(Response::builder()
                .header(CONTENT_TYPE, "application/cbor")
                .body(Body::from(serde_cbor::to_vec(&reply).unwrap()))
                .unwrap())
        }
    }

    async fn get(router: &mut Router, uri: &str, headers: &[(HeaderName, &str)]) -> Response {
        let mut req = Request::new(Body::empty());
        *req.uri_mut() = Uri::try_from(uri).unwrap();
        for (k, v) in headers {
            req.headers_mut()
                .insert(k.clone(), HeaderValue::from_str(v).unwrap());
        }
        req.extensions_mut().insert(Arc::new(ConnInfo {
            remote_addr: Addr::Tcp(SocketAddr::from_str("127.0.0.1:12345").unwrap()),
            ..Default::default()
        }));

        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        resp
    }

    async fn setup() -> (Router, String, Arc<CanisterClient>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let client = Arc::new(CanisterClient::default());
        let (router, domains) =
            setup_test_router_with_http_client(&mut TaskManager::new(), client.clone(), &[]).await;

        (router, domains[0].clone(), client)
    }

    /// The canister always gets the authority that the gateway used to pick it & key the cache
    /// as the Host header, whatever Host the client sent.
    #[tokio::test]
    async fn test_router_canister_gets_authority_as_host() {
        let (mut router, host, client) = setup().await;

        // Authority from the URI (absolute-form or HTTP/2 `:authority`)
        get(
            &mut router,
            &format!("http://{host}/host1"),
            &[(HOST, "evil.example")],
        )
        .await;

        // Authority from X-Forwarded-Host
        get(
            &mut router,
            "/host2",
            &[(HOST, "evil.example"), (X_FORWARDED_HOST, &host)],
        )
        .await;

        // No Host header at all (HTTP/2)
        get(&mut router, &format!("http://{host}/host3"), &[]).await;

        for path in ["/host1", "/host2", "/host3"] {
            assert_eq!(client.hosts(path), vec![Some(host.clone())], "{path}");
        }

        // The port is kept, whichever source the authority came from
        let host_port = format!("{host}:8443");
        get(&mut router, &format!("http://{host_port}/port1"), &[]).await;
        get(&mut router, "/port2", &[(HOST, &host_port)]).await;
        get(
            &mut router,
            "/port3",
            &[(HOST, "evil.example:1234"), (X_FORWARDED_HOST, &host_port)],
        )
        .await;

        for path in ["/port1", "/port2", "/port3"] {
            assert_eq!(client.hosts(path), vec![Some(host_port.clone())], "{path}");
        }

        // ...and the responses for different ports are cached separately
        for _ in 0..2 {
            get(&mut router, &format!("http://{host_port}/port4"), &[]).await;
            get(&mut router, &format!("http://{host}/port4"), &[]).await;
        }
        assert_eq!(
            client.hosts("/port4"),
            vec![Some(host_port.clone()), Some(host.clone())]
        );
    }

    /// Responses that might be specific to a client are never served to the others
    #[tokio::test]
    async fn test_router_cache_doesnt_share_client_responses() {
        let (mut router, host, client) = setup().await;
        let url = |path: &str| format!("http://{host}{path}");

        // Responses to anonymous requests are shared between them...
        for _ in 0..2 {
            get(&mut router, &url("/anon"), &[]).await;
        }
        assert_eq!(client.calls("/anon"), 1);

        // ...but not with the requests with credentials, whose responses aren't stored
        for name in CREDENTIAL_HEADERS {
            for _ in 0..2 {
                get(&mut router, &url("/anon"), &[(name.clone(), "foo")]).await;
            }
        }
        assert_eq!(client.calls("/anon"), 1 + 2 * CREDENTIAL_HEADERS.len());

        // Responses explicitly marked as public are stored for the requests with credentials,
        // but still separately from the anonymous ones
        for _ in 0..2 {
            get(&mut router, &url("/public"), &[(COOKIE, "session=foo")]).await;
        }
        assert_eq!(client.calls("/public"), 1);
        for _ in 0..2 {
            get(&mut router, &url("/public"), &[]).await;
        }
        assert_eq!(client.calls("/public"), 2);

        // `no-store` is honored even if it comes after the directives that the cache recognizes
        for _ in 0..2 {
            get(
                &mut router,
                &url("/public-no-store"),
                &[(COOKIE, "session=foo")],
            )
            .await;
            get(&mut router, &url("/max-age-no-store"), &[]).await;
        }
        assert_eq!(client.calls("/public-no-store"), 2);
        assert_eq!(client.calls("/max-age-no-store"), 2);

        // Responses that set cookies, are private or vary on request headers are never stored
        for path in ["/set-cookie", "/private", "/vary"] {
            for _ in 0..2 {
                let resp = get(&mut router, &url(path), &[]).await;

                // The client still gets the response as it is
                assert_eq!(resp.headers().get(CONTENT_LENGTH).unwrap(), "5", "{path}");
                assert_eq!(to_bytes(resp.into_body(), 100).await.unwrap(), "hello");
            }
            assert_eq!(client.calls(path), 2, "{path}");
        }

        let resp = get(&mut router, &url("/set-cookie"), &[]).await;
        assert_eq!(resp.headers().get(SET_COOKIE).unwrap(), "session=secret");
    }

    #[test]
    fn test_has_credentials() {
        assert!(!has_credentials(&headers(&[])));
        assert!(!has_credentials(&headers(&[(CACHE_CONTROL, "no-cache")])));

        for name in CREDENTIAL_HEADERS {
            assert!(has_credentials(&headers(&[(name.clone(), "x")])), "{name}");
        }
    }

    #[test]
    fn test_is_shared_cacheable() {
        for credentials in [false, true] {
            for h in [
                headers(&[(SET_COOKIE, "session=foo")]),
                headers(&[(VARY, "accept-encoding")]),
                headers(&[(VARY, "*")]),
                headers(&[(CACHE_CONTROL, "private")]),
                headers(&[(CACHE_CONTROL, "max-age=60, Private")]),
                headers(&[(CACHE_CONTROL, "private=\"set-cookie\", max-age=60")]),
                headers(&[(CACHE_CONTROL, "public"), (CACHE_CONTROL, "private")]),
                headers(&[(CACHE_CONTROL, "public"), (SET_COOKIE, "session=foo")]),
                headers(&[(CACHE_CONTROL, "public"), (VARY, "origin")]),
                // The cache can't honor the shared TTL
                headers(&[(CACHE_CONTROL, "s-maxage=60")]),
                headers(&[(CACHE_CONTROL, "public, s-maxage=0")]),
                headers(&[(CACHE_CONTROL, "public, max-age=60, S-MAXAGE=10")]),
                // Unterminated quoted string
                headers(&[(CACHE_CONTROL, "public, ext=\"foo")]),
                headers(&[(CACHE_CONTROL, "public, ext=\"foo\\\"")]),
            ] {
                assert!(!is_shared_cacheable(&h, credentials, true), "{h:?}");
            }

            let mut h = HeaderMap::new();
            h.insert(
                CACHE_CONTROL,
                HeaderValue::from_bytes(b"max-age=\xff").unwrap(),
            );
            assert!(!is_shared_cacheable(&h, credentials, true), "{h:?}");

            for h in [
                headers(&[(CACHE_CONTROL, "public")]),
                headers(&[(CACHE_CONTROL, "max-age=60, PUBLIC")]),
                headers(&[(CACHE_CONTROL, "ext=\"a, private\", public")]),
                headers(&[(CACHE_CONTROL, "ext=\"a\\\", private\", public")]),
            ] {
                assert!(is_shared_cacheable(&h, credentials, true), "{h:?}");
            }
        }

        // Without explicit permission only responses to the anonymous requests are cacheable
        for h in [
            headers(&[]),
            headers(&[(CACHE_CONTROL, "max-age=60")]),
            headers(&[(CACHE_CONTROL, "no-transform")]),
            // Directives in quoted strings don't count
            headers(&[(CACHE_CONTROL, "max-age=60, ext=\"a, public, b\"")]),
            headers(&[(CACHE_CONTROL, "max-age=60, ext=\"a\\\", public, b\"")]),
        ] {
            assert!(is_shared_cacheable(&h, false, true), "{h:?}");
            assert!(!is_shared_cacheable(&h, true, true), "{h:?}");
        }

        // `no-store` & `no-cache` anywhere prevent storing if `Cache-Control` is obeyed,
        // the cache itself would only look at the first recognized directive
        for h in [
            headers(&[(CACHE_CONTROL, "no-store")]),
            headers(&[(CACHE_CONTROL, "public, max-age=60, no-store")]),
            headers(&[(CACHE_CONTROL, "public, max-age=60, No-Cache")]),
            headers(&[
                (CACHE_CONTROL, "public, max-age=60"),
                (CACHE_CONTROL, "no-store"),
            ]),
        ] {
            for credentials in [false, true] {
                assert!(!is_shared_cacheable(&h, credentials, true), "{h:?}");
                // Unless the operator chose to disregard them
                assert!(is_shared_cacheable(&h, false, false), "{h:?}");
            }
        }
    }

    #[test]
    fn test_cache_control_directives() {
        assert_eq!(cache_control_directives(""), Some(vec![""]));
        assert_eq!(
            cache_control_directives("public, max-age=60,no-store"),
            Some(vec!["public", "max-age", "no-store"])
        );
        assert_eq!(
            cache_control_directives("private=\"set-cookie, foo\", max-age=60"),
            Some(vec!["private", "max-age"])
        );
        assert_eq!(
            cache_control_directives("ext=\"a\\\", public\", b"),
            Some(vec!["ext", "b"])
        );
        assert_eq!(cache_control_directives("ext=\"a, public"), None);
        assert_eq!(cache_control_directives("ext=\"a\\\""), None);
    }

    #[tokio::test]
    async fn test_unsized_body() {
        let body = UnsizedBody(Body::from("foobar"));
        assert_eq!(body.size_hint().exact(), None);
        assert_eq!(body.size_hint().lower(), 6);
        assert_eq!(body.collect().await.unwrap().to_bytes(), "foobar");
    }
}
