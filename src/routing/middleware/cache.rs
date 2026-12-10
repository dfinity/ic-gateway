use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::Body,
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use derive_new::new;
use http::{
    HeaderMap, HeaderName, Method, StatusCode,
    header::{
        AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, COOKIE, SET_COOKIE, TRANSFER_ENCODING, VARY,
    },
};
use http_body::{Body as _, Frame, SizeHint};
use ic_bn_lib::http::cache::{
    Bypasser, Cache, CacheError, CacheStatus, CustomBypassReason, KeyExtractor,
    KeyExtractorUriRange,
};
use moka::sync::Cache as MokaCache;
use strum::{Display, IntoStaticStr};
use tracing::warn;

use crate::routing::{
    CanisterId, RequestCtx,
    error_cause::ErrorCause,
    ic::IcResponseStatus,
    middleware::{
        cors::{X_OC_API_KEY, X_OC_JWT},
        validate::authority_port,
    },
};

/// Max number of cache keys to remember as uncacheable
const UNCACHEABLE_KEYS_MAX: u64 = 100_000;

/// For how long to remember a cache key as uncacheable.
/// It's refreshed with each uncacheable response for that key.
const UNCACHEABLE_KEYS_TTL: Duration = Duration::from_secs(60);

/// Request headers that carry the client's credentials,
/// so the canister's response to such a request might be specific to that client.
/// More can be configured with `--cache-credential-headers`.
const CREDENTIAL_HEADERS: [HeaderName; 4] = [AUTHORIZATION, COOKIE, X_OC_JWT, X_OC_API_KEY];

/// Returns the directives in the `Cache-Control` header value as names with optional arguments.
/// Commas inside of quoted strings (e.g. `private="set-cookie, foo"`) don't separate directives.
/// Returns `None` if a quoted string isn't terminated.
fn cache_control_directives(v: &str) -> Option<Vec<(&str, Option<&str>)>> {
    fn name(directive: &str) -> (&str, Option<&str>) {
        directive.split_once('=').map_or_else(
            || (directive.trim(), None),
            |(k, v)| (k.trim(), Some(v.trim())),
        )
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
/// If `Cache-Control` is obeyed, then these responses aren't stored either:
/// - `no-store` & `no-cache` ones
/// - Ones with a `max-age` that the cache would get wrong
///
/// The cache itself checks these directives, but only in the first header, case-sensitively,
/// ignoring quoted strings and up to the first one it recognizes (see [`cache_max_age`]).
/// So e.g. `max-age=60, no-store`, `public, MAX-AGE=0`, `max-age=0` in a second header or
/// `ext="a, max-age=60", max-age=0` would be stored for 60 or the default number of seconds.
fn is_shared_cacheable(headers: &HeaderMap, credentials: bool, obey_cache_control: bool) -> bool {
    if headers.contains_key(SET_COOKIE) || headers.contains_key(VARY) {
        return false;
    }

    let mut public = false;
    let mut max_age = None;

    for (i, v) in headers.get_all(CACHE_CONTROL).iter().enumerate() {
        // We can't tell if it's private if we can't parse it
        let Some(directives) = v.to_str().ok().and_then(cache_control_directives) else {
            return false;
        };

        for (name, arg) in directives {
            // With or without an argument
            if name.eq_ignore_ascii_case("private") || name.eq_ignore_ascii_case("s-maxage") {
                return false;
            }

            if obey_cache_control
                && (name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("no-cache"))
            {
                return false;
            }

            // The cache only gets `max-age` right if it's the only one, in the first header,
            // lowercase and with a plain number
            if obey_cache_control && name.eq_ignore_ascii_case("max-age") {
                let Some(v) = arg.and_then(|x| x.parse::<u64>().ok()) else {
                    return false;
                };

                if max_age.is_some() || i > 0 || name != "max-age" {
                    return false;
                }

                max_age = Some(v);
            }

            // It takes no argument, so e.g. `public=0` isn't a permission
            if name.eq_ignore_ascii_case("public") && arg.is_none() {
                public = true;
            }
        }
    }

    // The cache must read the same max age, e.g. quoted strings could make it read another one
    if obey_cache_control && cache_max_age(headers) != max_age {
        return false;
    }

    !credentials || public
}

/// Checks if the response still has the canister's caching policy.
///
/// Response verification v1 doesn't certify headers, so the HTTP gateway library strips
/// `Cache-Control` from the responses verified with it, and the canister can't mark them as
/// `private` or `no-store`. Such responses are never stored.
///
/// v2 strips the headers that the canister didn't certify, but it can certify `Cache-Control`.
fn has_cache_policy(response: &Response) -> bool {
    response
        .extensions()
        .get::<IcResponseStatus>()
        .and_then(|x| x.metadata.response_verification_version)
        .is_none_or(|v| v >= 2)
}

/// Returns the max age that the cache reads from the response, with `no-cache` & `no-store` as 0.
/// Mirrors how the cache parses `Cache-Control`: only the first header, every comma separates
/// directives (even inside of quoted strings), case-sensitively, up to the first recognized one.
fn cache_max_age(headers: &HeaderMap) -> Option<u64> {
    let hdr = headers.get(CACHE_CONTROL)?.to_str().ok()?;

    hdr.split(',').find_map(|x| {
        let mut split = x.split('=').map(str::trim);
        let (k, v) = (split.next().unwrap_or_default(), split.next());

        if k == "no-cache" || k == "no-store" {
            Some(0)
        } else if k == "max-age" {
            v.and_then(|x| x.parse::<u64>().ok())
        } else {
            None
        }
    })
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
pub struct KeyExtractorCanister {
    /// Request headers that carry the client's credentials
    credential_headers: Arc<[HeaderName]>,
}

impl KeyExtractorCanister {
    /// Treats the given request headers as credentials, besides [`CREDENTIAL_HEADERS`]
    pub fn new(credential_headers: &[HeaderName]) -> Self {
        let mut headers = CREDENTIAL_HEADERS.to_vec();
        for x in credential_headers {
            if !headers.contains(x) {
                headers.push(x.clone());
            }
        }

        Self {
            credential_headers: headers.into(),
        }
    }

    /// Checks if the request carries the client's credentials
    fn has_credentials(&self, headers: &HeaderMap) -> bool {
        self.credential_headers
            .iter()
            .any(|x| headers.contains_key(x))
    }
}

impl Default for KeyExtractorCanister {
    fn default() -> Self {
        Self::new(&[])
    }
}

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
            self.has_credentials(req.headers()),
            // The URI key has no port, but the canister gets it in Host
            authority_port(req.uri(), req.headers()),
        ))
    }
}

/// Reason for bypassing the cache
#[derive(Debug, Clone, PartialEq, Eq, Display, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum BypassReason {
    /// A recent response for the same key couldn't be stored
    Uncacheable,
}

impl CustomBypassReason for BypassReason {}

/// Cache keys whose recent responses couldn't be stored (see [`is_shared_cacheable`]).
///
/// The cache serializes the concurrent requests for a key that's not cached yet, so that only one
/// of them reaches the canister and populates the cache. If the response can't be stored, they'd
/// all just wait for each other, so the requests for these keys bypass the cache instead.
/// A key is forgotten as soon as a response for it can be stored.
///
/// The keys are extracted with the same extractor as the cache's, see [`Self::extractor`].
#[derive(Clone, Debug)]
pub struct UncacheableKeys {
    keys: MokaCache<<KeyExtractorCanister as KeyExtractor>::Key, ()>,
    extractor: KeyExtractorCanister,
}

impl UncacheableKeys {
    pub fn new(extractor: KeyExtractorCanister) -> Self {
        Self {
            keys: MokaCache::builder()
                .max_capacity(UNCACHEABLE_KEYS_MAX)
                .time_to_live(UNCACHEABLE_KEYS_TTL)
                .build(),
            extractor,
        }
    }

    /// The key extractor that the cache must use too
    pub fn extractor(&self) -> KeyExtractorCanister {
        self.extractor.clone()
    }
}

impl Default for UncacheableKeys {
    fn default() -> Self {
        Self::new(KeyExtractorCanister::default())
    }
}

impl Bypasser for UncacheableKeys {
    type BypassReason = BypassReason;

    fn bypass<T>(&self, req: &Request<T>) -> Result<Option<Self::BypassReason>, CacheError> {
        // Only GET is cached, and the cache itself deals with the requests it can't make a key for
        if req.method() != Method::GET {
            return Ok(None);
        }

        let Ok(key) = self.extractor.extract(req) else {
            return Ok(None);
        };

        Ok(self
            .keys
            .contains_key(&key)
            .then_some(BypassReason::Uncacheable))
    }
}

pub async fn middleware(
    State(cache): State<Arc<Cache<KeyExtractorCanister, UncacheableKeys>>>,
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
        response.extensions().get::<CacheStatus<BypassReason>>()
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

/// State for [`shared_cacheable_middleware`]
#[derive(Clone, new)]
pub struct SharedCacheableState {
    /// Whether the cache obeys `Cache-Control`
    obey_cache_control: bool,
    uncacheable: UncacheableKeys,
}

/// Keeps the responses that must not be shared (see [`is_shared_cacheable`]) or whose caching
/// policy is unknown (see [`has_cache_policy`]) out of the cache.
/// Must run right inside of the cache layer.
///
/// The cache can't be told to skip a particular response, but it never stores the ones with an
/// unknown body size, so the body of such responses is wrapped to hide its size.
/// The `Content-Length` header is then set explicitly, so the client gets the same response.
///
/// The keys of such responses are remembered, so that the next requests for them bypass the cache,
/// see [`UncacheableKeys`].
pub async fn shared_cacheable_middleware(
    State(state): State<SharedCacheableState>,
    request: Request,
    next: Next,
) -> Response {
    // Only GET responses are cached
    if request.method() != Method::GET {
        return next.run(request).await;
    }

    let extractor = &state.uncacheable.extractor;
    let credentials = extractor.has_credentials(request.headers());
    let key = extractor.extract(&request).ok();
    let response = next.run(request).await;

    // Only successful responses are cached
    if !response.status().is_success() {
        return response;
    }

    if has_cache_policy(&response)
        && is_shared_cacheable(response.headers(), credentials, state.obey_cache_control)
    {
        // Let the requests for this key use the cache again
        if let Some(k) = &key {
            state.uncacheable.keys.invalidate(k);
        }

        return response;
    }

    if let Some(k) = key {
        state.uncacheable.keys.insert(k, ());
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
        header::{CONTENT_TYPE, FORWARDED, HOST},
    };
    use http_body_util::{BodyExt, Full};
    use ic_bn_lib::{
        http::{
            ClientHttp, Error as HttpError,
            headers::{X_FORWARDED_HOST, X_REAL_IP},
            server::conn::ConnInfo,
        },
        ic_agent::agent::ReplyResponse,
        ic_transport_types::{Envelope, EnvelopeContent, QueryResponse},
        network::Addr,
        tasks::TaskManager,
    };
    use ic_http_certification::HttpResponse as CanisterResponse;
    use ic_http_gateway_protocol::HttpGatewayResponseMetadata;
    use serde::Deserialize;
    use tower::Service;

    use axum::middleware::from_fn_with_state;
    use ic_bn_lib::http::cache::{CacheBuilder, CacheBypassReason};

    use super::*;
    use crate::{
        routing::ic::handler::X_COUNTRY_CODE,
        test::{generate_response, setup_test_router_with_http_client},
    };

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
        /// URL & headers of each request
        requests: Mutex<Vec<(String, Vec<(String, String)>)>>,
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

        /// Value of the given header in each request for the URL
        fn header(&self, url: &str, name: &str) -> Vec<Option<String>> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .filter(|x| x.0 == url)
                .map(|x| {
                    x.1.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.clone())
                })
                .collect()
        }

        fn hosts(&self, url: &str) -> Vec<Option<String>> {
            self.header(url, "host")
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
            self.requests
                .lock()
                .unwrap()
                .push((request.url.clone(), request.headers.clone()));

            let headers = match request.url.as_str() {
                "/set-cookie" => vec![("set-cookie", "session=secret")],
                "/private" => vec![("cache-control", "private, max-age=60")],
                "/vary" => vec![("vary", "accept-language")],
                "/public" => vec![("cache-control", "public, max-age=60")],
                "/public-no-store" => vec![("cache-control", "public, max-age=60, no-store")],
                "/max-age-no-store" => vec![("cache-control", "max-age=60, no-store")],
                "/upper-max-age" => vec![("cache-control", "public, MAX-AGE=0")],
                "/quoted-max-age" => vec![(
                    "cache-control",
                    "public, ext=\"a, max-age=60, b\", max-age=0",
                )],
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
        let (router, domains) = setup_test_router_with_http_client(
            &mut TaskManager::new(),
            client.clone(),
            &["--cache-credential-headers", "X-Api-Key,x-auth-token"],
        )
        .await;

        (router, domains[0].clone(), client)
    }

    /// The canister gets the client's country from the gateway's GeoIP lookup in `X-Country-Code`,
    /// never the one sent by the client.
    #[tokio::test]
    async fn test_router_canister_gets_country_code() {
        let (mut router, host, client) = setup().await;

        // Some Swiss IP, trusted since the request comes from localhost
        let swiss_ip = "77.109.180.4";

        get(
            &mut router,
            &format!("http://{host}/cc1"),
            &[(X_REAL_IP, swiss_ip)],
        )
        .await;

        // A spoofed value is replaced with the looked up one
        get(
            &mut router,
            &format!("http://{host}/cc2"),
            &[(X_REAL_IP, swiss_ip), (X_COUNTRY_CODE, "US")],
        )
        .await;

        // A spoofed value is removed if the country is unknown (localhost)
        get(
            &mut router,
            &format!("http://{host}/cc3"),
            &[(X_COUNTRY_CODE, "US")],
        )
        .await;

        for (path, value) in [
            ("/cc1", Some("CH".to_string())),
            ("/cc2", Some("CH".to_string())),
            ("/cc3", None),
        ] {
            assert_eq!(
                client.header(path, X_COUNTRY_CODE.as_str()),
                vec![value],
                "{path}"
            );
        }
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

        // X-Forwarded-Host is passed only if the client sent it, and with the same value as Host.
        // Here the authority is resolved from the part before `:` (`extract_host`), while
        // the canister could read the header as pointing to `evil.example`.
        get(
            &mut router,
            "/host4",
            &[
                (HOST, "evil.example"),
                (X_FORWARDED_HOST, &format!("{host}:443@evil.example")),
            ],
        )
        .await;
        assert_eq!(client.hosts("/host4"), vec![Some(host.clone())]);
        for (path, value) in [
            ("/host1", None),
            ("/host2", Some(host.clone())),
            ("/host4", Some(host.clone())),
        ] {
            assert_eq!(
                client.header(path, "x-forwarded-host"),
                vec![value],
                "{path}"
            );
        }

        // The `Forwarded` header isn't passed at all
        get(
            &mut router,
            &format!("http://{host}/host5"),
            &[(FORWARDED, "host=evil.example;proto=https")],
        )
        .await;
        assert_eq!(client.hosts("/host5"), vec![Some(host.clone())]);
        assert_eq!(client.header("/host5", "forwarded"), vec![None]);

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

        // ...but not with the requests with credentials, whose responses aren't stored.
        // These include the ones configured with `--cache-credential-headers`.
        let names = CREDENTIAL_HEADERS
            .into_iter()
            .chain(["x-api-key", "x-auth-token"].map(HeaderName::from_static))
            .collect::<Vec<_>>();
        for name in &names {
            for _ in 0..2 {
                get(&mut router, &url("/anon"), &[(name.clone(), "foo")]).await;
            }
        }
        assert_eq!(client.calls("/anon"), 1 + 2 * names.len());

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

        // So is `max-age` that the cache would read wrong
        for path in ["/upper-max-age", "/quoted-max-age"] {
            for _ in 0..2 {
                get(&mut router, &url(path), &[]).await;
            }
            assert_eq!(client.calls(path), 2, "{path}");
        }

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
        let x_api_key = HeaderName::from_static("x-api-key");

        let default = KeyExtractorCanister::default();
        assert!(!default.has_credentials(&headers(&[])));
        assert!(!default.has_credentials(&headers(&[(CACHE_CONTROL, "no-cache")])));
        assert!(!default.has_credentials(&headers(&[(x_api_key.clone(), "x")])));

        // Configured headers are added to the built-in ones
        let configured = KeyExtractorCanister::new(&[x_api_key.clone(), COOKIE]);
        assert!(!configured.has_credentials(&headers(&[(CACHE_CONTROL, "no-cache")])));
        assert_eq!(
            configured.credential_headers.len(),
            CREDENTIAL_HEADERS.len() + 1
        );

        for name in CREDENTIAL_HEADERS.into_iter().chain([x_api_key]) {
            if name != "x-api-key" {
                assert!(
                    default.has_credentials(&headers(&[(name.clone(), "x")])),
                    "{name}"
                );
            }
            assert!(
                configured.has_credentials(&headers(&[(name.clone(), "x")])),
                "{name}"
            );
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
                headers(&[(CACHE_CONTROL, "public, max-age = 60")]),
                headers(&[(CACHE_CONTROL, "max-age=60"), (CACHE_CONTROL, "public")]),
                headers(&[(CACHE_CONTROL, "max-age=60, public, ext=\"a, b\"")]),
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
            // `public` takes no argument
            headers(&[(CACHE_CONTROL, "public=0")]),
            headers(&[(CACHE_CONTROL, "max-age=60, public=\"false\"")]),
            headers(&[(CACHE_CONTROL, "public=")]),
        ] {
            assert!(is_shared_cacheable(&h, false, true), "{h:?}");
            assert!(!is_shared_cacheable(&h, true, true), "{h:?}");
        }

        // `no-store` & `no-cache` anywhere, or a `max-age` that the cache would get wrong, prevent
        // storing if `Cache-Control` is obeyed. The cache itself only looks at the first header,
        // case-sensitively and up to the first directive it recognizes.
        for h in [
            headers(&[(CACHE_CONTROL, "no-store")]),
            headers(&[(CACHE_CONTROL, "public, max-age=60, no-store")]),
            headers(&[(CACHE_CONTROL, "public, max-age=60, No-Cache")]),
            headers(&[
                (CACHE_CONTROL, "public, max-age=60"),
                (CACHE_CONTROL, "no-store"),
            ]),
            headers(&[(CACHE_CONTROL, "public, MAX-AGE=0")]),
            headers(&[(CACHE_CONTROL, "public, Max-Age=60")]),
            headers(&[(CACHE_CONTROL, "public"), (CACHE_CONTROL, "max-age=0")]),
            headers(&[(CACHE_CONTROL, "public, max-age=60, max-age=0")]),
            headers(&[(CACHE_CONTROL, "public, max-age=\"60\"")]),
            headers(&[(CACHE_CONTROL, "public, max-age=abc")]),
            headers(&[(CACHE_CONTROL, "public, max-age")]),
            // The cache would read the quoted `max-age`
            headers(&[(CACHE_CONTROL, "public, ext=\"a, max-age=60, b\", max-age=0")]),
            headers(&[(CACHE_CONTROL, "public, ext=\"a, max-age=60, b\"")]),
        ] {
            for credentials in [false, true] {
                assert!(!is_shared_cacheable(&h, credentials, true), "{h:?}");
                // Unless the operator chose to disregard them
                assert!(is_shared_cacheable(&h, false, false), "{h:?}");
            }
        }
    }

    /// Requests for keys whose responses can't be stored bypass the cache, so that they don't wait
    /// for each other on the cache's lock. Once the response becomes cacheable, they use it again.
    #[tokio::test]
    async fn test_uncacheable_keys_bypass_cache() {
        let uncacheable = UncacheableKeys::default();
        let cache = Arc::new(
            CacheBuilder::new_with_bypasser(uncacheable.extractor(), uncacheable.clone())
                .build()
                .unwrap(),
        );

        let cache_control = Arc::new(Mutex::new("private"));
        let cache_control_handler = cache_control.clone();
        let mut router = Router::new()
            .fallback(move || {
                let cc = *cache_control_handler.lock().unwrap();
                async move { ([(CACHE_CONTROL, cc)], "hello") }
            })
            .layer(from_fn_with_state(
                SharedCacheableState::new(true, uncacheable),
                shared_cacheable_middleware,
            ))
            .layer(from_fn_with_state(cache, middleware));

        let mut status = async || {
            let req = Request::builder()
                .uri("http://foo.example/page")
                .body(Body::empty())
                .unwrap();
            let resp = router.call(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.extensions()
                .get::<CacheStatus<BypassReason>>()
                .cloned()
                .unwrap()
        };

        // The first response can't be stored, so the cache doesn't store it...
        assert_eq!(
            status().await,
            CacheStatus::Bypass(CacheBypassReason::SizeUnknown)
        );
        // ...and the next requests don't go through the cache at all
        for _ in 0..2 {
            assert_eq!(
                status().await,
                CacheStatus::Bypass(CacheBypassReason::Custom(BypassReason::Uncacheable))
            );
        }

        // Once the response becomes cacheable, the key is forgotten and it gets cached
        *cache_control.lock().unwrap() = "max-age=60";
        assert_eq!(
            status().await,
            CacheStatus::Bypass(CacheBypassReason::Custom(BypassReason::Uncacheable))
        );
        assert!(matches!(status().await, CacheStatus::Miss(_)));
        assert!(matches!(status().await, CacheStatus::Hit(_)));
    }

    /// Responses verified with v1 lost the canister's `Cache-Control`, so they're never stored
    #[tokio::test]
    async fn test_verification_v1_responses_arent_cached() {
        for (version, cached) in [(Some(1), false), (Some(2), true), (None, true)] {
            let uncacheable = UncacheableKeys::default();
            let cache = Arc::new(
                CacheBuilder::new_with_bypasser(uncacheable.extractor(), uncacheable.clone())
                    .build()
                    .unwrap(),
            );

            let mut router = Router::new()
                .fallback(move || async move {
                    let mut resp = "hello".into_response();
                    resp.extensions_mut().insert(IcResponseStatus {
                        streaming: false,
                        metadata: HttpGatewayResponseMetadata {
                            upgraded_to_update_call: false,
                            response_verification_version: version,
                            internal_error: None,
                        },
                    });
                    resp
                })
                .layer(from_fn_with_state(
                    SharedCacheableState::new(true, uncacheable),
                    shared_cacheable_middleware,
                ))
                .layer(from_fn_with_state(cache, middleware));

            let mut statuses = vec![];
            for _ in 0..2 {
                let req = Request::builder()
                    .uri("http://foo.example/page")
                    .body(Body::empty())
                    .unwrap();
                let resp = router.call(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                statuses.push(
                    resp.extensions()
                        .get::<CacheStatus<BypassReason>>()
                        .cloned()
                        .unwrap(),
                );
            }

            if cached {
                assert!(matches!(statuses[0], CacheStatus::Miss(_)), "{version:?}");
                assert!(matches!(statuses[1], CacheStatus::Hit(_)), "{version:?}");
            } else {
                assert_eq!(
                    statuses,
                    vec![
                        CacheStatus::Bypass(CacheBypassReason::SizeUnknown),
                        CacheStatus::Bypass(CacheBypassReason::Custom(BypassReason::Uncacheable)),
                    ],
                    "{version:?}"
                );
            }
        }
    }

    #[test]
    fn test_cache_max_age() {
        let max_age = |v: &'static str| cache_max_age(&headers(&[(CACHE_CONTROL, v)]));

        assert_eq!(cache_max_age(&headers(&[])), None);
        assert_eq!(max_age("public"), None);
        assert_eq!(max_age("public, max-age = 60"), Some(60));
        assert_eq!(max_age("max-age=0"), Some(0));
        assert_eq!(max_age("no-cache, max-age=60"), Some(0));
        assert_eq!(max_age("max-age=60, no-store"), Some(60));
        // Like the cache: case-sensitive, ignores quoting, skips what it can't parse
        assert_eq!(max_age("MAX-AGE=60"), None);
        assert_eq!(max_age("ext=\"a, max-age=60, b\", max-age=0"), Some(60));
        // ...but the quote is a part of the value then
        assert_eq!(max_age("ext=\"a, max-age=60\", max-age=0"), Some(0));
        assert_eq!(max_age("max-age=abc, max-age=60"), Some(60));
        // Only the first header
        assert_eq!(
            cache_max_age(&headers(&[
                (CACHE_CONTROL, "public"),
                (CACHE_CONTROL, "max-age=60")
            ])),
            None
        );
    }

    #[test]
    fn test_cache_control_directives() {
        assert_eq!(cache_control_directives(""), Some(vec![("", None)]));
        assert_eq!(
            cache_control_directives("public, max-age = 60,no-store, x="),
            Some(vec![
                ("public", None),
                ("max-age", Some("60")),
                ("no-store", None),
                ("x", Some(""))
            ])
        );
        assert_eq!(
            cache_control_directives("private=\"set-cookie, foo\", max-age=60"),
            Some(vec![
                ("private", Some("\"set-cookie, foo\"")),
                ("max-age", Some("60"))
            ])
        );
        assert_eq!(
            cache_control_directives("ext=\"a\\\", public\", b"),
            Some(vec![("ext", Some("\"a\\\", public\"")), ("b", None)])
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
