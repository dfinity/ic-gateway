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
    HeaderName, Method, StatusCode,
    header::{CONTENT_LENGTH, TRANSFER_ENCODING},
};
use http_body::{Body as _, Frame, SizeHint};
use ic_bn_lib::http::cache::{Cache, CacheError, CacheStatus, KeyExtractor, KeyExtractorUriRange};
use tracing::warn;

use crate::routing::{
    CanisterId, RequestCtx,
    error_cause::ErrorCause,
    ic::{IcResponseStatus, UnverifiedResponse},
    middleware::cors::{X_OC_API_KEY, X_OC_JWT},
};

/// Request headers that carry the client's credentials, besides `Authorization`,
/// `Proxy-Authorization` & `Cookie` that the cache recognizes itself.
/// More can be configured with `--cache-credential-headers`.
const CREDENTIAL_HEADERS: [HeaderName; 2] = [X_OC_JWT, X_OC_API_KEY];

/// Returns [`CREDENTIAL_HEADERS`] along with the configured ones, for the cache to recognize.
///
/// The canister's response to a request with any of them might be specific to that client,
/// so such requests bypass the cache.
pub fn credential_headers(configured: &[HeaderName]) -> Vec<HeaderName> {
    let mut headers = CREDENTIAL_HEADERS.to_vec();
    for x in configured {
        if !headers.contains(x) {
            headers.push(x.clone());
        }
    }

    headers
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

/// Checks if the response wasn't served unverified on a domain that requires verification.
///
/// Without `--ic-reject-unverified-responses` the handler serves such responses marked with
/// [`UnverifiedResponse`]. They're never stored, otherwise a forged body would be replayed to
/// everyone requesting the same URL until it expires.
fn verified(response: &Response) -> bool {
    response.extensions().get::<UnverifiedResponse>().is_none()
}

/// Cache key extractor that adds the resolved canister and verification mode to the URI key.
///
/// The canister can be resolved from sources other than the URI (e.g. `Referer` header),
/// so the URI alone is not enough to identify the response.
#[derive(Clone, Debug, Default)]
pub struct KeyExtractorCanister;

impl KeyExtractor for KeyExtractorCanister {
    type Key = ([u8; 20], Option<CanisterId>, Option<bool>);

    fn extract<T>(&self, req: &Request<T>) -> Result<Self::Key, CacheError> {
        Ok((
            // Includes all the hosts that the request names, with their ports
            KeyExtractorUriRange.extract(req)?,
            req.extensions().get::<CanisterId>().copied(),
            req.extensions().get::<Arc<RequestCtx>>().map(|x| x.verify),
        ))
    }

    /// The URI key includes these headers, so the cache can store the responses that vary on
    /// them, and the partial responses under the key of their range.
    fn vary_headers(&self) -> &[HeaderName] {
        static URI_RANGE: KeyExtractorUriRange = KeyExtractorUriRange;
        URI_RANGE.vary_headers()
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

/// Keeps the responses whose caching policy is unknown (see [`has_cache_policy`]) and the
/// unverified ones (see [`verified`]) out of the cache.
/// Must run right inside of the cache layer.
///
/// The cache can't be told to skip a particular response, but it never stores the ones with an
/// unknown body size, so the body of such responses is wrapped to hide its size.
/// The `Content-Length` header is then set explicitly, so the client gets the same response.
pub async fn cache_policy_middleware(request: Request, next: Next) -> Response {
    // Only GET responses are cached
    if request.method() != Method::GET {
        return next.run(request).await;
    }

    let response = next.run(request).await;

    // Only successful responses are cached
    if !response.status().is_success() || (has_cache_policy(&response) && verified(&response)) {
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
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    use axum::{Error, Router, body::to_bytes};
    use http::{
        HeaderMap, HeaderValue, Uri,
        header::{
            ACCEPT_ENCODING, AUTHORIZATION, CACHE_CONTROL, CONTENT_RANGE, COOKIE, ETAG, FORWARDED,
            HOST, IF_RANGE, PROXY_AUTHORIZATION, RANGE, SET_COOKIE, VARY,
        },
    };
    use http_body_util::BodyExt;
    use ic_bn_lib::http::headers::X_FORWARDED_HOST;
    use ic_http_gateway_protocol::{HttpGatewayResponseMetadata, StreamingCallbackCount};
    use tower::{Service, ServiceExt};

    use axum::middleware::{from_fn, from_fn_with_state};
    use ic_bn_lib::http::cache::{CacheBuilder, CacheBypassReason};

    use super::*;
    use crate::test::{CanisterClient, get, setup_test_router_with_canister};

    fn headers(v: &[(HeaderName, &'static str)]) -> HeaderMap {
        v.iter()
            .map(|(k, v)| (k.clone(), HeaderValue::from_static(v)))
            .collect()
    }

    async fn setup() -> (Router, String, Arc<CanisterClient>) {
        setup_test_router_with_canister(&["--cache-credential-headers", "X-Api-Key,x-auth-token"])
            .await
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

        // ...and it's the port of that source only: with X-Forwarded-Host the ones of the URI
        // and of Host aren't used, same as their hosts
        get(
            &mut router,
            "/port5",
            &[(HOST, &host_port), (X_FORWARDED_HOST, &host)],
        )
        .await;
        get(
            &mut router,
            "http://gateway.internal:8443/port6",
            &[(X_FORWARDED_HOST, &host)],
        )
        .await;

        for path in ["/port5", "/port6"] {
            assert_eq!(client.hosts(path), vec![Some(host.clone())], "{path}");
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
        for path in ["/anon", "/public"] {
            for _ in 0..2 {
                get(&mut router, &url(path), &[]).await;
            }
            assert_eq!(client.calls(path), 1, "{path}");
        }

        // ...but the requests with credentials bypass the cache, even if the response is public.
        // These include the ones configured with `--cache-credential-headers`.
        let names = [
            AUTHORIZATION,
            PROXY_AUTHORIZATION,
            COOKIE,
            X_OC_JWT,
            X_OC_API_KEY,
        ]
        .into_iter()
        .chain(["x-api-key", "x-auth-token"].map(HeaderName::from_static))
        .collect::<Vec<_>>();
        for path in ["/anon", "/public"] {
            for name in &names {
                for _ in 0..2 {
                    get(&mut router, &url(path), &[(name.clone(), "foo")]).await;
                }
            }
            assert_eq!(client.calls(path), 1 + 2 * names.len(), "{path}");
        }

        // Nor are their responses stored: an anonymous request that follows one to a fresh URL
        // gets its own response from the canister, which is then shared with the next one
        for name in &names {
            let path = format!("/numbered?{name}");
            for (headers, body) in [
                (vec![(name.clone(), "foo")], "response 1"),
                (vec![], "response 2"),
                (vec![], "response 2"),
            ] {
                let resp = get(&mut router, &url(&path), &headers).await;
                assert_eq!(
                    to_bytes(resp.into_body(), 100).await.unwrap(),
                    body,
                    "{name}"
                );
            }
            assert_eq!(client.calls(&path), 2, "{name}");
        }

        // Responses that set cookies, are private or not to be stored, or vary on request headers
        // outside of the key are never stored. Neither are the ones with a zero `max-age`,
        // however it's spelled.
        for path in [
            "/set-cookie",
            "/private",
            "/public-no-store",
            "/max-age-no-store",
            "/vary",
            "/upper-max-age",
            "/quoted-max-age",
        ] {
            for _ in 0..2 {
                let resp = get(&mut router, &url(path), &[]).await;

                // The client still gets the response as it is
                assert_eq!(
                    to_bytes(resp.into_body(), 100).await.unwrap(),
                    "hello",
                    "{path}"
                );
            }
            assert_eq!(client.calls(path), 2, "{path}");
        }

        let resp = get(&mut router, &url("/set-cookie"), &[]).await;
        assert_eq!(resp.headers().get(SET_COOKIE).unwrap(), "session=secret");

        // Responses that vary on the request headers in the key are stored for each of their values
        for encoding in ["gzip", "br", "gzip", "br"] {
            get(
                &mut router,
                &url("/vary-encoding"),
                &[(ACCEPT_ENCODING, encoding)],
            )
            .await;
        }
        assert_eq!(client.calls("/vary-encoding"), 2);
    }

    #[test]
    fn test_credential_headers() {
        let x_api_key = HeaderName::from_static("x-api-key");

        assert_eq!(credential_headers(&[]), CREDENTIAL_HEADERS.to_vec());

        // Configured headers are added to the built-in ones, once
        assert_eq!(
            credential_headers(&[x_api_key.clone(), X_OC_JWT, x_api_key.clone()]),
            vec![X_OC_JWT, X_OC_API_KEY, x_api_key]
        );
    }

    /// Router with the cache & the policy middleware in front of a handler
    /// that gives the response that `response` makes from the request headers
    fn cache_router(
        obey_cache_control: bool,
        response: impl Fn(&HeaderMap) -> Response + Clone + Send + Sync + 'static,
    ) -> Router {
        let cache = Arc::new(
            CacheBuilder::new(KeyExtractorCanister)
                .obey_cache_control(obey_cache_control)
                .build()
                .unwrap(),
        );

        Router::new()
            .fallback(move |headers: HeaderMap| {
                let response = response.clone();
                async move { response(&headers) }
            })
            .layer(from_fn(cache_policy_middleware))
            .layer(from_fn_with_state(cache, middleware))
    }

    async fn call(router: &mut Router, headers: &[(HeaderName, &str)]) -> (CacheStatus, Response) {
        let mut req = Request::builder().uri("http://foo.example/page");
        for (k, v) in headers {
            req = req.header(k, *v);
        }

        let resp = router.call(req.body(Body::empty()).unwrap()).await.unwrap();
        let status = resp.extensions().get::<CacheStatus>().cloned().unwrap();
        (status, resp)
    }

    /// The responses that the canister doesn't let a shared cache store are never stored,
    /// whether the cache obeys `Cache-Control` or not: that only decides on the TTL.
    #[tokio::test]
    async fn test_cache_stores_shareable_responses() {
        let never = [
            headers(&[(SET_COOKIE, "session=foo")]),
            headers(&[(VARY, "cookie")]),
            headers(&[(VARY, "*")]),
            headers(&[(VARY, "accept-encoding, accept-language")]),
            headers(&[(CACHE_CONTROL, "private")]),
            headers(&[(CACHE_CONTROL, "max-age=60, Private")]),
            headers(&[(CACHE_CONTROL, "private=\"set-cookie\", max-age=60")]),
            headers(&[(CACHE_CONTROL, "public"), (CACHE_CONTROL, "private")]),
            headers(&[(CACHE_CONTROL, "no-store")]),
            headers(&[(CACHE_CONTROL, "public, max-age=60, No-Cache")]),
            headers(&[
                (CACHE_CONTROL, "public, max-age=60"),
                (CACHE_CONTROL, "no-store"),
            ]),
            // Unterminated quoted string
            headers(&[(CACHE_CONTROL, "public, ext=\"foo")]),
        ];

        // Zero TTL, which only counts if `Cache-Control` is obeyed
        let stale = [
            headers(&[(CACHE_CONTROL, "max-age=0")]),
            headers(&[(CACHE_CONTROL, "public, MAX-AGE=0")]),
            headers(&[(CACHE_CONTROL, "public"), (CACHE_CONTROL, "max-age=0")]),
            headers(&[(CACHE_CONTROL, "public, ext=\"a, max-age=60, b\", max-age=0")]),
            headers(&[(CACHE_CONTROL, "s-maxage=0, max-age=60")]),
        ];

        let always = [
            headers(&[]),
            headers(&[(CACHE_CONTROL, "public, max-age=60")]),
            // Directives in quoted strings don't count
            headers(&[(CACHE_CONTROL, "ext=\"a, private, no-store\", max-age=60")]),
            // The key includes these
            headers(&[(VARY, "Accept-Encoding, origin")]),
        ];

        for obey in [true, false] {
            for (cases, stored) in [
                (&never[..], false),
                (&stale[..], !obey),
                (&always[..], true),
            ] {
                for h in cases {
                    let hdrs = h.clone();
                    let mut router =
                        cache_router(obey, move |_| (hdrs.clone(), "hello").into_response());

                    let (status, _) = call(&mut router, &[]).await;
                    assert_eq!(
                        matches!(status, CacheStatus::Miss(_)),
                        stored,
                        "{h:?} obey={obey}: {status:?}"
                    );
                }
            }
        }
    }

    /// The key covers `Range` & `If-Range`, so the partial responses are stored under the key
    /// of their range, the requests with `If-Range` don't bypass the cache, and each request
    /// gets the response stored for its own range & validator
    #[tokio::test]
    async fn test_partial_responses_are_cached() {
        const CONTENT: &str = "0123456789";

        // Serves the range that the request asks for, or all of the content
        // if there's none or `If-Range` doesn't match the current ETag
        let mut router = cache_router(true, |headers| {
            let range = headers
                .get(RANGE)
                .and_then(|x| x.to_str().ok()?.strip_prefix("bytes="))
                .and_then(|x| x.split_once('-'))
                .map(|(a, b)| (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap()));
            let fresh = headers.get(IF_RANGE).is_none_or(|x| x == "\"v1\"");

            match range {
                Some((start, end)) if fresh => (
                    StatusCode::PARTIAL_CONTENT,
                    [
                        (ETAG, "\"v1\"".to_string()),
                        (
                            CONTENT_RANGE,
                            format!("bytes {start}-{end}/{}", CONTENT.len()),
                        ),
                    ],
                    &CONTENT[start..=end],
                )
                    .into_response(),
                _ => ([(ETAG, "\"v1\"")], CONTENT).into_response(),
            }
        });

        let full = (StatusCode::OK, None, CONTENT);
        let cases: [(&[(HeaderName, &str)], _); 6] = [
            (&[], full),
            (
                &[(RANGE, "bytes=0-4")],
                (StatusCode::PARTIAL_CONTENT, Some("bytes 0-4/10"), "01234"),
            ),
            (
                &[(RANGE, "bytes=5-9")],
                (StatusCode::PARTIAL_CONTENT, Some("bytes 5-9/10"), "56789"),
            ),
            (
                &[(RANGE, "bytes=5-9"), (IF_RANGE, "\"v1\"")],
                (StatusCode::PARTIAL_CONTENT, Some("bytes 5-9/10"), "56789"),
            ),
            (&[(RANGE, "bytes=5-9"), (IF_RANGE, "\"v0\"")], full),
            (&[(IF_RANGE, "\"v1\"")], full),
        ];

        // Each of them misses first, and then hits with the same response
        for round in 0..2 {
            for (headers, (status, range, body)) in &cases {
                let (cache_status, resp) = call(&mut router, headers).await;
                assert_eq!(
                    matches!(cache_status, CacheStatus::Hit(_)),
                    round == 1,
                    "{headers:?}: {cache_status:?}"
                );
                assert_eq!(resp.status(), *status, "{headers:?}");
                assert_eq!(
                    resp.headers()
                        .get(CONTENT_RANGE)
                        .map(|x| x.to_str().unwrap()),
                    *range,
                    "{headers:?}"
                );
                assert_eq!(
                    to_bytes(resp.into_body(), 100).await.unwrap(),
                    *body,
                    "{headers:?}"
                );
            }
        }
    }

    /// Responses verified with v1 lost the canister's `Cache-Control`, and the unverified ones
    /// served on a domain that requires verification could be forged, so they're never stored
    #[tokio::test]
    async fn test_v1_and_unverified_responses_arent_cached() {
        // (verification version, upgraded to an update call, marked as unverified, cached)
        let cases = [
            (Some(1), false, false, false),
            (Some(2), false, false, true),
            // Raw domains, or a certified update call response
            (None, false, false, true),
            (None, true, false, true),
            // E.g. an update call response whose body is streamed with unverified callback queries
            (None, true, true, false),
        ];

        for (version, upgraded, unverified, cached) in cases {
            let case = format!("{version:?}, upgraded: {upgraded}, unverified: {unverified}");

            let mut router = cache_router(true, move |_| {
                let mut resp = "hello".into_response();
                resp.extensions_mut().insert(IcResponseStatus {
                    streaming: false,
                    metadata: HttpGatewayResponseMetadata {
                        upgraded_to_update_call: upgraded,
                        response_verification_version: version,
                        streamed_with_unverified_callbacks: false,
                        streaming_callbacks: StreamingCallbackCount::default(),
                        internal_error: None,
                    },
                });
                if unverified {
                    resp.extensions_mut().insert(UnverifiedResponse);
                }
                resp
            });

            let mut statuses = vec![];
            for _ in 0..2 {
                let (status, resp) = call(&mut router, &[]).await;
                assert_eq!(resp.status(), StatusCode::OK, "{case}");

                // The client still gets the response as it is
                if !cached {
                    assert_eq!(resp.headers().get(CONTENT_LENGTH).unwrap(), "5", "{case}");
                }
                assert_eq!(
                    to_bytes(resp.into_body(), 100).await.unwrap(),
                    "hello",
                    "{case}"
                );

                statuses.push(status);
            }

            if cached {
                assert!(matches!(statuses[0], CacheStatus::Miss(_)), "{case}");
                assert!(matches!(statuses[1], CacheStatus::Hit(_)), "{case}");
            } else {
                assert_eq!(
                    statuses,
                    vec![CacheStatus::Bypass(CacheBypassReason::SizeUnknown); 2],
                    "{case}"
                );
            }
        }
    }

    /// Router with the cache in front of a handler that answers `200` with the path & query
    /// of the request after reading its body, counting the calls & the most that ran at once
    fn echo_router(status: StatusCode) -> (Router, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let cache = Arc::new(CacheBuilder::new(KeyExtractorCanister).build().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let max_inflight = Arc::new(AtomicUsize::new(0));
        let inflight = Arc::new(AtomicUsize::new(0));

        let (calls_, max_inflight_) = (calls.clone(), max_inflight.clone());
        let router = Router::new()
            .fallback(move |uri: Uri, body: Body| {
                let (calls, max_inflight, inflight) =
                    (calls_.clone(), max_inflight_.clone(), inflight.clone());

                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let now = inflight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_inflight.fetch_max(now, Ordering::SeqCst);

                    let _ = to_bytes(body, 1024).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;

                    inflight.fetch_sub(1, Ordering::SeqCst);
                    (status, uri.path_and_query().unwrap().to_string())
                }
            })
            .layer(from_fn(cache_policy_middleware))
            .layer(from_fn_with_state(cache, middleware));

        (router, calls, max_inflight)
    }

    async fn call_uri(
        router: &Router,
        uri: &str,
        headers: &[(HeaderName, &str)],
        body: Body,
    ) -> (CacheStatus, String) {
        let mut req = Request::builder().uri(uri);
        for (k, v) in headers {
            req = req.header(k, *v);
        }

        let resp = router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.extensions().get::<CacheStatus>().cloned().unwrap();
        let body = to_bytes(resp.into_body(), 1024).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// A request for a path prefix that carries the rest of another URL in `Range` doesn't
    /// share the cache entry of that URL. Neither does one with an empty or a repeated `Range`
    /// share the entry of the same request without it.
    #[tokio::test]
    async fn test_cache_key_isnt_aliased_by_range() {
        let (router, calls, _) = echo_router(StatusCode::OK);

        // The canister ignores the junk `Range` & answers for the prefix
        let (status, body) = call_uri(
            &router,
            "http://foo.example/",
            &[(RANGE, "main.js?v=1")],
            Body::empty(),
        )
        .await;
        assert!(matches!(status, CacheStatus::Miss(_)), "{status:?}");
        assert_eq!(body, "/");

        // ...which isn't served for the URL that the prefix & `Range` spell together
        let (status, body) = call_uri(
            &router,
            "http://foo.example/main.js?v=1",
            &[],
            Body::empty(),
        )
        .await;
        assert!(matches!(status, CacheStatus::Miss(_)), "{status:?}");
        assert_eq!(body, "/main.js?v=1");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Empty or repeated `Range` vs. none or a single one
        let repeated = &[(RANGE, "bytes=0-1"), (RANGE, "bytes=2-3")][..];
        for (first, second) in [
            (&[(RANGE, "")][..], &[][..]),
            (repeated, &[(RANGE, "bytes=0-1")][..]),
            (repeated, &[][..]),
        ] {
            let before = calls.load(Ordering::SeqCst);
            let uri = format!("http://foo.example/page{before}");

            for headers in [first, second] {
                let (status, _) = call_uri(&router, &uri, headers, Body::empty()).await;
                assert!(
                    matches!(status, CacheStatus::Miss(_)),
                    "{headers:?}: {status:?}"
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst), before + 2, "{first:?}");
        }
    }

    /// A GET with a body bypasses the cache: its response isn't stored, and a client that sends
    /// the body slowly doesn't hold the lock that the other requests for the URL wait on
    #[tokio::test]
    async fn test_get_with_body_bypasses_cache() {
        let (router, calls, _) = echo_router(StatusCode::OK);
        let uri = "http://foo.example/body";

        let (status, _) = call_uri(&router, uri, &[], Body::from("foo")).await;
        assert_eq!(status, CacheStatus::Bypass(CacheBypassReason::RequestBody));

        // Not stored
        let (status, _) = call_uri(&router, uri, &[], Body::empty()).await;
        assert!(matches!(status, CacheStatus::Miss(_)), "{status:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // ...nor served from the cache, even when there's an entry for the URL
        let (status, _) = call_uri(&router, uri, &[], Body::empty()).await;
        assert!(matches!(status, CacheStatus::Hit(_)), "{status:?}");
        let (status, _) = call_uri(&router, uri, &[], Body::from("foo")).await;
        assert_eq!(status, CacheStatus::Bypass(CacheBypassReason::RequestBody));
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // A body that never arrives doesn't hold up a fresh URL for the others,
        // which would otherwise wait for the 5s lock timeout
        let uri = "http://foo.example/stalled";
        let stalled = tokio::spawn({
            let router = router.clone();
            async move {
                let body = Body::from_stream(futures::stream::pending::<Result<Bytes, Error>>());
                call_uri(&router, uri, &[], body).await
            }
        });

        // Wait for the stalled request to reach the handler, which then waits for the body
        tokio::time::timeout(Duration::from_secs(2), async {
            while calls.load(Ordering::SeqCst) < 4 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the stalled request must reach the handler");

        let (status, body) = tokio::time::timeout(
            Duration::from_secs(2),
            call_uri(&router, uri, &[], Body::empty()),
        )
        .await
        .expect("body-less GET must not wait for the stalled one");
        assert!(matches!(status, CacheStatus::Miss(_)), "{status:?}");
        assert_eq!(body, "/stalled");
        stalled.abort();
    }

    /// Requests for a URL whose responses are never stored (e.g. non-2xx) stop being passed
    /// one at a time once that's known, so they don't queue up on the cache lock
    #[tokio::test]
    async fn test_uncacheable_responses_arent_serialized() {
        let (router, calls, max_inflight) = echo_router(StatusCode::NOT_FOUND);
        let uri = "http://foo.example/missing";

        // The first responses tell that the URL's responses aren't stored
        for _ in 0..2 {
            let (status, _) = call_uri(&router, uri, &[], Body::empty()).await;
            assert_eq!(status, CacheStatus::Bypass(CacheBypassReason::HTTPError));
        }
        assert_eq!(max_inflight.load(Ordering::SeqCst), 1);

        let requests = (0..5).map(|_| call_uri(&router, uri, &[], Body::empty()));
        futures::future::join_all(requests).await;

        assert_eq!(calls.load(Ordering::SeqCst), 7);
        assert!(
            max_inflight.load(Ordering::SeqCst) > 1,
            "concurrent requests were serialized"
        );
    }

    #[tokio::test]
    async fn test_unsized_body() {
        let body = UnsizedBody(Body::from("foobar"));
        assert_eq!(body.size_hint().exact(), None);
        assert_eq!(body.size_hint().lower(), 6);
        assert_eq!(body.collect().await.unwrap().to_bytes(), "foobar");
    }
}
