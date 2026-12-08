use std::{sync::Arc, time::Duration};

use axum::{
    extract::{MatchedPath, OriginalUri, Path, Request, State},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use candid::Principal;
use derive_new::new;
use futures::TryFutureExt;
use http::{
    HeaderValue, StatusCode, Version,
    header::{
        CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
        DATE, HeaderName, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
    },
    uri::PathAndQuery,
};
use http_body_util::Full;
use ic_bn_lib::{
    http::{
        ClientHttp, Error as HttpError,
        body::buffer_body,
        headers::{
            CONTENT_TYPE_CBOR, X_CONTENT_TYPE_OPTIONS_NO_SNIFF, X_FRAME_OPTIONS_DENY,
            strip_connection_headers,
        },
        url_to_uri,
    },
    hval,
    ic_agent::agent::route_provider::RouteProvider,
};
use tokio::time::sleep;
use url::Url;

use super::{
    error_cause::ErrorCause,
    ic::{BNRequestMetadata, BNResponseMetadata},
};
use crate::routing::error_cause::{BackendError, ClientError};

/// Upstream response headers that are passed through to the client, all others are dropped.
/// The upstream is only semi-trusted and its responses are served on the origins of the dapps,
/// so it must not be able to e.g. set cookies, redirect or change the content policy there.
/// `Content-Type` is handled separately.
const UPSTREAM_HEADERS_ALLOWED: [HeaderName; 4] =
    [CONTENT_LENGTH, CONTENT_ENCODING, RETRY_AFTER, DATE];

const CONTENT_TYPE_TEXT_PLAIN: HeaderValue = hval!("text/plain; charset=utf-8");

/// Media types that the upstream may use for non-2xx responses, and the canonical
/// content types that are sent to the client in their place.
/// Neither of them is rendered as active content by the browsers.
const UPSTREAM_ERROR_CONTENT_TYPES: [(&str, HeaderValue); 2] = [
    ("application/cbor", CONTENT_TYPE_CBOR),
    ("text/plain", CONTENT_TYPE_TEXT_PLAIN),
];

/// The API responses are never meant to be rendered by a browser
const CSP_NONE: HeaderValue = hval!("default-src 'none'; frame-ancestors 'none'; sandbox");

/// The API responses are not meant to be cached, and the upstream's own
/// `Cache-Control` isn't passed through
const CACHE_CONTROL_NO_STORE: HeaderValue = hval!("no-store");

fn url_join(mut base: Url, mut path: &str) -> Result<Url, url::ParseError> {
    // Add trailing slash to the base URL if it's not there
    if !base.as_str().ends_with('/') {
        base.path_segments_mut()
            .map_err(|()| url::ParseError::SetHostOnCannotBeABaseUrl)?
            .push("/");
    }

    // Strip the leading slash from the path if it's there
    if path.starts_with('/') {
        let mut chars = path.chars();
        chars.next();
        path = chars.as_str();
    }

    base.join(path)
}

pub fn status_code_needs_retrying(s: StatusCode) -> bool {
    s == StatusCode::TOO_MANY_REQUESTS || s.is_server_error()
}

pub fn http_error_needs_retrying(e: &HttpError) -> bool {
    match e {
        HttpError::HyperClientError(v) => v.is_connect(),
        _ => false,
    }
}

/// Picks the content type for a non-2xx upstream response.
///
/// Only the media type of the upstream's value is looked at, and the canonical content type
/// for it is returned. Nothing else from the upstream's value is ever sent to the client:
/// e.g. `text/plain; charset=utf-8, text/html` would be read as HTML by some browsers.
/// Anything that's not allowlisted becomes plain text.
fn error_content_type(v: Option<&HeaderValue>) -> HeaderValue {
    let media_type = v
        .and_then(|x| x.to_str().ok())
        .and_then(|x| x.split(';').next())
        .map(|x| x.trim().to_ascii_lowercase());

    UPSTREAM_ERROR_CONTENT_TYPES
        .iter()
        .find(|(k, _)| media_type.as_deref() == Some(*k))
        .map_or(CONTENT_TYPE_TEXT_PLAIN, |(_, v)| v.clone())
}

/// Makes sure that whatever the upstream sends can't be interpreted by a browser as active content
/// or affect the origin it's served on:
/// - Only the allowlisted headers are kept
/// - Successful responses are always CBOR, others either CBOR or plain text
/// - Anti-sniffing, anti-framing, restrictive content policy and no-caching headers are always set
fn sanitize_upstream_response(response: &mut Response) {
    let upstream = std::mem::take(response.headers_mut());
    let is_success = response.status().is_success();
    let headers = response.headers_mut();

    for name in UPSTREAM_HEADERS_ALLOWED {
        for v in upstream.get_all(&name) {
            headers.append(name.clone(), v.clone());
        }
    }

    // The replica and the API boundary nodes should set the content-type correctly.
    // This is just for redundancy.
    let content_type = if is_success {
        CONTENT_TYPE_CBOR
    } else {
        error_content_type(upstream.get(CONTENT_TYPE))
    };

    headers.insert(CONTENT_TYPE, content_type);
    headers.insert(X_CONTENT_TYPE_OPTIONS, X_CONTENT_TYPE_OPTIONS_NO_SNIFF);
    headers.insert(X_FRAME_OPTIONS, X_FRAME_OPTIONS_DENY);
    headers.insert(CONTENT_SECURITY_POLICY, CSP_NONE);
    headers.insert(CACHE_CONTROL, CACHE_CONTROL_NO_STORE);
}

/// Check if we need to retry the request based on the response that we got
fn request_needs_retrying(result: &Result<Response, HttpError>) -> bool {
    match result {
        Ok(v) => status_code_needs_retrying(v.status()),
        Err(e) => http_error_needs_retrying(e),
    }
}

#[derive(new)]
pub struct ApiProxyState {
    http_client: Arc<dyn ClientHttp<Full<Bytes>>>,
    route_provider: Arc<dyn RouteProvider>,
    retries: usize,
    retry_interval: Duration,
    request_max_size: usize,
    request_body_timeout: Duration,
    #[new(value = "PathAndQuery::from_static(\"/\")")]
    pq_default: PathAndQuery,
}

/// Proxies /api/... endpoints to the IC
pub async fn api_proxy(
    State(state): State<Arc<ApiProxyState>>,
    OriginalUri(original_uri): OriginalUri,
    matched_path: MatchedPath,
    principal: Option<Path<String>>,
    request: Request,
) -> Result<impl IntoResponse, ErrorCause> {
    // Check principal for correctness
    if let Some(v) = principal {
        Principal::from_text(v.0)
            .map_err(|_| ErrorCause::Client(ClientError::IncorrectPrincipal))?;
    }

    // Obtain a list of IC URLs from the provider
    let urls = state
        .route_provider
        .n_ordered_routes(state.retries)
        .map_err(|e| ErrorCause::Other(format!("Unable to obtain URLs: {e:#}")))?;

    let (mut parts, body) = request.into_parts();
    // HTTP/2 requests cannot be sent over HTTP/1.1 connections, the other way around is fine.
    parts.version = Version::HTTP_11;

    // Buffer the request body to be able to retry it
    let body = Full::new(
        buffer_body(body, state.request_max_size, state.request_body_timeout)
            .map_err(|e| ErrorCause::Client(ClientError::Body(e.to_string())))
            .await?,
    );

    // Sanitize the request headers
    strip_connection_headers(&mut parts.headers);

    let mut retry_interval = state.retry_interval;
    let mut retries = state.retries;

    let (upstream, result) = loop {
        // Pick the next URL, wrapping around if not enough are available
        let idx = (state.retries - retries) % urls.len();
        let url = urls[idx].clone();
        let upstream = url.authority().to_string();

        let url = url_join(
            url,
            original_uri
                .path_and_query()
                .unwrap_or(&state.pq_default)
                .as_str(),
        )
        .map_err(|e| {
            ErrorCause::Client(ClientError::MalformedRequest(format!("invalid URL: {e:#}")))
        })?;

        let uri = url_to_uri(&url).map_err(|e| {
            ErrorCause::Client(ClientError::MalformedRequest(format!("invalid URL: {e:#}")))
        })?;

        let mut request = Request::from_parts(parts.clone(), body.clone());
        *request.uri_mut() = uri;

        // Proxy the request
        let result = state.http_client.execute(request).await;
        if !request_needs_retrying(&result) {
            break (upstream, result);
        }

        sleep(retry_interval).await;
        retry_interval *= 2;
        retries -= 1;

        if retries == 0 {
            break (upstream, result);
        }
    };

    let mut response = match result {
        // If there was some response - use it
        Ok(mut v) => {
            // Extract the metadata before the headers are sanitized
            let mut resp_meta = BNResponseMetadata::from(v.headers_mut());
            resp_meta.status = Some(v.status());

            // The IC API never redirects, so don't let the upstream redirect the client
            let mut v = if v.status().is_redirection() {
                ErrorCause::Backend(BackendError::BoundaryNode(format!(
                    "unexpected redirect from upstream ({})",
                    v.status()
                )))
                .into_response()
            } else {
                sanitize_upstream_response(&mut v);
                v
            };

            v.extensions_mut().insert(resp_meta);
            v.extensions_mut().insert(matched_path);
            v
        }

        Err(e) => ErrorCause::from_backend_error(e).into_response(),
    };

    response.extensions_mut().insert(BNRequestMetadata {
        upstream: Some(upstream),
    });

    Ok(response)
}

#[cfg(test)]
mod test {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Router, body::Body};
    use http::{HeaderValue, Method, Request, Response, Uri};
    use http_body_util::BodyExt;
    use ic_bn_lib::{
        dns::resolvers::Resolver,
        http::{HyperClient, client::ClientOptions},
        ic_agent::agent::route_provider::RoundRobinRouteProvider,
    };
    use tower::ServiceExt;

    use super::*;

    #[test]
    fn test_url_join() {
        let base_url = Url::parse("http://127.0.0.1:443/foo/bar/").unwrap();
        let url = url_join(base_url, "/api/v2/status").unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:443/foo/bar/api/v2/status");

        let base_url = Url::parse("http://127.0.0.1:443/foo/bar").unwrap();
        let url = url_join(base_url, "/api/v2/status").unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:443/foo/bar/api/v2/status");

        let base_url = Url::parse("http://127.0.0.1:443/foo/bar").unwrap();
        let url = url_join(base_url, "api/v2/status").unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:443/foo/bar/api/v2/status");

        let base_url = Url::parse("http://127.0.0.1:443").unwrap();
        let url = url_join(base_url, "/api/v2/status").unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:443/api/v2/status");
    }

    #[derive(Debug)]
    struct TestClient(AtomicUsize);

    #[async_trait::async_trait]
    impl ClientHttp<Full<Bytes>> for TestClient {
        async fn execute(&self, req: Request<Full<Bytes>>) -> Result<Response<Body>, HttpError> {
            // Make sure we get correct request body
            let (_, body) = req.into_parts();
            let body = body.collect().await.unwrap().to_bytes().to_vec();
            let body = String::from_utf8_lossy(&body).to_string();
            assert_eq!(body, "foo");

            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            if self.0.fetch_add(1, Ordering::SeqCst) > 3 {
                *resp.status_mut() = StatusCode::OK;
            }

            Ok(resp)
        }
    }

    #[derive(Debug)]
    struct TestClientErr(AtomicUsize);

    #[async_trait::async_trait]
    impl ClientHttp<Full<Bytes>> for TestClientErr {
        async fn execute(&self, _: Request<Full<Bytes>>) -> Result<Response<Body>, HttpError> {
            if self.0.fetch_add(1, Ordering::SeqCst) > 3 {
                return Ok(Response::new(Body::from("foo")));
            }

            let cli: HyperClient<Full<Bytes>> =
                HyperClient::new(ClientOptions::default(), Resolver::default());
            let mut req = Request::new(Full::new(Bytes::new()));
            *req.uri_mut() = Uri::from_static("http://0.0.0.0:1");

            cli.execute(req).await
        }
    }

    #[derive(Debug)]
    struct TestClientFails5xx;

    #[async_trait::async_trait]
    impl ClientHttp<Full<Bytes>> for TestClientFails5xx {
        async fn execute(&self, _: Request<Full<Bytes>>) -> Result<Response<Body>, HttpError> {
            let mut resp = Response::new(Body::from(""));
            *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            Ok(resp)
        }
    }

    #[derive(Debug)]
    struct TestClientFailsErr;

    #[async_trait::async_trait]
    impl ClientHttp<Full<Bytes>> for TestClientFailsErr {
        async fn execute(&self, _: Request<Full<Bytes>>) -> Result<Response<Body>, HttpError> {
            let cli: HyperClient<Full<Bytes>> =
                HyperClient::new(ClientOptions::default(), Resolver::default());
            let req = Request::new(Full::new(Bytes::new()));

            cli.execute(req).await
        }
    }

    #[tokio::test]
    async fn test_api_proxy() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Test eventual success after 4 failures with 5xx
        let client = Arc::new(TestClient(AtomicUsize::new(0)));
        let rp = Arc::new(RoundRobinRouteProvider::new(vec!["http://foo"]).unwrap());
        let state = Arc::new(ApiProxyState::new(
            client,
            rp,
            5,
            Duration::ZERO,
            100_000,
            Duration::from_secs(10),
        ));

        let mut req = Request::new(Body::from("foo"));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = Uri::from_static("http://foo/api/v2/status");

        let router = Router::new()
            .route("/api/v2/status", axum::routing::post(api_proxy))
            .with_state(state);

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Test eventual success after 4 failures with err
        let client = Arc::new(TestClientErr(AtomicUsize::new(0)));
        let rp = Arc::new(RoundRobinRouteProvider::new(vec!["http://foo"]).unwrap());
        let state = Arc::new(ApiProxyState::new(
            client,
            rp,
            5,
            Duration::ZERO,
            100_000,
            Duration::from_secs(10),
        ));

        let mut req = Request::new(Body::from("foo"));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = Uri::from_static("http://foo/api/v2/status");

        let router = Router::new()
            .route("/api/v2/status", axum::routing::post(api_proxy))
            .with_state(state);

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Test failure with 5xx
        let client = Arc::new(TestClientFails5xx);
        let rp = Arc::new(RoundRobinRouteProvider::new(vec!["http://foo"]).unwrap());
        let state = Arc::new(ApiProxyState::new(
            client,
            rp,
            5,
            Duration::ZERO,
            100_000,
            Duration::from_secs(10),
        ));

        let mut req = Request::new(Body::from("foo"));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = Uri::from_static("http://foo/api/v2/status");

        let router = Router::new()
            .route("/api/v2/status", axum::routing::post(api_proxy))
            .with_state(state);

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        // Test network failure
        let client = Arc::new(TestClientFailsErr);
        let rp = Arc::new(RoundRobinRouteProvider::new(vec!["http://foo"]).unwrap());
        let state = Arc::new(ApiProxyState::new(
            client,
            rp,
            5,
            Duration::ZERO,
            100_000,
            Duration::from_secs(10),
        ));

        let mut req = Request::new(Body::from("foo"));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = Uri::from_static("http://foo/api/v2/status");

        let router = Router::new()
            .route("/api/v2/status", axum::routing::post(api_proxy))
            .with_state(state);

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn test_url_join_with_query() {
        let base_url = Url::parse("http://127.0.0.1:443").unwrap();
        let url = url_join(base_url, "/api/v2/status?foo=bar&baz=1").unwrap();
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:443/api/v2/status?foo=bar&baz=1"
        );

        // A base path is preserved when a query is present too
        let base_url = Url::parse("http://127.0.0.1:443/prefix").unwrap();
        let url = url_join(base_url, "/api/v2/status?foo=bar").unwrap();
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:443/prefix/api/v2/status?foo=bar"
        );
    }

    #[test]
    fn test_status_code_needs_retrying() {
        // Retry on overload & any server-side failure
        assert!(status_code_needs_retrying(StatusCode::TOO_MANY_REQUESTS));
        assert!(status_code_needs_retrying(
            StatusCode::INTERNAL_SERVER_ERROR
        ));
        assert!(status_code_needs_retrying(StatusCode::BAD_GATEWAY));
        assert!(status_code_needs_retrying(StatusCode::SERVICE_UNAVAILABLE));
        assert!(status_code_needs_retrying(StatusCode::GATEWAY_TIMEOUT));

        // Never retry things the client caused, or successes
        assert!(!status_code_needs_retrying(StatusCode::OK));
        assert!(!status_code_needs_retrying(StatusCode::NO_CONTENT));
        assert!(!status_code_needs_retrying(StatusCode::BAD_REQUEST));
        assert!(!status_code_needs_retrying(StatusCode::NOT_FOUND));
        assert!(!status_code_needs_retrying(StatusCode::PAYLOAD_TOO_LARGE));
        assert!(!status_code_needs_retrying(StatusCode::FORBIDDEN));
    }

    #[test]
    fn test_http_error_needs_retrying() {
        // Only a failure to connect is worth another node
        assert!(!http_error_needs_retrying(&HttpError::BodyTimedOut));
        assert!(!http_error_needs_retrying(&HttpError::BodyTooBig));
        assert!(!http_error_needs_retrying(&HttpError::BodyReadingFailed(
            "x".into()
        )));
        assert!(!http_error_needs_retrying(&HttpError::DnsError("x".into())));
    }

    /// Client that records the URLs it was asked to fetch
    #[derive(Debug, Default)]
    struct RecordingClient {
        uris: std::sync::Mutex<Vec<String>>,
        status: Option<StatusCode>,
        headers: Vec<(&'static str, &'static str)>,
    }

    #[async_trait::async_trait]
    impl ClientHttp<Full<Bytes>> for RecordingClient {
        async fn execute(
            &self,
            req: Request<Full<Bytes>>,
        ) -> Result<http::Response<Body>, HttpError> {
            self.uris.lock().unwrap().push(req.uri().to_string());

            let mut resp = http::Response::new(Body::from("cbor-payload"));
            *resp.status_mut() = self.status.unwrap_or(StatusCode::OK);
            for (k, v) in &self.headers {
                resp.headers_mut().insert(*k, HeaderValue::from_static(v));
            }
            Ok(resp)
        }
    }

    async fn proxy_once(
        client: Arc<RecordingClient>,
        routes: Vec<&str>,
        retries: usize,
        path: &str,
    ) -> axum::response::Response {
        let rp = Arc::new(RoundRobinRouteProvider::new(routes).unwrap());
        let state = Arc::new(ApiProxyState::new(
            client,
            rp,
            retries,
            Duration::ZERO,
            100_000,
            Duration::from_secs(10),
        ));

        let mut req = Request::new(Body::from("req"));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = Uri::try_from(format!("http://foo{path}")).unwrap();

        Router::new()
            .route(
                "/api/v2/canister/{principal}/query",
                axum::routing::post(api_proxy),
            )
            .with_state(state)
            .oneshot(req)
            .await
            .unwrap()
    }

    /// Successful replies get the CBOR content type and the anti-sniffing /
    /// anti-framing headers forced on, whatever the upstream said.
    #[tokio::test]
    async fn test_api_proxy_sets_security_headers() {
        let client = Arc::new(RecordingClient {
            headers: vec![
                ("content-type", "text/html"),
                ("x-content-type-options", "wrong"),
                ("x-frame-options", "ALLOWALL"),
                ("cache-control", "public, max-age=31536000"),
            ],
            ..Default::default()
        });

        let resp = proxy_once(
            client,
            vec!["http://bn1"],
            3,
            "/api/v2/canister/aaaaa-aa/query",
        )
        .await;

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap(),
            "application/cbor"
        );
        assert_eq!(
            resp.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(
            resp.headers()
                .get_all(CACHE_CONTROL)
                .iter()
                .collect::<Vec<_>>(),
            vec!["no-store"]
        );
    }

    /// Error replies keep a harmless content type (plain text or CBOR) so that
    /// the error body isn't mislabeled, but still get the protective headers.
    /// Only the canonical form of the content type is sent, never the upstream's own value.
    #[tokio::test]
    async fn test_api_proxy_keeps_safe_error_content_type() {
        for (ct, expected) in [
            ("text/plain", "text/plain; charset=utf-8"),
            ("text/plain; charset=utf-8", "text/plain; charset=utf-8"),
            ("Application/CBOR", "application/cbor"),
            ("application/cbor; foo=bar", "application/cbor"),
            // Some browsers pick the last of the comma-separated types
            (
                "text/plain; charset=utf-8, text/html",
                "text/plain; charset=utf-8",
            ),
            ("application/cbor; x=y, text/html", "application/cbor"),
        ] {
            let client = Arc::new(RecordingClient {
                status: Some(StatusCode::BAD_REQUEST),
                headers: vec![("content-type", ct)],
                ..Default::default()
            });

            let resp = proxy_once(
                client,
                vec!["http://bn1"],
                3,
                "/api/v2/canister/aaaaa-aa/query",
            )
            .await;

            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                resp.headers()
                    .get_all(CONTENT_TYPE)
                    .iter()
                    .collect::<Vec<_>>(),
                vec![expected],
                "{ct}"
            );
            assert_eq!(
                resp.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff"
            );
            assert_eq!(resp.headers().get(X_FRAME_OPTIONS).unwrap(), "DENY");
            assert_eq!(
                resp.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
                CSP_NONE
            );
        }
    }

    /// Whatever non-2xx status and content type the upstream picks, the client never
    /// gets something a browser would render, and none of the upstream's other headers.
    #[tokio::test]
    async fn test_api_proxy_sanitizes_error_responses() {
        // 429 & 5xx are retried, so they're the ones the client gets only after
        // the retries are exhausted. Use 0 retries to get them straight away.
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let client = Arc::new(RecordingClient {
                status: Some(status),
                headers: vec![
                    ("content-type", "text/html"),
                    ("set-cookie", "session=evil; Path=/"),
                    ("refresh", "0; url=https://evil.example"),
                    ("clear-site-data", "\"*\""),
                    ("content-security-policy", "default-src *"),
                    ("access-control-allow-origin", "https://evil.example"),
                    ("x-content-type-options", "wrong"),
                    ("x-frame-options", "ALLOWALL"),
                    ("cache-control", "public, max-age=31536000"),
                    ("retry-after", "5"),
                ],
                ..Default::default()
            });

            let resp = proxy_once(
                client,
                vec!["http://bn1"],
                1,
                "/api/v2/canister/aaaaa-aa/query",
            )
            .await;

            assert_eq!(resp.status(), status);
            let h = resp.headers();

            assert_eq!(
                h.get(CONTENT_TYPE).unwrap(),
                "text/plain; charset=utf-8",
                "{status}"
            );
            assert_eq!(h.get(X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
            assert_eq!(h.get(X_FRAME_OPTIONS).unwrap(), "DENY");
            assert_eq!(h.get(CONTENT_SECURITY_POLICY).unwrap(), CSP_NONE);
            assert_eq!(
                h.get_all(CACHE_CONTROL).iter().collect::<Vec<_>>(),
                vec!["no-store"],
                "{status}"
            );

            for name in [
                "set-cookie",
                "refresh",
                "clear-site-data",
                "access-control-allow-origin",
            ] {
                assert!(!h.contains_key(name), "{status}: {name} leaked");
            }

            // Allowlisted headers survive
            assert_eq!(h.get(RETRY_AFTER).unwrap(), "5");
        }
    }

    /// Redirects from the upstream are never relayed to the client.
    #[tokio::test]
    async fn test_api_proxy_does_not_relay_redirects() {
        for status in [
            StatusCode::MOVED_PERMANENTLY,
            StatusCode::FOUND,
            StatusCode::SEE_OTHER,
            StatusCode::TEMPORARY_REDIRECT,
            StatusCode::PERMANENT_REDIRECT,
        ] {
            let client = Arc::new(RecordingClient {
                status: Some(status),
                headers: vec![
                    ("location", "https://evil.example"),
                    ("set-cookie", "session=evil"),
                    ("x-ic-node-id", "node-1"),
                ],
                ..Default::default()
            });

            let mut resp = proxy_once(
                client,
                vec!["http://bn1"],
                3,
                "/api/v2/canister/aaaaa-aa/query",
            )
            .await;

            assert!(!resp.status().is_redirection(), "{status}");
            assert!(resp.status().is_server_error(), "{status}");
            assert!(!resp.headers().contains_key("location"));
            assert!(!resp.headers().contains_key("set-cookie"));

            // The upstream's answer is still recorded for logging
            let meta = resp
                .extensions_mut()
                .remove::<BNResponseMetadata>()
                .unwrap();
            assert_eq!(meta.status, Some(status));
            assert_eq!(meta.node_id, "node-1");
            assert!(matches!(
                resp.extensions_mut().remove::<ErrorCause>(),
                Some(ErrorCause::Backend(BackendError::BoundaryNode(_)))
            ));
        }
    }

    #[test]
    fn test_error_content_type() {
        for (ct, expected) in [
            ("text/plain", CONTENT_TYPE_TEXT_PLAIN),
            ("TEXT/PLAIN", CONTENT_TYPE_TEXT_PLAIN),
            ("text/plain; charset=utf-8", CONTENT_TYPE_TEXT_PLAIN),
            (" text/plain ;charset=utf-8", CONTENT_TYPE_TEXT_PLAIN),
            ("text/plain; charset=utf-7", CONTENT_TYPE_TEXT_PLAIN),
            (
                "text/plain; charset=utf-8, text/html",
                CONTENT_TYPE_TEXT_PLAIN,
            ),
            ("application/cbor", CONTENT_TYPE_CBOR),
            ("application/cbor; x=\"a;b\", text/html", CONTENT_TYPE_CBOR),
            // Not allowlisted
            ("text/html", CONTENT_TYPE_TEXT_PLAIN),
            ("text/plain, text/html", CONTENT_TYPE_TEXT_PLAIN),
            ("text/plain-html", CONTENT_TYPE_TEXT_PLAIN),
            ("application/xhtml+xml", CONTENT_TYPE_TEXT_PLAIN),
            ("image/svg+xml", CONTENT_TYPE_TEXT_PLAIN),
            ("application/javascript", CONTENT_TYPE_TEXT_PLAIN),
            ("", CONTENT_TYPE_TEXT_PLAIN),
        ] {
            assert_eq!(
                error_content_type(Some(&HeaderValue::from_static(ct))),
                expected,
                "{ct}"
            );
        }

        // Not valid visible ASCII, or missing
        assert_eq!(
            error_content_type(Some(&HeaderValue::from_bytes(b"text/plain\xff").unwrap())),
            CONTENT_TYPE_TEXT_PLAIN
        );
        assert_eq!(error_content_type(None), CONTENT_TYPE_TEXT_PLAIN);
    }

    /// The `ic-boundary` service headers are moved into the response extensions
    /// (for logging) and off the response itself.
    #[tokio::test]
    async fn test_api_proxy_extracts_bn_metadata() {
        let client = Arc::new(RecordingClient {
            headers: vec![
                ("x-ic-node-id", "node-7"),
                ("x-ic-subnet-id", "subnet-3"),
                ("x-ic-error-cause", "none"),
            ],
            ..Default::default()
        });

        let mut resp = proxy_once(
            client,
            vec!["http://bn1:8443"],
            3,
            "/api/v2/canister/aaaaa-aa/query",
        )
        .await;

        let meta = resp
            .extensions_mut()
            .remove::<BNResponseMetadata>()
            .unwrap();
        assert_eq!(meta.node_id, "node-7");
        assert_eq!(meta.subnet_id, "subnet-3");
        assert_eq!(meta.status, Some(StatusCode::OK));

        assert!(!resp.headers().contains_key("x-ic-node-id"));
        assert!(!resp.headers().contains_key("x-ic-subnet-id"));

        // The upstream we actually talked to is recorded, host only
        let req_meta = resp.extensions_mut().remove::<BNRequestMetadata>().unwrap();
        assert_eq!(req_meta.upstream.as_deref(), Some("bn1:8443"));
    }

    /// Retries walk through the provided routes rather than hammering one node.
    #[tokio::test]
    async fn test_api_proxy_rotates_routes() {
        let client = Arc::new(RecordingClient {
            status: Some(StatusCode::SERVICE_UNAVAILABLE),
            ..Default::default()
        });

        let resp = proxy_once(
            client.clone(),
            vec!["http://bn1", "http://bn2", "http://bn3"],
            3,
            "/api/v2/canister/aaaaa-aa/query",
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let uris = client.uris.lock().unwrap().clone();
        assert_eq!(
            uris,
            vec![
                "http://bn1/api/v2/canister/aaaaa-aa/query",
                "http://bn2/api/v2/canister/aaaaa-aa/query",
                "http://bn3/api/v2/canister/aaaaa-aa/query",
            ]
        );
    }

    /// With fewer routes than retries the rotation wraps around instead of
    /// running out of URLs.
    #[tokio::test]
    async fn test_api_proxy_wraps_routes() {
        let client = Arc::new(RecordingClient {
            status: Some(StatusCode::SERVICE_UNAVAILABLE),
            ..Default::default()
        });

        proxy_once(
            client.clone(),
            vec!["http://bn1", "http://bn2"],
            4,
            "/api/v2/canister/aaaaa-aa/query",
        )
        .await;

        let uris = client.uris.lock().unwrap().clone();
        assert_eq!(
            uris,
            vec![
                "http://bn1/api/v2/canister/aaaaa-aa/query",
                "http://bn2/api/v2/canister/aaaaa-aa/query",
                "http://bn1/api/v2/canister/aaaaa-aa/query",
                "http://bn2/api/v2/canister/aaaaa-aa/query",
            ]
        );
    }

    /// The original path & query reach the upstream untouched.
    #[tokio::test]
    async fn test_api_proxy_preserves_path_and_query() {
        let client = Arc::new(RecordingClient::default());

        proxy_once(
            client.clone(),
            vec!["http://bn1"],
            3,
            "/api/v2/canister/aaaaa-aa/query?foo=bar",
        )
        .await;

        assert_eq!(
            client.uris.lock().unwrap()[0],
            "http://bn1/api/v2/canister/aaaaa-aa/query?foo=bar"
        );
    }

    /// A malformed principal in the path is rejected before any upstream call.
    #[tokio::test]
    async fn test_api_proxy_bad_principal() {
        let client = Arc::new(RecordingClient::default());

        let mut resp = proxy_once(
            client.clone(),
            vec!["http://bn1"],
            3,
            "/api/v2/canister/not-a-principal/query",
        )
        .await;

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.extensions_mut().remove::<ErrorCause>(),
            Some(ErrorCause::Client(ClientError::IncorrectPrincipal))
        );
        assert!(client.uris.lock().unwrap().is_empty());
    }

    /// A request body larger than the limit is rejected as a client error.
    #[tokio::test]
    async fn test_api_proxy_body_too_large() {
        let client = Arc::new(RecordingClient::default());
        let rp = Arc::new(RoundRobinRouteProvider::new(vec!["http://bn1"]).unwrap());
        let state = Arc::new(ApiProxyState::new(
            client.clone(),
            rp,
            3,
            Duration::ZERO,
            4, // 4 byte limit
            Duration::from_secs(10),
        ));

        let mut req = Request::new(Body::from("much longer than four bytes"));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = Uri::from_static("http://foo/api/v2/canister/aaaaa-aa/query");

        let mut resp = Router::new()
            .route(
                "/api/v2/canister/{principal}/query",
                axum::routing::post(api_proxy),
            )
            .with_state(state)
            .oneshot(req)
            .await
            .unwrap();

        assert!(matches!(
            resp.extensions_mut().remove::<ErrorCause>(),
            Some(ErrorCause::Client(_))
        ));
        assert!(client.uris.lock().unwrap().is_empty());
    }
}
