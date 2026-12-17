#![allow(clippy::declare_interior_mutable_const)]

use std::{sync::Arc, time::Duration};

use ahash::RandomState;
use anyhow::Error;
use axum::{
    body::Body,
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http::{
    HeaderMap, Method, StatusCode,
    header::{
        ACCEPT_RANGES, ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS,
        ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
        ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_METHOD, CACHE_CONTROL, CONTENT_LENGTH,
        CONTENT_RANGE, CONTENT_TYPE, COOKIE, DNT, HeaderName, HeaderValue, IF_MODIFIED_SINCE,
        IF_NONE_MATCH, ORIGIN, RANGE, USER_AGENT, VARY,
    },
    uri::PathAndQuery,
};
use http_body::Body as _;
use ic_bn_lib::{
    geoip::CountryCode,
    hname,
    http::headers::{X_IC_CANISTER_ID, X_REQUEST_ID, X_REQUESTED_WITH},
};
use itertools::Itertools;
use moka::sync::{Cache, CacheBuilder};
use tower_http::cors::{Any, CorsLayer, preflight_request_headers};

use crate::routing::{
    CanisterId, ErrorCause, RequestCtx, ic::IcResponseStatus, middleware::validate::authority_port,
};

pub const X_OC_JWT: HeaderName = hname!("x-oc-jwt");
pub const X_OC_API_KEY: HeaderName = hname!("x-oc-api-key");

// Possible CORS headers in OPTIONS response
const OPTIONS_CORS_HEADERS: [HeaderName; 5] = [
    ACCESS_CONTROL_ALLOW_HEADERS,
    ACCESS_CONTROL_ALLOW_METHODS,
    ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_ALLOW_CREDENTIALS,
    ACCESS_CONTROL_MAX_AGE,
];

// Methods allowed for HTTP calls
pub const ALLOW_METHODS_HTTP: [Method; 6] = [
    Method::HEAD,
    Method::GET,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::PATCH,
];

// Base headers
const EXPOSE_HEADERS: [HeaderName; 5] = [
    ACCEPT_RANGES,
    CONTENT_LENGTH,
    CONTENT_RANGE,
    X_REQUEST_ID,
    X_IC_CANISTER_ID,
];

pub const ALLOW_HEADERS: [HeaderName; 10] = [
    USER_AGENT,
    DNT,
    IF_NONE_MATCH,
    IF_MODIFIED_SINCE,
    CACHE_CONTROL,
    CONTENT_TYPE,
    RANGE,
    COOKIE,
    X_REQUESTED_WITH,
    X_IC_CANISTER_ID,
];

// Additional headers to allow for HTTP calls
pub const ALLOW_HEADERS_HTTP: [HeaderName; 2] = [X_OC_JWT, X_OC_API_KEY];

pub struct CorsStateHttp {
    allow_methods: HeaderValue,
    allow_headers: HeaderValue,
    allow_origin: HeaderValue,
    expose_headers: HeaderValue,
    max_age: HeaderValue,
    vary: HeaderValue,

    /// Preflight requests that the canisters are known to not answer correctly.
    /// See [`CorsStateHttp::invalid_key`] for what the key consists of.
    invalid_canisters: Cache<(CanisterId, u64), ()>,
    hasher: RandomState,
}

impl CorsStateHttp {
    pub fn new(
        invalid_canisters_max: u64,
        invalid_canisters_ttl: Duration,
        allow_origin: Vec<HeaderValue>,
        max_age: Duration,
    ) -> Result<Self, Error> {
        let allow_methods = HeaderValue::from_str(&ALLOW_METHODS_HTTP.iter().join(", "))?;
        let allow_headers = HeaderValue::from_str(
            &ALLOW_HEADERS
                .into_iter()
                .chain(ALLOW_HEADERS_HTTP)
                .join(", "),
        )?;

        // Concatenate provided headers with a separator
        let allow_origin_len = allow_origin.len();
        let allow_origin = HeaderValue::from_bytes(
            allow_origin
                .into_iter()
                .map(|x| x.as_bytes().to_vec())
                .interleave(std::iter::repeat_n(b", ".to_vec(), allow_origin_len - 1))
                .flatten()
                .collect::<Vec<_>>()
                .as_slice(),
        )?;

        let max_age = HeaderValue::from_str(&max_age.as_secs().to_string())?;
        let expose_headers = HeaderValue::from_str(&EXPOSE_HEADERS.into_iter().join(", "))?;
        let vary = HeaderValue::from_str(&preflight_request_headers().join(", "))?;

        let invalid_canisters = CacheBuilder::new(invalid_canisters_max)
            .time_to_live(invalid_canisters_ttl)
            .build();

        Ok(Self {
            allow_methods,
            allow_headers,
            allow_origin,
            expose_headers,
            max_age,
            vary,
            invalid_canisters,
            hasher: RandomState::new(),
        })
    }

    /// Computes the key under which the canister's verdict for the given request is cached.
    ///
    /// Returns `None` if the request is not a well-formed CORS preflight (`OPTIONS` with exactly
    /// one `Origin` and `Access-Control-Request-Method`) without a body. How the canister answers
    /// anything else says nothing about how it answers real preflights.
    ///
    /// The verdict is scoped to everything about the preflight that the canister sees: the authority
    /// that picked it, the path & query and all the headers that are forwarded to it (including
    /// e.g. `Origin`, `Access-Control-Request-*`, `Host`, `Authorization` and `X-Real-IP`, which
    /// is set by the gateway). That includes what the handler derives from the request for the
    /// canister: the port that it adds to the authority in `Host` (which might come from the URI
    /// alone, e.g. the HTTP/2 `:authority`) and the client's country in `X-Country-Code`.
    /// It is also scoped to the verification mode, so that a verdict based on an unverified
    /// response doesn't apply to the verified ones.
    /// So the verdict is reused only for identical preflights, which the canister would answer
    /// the same way anyway. Otherwise a client could get a preflight rejected by the canister
    /// (e.g. with an origin, method, query or credentials that it doesn't allow) and make the
    /// gateway answer everyone's preflights to that URL with its default response.
    /// Since the client's IP is a part of the key, the verdicts are effectively per client.
    ///
    /// The key is hashed to keep the memory usage bounded.
    fn invalid_key(&self, canister_id: CanisterId, request: &Request) -> Option<(CanisterId, u64)> {
        if request.method() != Method::OPTIONS {
            return None;
        }

        let body = request.body();
        if !body.is_end_stream() && body.size_hint().exact() != Some(0) {
            return None;
        }

        let headers = request.headers();
        single_header_value(headers, &ORIGIN)?;
        single_header_value(headers, &ACCESS_CONTROL_REQUEST_METHOD)?;

        // All the headers forwarded to the canister, in their order and with duplicates.
        // The request id is unique for each request and isn't forwarded.
        let headers = headers
            .iter()
            .filter(|(k, _)| *k != X_REQUEST_ID)
            .map(|(k, v)| (k.as_str(), v.as_bytes()))
            .collect::<Vec<_>>();

        // Authority that picked the canister, and the verification mode
        let ctx = request
            .extensions()
            .get::<Arc<RequestCtx>>()
            .map(|x| (&x.authority, x.verify));

        // What the handler sends to the canister besides the headers above:
        // the port of the authority, with which it rewrites `Host`, and the client's country
        let port = authority_port(request.uri(), request.headers());
        let country = request.extensions().get::<CountryCode>();

        Some((
            canister_id,
            self.hasher.hash_one((
                ctx,
                port,
                country,
                request.uri().path_and_query().map(PathAndQuery::as_str),
                headers,
            )),
        ))
    }

    /// Applies missing CORS headers to the response
    fn apply_cors(&self, method: &Method, response: &mut Response) {
        let hdr = response.headers_mut();

        // These go only to preflight response
        if method == Method::OPTIONS {
            if !hdr.contains_key(ACCESS_CONTROL_ALLOW_METHODS) {
                hdr.insert(ACCESS_CONTROL_ALLOW_METHODS, self.allow_methods.clone());
            }

            if !hdr.contains_key(ACCESS_CONTROL_ALLOW_HEADERS) {
                hdr.insert(ACCESS_CONTROL_ALLOW_HEADERS, self.allow_headers.clone());
            }

            if !hdr.contains_key(ACCESS_CONTROL_MAX_AGE) {
                hdr.insert(ACCESS_CONTROL_MAX_AGE, self.max_age.clone());
            }
        } else {
            // This only to the actual response
            if !hdr.contains_key(ACCESS_CONTROL_EXPOSE_HEADERS) {
                hdr.insert(ACCESS_CONTROL_EXPOSE_HEADERS, self.expose_headers.clone());
            }
        }

        // These are sent out always
        if !hdr.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN) {
            hdr.insert(ACCESS_CONTROL_ALLOW_ORIGIN, self.allow_origin.clone());
        }

        if !hdr.contains_key(VARY) {
            hdr.insert(VARY, self.vary.clone());
        }
    }

    /// Default response for OPTIONS request
    fn default_preflight_response(&self) -> Response {
        let mut response = Response::new(Body::empty());
        let hdr = response.headers_mut();
        hdr.insert(ACCESS_CONTROL_ALLOW_METHODS, self.allow_methods.clone());
        hdr.insert(ACCESS_CONTROL_ALLOW_HEADERS, self.allow_headers.clone());
        hdr.insert(ACCESS_CONTROL_MAX_AGE, self.max_age.clone());
        hdr.insert(ACCESS_CONTROL_ALLOW_ORIGIN, self.allow_origin.clone());
        hdr.insert(VARY, self.vary.clone());
        response
    }
}

/// Returns the value of the header if it's present exactly once
fn single_header_value<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a [u8]> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    values.next().is_none().then_some(value.as_bytes())
}

fn is_valid_preflight_response(response: &Response) -> bool {
    // Must be a success
    if !response.status().is_success() {
        return false;
    }

    // OPTIONS response should have no body
    if response.body().size_hint().exact() != Some(0) {
        return false;
    }

    // There should be at least one CORS header
    if !response
        .headers()
        .keys()
        .any(|x| OPTIONS_CORS_HEADERS.contains(x))
    {
        return false;
    }

    true
}

/// Checks if the response is a definitive answer from the canister itself, i.e. not
/// an error generated by the gateway (e.g. policy, body size or timeout errors) or
/// by the upstream (e.g. canister not found), and not a transient failure.
/// Only such responses can be used to conclude that the canister doesn't support CORS.
fn is_definitive_canister_response(response: &Response) -> bool {
    // Generated by the gateway, the error is injected into extensions
    if response.extensions().get::<ErrorCause>().is_some() {
        return false;
    }

    // Set by the HTTP->IC handler only, so the response went through the canister
    if response.extensions().get::<IcResponseStatus>().is_none() {
        return false;
    }

    // Could be transient
    let status = response.status();
    !(status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS)
}

pub async fn middleware(
    State(state): State<Arc<CorsStateHttp>>,
    request: Request,
    next: Next,
) -> impl IntoResponse {
    let canister_id = request.extensions().get::<CanisterId>().copied();
    let method = request.method().clone();

    // If there's no canister id - just return default response or pass it forward
    let Some(canister_id) = canister_id else {
        if method == Method::OPTIONS {
            // Return our standard preflight response
            return state.default_preflight_response();
        }

        let mut response = next.run(request).await;
        // Apply relevant CORS headers to non-preflight response
        state.apply_cors(&method, &mut response);
        return response;
    };

    // Only well-formed preflights get a cached verdict
    let invalid_key = state.invalid_key(canister_id, &request);

    // If the canister is known to answer this preflight incorrectly - respond with ours
    if let Some(k) = &invalid_key
        && state.invalid_canisters.contains_key(k)
    {
        return state.default_preflight_response();
    }

    // Pass the request further
    let mut response = next.run(request).await;

    // If the request was OPTIONS but we didn't get a valid response,
    // return our own response with default headers set.
    if method == Method::OPTIONS && !is_valid_preflight_response(&response) {
        // Remember the verdict only if it was the canister that answered, otherwise
        // anyone could disable the passthrough for a canister with a single failing request.
        if let Some(k) = invalid_key
            && is_definitive_canister_response(&response)
        {
            state.invalid_canisters.insert(k, ());
        }

        return state.default_preflight_response();
    }

    state.apply_cors(&method, &mut response);
    response
}

pub fn layer(max_age: Duration, allow_origin: Vec<HeaderValue>) -> CorsLayer {
    let mut layer = CorsLayer::new()
        .expose_headers(EXPOSE_HEADERS)
        .allow_headers(ALLOW_HEADERS)
        .max_age(max_age);

    if allow_origin.len() == 1 && allow_origin[0] == "*" {
        layer = layer.allow_origin(Any);
    } else {
        layer = layer.allow_origin(allow_origin);
    }

    layer
}

#[cfg(test)]
mod test {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use axum::{Router, body::Body, middleware::from_fn_with_state};
    use bytes::Bytes;
    use http::StatusCode;
    use http_body_util::BodyExt;
    use ic_bn_lib::{hval, principal};
    use ic_http_gateway_protocol::{HttpGatewayResponseMetadata, StreamingCallbackCount};
    use tower::ServiceExt;

    use fqdn::fqdn;
    use http::header::{ACCESS_CONTROL_REQUEST_HEADERS, AUTHORIZATION, HOST};

    use crate::routing::{
        RequestType,
        domain::Domain,
        error_cause::{CanisterError, ClientError},
    };

    /// Response like the one the HTTP->IC handler produces when the canister answered
    fn canister_response(status: StatusCode) -> Response {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = status;
        resp.extensions_mut().insert(IcResponseStatus {
            streaming: false,
            metadata: HttpGatewayResponseMetadata {
                upgraded_to_update_call: false,
                response_verification_version: None,
                streamed_with_unverified_callbacks: false,
                streaming_callbacks: StreamingCallbackCount::default(),
                internal_error: None,
            },
        });
        resp
    }

    const ORIGIN_GOOD: &str = "https://good.example";
    const ORIGIN_EVIL: &str = "https://evil.example";

    /// Preflight request like the one a browser sends
    fn preflight_request(
        canister_id: CanisterId,
        path: &str,
        origin: &'static str,
        body: &'static str,
    ) -> Request {
        let mut req = Request::new(Body::from(body));
        *req.method_mut() = Method::OPTIONS;
        *req.uri_mut() = path.parse().unwrap();
        req.headers_mut()
            .insert(ORIGIN, HeaderValue::from_static(origin));
        req.headers_mut()
            .insert(ACCESS_CONTROL_REQUEST_METHOD, hval!("POST"));
        req.extensions_mut().insert(canister_id);
        req
    }

    fn options_request(canister_id: CanisterId, path: &str) -> Request {
        preflight_request(canister_id, path, ORIGIN_GOOD, "")
    }

    /// Checks if the browser-like preflight to the given path is marked as invalid
    fn is_marked(s: &CorsStateHttp, canister_id: CanisterId, path: &str) -> bool {
        s.invalid_key(canister_id, &options_request(canister_id, path))
            .is_some_and(|k| s.invalid_canisters.contains_key(&k))
    }

    fn state() -> Arc<CorsStateHttp> {
        Arc::new(
            CorsStateHttp::new(
                10,
                Duration::from_mins(10),
                vec![hval!("*")],
                Duration::from_hours(2),
            )
            .unwrap(),
        )
    }

    /// Failing preflights that weren't answered by the canister itself (gateway or upstream
    /// errors, transient failures) must not disable the passthrough for that canister.
    #[tokio::test]
    async fn test_cors_invalid_cache_not_poisoned_by_errors() {
        let canister_id = CanisterId(principal!("aaaaa-aa"));

        let errors: Vec<Box<dyn Fn() -> Response + Send + Sync>> = vec![
            // Gateway-side policy / request errors
            Box::new(|| ErrorCause::Denylisted.into_response()),
            Box::new(|| {
                ErrorCause::Client(ClientError::DomainCanisterMismatch(principal!("aaaaa-aa")))
                    .into_response()
            }),
            Box::new(|| ErrorCause::Client(ClientError::BodyTooLarge).into_response()),
            Box::new(|| ErrorCause::Client(ClientError::BodyTimeout).into_response()),
            // Upstream says there's no such canister: the handler injects both the error & IC status
            Box::new(|| {
                let mut r = canister_response(StatusCode::OK);
                let mut e = ErrorCause::Canister(CanisterError::NotFound(None)).into_response();
                e.extensions_mut()
                    .insert(r.extensions_mut().remove::<IcResponseStatus>().unwrap());
                e
            }),
            // Not from the canister at all
            Box::new(|| StatusCode::METHOD_NOT_ALLOWED.into_response()),
            // Transient failures from the canister
            Box::new(|| canister_response(StatusCode::INTERNAL_SERVER_ERROR)),
            Box::new(|| canister_response(StatusCode::SERVICE_UNAVAILABLE)),
            Box::new(|| canister_response(StatusCode::TOO_MANY_REQUESTS)),
        ];

        for (i, error) in errors.into_iter().enumerate() {
            let s = state();
            let error = Arc::new(error);

            let router = Router::new()
                .fallback(move || {
                    let error = error.clone();
                    async move { error() }
                })
                .layer(from_fn_with_state(s.clone(), middleware));

            // The client still gets our default preflight response
            let resp = router
                .oneshot(options_request(canister_id, "/api"))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "case {i}");
            assert_eq!(
                resp.headers().get(ACCESS_CONTROL_ALLOW_METHODS).unwrap(),
                s.allow_methods,
                "case {i}"
            );

            // But the canister isn't marked as invalid
            assert!(!is_marked(&s, canister_id, "/api"), "case {i}");
            s.invalid_canisters.run_pending_tasks();
            assert_eq!(s.invalid_canisters.entry_count(), 0, "case {i}");
        }
    }

    /// A canister that doesn't answer the preflight on one path keeps getting its
    /// preflights forwarded on the other paths.
    #[tokio::test]
    async fn test_cors_invalid_cache_scoped_to_path() {
        let canister_id = CanisterId(principal!("aaaaa-aa"));
        let s = state();

        // Canister supports preflights only on /api
        let router = Router::new()
            .fallback(|req: Request| async move {
                if req.uri().path() == "/api" {
                    let mut resp = canister_response(StatusCode::NO_CONTENT);
                    resp.headers_mut()
                        .insert(ACCESS_CONTROL_ALLOW_HEADERS, hval!("authorization"));
                    resp.headers_mut()
                        .insert(ACCESS_CONTROL_ALLOW_CREDENTIALS, hval!("true"));
                    resp
                } else {
                    canister_response(StatusCode::NOT_FOUND)
                }
            })
            .layer(from_fn_with_state(s.clone(), middleware));

        // Preflight to an unsupported path gets marked
        let resp = router
            .clone()
            .oneshot(options_request(canister_id, "/other"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(is_marked(&s, canister_id, "/other"));
        assert!(!is_marked(&s, canister_id, "/api"));

        // ...while the supported path still reaches the canister and returns its headers
        let resp = router
            .oneshot(options_request(canister_id, "/api"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers().get(ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
            "authorization"
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .unwrap(),
            "true"
        );
    }

    /// Only well-formed preflights without a body produce a verdict, and it's reused only for
    /// identical preflights. Otherwise a client could get some request to a path rejected by the
    /// canister (a bare `OPTIONS`, one with a body or duplicate headers, a preflight from an origin,
    /// with a query or for a host that the canister doesn't allow) and make the gateway answer
    /// the real preflights to that path instead.
    #[tokio::test]
    async fn test_cors_invalid_cache_only_from_identical_preflights() {
        let canister_id = CanisterId(principal!("aaaaa-aa"));
        let s = state();
        let calls = Arc::new(AtomicUsize::new(0));

        // Canister answers only proper preflights from the good origin
        let calls_canister = calls.clone();
        let router = Router::new()
            .fallback(move |req: Request| {
                let calls = calls_canister.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);

                    let hdr = req.headers();
                    let ok = hdr.get_all(ORIGIN).iter().eq([ORIGIN_GOOD])
                        && hdr.get_all(ACCESS_CONTROL_REQUEST_METHOD).iter().count() == 1
                        && hdr.get(HOST).is_none_or(|x| x != "other.example")
                        && !hdr.contains_key(AUTHORIZATION)
                        && req.uri().query() != Some("mode=unsupported")
                        && req
                            .into_body()
                            .collect()
                            .await
                            .unwrap()
                            .to_bytes()
                            .is_empty();

                    if !ok {
                        return canister_response(StatusCode::FORBIDDEN);
                    }

                    let mut resp = canister_response(StatusCode::NO_CONTENT);
                    resp.headers_mut().insert(
                        ACCESS_CONTROL_ALLOW_ORIGIN,
                        HeaderValue::from_static(ORIGIN_GOOD),
                    );
                    resp.headers_mut()
                        .insert(ACCESS_CONTROL_ALLOW_HEADERS, hval!("authorization"));
                    resp
                }
            })
            .layer(from_fn_with_state(s.clone(), middleware));

        let mut bare = options_request(canister_id, "/api");
        bare.headers_mut().clear();

        let mut dup_origin = options_request(canister_id, "/api");
        dup_origin
            .headers_mut()
            .append(ORIGIN, HeaderValue::from_static(ORIGIN_EVIL));

        let mut dup_method = options_request(canister_id, "/api");
        dup_method
            .headers_mut()
            .append(ACCESS_CONTROL_REQUEST_METHOD, hval!("PUT"));

        let mut other_host = options_request(canister_id, "/api");
        other_host
            .headers_mut()
            .insert(HOST, hval!("other.example"));

        let mut credentials = options_request(canister_id, "/api");
        credentials
            .headers_mut()
            .insert(AUTHORIZATION, hval!("Bearer invalid"));

        for (name, req) in [
            ("bare OPTIONS", bare),
            (
                "preflight with a body",
                preflight_request(canister_id, "/api", ORIGIN_GOOD, "x"),
            ),
            ("preflight with two origins", dup_origin),
            ("preflight with two methods", dup_method),
            // These are well-formed, so they get their own verdicts
            (
                "preflight from a disallowed origin",
                preflight_request(canister_id, "/api", ORIGIN_EVIL, ""),
            ),
            (
                "preflight with a disallowed query",
                options_request(canister_id, "/api?mode=unsupported"),
            ),
            ("preflight for a disallowed host", other_host),
            ("preflight with invalid credentials", credentials),
        ] {
            // Rejected by the canister, so the client gets the default preflight response
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{name}");
            assert_eq!(
                resp.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
                "*",
                "{name}"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 8);

        // Only the well-formed preflights got a verdict
        s.invalid_canisters.run_pending_tasks();
        assert_eq!(s.invalid_canisters.entry_count(), 4);

        // The real preflights still reach the canister and get its answer
        for _ in 0..2 {
            let resp = router
                .clone()
                .oneshot(options_request(canister_id, "/api"))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT);
            assert_eq!(
                resp.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
                ORIGIN_GOOD
            );
            assert_eq!(
                resp.headers().get(ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
                "authorization"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 10);

        // The rejected preflight is now answered without asking the canister again
        let resp = router
            .oneshot(preflight_request(canister_id, "/api", ORIGIN_EVIL, ""))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 10);
    }

    #[test]
    fn test_invalid_key() {
        let s = state();
        let canister_id = CanisterId(principal!("aaaaa-aa"));
        let key = |req: Request| s.invalid_key(canister_id, &req);

        let base = key(options_request(canister_id, "/api")).unwrap();
        // Identical preflights share the verdict
        assert_eq!(key(options_request(canister_id, "/api")), Some(base));

        // The request id isn't forwarded to the canister
        let mut req = options_request(canister_id, "/api");
        req.headers_mut()
            .insert(X_REQUEST_ID, hval!("f00bfb1c-0d43-4d2c-9a5a-3a1f3d3c1e0b"));
        assert_eq!(key(req), Some(base));

        // Anything that differs gets its own verdict
        let mut other = vec![
            key(options_request(canister_id, "/other")).unwrap(),
            key(preflight_request(canister_id, "/api", ORIGIN_EVIL, "")).unwrap(),
        ];

        let mut req = options_request(canister_id, "/api");
        req.headers_mut()
            .insert(ACCESS_CONTROL_REQUEST_METHOD, hval!("PUT"));
        other.push(key(req).unwrap());

        let mut req = options_request(canister_id, "/api");
        req.headers_mut()
            .insert(ACCESS_CONTROL_REQUEST_HEADERS, hval!("authorization"));
        other.push(key(req).unwrap());

        other.push(key(options_request(canister_id, "/api?foo=bar")).unwrap());

        // The port that the canister gets in `Host`, also when it comes from the URI alone
        // (HTTP/2 `:authority` or an absolute-form request)
        for uri in ["http://foo.example:8443/api", "http://foo.example:1234/api"] {
            let mut req = options_request(canister_id, "/api");
            *req.uri_mut() = uri.parse().unwrap();
            other.push(key(req).unwrap());
        }
        // ...but not without one
        let mut req = options_request(canister_id, "/api");
        *req.uri_mut() = "http://foo.example/api".parse().unwrap();
        assert_eq!(key(req), Some(base));

        // The client's country that the canister gets in `X-Country-Code`
        for country in ["CH", "US"] {
            let mut req = options_request(canister_id, "/api");
            req.extensions_mut()
                .insert(CountryCode(country.try_into().unwrap()));
            other.push(key(req).unwrap());
        }

        // Any other forwarded header
        for (name, value) in [
            (HOST, "other.example"),
            (AUTHORIZATION, "Bearer foo"),
            (COOKIE, "session=foo"),
            (USER_AGENT, "foo"),
            (HeaderName::from_static("x-real-ip"), "1.2.3.4"),
        ] {
            let mut req = options_request(canister_id, "/api");
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            other.push(key(req).unwrap());
        }

        // Authority & verification mode
        for (authority, verify) in [
            ("foo.example", true),
            ("foo.example", false),
            ("bar.example", true),
        ] {
            let mut req = options_request(canister_id, "/api");
            req.extensions_mut().insert(Arc::new(RequestCtx {
                authority: fqdn!(authority),
                domain: Domain {
                    name: fqdn!(authority),
                    custom: false,
                    http: true,
                    api: true,
                },
                verify,
                request_type: RequestType::default(),
            }));
            other.push(key(req).unwrap());
        }

        assert!(other.iter().all(|x| *x != base));
        assert!(other.iter().all_unique());

        // Not a well-formed bodyless preflight
        for header in [ORIGIN, ACCESS_CONTROL_REQUEST_METHOD] {
            let mut req = options_request(canister_id, "/api");
            req.headers_mut().remove(&header);
            assert_eq!(key(req), None, "no {header}");

            let mut req = options_request(canister_id, "/api");
            req.headers_mut().append(&header, hval!("foo"));
            assert_eq!(key(req), None, "two {header}");
        }

        let mut req = options_request(canister_id, "/api");
        *req.method_mut() = Method::GET;
        assert_eq!(key(req), None);

        assert_eq!(
            key(preflight_request(canister_id, "/api", ORIGIN_GOOD, "x")),
            None
        );
    }

    #[test]
    fn test_is_definitive_canister_response() {
        assert!(is_definitive_canister_response(&canister_response(
            StatusCode::OK
        )));
        assert!(is_definitive_canister_response(&canister_response(
            StatusCode::NOT_FOUND
        )));
        assert!(is_definitive_canister_response(&canister_response(
            StatusCode::METHOD_NOT_ALLOWED
        )));

        assert!(!is_definitive_canister_response(&canister_response(
            StatusCode::BAD_GATEWAY
        )));
        assert!(!is_definitive_canister_response(
            &StatusCode::OK.into_response()
        ));

        let mut r = canister_response(StatusCode::BAD_REQUEST);
        r.extensions_mut().insert(ErrorCause::Denylisted);
        assert!(!is_definitive_canister_response(&r));
    }

    #[tokio::test]
    async fn test_cors_http() {
        let s = Arc::new(
            CorsStateHttp::new(
                10,
                Duration::from_mins(10),
                vec![hval!("foo"), hval!("bar")],
                Duration::from_hours(2),
            )
            .unwrap(),
        );

        assert_eq!(s.allow_methods, "HEAD, GET, POST, PUT, DELETE, PATCH");
        assert_eq!(
            s.allow_headers,
            "user-agent, dnt, if-none-match, if-modified-since, cache-control, content-type, range, cookie, x-requested-with, x-ic-canister-id, x-oc-jwt, x-oc-api-key"
        );
        assert_eq!(s.allow_origin, "foo, bar");
        assert_eq!(
            s.expose_headers,
            "accept-ranges, content-length, content-range, x-request-id, x-ic-canister-id"
        );
        assert_eq!(s.max_age, "7200");
        assert_eq!(
            s.vary,
            "origin, access-control-request-method, access-control-request-headers"
        );

        let canister_id = CanisterId(principal!("aaaaa-aa"));

        // Check that the existing response headers are not overridden
        let router = Router::new()
            .fallback(|req: Request| async move {
                let mut resp = Response::new(Body::empty());

                if req.method() == Method::OPTIONS {
                    resp.headers_mut()
                        .insert(ACCESS_CONTROL_ALLOW_HEADERS, hval!("foo"));
                    resp.headers_mut()
                        .insert(ACCESS_CONTROL_ALLOW_METHODS, hval!("baz"));
                    resp.headers_mut()
                        .insert(ACCESS_CONTROL_MAX_AGE, hval!("1234"));
                } else {
                    resp.headers_mut()
                        .insert(ACCESS_CONTROL_EXPOSE_HEADERS, hval!("bar"));
                }

                resp.headers_mut()
                    .insert(ACCESS_CONTROL_ALLOW_ORIGIN, hval!("foobar.com"));
                resp.headers_mut().insert(VARY, hval!("vary"));

                resp
            })
            .layer(from_fn_with_state(s.clone(), middleware));

        // For preflight
        let mut req = Request::new(Body::empty());
        *req.method_mut() = Method::OPTIONS;
        req.extensions_mut().insert(canister_id);
        let resp = router.clone().oneshot(req).await.unwrap();

        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_HEADERS)
                .unwrap()
                .to_str()
                .unwrap(),
            "foo"
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap()
                .to_str()
                .unwrap(),
            "baz"
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_MAX_AGE)
                .unwrap()
                .to_str()
                .unwrap(),
            "1234"
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            "foobar.com"
        );
        assert_eq!(resp.headers().get(VARY).unwrap().to_str().unwrap(), "vary");

        // For normal request
        let req = Request::new(Body::empty());
        let resp = router.oneshot(req).await.unwrap();

        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_EXPOSE_HEADERS)
                .unwrap()
                .to_str()
                .unwrap(),
            "bar"
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            "foobar.com"
        );
        assert_eq!(resp.headers().get(VARY).unwrap().to_str().unwrap(), "vary");

        // Check that default headers are added
        let router = Router::new()
            .fallback(|| async { "foo" })
            .layer(from_fn_with_state(s.clone(), middleware));

        // For preflight w/o canister
        let mut req = Request::new(Body::empty());
        *req.method_mut() = Method::OPTIONS;
        let resp = router.clone().oneshot(req).await.unwrap();

        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_HEADERS)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_headers.to_str().unwrap()
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_methods.to_str().unwrap(),
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_MAX_AGE)
                .unwrap()
                .to_str()
                .unwrap(),
            s.max_age,
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_origin,
        );
        assert_eq!(resp.headers().get(VARY).unwrap().to_str().unwrap(), s.vary);
        assert!(resp.headers().get(ACCESS_CONTROL_EXPOSE_HEADERS).is_none());

        // For preflight with canister
        let mut req = Request::new(Body::empty());
        *req.method_mut() = Method::OPTIONS;
        req.extensions_mut().insert(canister_id);
        let resp = router.oneshot(req).await.unwrap();

        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_HEADERS)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_headers.to_str().unwrap()
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_methods.to_str().unwrap(),
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_MAX_AGE)
                .unwrap()
                .to_str()
                .unwrap(),
            s.max_age,
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_origin,
        );
        assert_eq!(resp.headers().get(VARY).unwrap().to_str().unwrap(), s.vary);
        assert!(resp.headers().get(ACCESS_CONTROL_EXPOSE_HEADERS).is_none());

        // For normal request w/o canister
        let router = Router::new()
            .fallback(|| async { "foo" })
            .layer(from_fn_with_state(s.clone(), middleware));

        let req = Request::new(Body::empty());
        let resp = router.clone().oneshot(req).await.unwrap();

        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_EXPOSE_HEADERS)
                .unwrap()
                .to_str()
                .unwrap(),
            s.expose_headers.to_str().unwrap()
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_origin,
        );
        assert_eq!(resp.headers().get(VARY).unwrap().to_str().unwrap(), s.vary);
        assert!(resp.headers().get(ACCESS_CONTROL_ALLOW_METHODS).is_none());
        assert!(resp.headers().get(ACCESS_CONTROL_ALLOW_HEADERS).is_none());
        assert!(resp.headers().get(ACCESS_CONTROL_MAX_AGE).is_none());

        // For normal request with canister
        let router = Router::new()
            .fallback(|| async { "foo" })
            .layer(from_fn_with_state(s.clone(), middleware));

        let mut req = Request::new(Body::empty());
        req.extensions_mut().insert(canister_id);
        let resp = router.oneshot(req).await.unwrap();

        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_EXPOSE_HEADERS)
                .unwrap()
                .to_str()
                .unwrap(),
            s.expose_headers.to_str().unwrap()
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_origin,
        );
        assert_eq!(resp.headers().get(VARY).unwrap().to_str().unwrap(), s.vary);
        assert!(resp.headers().get(ACCESS_CONTROL_ALLOW_METHODS).is_none());
        assert!(resp.headers().get(ACCESS_CONTROL_ALLOW_HEADERS).is_none());
        assert!(resp.headers().get(ACCESS_CONTROL_MAX_AGE).is_none());

        // Check that default response is sent for OPTIONS request if the canister returns incorrect response
        let router = Router::new()
            .fallback(|| async { canister_response(StatusCode::METHOD_NOT_ALLOWED) })
            .layer(from_fn_with_state(s.clone(), middleware));

        let resp = router
            .oneshot(options_request(canister_id, "/"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Make sure the canister is marked as invalid
        assert!(is_marked(&s, canister_id, "/"));

        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_HEADERS)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_headers.to_str().unwrap()
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_methods.to_str().unwrap(),
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_MAX_AGE)
                .unwrap()
                .to_str()
                .unwrap(),
            s.max_age,
        );
        assert_eq!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap()
                .to_str()
                .unwrap(),
            s.allow_origin,
        );
        assert_eq!(resp.headers().get(VARY).unwrap().to_str().unwrap(), s.vary);
        assert!(resp.headers().get(ACCESS_CONTROL_EXPOSE_HEADERS).is_none());
    }

    #[test]
    fn test_is_valid_preflight_response() {
        // Check ok
        let mut r = Response::new(Body::empty());
        r.headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_HEADERS, hval!("foo"));
        assert!(
            is_valid_preflight_response(&r),
            "Expected valid preflight response, but it was invalid"
        );

        // Check no headers
        let r = Response::new(Body::empty());
        assert!(
            !is_valid_preflight_response(&r),
            "Expected invalid preflight response due to missing headers, but it was valid"
        );

        // Check non-empty body
        let mut r = Response::new(Body::new(http_body_util::Full::new(Bytes::from_static(
            b"foo",
        ))));
        r.headers_mut()
            .insert(ACCESS_CONTROL_ALLOW_HEADERS, hval!("foo"));
        assert!(
            !is_valid_preflight_response(&r),
            "Expected invalid preflight response due to non-empty body, but it was valid"
        );

        // Check bad status
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        assert!(
            !is_valid_preflight_response(&r),
            "Expected invalid preflight response due to non-success status code, but it was valid"
        );
    }
}
