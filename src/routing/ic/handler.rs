use std::{sync::Arc, time::Duration};

use axum::{
    Extension,
    extract::{Request, State},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{
        ACCESS_CONTROL_ALLOW_CREDENTIALS, ALT_SVC, CACHE_CONTROL, CONNECTION,
        CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY_REPORT_ONLY, ETAG, EXPIRES, FORWARDED,
        HOST, LAST_MODIFIED, LINK, LOCATION, PROXY_AUTHENTICATE, REFERRER_POLICY, SET_COOKIE,
        WWW_AUTHENTICATE,
    },
};
use ic_bn_lib::{
    geoip::CountryCode,
    hname,
    http::{
        Error as HttpError,
        body::buffer_body,
        headers::{X_FORWARDED_HOST, X_REQUEST_ID},
        middleware::RequestId,
        server::conn::ConnInfo,
    },
};
use ic_http_gateway_protocol::{CanisterRequest, HttpGatewayClient, HttpGatewayRequestArgs};
use tokio::time::timeout;

use super::{BNRequestMetadata, BNResponseMetadata};
use crate::routing::{
    CanisterId, RequestCtx,
    error_cause::{BackendError, CanisterError, ErrorCause},
    ic::{
        IcResponseStatus, UnverifiedResponse,
        http_service::{CONTEXT, Context},
    },
    middleware::validate::authority_port,
};

/// Client's country code from the GeoIP lookup
pub const X_COUNTRY_CODE: HeaderName = hname!("x-country-code");

/// Response headers that make the browser do more than render the body.
/// v1 certifies only the body, and an unverified response nothing at all, so whoever answers
/// the query (an API boundary node or a replica) could add these to the response on the dapp's
/// origin. With `--ic-strip-uncertified-headers` they're removed from the responses whose
/// headers aren't certified, see `strip_unsafe_headers()`. It's opt-in, since dapps that certify
/// their responses with v1 might depend on them.
/// The HTTP gateway library already rejects v1 redirects and drops their `Cache-Control`.
const UNSAFE_HEADERS: [HeaderName; 18] = [
    // Set cookies on the dapp's origin
    SET_COOKIE,
    hname!("set-cookie2"),
    // Navigate elsewhere
    hname!("refresh"),
    LOCATION,
    // Wipe the origin's storage, cookies & service workers
    hname!("clear-site-data"),
    // Prompt for credentials (with a 401 or 407)
    WWW_AUTHENTICATE,
    PROXY_AUTHENTICATE,
    // Load (`preload`, `modulepreload`) or prerender other resources
    LINK,
    hname!("speculation-rules"),
    // Widen the scope of a service worker
    hname!("service-worker-allowed"),
    // Point the origin's later connections or reports elsewhere
    ALT_SVC,
    hname!("nel"),
    hname!("report-to"),
    hname!("reporting-endpoints"),
    // Only reports, so it does nothing but send the page's URLs elsewhere
    CONTENT_SECURITY_POLICY_REPORT_ONLY,
    // Keep the response in the browser's cache after the canister has changed it
    // (the library drops `Cache-Control` for the same reason), also with the freshness
    // that the browser derives from the age of the last modification
    EXPIRES,
    LAST_MODIFIED,
    // Have the browser or a cache take a stored body for the one that a later (certified)
    // response with the same validator stands for
    ETAG,
];

/// Headers that tell the CDNs how to cache the response, taking precedence over `Cache-Control`
/// (RFC 9213 and vendor-specific ones). With `--ic-strip-uncertified-headers` they're removed
/// from the responses whose headers aren't certified, like `Expires`. They're always removed from
/// the unverified responses, which no cache may store.
const CDN_CACHE_HEADERS: [HeaderName; 7] = [
    hname!("cdn-cache-control"),
    hname!("cloudflare-cdn-cache-control"),
    hname!("vercel-cdn-cache-control"),
    hname!("netlify-cdn-cache-control"),
    hname!("surrogate-control"),
    // Akamai, can override even `no-store` (e.g. `!no-store, max-age=86400`)
    hname!("edge-control"),
    // NGINX
    hname!("x-accel-expires"),
];

/// Headers through which a response tells a reverse proxy in front of the gateway to serve
/// something else instead (an internal location, a local file). Whoever sends the response,
/// be it the canister itself, mustn't control the operator's proxy, so they're removed from
/// every response of a canister, certified or not (see `sanitize_headers()`).
const PROXY_CONTROL_HEADERS: [HeaderName; 3] = [
    // NGINX
    hname!("x-accel-redirect"),
    // Apache (mod_xsendfile), lighttpd
    hname!("x-sendfile"),
    hname!("x-lighttpd-send-file"),
];

/// `Referrer-Policy` values that send the page's full URL to other origins
const LEAKY_REFERRER_POLICIES: [&str; 2] = ["unsafe-url", "no-referrer-when-downgrade"];

/// Removes `Referrer-Policy` from a response that was verified with v1 if it has any of
/// [`LEAKY_REFERRER_POLICIES`]. Without it the browser uses its own (safe) default,
/// while the more restrictive policies are kept.
fn strip_leaky_referrer_policy(headers: &mut HeaderMap) {
    let leaky = headers.get_all(REFERRER_POLICY).iter().any(|v| {
        v.to_str().map_or(true, |v| {
            v.split(',').any(|x| {
                LEAKY_REFERRER_POLICIES
                    .iter()
                    .any(|y| x.trim().eq_ignore_ascii_case(y))
            })
        })
    });

    if leaky {
        headers.remove(REFERRER_POLICY);
    }
}

/// Directives of `Content-Security-Policy` that send reports elsewhere:
/// `report-uri` to the URL it gives, `report-to` to an endpoint the response defines
const CSP_REPORT_DIRECTIVES: [&str; 2] = ["report-uri", "report-to"];

/// Whether the CSP directive is one of [`CSP_REPORT_DIRECTIVES`]
fn is_csp_report_directive(directive: &str) -> bool {
    let name = directive
        .split_ascii_whitespace()
        .next()
        .unwrap_or_default();
    CSP_REPORT_DIRECTIVES
        .iter()
        .any(|x| name.eq_ignore_ascii_case(x))
}

/// Removes the reporting directives (see [`CSP_REPORT_DIRECTIVES`]) from the
/// `Content-Security-Policy` headers of a response that was verified with v1.
/// The rest of the policy only restricts what the page can do, so it's kept, but its reports
/// would send the page's URLs to wherever the uncertified header points.
/// A value that isn't valid text, or that has nothing left, is removed.
fn strip_csp_report_directives(headers: &mut HeaderMap) {
    let values = headers
        .get_all(CONTENT_SECURITY_POLICY)
        .iter()
        .filter_map(|v| {
            // A header value can have several policies, separated by commas
            let policies = v
                .to_str()
                .ok()?
                .split(',')
                .map(|policy| {
                    policy
                        .split(';')
                        .filter(|x| !x.trim().is_empty() && !is_csp_report_directive(x))
                        .map(str::trim)
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|policy| !policy.is_empty())
                .collect::<Vec<_>>();

            (!policies.is_empty())
                .then(|| HeaderValue::from_str(&policies.join(", ")).ok())
                .flatten()
        })
        .collect::<Vec<_>>();

    headers.remove(CONTENT_SECURITY_POLICY);
    for v in values {
        headers.append(CONTENT_SECURITY_POLICY, v);
    }
}

/// Whether a response was verified with v1, which doesn't certify the status code or headers
fn verified_with_v1(status: &IcResponseStatus) -> bool {
    status
        .metadata
        .response_verification_version
        .is_some_and(|v| v < 2)
}

/// Removes the headers with side effects in the browser (see [`UNSAFE_HEADERS`]),
/// the CSP reporting directives and a leaky referrer policy from a response whose headers
/// aren't certified: one verified with v1 or an unverified query response.
/// Only done with `--ic-strip-uncertified-headers`, see `sanitize_headers()`.
/// The headers that can't be removed or sanitized without breaking the dapp
/// (e.g. `Content-Type`) stay uncertified. Only rejecting such responses protects them:
/// `--ic-min-response-verification-version 2` for v1, `--ic-reject-unverified-responses`
/// for the unverified ones.
fn strip_unsafe_headers(headers: &mut HeaderMap) {
    for name in UNSAFE_HEADERS.iter().chain(&CDN_CACHE_HEADERS) {
        headers.remove(name);
    }

    strip_csp_report_directives(headers);
    strip_leaky_referrer_policy(headers);
}

/// Removes the headers that mustn't come uncertified (see `strip_unsafe_headers()`) from
/// a response that was verified with v1. If it answers a preflight (`OPTIONS`), also its
/// `Access-Control-Allow-Credentials`: the canister's body might be the same for everyone,
/// but a forged permission would let another origin send credentialed requests that a preflight
/// guards (e.g. a JSON `POST` that makes an update call on the user's behalf).
fn strip_v1_headers(headers: &mut HeaderMap, preflight: bool) {
    strip_unsafe_headers(headers);

    if preflight {
        headers.remove(ACCESS_CONTROL_ALLOW_CREDENTIALS);
    }
}

/// Removes the headers of a canister's response that the gateway mustn't pass on as they came.
/// From every response, certified or not: those that control a reverse proxy in front of
/// the gateway (see [`PROXY_CONTROL_HEADERS`]) and `Connection`, which is hop-by-hop. A proxy
/// further on would drop the headers that it lists, e.g. `Cache-Control` or those that
/// the gateway adds afterwards (`Strict-Transport-Security`).
/// Then, depending on the [`Verdict`] the response got, the ones its certification doesn't cover:
/// - verified with v1 on a domain that requires verification: the headers with side effects
///   (see `strip_v1_headers()`), only if `strip_uncertified` (`--ic-strip-uncertified-headers`)
/// - unverified query response: the same headers & `Access-Control-Allow-Credentials`,
///   only if `strip_uncertified`. Those of an update call reply are certified, even if a part
///   of its body was fetched with unverified queries afterwards.
///   Whatever the options, no cache may store an unverified response.
fn sanitize_headers(
    headers: &mut HeaderMap,
    verdict: Verdict,
    status: &IcResponseStatus,
    verify: bool,
    strip_uncertified: bool,
    preflight: bool,
) {
    for name in PROXY_CONTROL_HEADERS.iter().chain([&CONNECTION]) {
        headers.remove(name);
    }

    match verdict {
        Verdict::Serve => {
            // On certified domains, don't let the uncertified headers of a v1 response
            // have side effects in the browser
            if strip_uncertified && verify && verified_with_v1(status) {
                strip_v1_headers(headers, preflight);
            }
        }

        Verdict::ServeUnverified => {
            if strip_uncertified && !status.metadata.upgraded_to_update_call {
                strip_unsafe_headers(headers);
                // Unlike a certified one, the body might be specific to the user,
                // so other origins mustn't be allowed to read it with the user's credentials
                headers.remove(ACCESS_CONTROL_ALLOW_CREDENTIALS);
            }

            // Nor may the browser or any downstream cache store it
            for name in &CDN_CACHE_HEADERS {
                headers.remove(name);
            }
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }

        Verdict::Reject => {}
    }
}

/// Whether a response is a partial one verified with v1: a 206 response to an explicit range
/// request, which the HTTP gateway library returns as it came.
/// v1 certifies only the body, but neither the status code nor `Content-Range`,
/// so v1 responses can't be partial. Otherwise a certified body could be relabeled as some
/// range of the asset. A legitimate v1 partial response can't exist anyway, as v1 certifies
/// a single full-body hash per path, so these are always rejected on domains that require
/// verification.
/// The library itself doesn't assemble a range-streamed response (from a 206 response to a
/// request without `Range`) out of a v1 response: it takes the ranges only from
/// a `Content-Range` that v2 certifies, so a v1 response is never streamed.
fn partial_v1_response(status: &IcResponseStatus, http_status: StatusCode) -> bool {
    verified_with_v1(status) && http_status == StatusCode::PARTIAL_CONTENT
}

/// Whether a response can be served on a domain that requires verification.
/// Only enforced with `--ic-reject-unverified-responses`, except for the v1 partial responses
/// (see `partial_v1_response()`) that are always rejected.
fn response_verified(status: &IcResponseStatus, http_status: StatusCode) -> bool {
    // Verified by the HTTP gateway library, but not a v1 partial response
    (status.metadata.response_verification_version.is_some()
        && !partial_v1_response(status, http_status))
        // Certified update call response, unless the rest of its body is streamed with
        // callbacks afterwards: they're uncertified queries, which the library streams without
        // verifying, whatever the limit for verified streamed bodies. The rest of a 206 response
        // is fetched with range queries instead, which the library verifies one by one.
        || (status.metadata.upgraded_to_update_call
            && !status.metadata.streamed_with_unverified_callbacks)
}

/// What to do with a response from the HTTP gateway library
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    /// Serve it
    Serve,
    /// Serve it, but mark it with [`UnverifiedResponse`], since it wasn't verified
    /// although its domain requires verification. It must not be cached.
    ServeUnverified,
    /// Reject it with a response verification error
    Reject,
}

/// Decides what to do with a response from the HTTP gateway library.
/// `verify` tells if the request requires verification at all: it doesn't on raw domains
/// and with `--ic-unsafe-disable-response-verification`.
/// `reject_unverified` is `--ic-reject-unverified-responses`, `min_version` is
/// `--ic-min-response-verification-version`.
fn response_verdict(
    status: &IcResponseStatus,
    http_status: StatusCode,
    verify: bool,
    reject_unverified: bool,
    min_version: u16,
) -> Verdict {
    if !verify {
        return Verdict::Serve;
    }

    // Verified, but with a version that doesn't certify enough of the response
    if status
        .metadata
        .response_verification_version
        .is_some_and(|v| v < min_version)
    {
        return Verdict::Reject;
    }

    // The library returns some responses unverified, or only partially verified, even when
    // verification was requested: the bodies streamed with callbacks that don't end within
    // its limit for verified streamed bodies (`--ic-max-verified-streamed-body-size`), those
    // that follow an update call, or v1 partial responses.
    // Never serve v1 partial responses on a certified domain: there's no legitimate use for
    // them. Unverified ones are rejected only with `--ic-reject-unverified-responses`,
    // since legacy callback streaming of large bodies depends on them.
    if partial_v1_response(status, http_status) {
        Verdict::Reject
    } else if response_verified(status, http_status) {
        Verdict::Serve
    } else if reject_unverified
        // An unverified query's `304` would make the browser or a cache reuse a body that it
        // has for the current request. That of an update call reply is certified.
        || (http_status == StatusCode::NOT_MODIFIED && !status.metadata.upgraded_to_update_call)
    {
        Verdict::Reject
    } else {
        Verdict::ServeUnverified
    }
}

pub struct HandlerState {
    client: HttpGatewayClient,
    verify_response: bool,
    reject_unverified_responses: bool,
    /// The HTTP gateway library's limit for verified streamed bodies, see
    /// `--ic-max-verified-streamed-body-size`. The library collects a body streamed with
    /// callbacks that ends within it to verify it. It streams longer ones, and those that follow
    /// an update call (their callbacks are uncertified queries), without verification:
    /// `response_verdict()` treats them like any other unverified response.
    max_verified_streamed_body_size: usize,
    /// Most callbacks that the library makes to collect such a body, see
    /// `--ic-max-verified-streamed-body-callbacks`. It streams the bodies that don't end within
    /// them without verification, like those over the size limit.
    max_verified_streamed_body_callbacks: usize,
    min_verification_version: u16,
    /// Whether to remove the uncertified headers with side effects in the browser,
    /// see `--ic-strip-uncertified-headers`
    strip_uncertified_headers: bool,
    body_read_timeout: Duration,
    request_max_size: usize,
    /// How long to wait for the HTTP gateway library's response, see `--ic-request-timeout`
    request_timeout: Duration,
}

impl HandlerState {
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        client: HttpGatewayClient,
        verify_response: bool,
        reject_unverified_responses: bool,
        max_verified_streamed_body_size: usize,
        max_verified_streamed_body_callbacks: usize,
        min_verification_version: u16,
        strip_uncertified_headers: bool,
        body_read_timeout: Duration,
        request_max_size: usize,
        request_timeout: Duration,
    ) -> Self {
        Self {
            client,
            verify_response,
            reject_unverified_responses,
            max_verified_streamed_body_size,
            max_verified_streamed_body_callbacks,
            min_verification_version,
            strip_uncertified_headers,
            body_read_timeout,
            request_max_size,
            request_timeout,
        }
    }
}

// Main HTTP->IC request handler
pub async fn handler(
    State(state): State<Arc<HandlerState>>,
    Extension(conn_info): Extension<Arc<ConnInfo>>,
    Extension(request_id): Extension<RequestId>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    request: Request,
) -> Response {
    let Some(canister_id) = request.extensions().get::<CanisterId>().map(|x| x.0) else {
        return ErrorCause::Canister(CanisterError::IdNotResolved).into_response();
    };

    let (mut parts, body) = request.into_parts();
    let preflight = parts.method == Method::OPTIONS;

    let body = buffer_body(body, state.request_max_size, state.body_read_timeout).await;
    let body = match body {
        Ok(v) => v,
        Err(e) => {
            // Close the connection if there was a timeout
            if matches!(e, HttpError::BodyTimedOut) {
                conn_info.close();
            }

            return ErrorCause::from_client_error(e).into_response();
        }
    };

    // Always send the authority (with its port, if any) as the Host header to the canister:
    // - HTTP/2 requests might lack it, but canisters might expect it to be present
    // - The authority could come from somewhere else than Host (`:authority`, absolute-form URI
    //   or `X-Forwarded-Host`). The canister must see the same host that was used to pick it,
    //   apply the policies and key the cache. Otherwise it could produce a response for some other
    //   host, which would then be cached and served for this one.
    // For the same reason `X-Forwarded-Host`, if the client sent one, gets the same value.
    let host = authority_port(&parts.uri, &parts.headers).map_or_else(
        || ctx.authority.to_string(),
        |port| format!("{}:{port}", ctx.authority),
    );

    if let Ok(v) = HeaderValue::from_maybe_shared(Bytes::from(host)) {
        if parts.headers.contains_key(X_FORWARDED_HOST) {
            parts.headers.insert(X_FORWARDED_HOST, v.clone());
        }
        parts.headers.insert(HOST, v);
    } else {
        parts.headers.remove(HOST);
        parts.headers.remove(X_FORWARDED_HOST);
    }

    // The gateway doesn't use the RFC 7239 `Forwarded` header, so its `host` would also be
    // an unchecked host for the canister. The client's IP is passed in `X-Real-IP` instead.
    parts.headers.remove(FORWARDED);

    // Pass the client's country to the canister if available
    match parts
        .extensions
        .get::<CountryCode>()
        .and_then(|x| HeaderValue::from_str(x).ok())
    {
        Some(v) => {
            parts.headers.insert(X_COUNTRY_CODE, v);
        }
        None => {
            // Drop any client-supplied country code
            parts.headers.remove(X_COUNTRY_CODE);
        }
    }

    let verify = state.verify_response && ctx.verify;

    let args = HttpGatewayRequestArgs {
        canister_request: CanisterRequest::from_parts(parts, body),
        canister_id,
    };

    // Store request context info.
    // The canister decides how long the update call that a query is upgraded to takes, so
    // the request is given a deadline: on expiry the future is dropped, which stops the Agent
    // from polling for the result and releases the request's resources (e.g. its buffered body
    // and concurrency permit).
    let result = timeout(
        state.request_timeout,
        CONTEXT.scope(Context::new(), async {
            CONTEXT.with(|x| {
                let hdr =
                    HeaderValue::from_maybe_shared(Bytes::from(request_id.to_string())).unwrap();

                x.borrow_mut().headers_out.insert(X_REQUEST_ID, hdr)
            });

            // Execute the request
            let mut req = state.client.request(args);
            // Skip verification if it's disabled globally or if it is a "raw" request.
            req.unsafe_set_skip_verification(!verify);
            // Where nothing is verified, the library would still collect the streamed bodies
            // up to the limit before serving them, for nothing
            req.set_max_verified_streamed_body_size(
                verify.then_some(state.max_verified_streamed_body_size),
            );
            req.set_max_verified_streamed_body_callbacks(Some(
                state.max_verified_streamed_body_callbacks,
            ));
            let resp = req.send().await;

            let (bn_req_meta, bn_resp_meta) = CONTEXT.with(|x| {
                let mut x = x.borrow_mut();
                let mut resp_meta = BNResponseMetadata::from(&mut x.headers_in);
                resp_meta.status = Some(x.status.unwrap_or(StatusCode::OK));

                (
                    BNRequestMetadata {
                        upstream: x.hostname.clone(),
                    },
                    resp_meta,
                )
            });

            (resp, bn_req_meta, bn_resp_meta)
        }),
    )
    .await;

    let Ok((resp, bn_req_meta, bn_resp_meta)) = result else {
        return ErrorCause::Backend(BackendError::Timeout).into_response();
    };

    let ic_status = IcResponseStatus::from(&resp);
    let http_status = resp.canister_response.status();

    // Pick one of the responses depending on if there was an error
    let mut response = if let Some(e) = Option::<ErrorCause>::from(&bn_resp_meta) {
        // Check if an error was reported by a boundary node
        e.into_response()
    } else if let Some(e) = resp.metadata.internal_error {
        // Check if an error occured in the HTTP gateway library
        ErrorCause::from(e).into_response()
    } else {
        let verdict = response_verdict(
            &ic_status,
            http_status,
            verify,
            state.reject_unverified_responses,
            state.min_verification_version,
        );

        if verdict == Verdict::Reject {
            // Unverified or only partially verified, see `response_verdict()`
            ErrorCause::Backend(BackendError::ResponseVerification(
                "response could not be verified".into(),
            ))
            .into_response()
        } else {
            // Convert the HTTP gateway library response into an Axum response
            let mut response = resp.canister_response.into_response();
            if verdict == Verdict::ServeUnverified {
                // Keeps it out of the gateway's cache, so that a forged body isn't replayed
                // to others
                response.extensions_mut().insert(UnverifiedResponse);
            }

            sanitize_headers(
                response.headers_mut(),
                verdict,
                &ic_status,
                verify,
                state.strip_uncertified_headers,
                preflight,
            );

            response
        }
    };

    // Inject metadata
    response.extensions_mut().insert(ic_status);
    response.extensions_mut().insert(bn_req_meta);
    response.extensions_mut().insert(bn_resp_meta);

    response
}

#[cfg(test)]
mod test {
    use std::sync::atomic::{AtomicU64, Ordering};

    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use candid::{CandidType, Decode, Deserialize, Encode, Principal, define_function};
    use http_body_util::{BodyExt, Full};
    use ic_bn_lib::{
        http::{ClientHttp, headers::X_IC_ERROR_CAUSE, headers::X_REAL_IP},
        ic_agent::agent::ReplyResponse,
        ic_transport_types::{Envelope, EnvelopeContent, QueryResponse},
    };
    use ic_http_gateway_protocol::{HttpGatewayResponseMetadata, StreamingCallbackCount};
    use tempfile::NamedTempFile;

    use super::*;
    use crate::test::{
        certifier::TestCertifier, generate_response, get, request, setup_test_router_with_canister,
        setup_test_router_with_verification,
    };

    /// The status of a response whose body, if `streaming`, is streamed with callbacks, unless
    /// it's verified (`version`), as the library tells them apart
    fn status(streaming: bool, upgraded: bool, version: Option<u16>) -> IcResponseStatus {
        IcResponseStatus {
            streaming,
            metadata: HttpGatewayResponseMetadata {
                upgraded_to_update_call: upgraded,
                response_verification_version: version,
                streamed_with_unverified_callbacks: streaming && version.is_none(),
                streaming_callbacks: StreamingCallbackCount::default(),
                internal_error: None,
            },
        }
    }

    /// The status of an update call reply whose body is the first part of an asset, whose other
    /// parts the library fetches with range queries and verifies one by one
    fn stitched_update_status() -> IcResponseStatus {
        let mut status = status(true, true, None);
        status.metadata.streamed_with_unverified_callbacks = false;
        status
    }

    #[test]
    fn test_partial_v1_response() {
        const OK: StatusCode = StatusCode::OK;
        const PARTIAL: StatusCode = StatusCode::PARTIAL_CONTENT;

        // v1: buffered 206
        assert!(partial_v1_response(&status(false, false, Some(1)), PARTIAL));
        // v1: buffered full response
        assert!(!partial_v1_response(&status(false, false, Some(1)), OK));
        // v2 certifies the status code
        assert!(!partial_v1_response(&status(true, false, Some(2)), OK));
        assert!(!partial_v1_response(
            &status(false, false, Some(2)),
            PARTIAL
        ));
        // Unverified, left to `response_verified()`
        assert!(!partial_v1_response(&status(true, false, None), OK));
        assert!(!partial_v1_response(&status(false, false, None), PARTIAL));
        assert!(!partial_v1_response(&status(false, true, None), OK));
    }

    #[test]
    fn test_response_verified() {
        const OK: StatusCode = StatusCode::OK;
        const PARTIAL: StatusCode = StatusCode::PARTIAL_CONTENT;

        // Verified by the library, buffered or range-streamed
        assert!(response_verified(&status(false, false, Some(2)), OK));
        assert!(response_verified(&status(true, false, Some(2)), OK));
        // v2 certifies the status code, so a 206 for an explicit range request is fine
        assert!(response_verified(&status(false, false, Some(2)), PARTIAL));
        // v1 is fine for buffered full responses
        assert!(response_verified(&status(false, false, Some(1)), OK));
        // v1 doesn't certify the status code or `Content-Range`, so no buffered 206
        assert!(!response_verified(&status(false, false, Some(1)), PARTIAL));
        // Unverified callback streaming
        assert!(!response_verified(&status(true, false, None), OK));
        // Update call without callbacks
        assert!(response_verified(&status(false, true, None), OK));
        // Update call whose body is streamed with (unverified) callbacks
        assert!(!response_verified(&status(true, true, None), OK));
        // Update call whose body is stitched with (verified) range queries
        assert!(response_verified(&stitched_update_status(), OK));
    }

    #[test]
    fn test_response_verdict() {
        use Verdict::{Reject, Serve, ServeUnverified};

        const OK: StatusCode = StatusCode::OK;
        const PARTIAL: StatusCode = StatusCode::PARTIAL_CONTENT;

        // (case, status, HTTP status, verdict by default, verdict with
        // `--ic-reject-unverified-responses`)
        let cases = [
            // v1 partial responses: always rejected
            (
                "v1 buffered 206",
                status(false, false, Some(1)),
                PARTIAL,
                Reject,
                Reject,
            ),
            // Verified: always served
            (
                "v1 buffered full",
                status(false, false, Some(1)),
                OK,
                Serve,
                Serve,
            ),
            (
                "v2 buffered 206",
                status(false, false, Some(2)),
                PARTIAL,
                Serve,
                Serve,
            ),
            (
                "v2 range-streamed",
                status(true, false, Some(2)),
                OK,
                Serve,
                Serve,
            ),
            ("update call", status(false, true, None), OK, Serve, Serve),
            (
                "update call, stitched ranges",
                stitched_update_status(),
                OK,
                Serve,
                Serve,
            ),
            // Unverified: served (but not cached) by default, rejected with the flag.
            // With it the library rejects the callback streams itself, unless they're verified.
            (
                "callback stream",
                status(true, false, None),
                OK,
                ServeUnverified,
                Reject,
            ),
            (
                "update call, callback stream",
                status(true, true, None),
                OK,
                ServeUnverified,
                Reject,
            ),
            // An unverified query's 304 is never served, an update call reply's is
            (
                "unverified query 304",
                status(true, false, None),
                StatusCode::NOT_MODIFIED,
                Reject,
                Reject,
            ),
            (
                "update call 304, callback stream",
                status(true, true, None),
                StatusCode::NOT_MODIFIED,
                ServeUnverified,
                Reject,
            ),
        ];

        for (case, status, http_status, default, strict) in cases {
            let verdict = |verify, reject_unverified, min_version| {
                response_verdict(&status, http_status, verify, reject_unverified, min_version)
            };

            assert_eq!(verdict(true, false, 1), default, "{case}: default");
            assert_eq!(verdict(true, true, 1), strict, "{case}: strict");

            // With `--ic-min-response-verification-version 2` the responses verified with v1
            // are rejected as well, the others get the same verdict
            let v1 = status.metadata.response_verification_version == Some(1);
            for (reject_unverified, verdict_v1) in [(false, default), (true, strict)] {
                assert_eq!(
                    verdict(true, reject_unverified, 2),
                    if v1 { Reject } else { verdict_v1 },
                    "{case}: min v2, strict: {reject_unverified}"
                );
            }

            // Raw domains and globally disabled verification: everything is served as is
            for (reject_unverified, min_version) in [(false, 1), (true, 1), (false, 2), (true, 2)] {
                assert_eq!(
                    verdict(false, reject_unverified, min_version),
                    Serve,
                    "{case}: no verification, strict: {reject_unverified}, min v{min_version}"
                );
            }
        }
    }

    #[test]
    fn test_strip_unsafe_headers() {
        let mut headers = HeaderMap::new();
        for (k, v) in [
            ("set-cookie", "session=evil"),
            ("set-cookie", "other=evil"),
            ("refresh", "0; url=https://evil.example"),
            ("clear-site-data", "\"*\""),
            ("www-authenticate", "Basic realm=\"evil\""),
            ("link", "<https://evil.example/x.js>; rel=modulepreload"),
            ("service-worker-allowed", "/"),
            ("alt-svc", "h3=\"evil.example:443\""),
            ("report-to", "{}"),
            (
                "content-security-policy-report-only",
                "script-src 'none'; report-uri https://evil.example",
            ),
            ("expires", "Thu, 01 Jan 2099 00:00:00 GMT"),
            ("last-modified", "Thu, 01 Jan 1970 00:00:00 GMT"),
            ("cdn-cache-control", "max-age=86400"),
            ("vercel-cdn-cache-control", "max-age=86400"),
            ("netlify-cdn-cache-control", "max-age=86400"),
            ("surrogate-control", "max-age=86400"),
            ("edge-control", "!no-store, max-age=86400"),
            ("x-accel-expires", "86400"),
            ("etag", "\"v2\""),
            ("referrer-policy", "no-referrer, unsafe-url"),
            // Kept
            ("content-type", "text/html"),
            ("content-security-policy", "default-src 'self'"),
            ("x-frame-options", "DENY"),
            ("access-control-allow-origin", "*"),
        ] {
            headers.append(HeaderName::from_static(k), HeaderValue::from_static(v));
        }

        strip_unsafe_headers(&mut headers);

        let mut left = headers.keys().map(HeaderName::as_str).collect::<Vec<_>>();
        left.sort_unstable();
        assert_eq!(
            left,
            vec![
                "access-control-allow-origin",
                "content-security-policy",
                "content-type",
                "x-frame-options"
            ]
        );
    }

    /// A v1 response to a preflight can't let other origins send credentialed requests,
    /// while one to any other request keeps its CORS headers: its body is the same for everyone
    #[test]
    fn test_strip_v1_headers_preflight() {
        let headers = || {
            HeaderMap::from_iter([
                (
                    http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
                    HeaderValue::from_static("https://evil.example"),
                ),
                (
                    http::header::ACCESS_CONTROL_ALLOW_METHODS,
                    HeaderValue::from_static("POST"),
                ),
                (
                    http::header::ACCESS_CONTROL_ALLOW_HEADERS,
                    HeaderValue::from_static("content-type"),
                ),
                (
                    ACCESS_CONTROL_ALLOW_CREDENTIALS,
                    HeaderValue::from_static("true"),
                ),
                (SET_COOKIE, HeaderValue::from_static("session=evil")),
            ])
        };

        let mut preflight = headers();
        strip_v1_headers(&mut preflight, true);
        assert!(preflight.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).is_none());
        assert!(preflight.get(SET_COOKIE).is_none());
        assert!(
            preflight
                .get(http::header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_some()
        );

        let mut other = headers();
        strip_v1_headers(&mut other, false);
        assert_eq!(other.get(ACCESS_CONTROL_ALLOW_CREDENTIALS).unwrap(), "true");
        assert!(other.get(SET_COOKIE).is_none());
    }

    /// The uncertified headers with side effects are removed only if asked to
    /// (`--ic-strip-uncertified-headers`), while an unverified response is never cacheable.
    /// No response keeps `Connection` or controls a reverse proxy in front of the gateway.
    #[test]
    fn test_sanitize_headers() {
        use Verdict::{Serve, ServeUnverified};

        let headers = || {
            HeaderMap::from_iter([
                (
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html"),
                ),
                (SET_COOKIE, HeaderValue::from_static("session=evil")),
                (
                    ACCESS_CONTROL_ALLOW_CREDENTIALS,
                    HeaderValue::from_static("true"),
                ),
                (
                    hname!("cdn-cache-control"),
                    HeaderValue::from_static("max-age=86400"),
                ),
                (
                    hname!("edge-control"),
                    HeaderValue::from_static("!no-store, max-age=86400"),
                ),
                (CONNECTION, HeaderValue::from_static("cache-control")),
                (CACHE_CONTROL, HeaderValue::from_static("max-age=86400")),
                (
                    hname!("x-accel-redirect"),
                    HeaderValue::from_static("/internal/secret"),
                ),
            ])
        };

        // The headers left after sanitizing them
        let left = |verdict, status: IcResponseStatus, verify, strip, preflight| {
            let mut headers = headers();
            sanitize_headers(&mut headers, verdict, &status, verify, strip, preflight);
            let mut left = headers
                .iter()
                .map(|(k, v)| format!("{k}: {}", v.to_str().unwrap()))
                .collect::<Vec<_>>();
            left.sort_unstable();
            left
        };

        let all = [
            "access-control-allow-credentials: true",
            "cache-control: max-age=86400",
            "cdn-cache-control: max-age=86400",
            "content-type: text/html",
            "edge-control: !no-store, max-age=86400",
            "set-cookie: session=evil",
        ];
        let v1 = || status(false, false, Some(1));

        // v1 on a certified domain: served as it came by default
        for preflight in [false, true] {
            assert_eq!(left(Serve, v1(), true, false, preflight), all);
        }
        // ...or without the headers with side effects if asked to (and without the credential
        // permission when answering a preflight)
        assert_eq!(
            left(Serve, v1(), true, true, false),
            [
                "access-control-allow-credentials: true",
                "cache-control: max-age=86400",
                "content-type: text/html",
            ]
        );
        assert_eq!(
            left(Serve, v1(), true, true, true),
            ["cache-control: max-age=86400", "content-type: text/html",]
        );
        // v2 certifies the headers, so do the update calls. The raw domains verify nothing.
        for status in [
            status(false, false, Some(2)),
            status(false, true, None),
            status(false, false, None),
        ] {
            assert_eq!(left(Serve, status, true, true, true), all);
        }
        assert_eq!(left(Serve, v1(), false, true, true), all);

        // Unverified query response: never cacheable, and stripped if asked to
        let unverified = status(true, false, None);
        assert_eq!(
            left(ServeUnverified, unverified.clone(), true, false, false),
            [
                "access-control-allow-credentials: true",
                "cache-control: no-store",
                "content-type: text/html",
                "set-cookie: session=evil",
            ]
        );
        assert_eq!(
            left(ServeUnverified, unverified, true, true, false),
            ["cache-control: no-store", "content-type: text/html"]
        );
        // An update call reply with unverified callback chunks has certified headers,
        // but isn't cacheable either
        assert_eq!(
            left(
                ServeUnverified,
                status(false, true, None),
                true,
                true,
                false
            ),
            [
                "access-control-allow-credentials: true",
                "cache-control: no-store",
                "content-type: text/html",
                "set-cookie: session=evil",
            ]
        );
    }

    /// The referrer policy is kept unless it sends full URLs to other origins
    #[test]
    fn test_strip_leaky_referrer_policy() {
        let policy = |values: &[&'static str]| {
            let mut headers = HeaderMap::new();
            for v in values {
                headers.append(REFERRER_POLICY, HeaderValue::from_static(v));
            }

            strip_unsafe_headers(&mut headers);
            headers
                .get_all(REFERRER_POLICY)
                .iter()
                .map(|x| x.to_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };

        for v in [
            "no-referrer",
            "strict-origin-when-cross-origin",
            "same-origin, origin",
        ] {
            assert_eq!(policy(&[v]), vec![v.to_string()], "{v}");
        }
        for v in [
            &["unsafe-url"][..],
            &["No-Referrer-When-Downgrade"],
            &["no-referrer", "unsafe-url"],
            &["strict-origin, unsafe-url"],
        ] {
            assert!(policy(v).is_empty(), "{v:?}");
        }
    }

    /// The CSP is kept without its reporting directives
    #[test]
    fn test_strip_csp_report_directives() {
        let csp = |values: &[&'static str]| {
            let mut headers = HeaderMap::new();
            for v in values {
                headers.append(CONTENT_SECURITY_POLICY, HeaderValue::from_static(v));
            }

            strip_unsafe_headers(&mut headers);
            headers
                .get_all(CONTENT_SECURITY_POLICY)
                .iter()
                .map(|x| x.to_str().unwrap().to_string())
                .collect::<Vec<_>>()
        };

        assert_eq!(
            csp(&["default-src 'self'; script-src 'none'"]),
            vec!["default-src 'self'; script-src 'none'"]
        );
        assert_eq!(
            csp(&[
                "default-src 'self'; REPORT-URI https://evil.example ; report-to evil; img-src *"
            ]),
            vec!["default-src 'self'; img-src *"]
        );
        // Several policies in a value and several values
        assert_eq!(
            csp(&[
                "default-src 'self'; report-uri /a, frame-ancestors 'none';report-to b",
                "report-uri https://evil.example",
                "script-src 'self'",
            ]),
            vec![
                "default-src 'self', frame-ancestors 'none'",
                "script-src 'self'"
            ]
        );
        // Directive names that only start like the reporting ones are kept
        assert_eq!(
            csp(&["report-uris x; report-tox y"]),
            vec!["report-uris x; report-tox y"]
        );
    }

    /// Number of chunks in the body of [`CallbackStreamingCanister`] by default, 6 bytes each
    const STREAMED_CHUNKS: u64 = 6;

    // The canister's legacy streaming types, as in `ic_utils::interfaces::http_request`.
    // The library accepts any type of token & callback.

    #[derive(CandidType, Deserialize)]
    struct StreamingToken {
        index: u64,
    }

    define_function!(StreamingCallback : () -> ());

    #[derive(CandidType, Deserialize)]
    struct CallbackStrategy {
        callback: StreamingCallback,
        token: StreamingToken,
    }

    #[derive(CandidType, Deserialize)]
    enum StreamingStrategy {
        Callback(CallbackStrategy),
    }

    #[derive(CandidType, Deserialize)]
    struct StreamingHttpResponse {
        status_code: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        streaming_strategy: Option<StreamingStrategy>,
        upgrade: Option<bool>,
    }

    #[derive(CandidType, Deserialize)]
    struct StreamingCallbackHttpResponse {
        body: Vec<u8>,
        token: Option<StreamingToken>,
    }

    /// Decodes the envelope of a request to the fake IC
    async fn envelope(req: http::Request<Full<Bytes>>) -> Envelope<'static> {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        serde_cbor_2::from_slice(&body).unwrap()
    }

    /// Returns the fake IC's CBOR-encoded response `body`
    fn cbor_response(body: Vec<u8>) -> Response {
        Response::builder()
            .header(http::header::CONTENT_TYPE, "application/cbor")
            .body(Body::from(body))
            .unwrap()
    }

    /// Returns the fake IC's reply to a query with the candid-encoded `arg`, unsigned
    fn query_reply(arg: Vec<u8>) -> Response {
        let reply = QueryResponse::Replied {
            reply: ReplyResponse { arg },
            signatures: vec![],
        };
        cbor_response(serde_cbor_2::to_vec(&reply).unwrap())
    }

    /// Writes the root key of [`TestCertifier`] to a file for `--ic-root-key`, so the gateway
    /// can verify the certificates of the fake ICs
    fn root_key_file() -> NamedTempFile {
        TestCertifier::default().root_key_file()
    }

    /// Fake IC whose canister answers `http_request` with a body of `chunks` chunks streamed with
    /// the legacy callback strategy, without certifying it. If `upgrade` is set, it asks for the
    /// query to be upgraded to an update call instead, whose certified reply streams the body.
    #[derive(Debug)]
    struct CallbackStreamingCanister {
        chunks: u64,
        upgrade: bool,
        headers: Vec<(String, String)>,
        certifier: TestCertifier,
        /// Number of streaming callback queries
        callbacks: AtomicU64,
        /// Number of update calls
        update_calls: AtomicU64,
    }

    impl Default for CallbackStreamingCanister {
        fn default() -> Self {
            Self::new(STREAMED_CHUNKS)
        }
    }

    impl CallbackStreamingCanister {
        /// A canister that streams `chunks` chunks in reply to the query, with headers that have
        /// side effects in the browser
        fn new(chunks: u64) -> Self {
            Self {
                chunks,
                upgrade: false,
                headers: [
                    ("Content-Type", "text/plain"),
                    ("Set-Cookie", "session=evil"),
                    ("Cache-Control", "public, max-age=31536000"),
                    ("CDN-Cache-Control", "max-age=31536000"),
                    ("Connection", "cache-control"),
                    ("Access-Control-Allow-Origin", "https://evil.example"),
                    ("Access-Control-Allow-Credentials", "true"),
                ]
                .map(|(k, v)| (k.into(), v.into()))
                .to_vec(),
                certifier: TestCertifier::default(),
                callbacks: AtomicU64::new(0),
                update_calls: AtomicU64::new(0),
            }
        }

        /// A canister that streams `chunks` chunks in the certified reply of an update call,
        /// with headers that would let a verified response be cached
        fn upgrading(chunks: u64) -> Self {
            Self {
                upgrade: true,
                headers: [
                    ("Content-Type", "text/plain"),
                    ("Cache-Control", "public, max-age=31536000"),
                ]
                .map(|(k, v)| (k.into(), v.into()))
                .to_vec(),
                ..Self::new(chunks)
            }
        }

        fn callbacks(&self) -> u64 {
            self.callbacks.load(Ordering::SeqCst)
        }

        fn update_calls(&self) -> u64 {
            self.update_calls.load(Ordering::SeqCst)
        }

        fn chunk(index: u64) -> Vec<u8> {
            format!("chunk{index}").into_bytes()
        }

        /// The whole body that the canister streams
        fn body(&self) -> Vec<u8> {
            (0..self.chunks).flat_map(Self::chunk).collect()
        }

        /// The candid-encoded response whose body starts with the first chunk, and streams
        /// the others with callbacks, if any
        fn streaming_response(&self, canister_id: Principal) -> Vec<u8> {
            Encode!(&StreamingHttpResponse {
                status_code: 200,
                headers: self.headers.clone(),
                body: Self::chunk(0),
                streaming_strategy: (self.chunks > 1).then(|| {
                    StreamingStrategy::Callback(CallbackStrategy {
                        callback: StreamingCallback::new(
                            canister_id,
                            "http_request_streaming_callback".into(),
                        ),
                        token: StreamingToken { index: 1 },
                    })
                }),
                upgrade: None,
            })
            .unwrap()
        }
    }

    #[async_trait]
    impl ClientHttp<Full<Bytes>> for CallbackStreamingCanister {
        async fn execute(&self, req: http::Request<Full<Bytes>>) -> Result<Response, HttpError> {
            let envelope = envelope(req).await;
            match envelope.content.as_ref() {
                EnvelopeContent::Call {
                    canister_id,
                    method_name,
                    ..
                } => {
                    assert_eq!(method_name, "http_request_update");
                    self.update_calls.fetch_add(1, Ordering::SeqCst);
                    let reply = self.streaming_response(*canister_id);
                    Ok(cbor_response(self.certifier.call_reply(&envelope, &reply)))
                }
                EnvelopeContent::Query {
                    canister_id,
                    method_name,
                    arg,
                    ..
                } => Ok(query_reply(match method_name.as_str() {
                    "http_request" if self.upgrade => Encode!(&StreamingHttpResponse {
                        status_code: 200,
                        headers: vec![],
                        body: vec![],
                        streaming_strategy: None,
                        upgrade: Some(true),
                    })
                    .unwrap(),
                    "http_request" => self.streaming_response(*canister_id),
                    "http_request_streaming_callback" => {
                        self.callbacks.fetch_add(1, Ordering::SeqCst);
                        let token = Decode!(arg, StreamingToken).unwrap();
                        Encode!(&StreamingCallbackHttpResponse {
                            body: Self::chunk(token.index),
                            token: (token.index + 1 < self.chunks).then(|| StreamingToken {
                                index: token.index + 1,
                            }),
                        })
                        .unwrap()
                    }
                    x => panic!("unexpected method {x}"),
                })),
                EnvelopeContent::ReadState { .. } => Ok(generate_response(16)),
            }
        }
    }

    /// The library doesn't verify a body streamed with callbacks that doesn't end within
    /// `--ic-max-verified-streamed-body-size`: here the first chunk (6 bytes) is within the limit,
    /// the first callback brings it over. On a domain that requires verification it's served
    /// marked with [`UnverifiedResponse`] (which keeps it out of the cache) by default, and
    /// rejected with `--ic-reject-unverified-responses`.
    /// Its headers with side effects are removed only with `--ic-strip-uncertified-headers`.
    #[tokio::test]
    async fn test_router_unverified_response() {
        let canister = Arc::new(CallbackStreamingCanister::default());

        for strip in [false, true] {
            // The canister's CORS headers are passed on with `--cors-canister-passthrough`
            let mut args = vec![
                "--cors-canister-passthrough",
                "--ic-max-verified-streamed-body-size",
                "8",
            ];
            if strip {
                args.push("--ic-strip-uncertified-headers");
            }

            let (mut router, host) =
                setup_test_router_with_verification(canister.clone(), &args).await;
            for _ in 0..2 {
                let resp = get(&mut router, &format!("http://{host}/"), &[]).await;
                assert!(resp.extensions().get::<UnverifiedResponse>().is_some());
                assert_eq!(
                    resp.headers().get(http::header::CONTENT_TYPE).unwrap(),
                    "text/plain"
                );
                // Nothing certifies its headers, so the ones with side effects are removed
                // if asked to, and other origins aren't allowed to read it with the user's
                // credentials either
                assert_eq!(
                    resp.headers().get(http::header::SET_COOKIE).is_none(),
                    strip
                );
                assert_eq!(
                    resp.headers()
                        .get(ACCESS_CONTROL_ALLOW_CREDENTIALS)
                        .is_none(),
                    strip
                );
                // No cache may store it in any case
                assert_eq!(
                    resp.headers()
                        .get_all(CACHE_CONTROL)
                        .iter()
                        .collect::<Vec<_>>(),
                    vec!["no-store"]
                );
                assert!(resp.headers().get("cdn-cache-control").is_none());
                assert!(resp.headers().get(CONNECTION).is_none());
                assert_eq!(
                    to_bytes(resp.into_body(), 1024).await.unwrap(),
                    canister.body()
                );
            }
        }

        let canister = Arc::new(CallbackStreamingCanister::default());
        let (mut router, host) = setup_test_router_with_verification(
            canister.clone(),
            &[
                "--ic-reject-unverified-responses",
                "--ic-max-verified-streamed-body-size",
                "8",
            ],
        )
        .await;
        let resp = request(&mut router, &format!("http://{host}/"), &[]).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(X_IC_ERROR_CAUSE).unwrap(),
            "backend_response_verification"
        );
        // The rest of the body is never fetched
        assert_eq!(canister.callbacks(), 1);
    }

    /// The library collects a body streamed with callbacks that ends within both
    /// `--ic-max-verified-streamed-body-size` and `--ic-max-verified-streamed-body-callbacks`
    /// (here the default ones, 10MiB and 10 callbacks) to verify it before it answers, whether
    /// `--ic-reject-unverified-responses` is set or not, and rejects the response if
    /// verification fails: here the body isn't certified. A body that doesn't end within the
    /// callbacks is streamed without verification instead, like one over the size limit.
    #[tokio::test]
    async fn test_router_verified_streamed_body_limits() {
        // (chunks, args, whether the body is streamed without verification)
        let cases: [(u64, &[&str], bool); 3] = [
            // ends with the 10th callback
            (11, &[], false),
            // ends with the 11th callback
            (12, &[], true),
            (
                12,
                &["--ic-max-verified-streamed-body-callbacks", "11"],
                false,
            ),
        ];
        for (chunks, args, unverified) in cases {
            for strict in [false, true] {
                let canister = Arc::new(CallbackStreamingCanister::new(chunks));
                let mut args = args.to_vec();
                if strict {
                    args.push("--ic-reject-unverified-responses");
                }
                let case = format!("{chunks} chunks, {args:?}");
                let (mut router, host) =
                    setup_test_router_with_verification(canister.clone(), &args).await;

                let resp = request(&mut router, &format!("http://{host}/"), &[]).await;
                if unverified && !strict {
                    assert_eq!(resp.status(), StatusCode::OK, "{case}");
                    assert!(
                        resp.extensions().get::<UnverifiedResponse>().is_some(),
                        "{case}"
                    );
                    assert_eq!(
                        to_bytes(resp.into_body(), 1024).await.unwrap(),
                        canister.body(),
                        "{case}"
                    );
                } else {
                    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE, "{case}");
                    assert_eq!(
                        resp.headers().get(X_IC_ERROR_CAUSE).unwrap(),
                        "backend_response_verification",
                        "{case}"
                    );
                }
                // Only the callbacks that collect it are made for a rejected unverified body
                let callbacks = if unverified && strict { 10 } else { chunks - 1 };
                assert_eq!(canister.callbacks(), callbacks, "{case}");
            }
        }
    }

    /// The certified reply of an update call that the query is upgraded to can stream the rest of
    /// its body with callbacks, which are uncertified queries: the library streams them without
    /// verification, whatever the limits for verified streamed bodies. On a domain that requires
    /// verification the response is served marked with [`UnverifiedResponse`] by default, so
    /// it's never cached, and rejected with `--ic-reject-unverified-responses`, before any
    /// callback is made. A reply with the whole body is verified, and cached.
    #[tokio::test]
    async fn test_router_update_call_streamed_with_callbacks() {
        let root_key = root_key_file();
        let root_key = root_key.path().to_str().unwrap();

        // (chunks, whether the body is streamed without verification)
        for (chunks, unverified) in [(STREAMED_CHUNKS, true), (1, false)] {
            let canister = Arc::new(CallbackStreamingCanister::upgrading(chunks));
            let (mut router, host) =
                setup_test_router_with_verification(canister.clone(), &["--ic-root-key", root_key])
                    .await;

            for _ in 0..2 {
                let resp = get(&mut router, &format!("http://{host}/"), &[]).await;
                assert_eq!(
                    resp.extensions().get::<UnverifiedResponse>().is_some(),
                    unverified,
                    "{chunks}"
                );
                assert_eq!(
                    to_bytes(resp.into_body(), 1024).await.unwrap(),
                    canister.body(),
                    "{chunks}"
                );
            }
            // A verified response is cached, so the update call is only made once
            let requests = if unverified { 2 } else { 1 };
            assert_eq!(canister.update_calls(), requests, "{chunks}");
            assert_eq!(canister.callbacks(), requests * (chunks - 1), "{chunks}");
        }

        let canister = Arc::new(CallbackStreamingCanister::upgrading(STREAMED_CHUNKS));
        let (mut router, host) = setup_test_router_with_verification(
            canister.clone(),
            &[
                "--ic-root-key",
                root_key,
                "--ic-reject-unverified-responses",
            ],
        )
        .await;
        let resp = request(&mut router, &format!("http://{host}/"), &[]).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(X_IC_ERROR_CAUSE).unwrap(),
            "backend_response_verification"
        );
        assert_eq!(canister.update_calls(), 1);
        assert_eq!(canister.callbacks(), 0);
    }

    /// The fields of the canister's `http_request` argument that the fake ICs look at
    #[derive(CandidType, Deserialize)]
    struct HttpRequestArgs {
        url: String,
        headers: Vec<(String, String)>,
    }

    /// Fake IC whose canister asks for its query to be upgraded to an update call, whose
    /// certified reply is a 206 response with the first half of [`Self::ASSET`]. It answers the
    /// query for the rest (with `Range`) with a 206 response whose `Content-Range` v2 certifies,
    /// along with its `Content-Type`: the library only stitches the parts that certify the same
    /// representation of the asset as the first one.
    #[derive(Debug, Default)]
    struct StitchedUpdateCanister {
        certifier: TestCertifier,
        /// Number of update calls
        update_calls: AtomicU64,
        /// Number of `http_request` queries with `Range`
        range_queries: AtomicU64,
    }

    impl StitchedUpdateCanister {
        const ASSET: &[u8] = b"abcdef";

        fn update_calls(&self) -> u64 {
            self.update_calls.load(Ordering::SeqCst)
        }

        fn range_queries(&self) -> u64 {
            self.range_queries.load(Ordering::SeqCst)
        }

        fn encode(status_code: u16, headers: Vec<(String, String)>, body: &[u8]) -> Vec<u8> {
            Encode!(&StreamingHttpResponse {
                status_code,
                headers,
                body: body.to_vec(),
                streaming_strategy: None,
                upgrade: None,
            })
            .unwrap()
        }
    }

    #[async_trait]
    impl ClientHttp<Full<Bytes>> for StitchedUpdateCanister {
        async fn execute(&self, req: http::Request<Full<Bytes>>) -> Result<Response, HttpError> {
            let envelope = envelope(req).await;
            match envelope.content.as_ref() {
                EnvelopeContent::Call { method_name, .. } => {
                    assert_eq!(method_name, "http_request_update");
                    self.update_calls.fetch_add(1, Ordering::SeqCst);
                    let reply = Self::encode(
                        206,
                        [
                            ("Content-Type", "text/plain"),
                            ("Cache-Control", "public, max-age=31536000"),
                            ("Content-Range", "bytes 0-2/6"),
                        ]
                        .map(|(k, v)| (k.into(), v.into()))
                        .to_vec(),
                        &Self::ASSET[..3],
                    );
                    Ok(cbor_response(self.certifier.call_reply(&envelope, &reply)))
                }
                EnvelopeContent::Query {
                    canister_id,
                    method_name,
                    arg,
                    ..
                } => {
                    assert_eq!(method_name, "http_request");
                    let request = Decode!(arg, HttpRequestArgs).unwrap();
                    let range = request
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("range"));
                    let Some((_, range)) = range else {
                        return Ok(query_reply(
                            Encode!(&StreamingHttpResponse {
                                status_code: 200,
                                headers: vec![],
                                body: vec![],
                                streaming_strategy: None,
                                upgrade: Some(true),
                            })
                            .unwrap(),
                        ));
                    };
                    assert_eq!(range, "bytes=3-");
                    self.range_queries.fetch_add(1, Ordering::SeqCst);

                    let mut response = ic_http_certification::HttpResponse::builder()
                        .with_status_code(ic_http_certification::StatusCode::PARTIAL_CONTENT)
                        .with_headers(vec![
                            ("Content-Type".into(), "text/plain".into()),
                            ("Content-Range".into(), "bytes 3-5/6".into()),
                        ])
                        .with_body(&Self::ASSET[3..])
                        .build();
                    self.certifier.certify_v2_response(
                        *canister_id,
                        &request.url,
                        &mut response,
                        &["content-type", "content-range"],
                    );
                    Ok(query_reply(Self::encode(
                        206,
                        response.headers().to_vec(),
                        response.body(),
                    )))
                }
                EnvelopeContent::ReadState { .. } => Ok(generate_response(16)),
            }
        }
    }

    /// The certified reply of an update call can be the first part of an asset, a 206 response,
    /// whose other parts the library fetches with range queries and verifies one by one (each
    /// certifies its `Content-Range`). It's served as a verified response, whether
    /// `--ic-reject-unverified-responses` is set or not, although no response verification
    /// version applies to the whole of it. (Being streamed, its size isn't known in advance,
    /// so the cache doesn't store it anyway.)
    #[tokio::test]
    async fn test_router_update_call_stitched_with_ranges() {
        let root_key = root_key_file();
        let root_key = root_key.path().to_str().unwrap();

        for strict in [false, true] {
            let canister = Arc::new(StitchedUpdateCanister::default());
            let mut args = vec!["--ic-root-key", root_key];
            if strict {
                args.push("--ic-reject-unverified-responses");
            }
            let (mut router, host) =
                setup_test_router_with_verification(canister.clone(), &args).await;

            let resp = get(&mut router, &format!("http://{host}/"), &[]).await;
            assert!(
                resp.extensions().get::<UnverifiedResponse>().is_none(),
                "{args:?}"
            );
            assert_eq!(
                to_bytes(resp.into_body(), 1024).await.unwrap(),
                StitchedUpdateCanister::ASSET,
                "{args:?}"
            );
            assert_eq!(canister.update_calls(), 1, "{args:?}");
            assert_eq!(canister.range_queries(), 1, "{args:?}");
        }
    }

    /// Fake IC whose canister answers `http_request` with a body that response verification v1
    /// certifies as the whole asset, with `status_code` and `content_range` (if set). Its
    /// certified metadata doesn't list the verification versions that it supports, so the
    /// library accepts v1 for it.
    #[derive(Debug, Default)]
    struct V1Canister {
        status_code: u16,
        content_range: Option<&'static str>,
        certifier: TestCertifier,
        /// Number of `http_request` queries
        queries: AtomicU64,
    }

    impl V1Canister {
        const BODY: &[u8] = b"hello";

        fn queries(&self) -> u64 {
            self.queries.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl ClientHttp<Full<Bytes>> for V1Canister {
        async fn execute(&self, req: http::Request<Full<Bytes>>) -> Result<Response, HttpError> {
            let envelope = envelope(req).await;
            let (canister_id, method_name) = match envelope.content.as_ref() {
                EnvelopeContent::Query {
                    canister_id,
                    method_name,
                    ..
                } => (canister_id, method_name),
                // The library reads the canister's metadata, to check that it doesn't list
                // a higher verification version than v1. The canister is the one in the path.
                EnvelopeContent::ReadState { paths, .. } => {
                    let canister_id = Principal::from_slice(paths[0][1].as_bytes());
                    return Ok(cbor_response(
                        self.certifier.read_state_no_metadata(canister_id),
                    ));
                }
                EnvelopeContent::Call { .. } => return Ok(generate_response(16)),
            };
            assert_eq!(method_name, "http_request");
            self.queries.fetch_add(1, Ordering::SeqCst);

            let mut headers = vec![self.certifier.certify_v1(*canister_id, "/", Self::BODY)];
            headers.extend(
                self.content_range
                    .map(|x| ("Content-Range".to_string(), x.to_string())),
            );
            Ok(query_reply(
                Encode!(&StreamingHttpResponse {
                    status_code: self.status_code,
                    headers,
                    body: Self::BODY.to_vec(),
                    streaming_strategy: None,
                    upgrade: None,
                })
                .unwrap(),
            ))
        }
    }

    /// A body that v1 certifies as the whole asset, relabeled as the first part of a larger one
    /// with a 206 response to a request without `Range`: v1 certifies neither the status code
    /// nor `Content-Range`, so the library doesn't fetch the rest of the claimed asset, and the
    /// response is rejected as unverifiable whether `--ic-reject-unverified-responses` is set or
    /// not. Without any `Content-Range` it's malformed instead: there's no range to verify.
    /// The same body with a 200 status code is verified and served.
    #[tokio::test]
    async fn test_router_relabeled_v1_partial_response() {
        let root_key = root_key_file();
        let root_key = root_key.path().to_str().unwrap();

        // (status code, Content-Range, error cause if rejected)
        let cases = [
            (
                206,
                Some("bytes 0-4/1000"),
                Some("backend_response_verification"),
            ),
            (206, None, Some("backend_http_gateway")),
            (200, None, None),
        ];
        for (status_code, content_range, cause) in cases {
            for strict in [false, true] {
                let canister = Arc::new(V1Canister {
                    status_code,
                    content_range,
                    ..Default::default()
                });
                let mut args = vec!["--ic-root-key", root_key];
                if strict {
                    args.push("--ic-reject-unverified-responses");
                }
                let case = format!("{status_code} {content_range:?}, {args:?}");
                let (mut router, host) =
                    setup_test_router_with_verification(canister.clone(), &args).await;

                let resp = request(&mut router, &format!("http://{host}/"), &[]).await;
                if let Some(cause) = cause {
                    assert_ne!(resp.status(), StatusCode::OK, "{case}");
                    assert_eq!(
                        resp.headers().get(X_IC_ERROR_CAUSE).unwrap(),
                        cause,
                        "{case}"
                    );
                } else {
                    assert_eq!(resp.status(), StatusCode::OK, "{case}");
                    assert!(
                        resp.extensions().get::<UnverifiedResponse>().is_none(),
                        "{case}"
                    );
                    assert_eq!(
                        to_bytes(resp.into_body(), 1024).await.unwrap(),
                        V1Canister::BODY,
                        "{case}"
                    );
                }
                // The rest of the claimed asset is never requested
                assert_eq!(canister.queries(), 1, "{case}");
            }
        }
    }

    /// No response of a canister, certified or not (here on a domain that doesn't require
    /// verification), controls a reverse proxy in front of the gateway, nor makes a proxy
    /// drop the headers that the gateway adds with `Connection`
    #[tokio::test]
    async fn test_router_strips_proxy_control_headers() {
        let (mut router, host, _) = setup_test_router_with_canister(&[]).await;

        let resp = get(&mut router, &format!("http://{host}/proxy-control"), &[]).await;
        for name in PROXY_CONTROL_HEADERS.iter().chain([&CONNECTION]) {
            assert!(resp.headers().get(name).is_none(), "{name}");
        }
        // Telling it not to buffer is harmless
        assert_eq!(resp.headers().get("x-accel-buffering").unwrap(), "no");
    }

    /// Fake IC that never answers, like a canister whose upgraded update call never completes
    #[derive(Debug)]
    struct StallingCanister;

    #[async_trait]
    impl ClientHttp<Full<Bytes>> for StallingCanister {
        async fn execute(&self, _req: http::Request<Full<Bytes>>) -> Result<Response, HttpError> {
            std::future::pending().await
        }
    }

    /// The request fails with a timeout once `--ic-request-timeout` passes, whatever the IC does
    #[tokio::test]
    async fn test_router_request_timeout() {
        let (mut router, host, _) =
            setup_test_router_with_canister(&["--ic-request-timeout", "200ms"]).await;
        // A working canister still answers
        get(&mut router, &format!("http://{host}/"), &[]).await;

        let (mut router, host) = setup_test_router_with_verification(
            Arc::new(StallingCanister),
            &["--ic-request-timeout", "200ms"],
        )
        .await;

        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            request(&mut router, &format!("http://{host}/"), &[]),
        )
        .await
        .expect("the request must end at its deadline");

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(X_IC_ERROR_CAUSE).unwrap(),
            "backend_timeout"
        );
    }

    /// The canister gets the client's country from the gateway's GeoIP lookup in `X-Country-Code`,
    /// never the one sent by the client.
    #[tokio::test]
    async fn test_router_canister_gets_country_code() {
        let (mut router, host, client) = setup_test_router_with_canister(&[]).await;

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
}
