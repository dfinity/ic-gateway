use std::{sync::Arc, time::Duration};

use axum::{
    Extension,
    extract::{Request, State},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use http::{
    HeaderName, HeaderValue, StatusCode,
    header::{FORWARDED, HOST},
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

/// Whether a response is a partial one verified with v1.
/// v1 certifies only the body, but neither the status code nor `Content-Range`,
/// so v1 responses can't be partial. Otherwise a certified body could be relabeled as some
/// range of the asset, either while the library assembles a range-streamed response
/// or in a buffered 206 response to an explicit range request.
/// A legitimate v1 partial response can't exist anyway, as v1 certifies a single full-body
/// hash per path, so these are always rejected on domains that require verification.
fn partial_v1_response(status: &IcResponseStatus, http_status: StatusCode) -> bool {
    status
        .metadata
        .response_verification_version
        .is_some_and(|v| v < 2)
        && (status.streaming || http_status == StatusCode::PARTIAL_CONTENT)
}

/// Whether a response can be served on a domain that requires verification.
/// Only enforced with `--ic-reject-unverified-responses`, except for the v1 partial responses
/// (see `partial_v1_response()`) that are always rejected.
fn response_verified(
    status: &IcResponseStatus,
    http_status: StatusCode,
    query_after_update: bool,
) -> bool {
    // Verified by the HTTP gateway library, but not a v1 partial response
    (status.metadata.response_verification_version.is_some()
        && !partial_v1_response(status, http_status))
        // Certified update call response, unless parts of the body were fetched afterwards
        // with unverified queries (streaming callbacks)
        || (status.metadata.upgraded_to_update_call && !status.streaming && !query_after_update)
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
/// `reject_unverified` is `--ic-reject-unverified-responses`.
fn response_verdict(
    status: &IcResponseStatus,
    http_status: StatusCode,
    query_after_update: bool,
    verify: bool,
    reject_unverified: bool,
) -> Verdict {
    if !verify {
        return Verdict::Serve;
    }

    // The library returns some responses unverified, or only partially verified, even when
    // verification was requested (e.g. callback-streamed bodies beyond its verified budget,
    // callback chunks following an update call or v1 partial responses).
    // Never serve v1 partial responses on a certified domain: there's no legitimate use for
    // them. Unverified ones are rejected only with `--ic-reject-unverified-responses`,
    // since legacy callback streaming of large bodies depends on them.
    if partial_v1_response(status, http_status) {
        Verdict::Reject
    } else if response_verified(status, http_status, query_after_update) {
        Verdict::Serve
    } else if reject_unverified {
        Verdict::Reject
    } else {
        Verdict::ServeUnverified
    }
}

#[derive(derive_new::new)]
pub struct HandlerState {
    client: HttpGatewayClient,
    verify_response: bool,
    reject_unverified_responses: bool,
    body_read_timeout: Duration,
    request_max_size: usize,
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

    // Store request context info
    let (resp, bn_req_meta, bn_resp_meta, query_after_update) = CONTEXT
        .scope(Context::new(), async {
            CONTEXT.with(|x| {
                let hdr =
                    HeaderValue::from_maybe_shared(Bytes::from(request_id.to_string())).unwrap();

                x.borrow_mut().headers_out.insert(X_REQUEST_ID, hdr)
            });

            // Execute the request
            let mut req = state.client.request(args);
            // Skip verification if it's disabled globally or if it is a "raw" request.
            req.unsafe_set_skip_verification(!verify);
            let resp = req.send().await;

            let (bn_req_meta, bn_resp_meta, query_after_update) = CONTEXT.with(|x| {
                let mut x = x.borrow_mut();
                let mut resp_meta = BNResponseMetadata::from(&mut x.headers_in);
                resp_meta.status = Some(x.status.unwrap_or(StatusCode::OK));

                (
                    BNRequestMetadata {
                        upstream: x.hostname.clone(),
                    },
                    resp_meta,
                    x.query_after_update,
                )
            });

            (resp, bn_req_meta, bn_resp_meta, query_after_update)
        })
        .await;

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
        match response_verdict(
            &ic_status,
            http_status,
            query_after_update,
            verify,
            state.reject_unverified_responses,
        ) {
            // Unverified or only partially verified, see `response_verdict()`
            Verdict::Reject => ErrorCause::Backend(BackendError::ResponseVerification(
                "response could not be verified".into(),
            ))
            .into_response(),
            // Convert the HTTP gateway library response into an Axum response
            Verdict::Serve => resp.canister_response.into_response(),
            Verdict::ServeUnverified => {
                let mut response = resp.canister_response.into_response();
                // Keeps it out of the cache, so that a forged body isn't replayed to others
                response.extensions_mut().insert(UnverifiedResponse);
                response
            }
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
    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use candid::{CandidType, Decode, Deserialize, Encode, define_function};
    use http_body_util::{BodyExt, Full};
    use ic_bn_lib::{
        http::{ClientHttp, headers::X_IC_ERROR_CAUSE, headers::X_REAL_IP},
        ic_agent::agent::ReplyResponse,
        ic_transport_types::{Envelope, EnvelopeContent, QueryResponse},
    };
    use ic_http_gateway_protocol::HttpGatewayResponseMetadata;

    use super::*;
    use crate::test::{
        generate_response, get, request, setup_test_router_with_canister,
        setup_test_router_with_verification,
    };

    fn status(streaming: bool, upgraded: bool, version: Option<u16>) -> IcResponseStatus {
        IcResponseStatus {
            streaming,
            metadata: HttpGatewayResponseMetadata {
                upgraded_to_update_call: upgraded,
                response_verification_version: version,
                internal_error: None,
            },
        }
    }

    #[test]
    fn test_partial_v1_response() {
        const OK: StatusCode = StatusCode::OK;
        const PARTIAL: StatusCode = StatusCode::PARTIAL_CONTENT;

        // v1: range-streamed or buffered 206
        assert!(partial_v1_response(&status(true, false, Some(1)), OK));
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
        assert!(response_verified(&status(false, false, Some(2)), OK, false));
        assert!(response_verified(&status(true, false, Some(2)), OK, false));
        // v2 certifies the status code, so a 206 for an explicit range request is fine
        assert!(response_verified(
            &status(false, false, Some(2)),
            PARTIAL,
            false
        ));
        // v1 is fine for buffered full responses, but not for range-streamed ones
        assert!(response_verified(&status(false, false, Some(1)), OK, false));
        assert!(!response_verified(&status(true, false, Some(1)), OK, false));
        // v1 doesn't certify the status code or `Content-Range`, so no buffered 206 either
        assert!(!response_verified(
            &status(false, false, Some(1)),
            PARTIAL,
            false
        ));
        // Unverified callback streaming
        assert!(!response_verified(&status(true, false, None), OK, false));
        assert!(!response_verified(&status(true, false, None), OK, true));
        // Update call without callbacks
        assert!(response_verified(&status(false, true, None), OK, false));
        // Update call with buffered (unverified) callback chunks
        assert!(!response_verified(&status(false, true, None), OK, true));
        // Update call that is still streaming
        assert!(!response_verified(&status(true, true, None), OK, false));
        assert!(!response_verified(&status(true, true, None), OK, true));
    }

    #[test]
    fn test_response_verdict() {
        use Verdict::{Reject, Serve, ServeUnverified};

        const OK: StatusCode = StatusCode::OK;
        const PARTIAL: StatusCode = StatusCode::PARTIAL_CONTENT;

        // (case, status, HTTP status, query after update, verdict by default, verdict with
        // `--ic-reject-unverified-responses`)
        let cases = [
            // v1 partial responses: always rejected
            (
                "v1 buffered 206",
                status(false, false, Some(1)),
                PARTIAL,
                false,
                Reject,
                Reject,
            ),
            (
                "v1 range-streamed",
                status(true, false, Some(1)),
                OK,
                false,
                Reject,
                Reject,
            ),
            // Verified: always served
            (
                "v1 buffered full",
                status(false, false, Some(1)),
                OK,
                false,
                Serve,
                Serve,
            ),
            (
                "v2 buffered 206",
                status(false, false, Some(2)),
                PARTIAL,
                false,
                Serve,
                Serve,
            ),
            (
                "v2 range-streamed",
                status(true, false, Some(2)),
                OK,
                false,
                Serve,
                Serve,
            ),
            (
                "update call",
                status(false, true, None),
                OK,
                false,
                Serve,
                Serve,
            ),
            // Unverified: served (but not cached) by default, rejected with the flag
            (
                "callback stream",
                status(true, false, None),
                OK,
                false,
                ServeUnverified,
                Reject,
            ),
            (
                "update call, buffered callbacks",
                status(false, true, None),
                OK,
                true,
                ServeUnverified,
                Reject,
            ),
            (
                "update call, callback stream",
                status(true, true, None),
                OK,
                true,
                ServeUnverified,
                Reject,
            ),
        ];

        for (case, status, http_status, query_after_update, default, strict) in cases {
            let verdict = |verify, reject_unverified| {
                response_verdict(
                    &status,
                    http_status,
                    query_after_update,
                    verify,
                    reject_unverified,
                )
            };

            assert_eq!(verdict(true, false), default, "{case}: default");
            assert_eq!(verdict(true, true), strict, "{case}: strict");
            // Raw domains and globally disabled verification: everything is served as is
            assert_eq!(
                verdict(false, false),
                Serve,
                "{case}: no verification, default"
            );
            assert_eq!(
                verdict(false, true),
                Serve,
                "{case}: no verification, strict"
            );
        }
    }

    /// Number of chunks in the body of [`CallbackStreamingCanister`]: more than the HTTP gateway
    /// library fetches with callbacks before it gives up verifying the body (4 after the first one)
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
    }

    #[derive(CandidType, Deserialize)]
    struct StreamingCallbackHttpResponse {
        body: Vec<u8>,
        token: Option<StreamingToken>,
    }

    /// Fake IC whose canister answers `http_request` with a body of [`STREAMED_CHUNKS`] chunks
    /// streamed with the legacy callback strategy, which the library serves unverified.
    #[derive(Debug)]
    struct CallbackStreamingCanister;

    #[async_trait]
    impl ClientHttp<Full<Bytes>> for CallbackStreamingCanister {
        async fn execute(&self, req: http::Request<Full<Bytes>>) -> Result<Response, HttpError> {
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let envelope: Envelope = serde_cbor_2::from_slice(&body).unwrap();
            let EnvelopeContent::Query {
                canister_id,
                method_name,
                arg,
                ..
            } = envelope.content.into_owned()
            else {
                return Ok(generate_response(16));
            };

            let chunk = |index| format!("chunk{index}").into_bytes();
            let reply = match method_name.as_str() {
                "http_request" => Encode!(&StreamingHttpResponse {
                    status_code: 200,
                    headers: vec![],
                    body: chunk(0),
                    streaming_strategy: Some(StreamingStrategy::Callback(CallbackStrategy {
                        callback: StreamingCallback::new(
                            canister_id,
                            "http_request_streaming_callback".into(),
                        ),
                        token: StreamingToken { index: 1 },
                    })),
                }),
                "http_request_streaming_callback" => {
                    let token = Decode!(&arg, StreamingToken).unwrap();
                    Encode!(&StreamingCallbackHttpResponse {
                        body: chunk(token.index),
                        token: (token.index + 1 < STREAMED_CHUNKS).then(|| StreamingToken {
                            index: token.index + 1,
                        }),
                    })
                }
                x => panic!("unexpected method {x}"),
            }
            .unwrap();

            let reply = QueryResponse::Replied {
                reply: ReplyResponse { arg: reply },
                signatures: vec![],
            };

            Ok(Response::builder()
                .header(http::header::CONTENT_TYPE, "application/cbor")
                .body(Body::from(serde_cbor_2::to_vec(&reply).unwrap()))
                .unwrap())
        }
    }

    /// A body that the library didn't verify on a domain that requires verification is served
    /// marked with [`UnverifiedResponse`] (which keeps it out of the cache) by default,
    /// and rejected with `--ic-reject-unverified-responses`.
    #[tokio::test]
    async fn test_router_unverified_response() {
        let canister = Arc::new(CallbackStreamingCanister);
        let body = (0..STREAMED_CHUNKS)
            .map(|x| format!("chunk{x}"))
            .collect::<Vec<_>>()
            .concat();

        let (mut router, host) = setup_test_router_with_verification(canister.clone(), &[]).await;
        for _ in 0..2 {
            let resp = get(&mut router, &format!("http://{host}/"), &[]).await;
            assert!(resp.extensions().get::<UnverifiedResponse>().is_some());
            assert_eq!(to_bytes(resp.into_body(), 1024).await.unwrap(), body);
        }

        let (mut router, host) =
            setup_test_router_with_verification(canister, &["--ic-reject-unverified-responses"])
                .await;
        let resp = request(&mut router, &format!("http://{host}/"), &[]).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(X_IC_ERROR_CAUSE).unwrap(),
            "backend_response_verification"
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
