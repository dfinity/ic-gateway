use std::{str::FromStr, sync::Arc};

use anyhow::Error;
use axum::{
    RequestExt,
    extract::{RawPathParams, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use candid::Principal;
use derive_new::new;
use fqdn::FQDN;
use http::{
    HeaderMap, Method, Uri,
    header::{HOST, REFERER},
};
use ic_bn_lib::{
    RequestType as RequestTypeApi,
    http::{extract_authority, headers::X_FORWARDED_HOST},
};
use url::{Url, form_urlencoded};

use crate::routing::{
    CanisterId, ErrorCause, Fallback, FallbackRouting, RequestCtx, RequestType,
    domain::{DomainLookup, ResolvesDomain},
    error_cause::{CanisterError, ClientError, ERROR_CONTEXT},
    is_for_hostname, is_http_method,
};

/// Returns the port of the request's authority, if it has one.
///
/// [`extract_authority`] strips the port, this one looks at the same source
/// (`X-Forwarded-Host`, then the URI, then `Host`) and returns only the port.
pub fn authority_port(uri: &Uri, headers: &HeaderMap) -> Option<u16> {
    if let Some(v) = headers.get(X_FORWARDED_HOST).and_then(|x| x.to_str().ok()) {
        return host_port(v);
    }

    if let Some(v) = uri.authority() {
        return v.port_u16();
    }

    host_port(headers.get(HOST)?.to_str().ok()?)
}

/// Returns the port that follows the host in the `host:port` string, if it's a valid one.
/// Mirrors how `extract_host` finds the host, so that e.g. for `foo.bar:443@evil.example`
/// it doesn't return the port of a different host.
fn host_port(v: &str) -> Option<u16> {
    let rest = if v.starts_with('[') {
        &v[v.find(']')? + 1..]
    } else {
        v
    };

    rest.split_once(':')?.1.parse().ok()
}

#[derive(Clone, new)]
pub struct ValidateState {
    pub resolver: Arc<dyn ResolvesDomain>,
    pub canister_id_from_query_params: bool,
    pub canister_id_from_referer: bool,
    /// Where the requests go that match none of the routes, see `with_services`
    #[new(default)]
    fallback: FallbackRouting,
    /// Hostname that MCP is served on, if it's enabled
    #[new(default)]
    mcp_hostname: Option<String>,
}

impl ValidateState {
    /// Sets what the gateway serves besides the canisters (its own API, the custom domains
    /// API, MCP), for `resolve_middleware` to tell which requests don't go to a canister
    pub fn with_services(
        mut self,
        fallback: FallbackRouting,
        mcp_hostname: Option<String>,
    ) -> Self {
        self.fallback = fallback;
        self.mcp_hostname = mcp_hostname;
        self
    }
}

/// Marks the requests whose canister was resolved from their referer, in their extensions.
///
/// The URL of such a request doesn't lead to that canister by itself. So it can't be handed
/// to something that fetches the page by its URL, like the prerenderer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanisterFromReferer;

/// What the request's authority resolves to
#[derive(Debug, Clone)]
struct Resolution {
    /// `None` if the request doesn't have a valid one
    authority: Option<FQDN>,
    /// The domain of the authority, with the canister if there's one, or why there's none
    lookup: Result<DomainLookup, ErrorCause>,
    /// Whether the canister is the one that the referer names
    from_referer: bool,
}

impl Resolution {
    /// Canister that a request goes to that matches none of the routes: the one that was
    /// resolved, if the request gets to the HTTP->IC handler with a method that it serves
    /// (any other one gets a 405 from it). The rest of what's served there (e.g. the health
    /// check) isn't a canister's, while the query or the referer of such a request can name
    /// any canister.
    fn fallback_canister_id(
        &self,
        fallback: &FallbackRouting,
        method: &Method,
        path: &str,
    ) -> Option<Principal> {
        let (Some(authority), Ok(lookup)) = (&self.authority, &self.lookup) else {
            return None;
        };

        lookup.canister_id.filter(|_| {
            is_http_method(method)
                && fallback.route(authority, &lookup.domain, path, true) == Fallback::Http
        })
    }
}

/// Resolves the request's authority to a domain, and to a canister if it has one.
/// Doesn't change the request or the error context: it runs for `resolve_middleware` before
/// it's known whether the request gets to `middleware` at all.
fn resolve(state: &ValidateState, request: &Request) -> Resolution {
    // Try to extract the authority
    let Some(authority) = extract_authority(request).and_then(|x| FQDN::from_str(x).ok()) else {
        return Resolution {
            authority: None,
            lookup: Err(ErrorCause::Client(ClientError::NoAuthority)),
            from_referer: false,
        };
    };

    let (lookup, from_referer) = match resolve_domain(state, &authority, request) {
        Ok((lookup, from_referer)) => (Ok(lookup), from_referer),
        Err(e) => (Err(e), false),
    };

    Resolution {
        authority: Some(authority),
        lookup,
        from_referer,
    }
}

/// Returns the lookup of the authority, and whether its canister comes from the referer
fn resolve_domain(
    state: &ValidateState,
    authority: &FQDN,
    request: &Request,
) -> Result<(DomainLookup, bool), ErrorCause> {
    // Resolve the domain
    let mut lookup = state
        .resolver
        .resolve(authority)
        .ok_or_else(|| ErrorCause::Client(ClientError::UnknownDomain(authority.clone())))?;

    // If configured - try to resolve canister id from query params
    if state.canister_id_from_query_params && lookup.canister_id.is_none() {
        lookup.canister_id = canister_id_from_query_params(request)
            .map_err(|e| ErrorCause::Canister(CanisterError::IdIncorrect(e.to_string())))?;
    }

    let from_referer = if state.canister_id_from_referer && lookup.canister_id.is_none() {
        lookup.canister_id = request
            .headers()
            .get(REFERER)
            .and_then(|x| x.to_str().ok())
            .and_then(|referer| Url::parse(referer).ok())
            .and_then(|url| {
                canister_id_from_referer_host(&url)
                    .or_else(|| canister_id_from_referer_query_params(&url))
            });

        lookup.canister_id.is_some()
    } else {
        false
    };

    Ok((lookup, from_referer))
}

/// Returns `true` for the IC API calls that are made to a canister, which is in their path
const fn is_canister_api(v: RequestTypeApi) -> bool {
    matches!(
        v,
        RequestTypeApi::QueryV2
            | RequestTypeApi::QueryV3
            | RequestTypeApi::CallV2
            | RequestTypeApi::CallV3
            | RequestTypeApi::CallV4
            | RequestTypeApi::ReadStateV2
            | RequestTypeApi::ReadStateV3
    )
}

/// Finds the canister that the request goes to before the WAF.
///
/// So that the WAF rules can match on the canister that the request is routed to: it puts
/// the `CanisterId` into the request for that.
///
/// Only the requests that match no route need their domain resolved for it. That's done
/// here for them, and `middleware` gets the result, so that it's done once. For the rest
/// it's left to `middleware`: what the WAF or the load shedder reject then costs no lookup.
///
/// It never rejects the request. The WAF, and the layers between it and `middleware`, have
/// to get the requests that don't resolve too: e.g. the MCP hostname isn't one of our domains.
/// It's `middleware` that rejects them, and that sets the `CanisterId` for the handlers.
///
/// The requests that don't go to a canister get none, whatever they resolve to: a rule that
/// exempts a canister would otherwise exempt e.g. a health check that names it in the referer.
pub async fn resolve_middleware(
    State(state): State<ValidateState>,
    mut request: Request,
    next: Next,
) -> Response {
    // MCP gets the requests for its hostname whichever route they match, see `mcp::middleware`
    let is_mcp = state
        .mcp_hostname
        .as_deref()
        .is_some_and(|x| is_for_hostname(&request, x));

    let canister_id = match request.extensions().get::<RequestType>().copied() {
        // Not to a canister, and they don't get to `middleware` either
        _ if is_mcp => None,

        // No route was matched. If it's handled as a request to a canister, then it's the one
        // that the domain, the query or the referer resolve to.
        None | Some(RequestType::Http) => {
            let resolution = resolve(&state, &request);
            let canister_id = resolution.fallback_canister_id(
                &state.fallback,
                request.method(),
                request.uri().path(),
            );
            request.extensions_mut().insert(resolution);

            canister_id
        }

        // The API call is routed by the effective canister ID in its path, whichever canister
        // the above resolve to: otherwise e.g. a referer could name a canister that the rules
        // exempt. Read like the handler does it, see `proxy::api_proxy`.
        //
        // It's the canister whose subnet gets the call, not always the one that the call is
        // about: a call to the management canister, or a read of the subnet's state, also
        // goes by the ID of some canister of the subnet. Telling these apart takes the body,
        // which isn't read before the WAF. So a rule for a canister applies to all that's
        // sent by its ID, the same as a rule on this path does.
        //
        // That's the call itself (POST) and its CORS preflight (OPTIONS): a browser sends
        // it first, and the call doesn't get through if a rule fails it. Any other method
        // gets a 405 from the route, which isn't a request to a canister.
        Some(RequestType::Api(v))
            if is_canister_api(v)
                && matches!(*request.method(), Method::POST | Method::OPTIONS) =>
        {
            request
                .extract_parts::<RawPathParams>()
                .await
                .ok()
                .and_then(|x| {
                    x.iter()
                        .find(|(k, _)| *k == "principal")
                        .and_then(|(_, v)| Principal::from_text(v).ok())
                })
        }

        // The other routes (e.g. the subnet API) and methods don't go to a canister, same as
        // above
        Some(_) => None,
    };

    if let Some(v) = canister_id {
        request.extensions_mut().insert(CanisterId(v));
    }

    next.run(request).await
}

pub async fn middleware(
    State(state): State<ValidateState>,
    mut request: Request,
    next: Next,
) -> Result<impl IntoResponse, ErrorCause> {
    // Use what `resolve_middleware` resolved, if it did
    let Resolution {
        authority,
        lookup,
        from_referer,
    } = request
        .extensions_mut()
        .remove::<Resolution>()
        .unwrap_or_else(|| resolve(&state, &request));

    // The one that the WAF matched on isn't always what the request is handled with
    // (see `resolve_middleware`), that one is set below
    request.extensions_mut().remove::<CanisterId>();

    // Inject authority into error context
    if let Some(v) = &authority {
        let _ = ERROR_CONTEXT.try_with(|x| {
            let mut ctx = x.borrow_mut();
            ctx.authority = Some(v.clone());
        });
    }

    // Without an authority there's no lookup either
    let (Some(authority), lookup) = (authority, lookup?) else {
        return Err(ErrorCause::Client(ClientError::NoAuthority));
    };

    if let Some(v) = lookup.flags {
        request.extensions_mut().insert(v);
    }

    // Inject the canister id separately if it was resolved
    if let Some(v) = lookup.canister_id {
        // Inject the canister id into error context
        let _ = ERROR_CONTEXT.try_with(|x| {
            let mut ctx = x.borrow_mut();
            ctx.canister_id = Some(v);
        });

        request.extensions_mut().insert(CanisterId(v));
        if from_referer {
            request.extensions_mut().insert(CanisterFromReferer);
        }
    }

    let request_type = request
        .extensions()
        .get::<RequestType>()
        .copied()
        .unwrap_or_default();

    // Inject request context
    let ctx = Arc::new(RequestCtx {
        authority,
        domain: lookup.domain,
        verify: lookup.verify,
        request_type,
    });

    request.extensions_mut().insert(ctx.clone());

    // Execute the request
    let mut response = next.run(request).await;

    // Inject the same into the response
    response.extensions_mut().insert(ctx);
    if let Some(v) = lookup.canister_id {
        response.extensions_mut().insert(CanisterId(v));
    }

    Ok(response)
}

/// Tries to extract canister id from query params
fn canister_id_from_query_params(request: &Request) -> Result<Option<Principal>, Error> {
    let Some(query) = request.uri().query() else {
        return Ok(None);
    };

    let Some(id) = form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == "canisterId") else {
        return Ok(None);
    };

    let id = Principal::from_text(id.1)?;
    Ok(Some(id))
}

/// Tries to extract canister id from referer host
fn canister_id_from_referer_host(url: &Url) -> Option<Principal> {
    let domain = url.host_str().and_then(|host| FQDN::from_str(host).ok())?;

    let subdomain = domain.labels().next()?;
    Principal::from_text(subdomain).ok()
}

/// Tries to extract canister id from referer query parameters
fn canister_id_from_referer_query_params(url: &Url) -> Option<Principal> {
    let id = url
        .query_pairs()
        .find(|(key, _)| key == "canisterId")
        .map(|(_, value)| value.into_owned())?;

    Principal::from_text(id).ok()
}

#[cfg(test)]
mod test {
    use axum::{Router, body::Body, middleware::from_fn_with_state, response::Response};
    use fqdn::{Fqdn, fqdn};
    use http::{HeaderName, HeaderValue, StatusCode};
    use ic_bn_lib::{
        custom_domains::flags::{DomainFlags, FLAG_PRERENDER},
        principal,
    };
    use tower::ServiceExt;

    use crate::routing::domain::{Domain, DomainLookup};

    use super::*;

    #[test]
    fn test_authority_port() {
        let port = |uri: &'static str, hdrs: &[(HeaderName, &'static str)]| {
            let headers = hdrs
                .iter()
                .map(|(k, v)| (k.clone(), HeaderValue::from_static(v)))
                .collect::<HeaderMap>();
            authority_port(&Uri::from_static(uri), &headers)
        };

        // From the URI
        assert_eq!(port("http://foo.bar:8443/", &[]), Some(8443));
        assert_eq!(port("http://foo.bar/", &[(HOST, "foo.bar:1234")]), None);

        // From Host
        assert_eq!(port("/", &[(HOST, "foo.bar:8443")]), Some(8443));
        assert_eq!(port("/", &[(HOST, "foo.bar")]), None);
        assert_eq!(port("/", &[(HOST, "foo.bar:")]), None);
        assert_eq!(port("/", &[]), None);

        // X-Forwarded-Host takes precedence over both
        let xfh = HeaderName::from_static("x-forwarded-host");
        assert_eq!(
            port(
                "http://foo.bar:1234/",
                &[(xfh.clone(), "foo.bar:8443"), (HOST, "foo.bar:4321")]
            ),
            Some(8443)
        );
        assert_eq!(
            port(
                "http://foo.bar:1234/",
                &[(xfh.clone(), "foo.bar"), (HOST, "foo.bar:4321")]
            ),
            None
        );
        assert_eq!(port("/", &[(xfh.clone(), "foo.bar:99999")]), None);

        // The port must follow the host that `extract_host` picks
        assert_eq!(port("/", &[(xfh, "foo.bar:443@evil.example:8443")]), None);
        assert_eq!(port("/", &[(HOST, "foo.bar:443@evil.example")]), None);
        assert_eq!(port("/", &[(HOST, "[::1]:8443")]), Some(8443));
        assert_eq!(port("/", &[(HOST, "[::1]")]), None);
        assert_eq!(port("/", &[(HOST, "[::1:8443")]), None);
    }

    #[test]
    fn test_canister_id_from_query_params() {
        // good
        let req = Request::builder()
            .uri("http://foo.bar/?canisterId=aaaaa-aa")
            .body(Body::empty())
            .unwrap();

        assert_eq!(
            canister_id_from_query_params(&req).unwrap(),
            Some(principal!("aaaaa-aa"))
        );

        // with other params
        let req = Request::builder()
            .uri("http://foo.bar/?foo=bar&canisterId=aaaaa-aa")
            .body(Body::empty())
            .unwrap();

        assert_eq!(
            canister_id_from_query_params(&req).unwrap(),
            Some(principal!("aaaaa-aa"))
        );

        // bad
        let req = Request::builder()
            .uri("http://foo.bar/?foo=bar&canisterId=aa")
            .body(Body::empty())
            .unwrap();

        assert!(canister_id_from_query_params(&req).is_err());

        // no param
        let req = Request::builder()
            .uri("http://foo.bar/?foo=bar")
            .body(Body::empty())
            .unwrap();

        assert_eq!(canister_id_from_query_params(&req).unwrap(), None);
    }

    #[test]
    fn test_canister_id_from_referer_header_host() {
        // good
        let uri = Url::parse("http://aaaaa-aa.foo.bar/?xyz=abc").unwrap();
        assert_eq!(
            canister_id_from_referer_host(&uri),
            Some(principal!("aaaaa-aa"))
        );

        // good
        let uri = Url::parse("http://aaaaa-aa.foo.bar.baz/?xyz=abc").unwrap();
        assert_eq!(
            canister_id_from_referer_host(&uri),
            Some(principal!("aaaaa-aa"))
        );

        // bad canister id
        let uri = Url::parse("http://aa.foo.bar/").unwrap();
        assert_eq!(canister_id_from_referer_host(&uri), None);

        // no canister id
        let uri = Url::parse("http://foo.bar/").unwrap();
        assert_eq!(canister_id_from_referer_host(&uri), None);

        // canister id is not first subdomain
        let uri = Url::parse("http://foo.aaaaa-aa.bar/").unwrap();
        assert_eq!(canister_id_from_referer_host(&uri), None);
    }

    #[test]
    fn test_canister_id_from_referer_header_query_params() {
        // good
        let uri = Url::parse("http://foo.bar/?canisterId=aaaaa-aa").unwrap();
        assert_eq!(
            canister_id_from_referer_query_params(&uri),
            Some(principal!("aaaaa-aa"))
        );

        // good
        let uri = Url::parse("http://foo.bar/?foo=bar&canisterId=aaaaa-aa").unwrap();
        assert_eq!(
            canister_id_from_referer_query_params(&uri),
            Some(principal!("aaaaa-aa"))
        );

        // no canister id
        let uri = Url::parse("http://foo.bar/?foo=bar").unwrap();
        assert_eq!(canister_id_from_referer_query_params(&uri), None);
    }

    /// Resolver that returns a canned lookup for one host and nothing for others
    #[derive(Debug, Clone)]
    struct TestResolver(Option<DomainLookup>);

    impl ResolvesDomain for TestResolver {
        fn resolve(&self, host: &Fqdn) -> Option<DomainLookup> {
            self.0
                .clone()
                .filter(|_| host == &fqdn!("known.example.com"))
        }
    }

    fn lookup(canister_id: Option<Principal>, flags: Option<DomainFlags>) -> DomainLookup {
        DomainLookup {
            domain: Domain {
                name: fqdn!("known.example.com"),
                custom: false,
                http: true,
                api: true,
            },
            canister_id,
            timestamp: 0,
            verify: true,
            priority: 0,
            flags,
        }
    }

    /// What the inner handler saw, plus the response the chain produced
    #[derive(Debug)]
    struct Seen {
        canister_id: Option<CanisterId>,
        /// Whether the request was marked with `CanisterFromReferer`
        from_referer: bool,
        ctx: Option<Arc<RequestCtx>>,
        flags: Option<DomainFlags>,
        response: Response,
    }

    async fn run(state: ValidateState, request: Request<Body>) -> Result<Seen, ErrorCause> {
        // The middleware's error is converted into a response by axum, so capture
        // the `ErrorCause` from the response extensions to assert on it directly.
        let router = Router::new()
            .fallback(|request: Request| async move {
                let mut resp = Response::new(Body::empty());
                // Echo what the middleware injected back out via extensions
                if let Some(v) = request.extensions().get::<CanisterId>().copied() {
                    resp.extensions_mut().insert(("seen_canister_id", v));
                }
                if let Some(v) = request.extensions().get::<CanisterFromReferer>().copied() {
                    resp.extensions_mut().insert(v);
                }
                if let Some(v) = request.extensions().get::<Arc<RequestCtx>>().cloned() {
                    resp.extensions_mut().insert(("seen_ctx", v));
                }
                if let Some(v) = request.extensions().get::<DomainFlags>().copied() {
                    resp.extensions_mut().insert(("seen_flags", v));
                }
                resp
            })
            .layer(from_fn_with_state(state, middleware));

        let mut response = router.oneshot(request).await.unwrap();

        if let Some(e) = response.extensions_mut().remove::<ErrorCause>() {
            return Err(e);
        }

        Ok(Seen {
            canister_id: response
                .extensions_mut()
                .remove::<(&str, CanisterId)>()
                .map(|x| x.1),
            from_referer: response
                .extensions_mut()
                .remove::<CanisterFromReferer>()
                .is_some(),
            ctx: response
                .extensions_mut()
                .remove::<(&str, Arc<RequestCtx>)>()
                .map(|x| x.1),
            flags: response
                .extensions_mut()
                .remove::<(&str, DomainFlags)>()
                .map(|x| x.1),
            response,
        })
    }

    fn request(host: &str, path_and_query: &str) -> Request<Body> {
        Request::builder()
            .uri(format!("http://{host}{path_and_query}"))
            .header(HOST, host)
            .body(Body::empty())
            .unwrap()
    }

    fn state(canister_id: Option<Principal>) -> ValidateState {
        ValidateState::new(
            Arc::new(TestResolver(Some(lookup(canister_id, None)))),
            false,
            false,
        )
    }

    #[tokio::test]
    async fn test_middleware_no_authority() {
        // No Host header and no authority in the URI
        let req = Request::builder().uri("/foo").body(Body::empty()).unwrap();

        let err = run(state(None), req).await.unwrap_err();
        assert_eq!(err, ErrorCause::Client(ClientError::NoAuthority));
    }

    #[tokio::test]
    async fn test_middleware_bad_authority() {
        // An authority that isn't a valid FQDN is the same as none
        let req = Request::builder()
            .uri("/foo")
            .header(HOST, HeaderValue::from_static("...."))
            .body(Body::empty())
            .unwrap();

        let err = run(state(None), req).await.unwrap_err();
        assert_eq!(err, ErrorCause::Client(ClientError::NoAuthority));
    }

    #[tokio::test]
    async fn test_middleware_unknown_domain() {
        let err = run(state(None), request("unknown.example.com", "/"))
            .await
            .unwrap_err();

        assert_eq!(
            err,
            ErrorCause::Client(ClientError::UnknownDomain(fqdn!("unknown.example.com")))
        );
    }

    #[tokio::test]
    async fn test_middleware_injects_context() {
        let canister_id = principal!("s6hwe-laaaa-aaaab-qaeba-cai");
        let seen = run(
            state(Some(canister_id)),
            request("known.example.com", "/index.html"),
        )
        .await
        .unwrap();

        // Canister id & context reach the inner handler...
        assert_eq!(seen.canister_id, Some(CanisterId(canister_id)));
        let ctx = seen.ctx.unwrap();
        assert_eq!(ctx.authority, fqdn!("known.example.com"));
        assert_eq!(ctx.domain.name, fqdn!("known.example.com"));
        assert!(ctx.verify);
        assert_eq!(ctx.request_type, RequestType::Unknown);

        // ...and are also re-attached to the response for the outer middleware
        // (metrics/headers) to pick up.
        let mut response = seen.response;
        assert_eq!(
            response.extensions_mut().remove::<CanisterId>(),
            Some(CanisterId(canister_id))
        );
        assert!(
            response
                .extensions_mut()
                .remove::<Arc<RequestCtx>>()
                .is_some()
        );
    }

    #[tokio::test]
    async fn test_middleware_no_canister_id() {
        let seen = run(state(None), request("known.example.com", "/"))
            .await
            .unwrap();

        assert_eq!(seen.canister_id, None);
        // Context is still injected even without a canister id
        let mut response = seen.response;
        assert!(
            response
                .extensions_mut()
                .remove::<Arc<RequestCtx>>()
                .is_some()
        );
        assert_eq!(response.extensions_mut().remove::<CanisterId>(), None);
    }

    #[tokio::test]
    async fn test_middleware_request_type_preserved() {
        // `preprocess` runs before us and puts the request type in the extensions
        let mut req = request("known.example.com", "/");
        req.extensions_mut().insert(RequestType::Health);

        let seen = run(state(None), req).await.unwrap();
        assert_eq!(seen.ctx.unwrap().request_type, RequestType::Health);
    }

    #[tokio::test]
    async fn test_middleware_flags_injected() {
        let flags = DomainFlags::new([FLAG_PRERENDER]);
        let st = ValidateState::new(
            Arc::new(TestResolver(Some(lookup(None, Some(flags))))),
            false,
            false,
        );

        let seen = run(st, request("known.example.com", "/")).await.unwrap();
        assert_eq!(seen.flags, Some(flags));
    }

    #[tokio::test]
    async fn test_middleware_canister_id_from_query_params() {
        let canister_id = principal!("s6hwe-laaaa-aaaab-qaeba-cai");

        // Disabled -> query param is ignored
        let seen = run(
            state(None),
            request("known.example.com", &format!("/?canisterId={canister_id}")),
        )
        .await
        .unwrap();
        assert_eq!(seen.canister_id, None);

        // Enabled -> picked up
        let st = ValidateState::new(
            Arc::new(TestResolver(Some(lookup(None, None)))),
            true,
            false,
        );
        let seen = run(
            st.clone(),
            request("known.example.com", &format!("/?canisterId={canister_id}")),
        )
        .await
        .unwrap();
        assert_eq!(seen.canister_id, Some(CanisterId(canister_id)));

        // A malformed one is a hard error rather than a silent fallthrough
        let err = run(st, request("known.example.com", "/?canisterId=nope"))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ErrorCause::Canister(CanisterError::IdIncorrect(_))),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn test_middleware_domain_canister_id_wins_over_query_params() {
        // The domain already resolved a canister id, so the client-supplied
        // query param must not be able to override it.
        let from_domain = principal!("s6hwe-laaaa-aaaab-qaeba-cai");
        let st = ValidateState::new(
            Arc::new(TestResolver(Some(lookup(Some(from_domain), None)))),
            true,
            true,
        );

        let mut req = request("known.example.com", "/?canisterId=aaaaa-aa");
        req.headers_mut().insert(
            REFERER,
            HeaderValue::from_static("http://aaaaa-aa.foo.bar/"),
        );

        let seen = run(st, req).await.unwrap();
        assert_eq!(seen.canister_id, Some(CanisterId(from_domain)));
    }

    #[tokio::test]
    async fn test_middleware_canister_id_from_referer() {
        let canister_id = principal!("s6hwe-laaaa-aaaab-qaeba-cai");
        let st = ValidateState::new(
            Arc::new(TestResolver(Some(lookup(None, None)))),
            false,
            true,
        );

        // From the referer host
        let mut req = request("known.example.com", "/");
        req.headers_mut().insert(
            REFERER,
            HeaderValue::from_str(&format!("http://{canister_id}.example.com/app")).unwrap(),
        );
        let seen = run(st.clone(), req).await.unwrap();
        assert_eq!(seen.canister_id, Some(CanisterId(canister_id)));
        assert!(seen.from_referer);

        // Falling back to the referer query params
        let mut req = request("known.example.com", "/");
        req.headers_mut().insert(
            REFERER,
            HeaderValue::from_str(&format!("http://example.com/app?canisterId={canister_id}"))
                .unwrap(),
        );
        let seen = run(st.clone(), req).await.unwrap();
        assert_eq!(seen.canister_id, Some(CanisterId(canister_id)));
        assert!(seen.from_referer);

        // A garbage referer resolves to nothing, and (unlike the query param path)
        // is not an error
        for referer in ["not-a-url", "http://example.com/app?canisterId=nope"] {
            let mut req = request("known.example.com", "/");
            req.headers_mut()
                .insert(REFERER, HeaderValue::from_str(referer).unwrap());
            let seen = run(st.clone(), req).await.unwrap();
            assert_eq!(seen.canister_id, None, "referer {referer}");
            assert!(!seen.from_referer, "referer {referer}");
        }

        // The canister of the domain or of the query isn't from the referer, whatever that names
        let other = principal!("rwlgt-iiaaa-aaaaa-aaaaa-cai");
        for (st, path) in [
            (
                ValidateState::new(
                    Arc::new(TestResolver(Some(lookup(Some(other), None)))),
                    true,
                    true,
                ),
                "/".to_string(),
            ),
            (
                ValidateState::new(Arc::new(TestResolver(Some(lookup(None, None)))), true, true),
                format!("/?canisterId={other}"),
            ),
        ] {
            let mut req = request("known.example.com", &path);
            req.headers_mut().insert(
                REFERER,
                HeaderValue::from_str(&format!("http://{canister_id}.example.com/app")).unwrap(),
            );
            let seen = run(st, req).await.unwrap();
            assert_eq!(seen.canister_id, Some(CanisterId(other)), "{path}");
            assert!(!seen.from_referer, "{path}");
        }

        // Disabled -> ignored
        let mut req = request("known.example.com", "/");
        req.headers_mut().insert(
            REFERER,
            HeaderValue::from_str(&format!("http://{canister_id}.example.com/app")).unwrap(),
        );
        let seen = run(state(None), req).await.unwrap();
        assert_eq!(seen.canister_id, None);
    }

    #[tokio::test]
    async fn test_middleware_canister_id_from_referer_cache_isolation() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use ic_bn_lib::http::cache::CacheBuilder;

        use crate::routing::middleware::cache::{self, KeyExtractorCanister};

        let canister_a = principal!("s6hwe-laaaa-aaaab-qaeba-cai");
        let canister_b = principal!("rwlgt-iiaaa-aaaaa-aaaaa-cai");

        let cache = Arc::new(CacheBuilder::new(KeyExtractorCanister).build().unwrap());

        // Upstream that returns the canister id it was asked for
        let fetches = Arc::new(AtomicUsize::new(0));

        // Routers sharing the cache & upstream, resolving the domain with the given `verify`
        let make_router = |verify: bool| {
            let mut lookup = lookup(None, None);
            lookup.verify = verify;
            let st = ValidateState::new(Arc::new(TestResolver(Some(lookup))), false, true);

            let fetches = fetches.clone();
            Router::new()
                .fallback(move |request: Request| {
                    let fetches = fetches.clone();
                    async move {
                        fetches.fetch_add(1, Ordering::SeqCst);
                        request
                            .extensions()
                            .get::<CanisterId>()
                            .unwrap()
                            .0
                            .to_text()
                    }
                })
                .layer(from_fn_with_state(cache.clone(), cache::middleware))
                .layer(from_fn_with_state(st, middleware))
        };
        let router_verified = make_router(true);
        let router_unverified = make_router(false);

        // Same URL, Referers naming different canisters, then the same canister
        // with a different verification mode
        for (router, canister_id, expected_fetches) in [
            (&router_verified, canister_a, 1),
            (&router_verified, canister_b, 2),
            (&router_verified, canister_a, 2),
            (&router_verified, canister_b, 2),
            (&router_unverified, canister_a, 3),
            (&router_unverified, canister_a, 3),
            (&router_verified, canister_a, 3),
        ] {
            let mut req = request("known.example.com", "/assets/index.js");
            req.headers_mut().insert(
                REFERER,
                HeaderValue::from_str(&format!("http://{canister_id}.example.com/")).unwrap(),
            );

            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();

            assert_eq!(body, canister_id.to_text());
            assert_eq!(fetches.load(Ordering::SeqCst), expected_fetches);
        }
    }

    #[tokio::test]
    async fn test_middleware_error_context_populated() {
        // The error pages need the authority & canister id to render, and they're
        // read from the task-local set up by `preprocess`.
        let canister_id = principal!("s6hwe-laaaa-aaaab-qaeba-cai");

        let ctx = ERROR_CONTEXT
            .scope(std::cell::RefCell::default(), async {
                let _ = run(state(Some(canister_id)), request("known.example.com", "/")).await;

                ERROR_CONTEXT.with(|x| x.borrow().clone())
            })
            .await;

        assert_eq!(ctx.authority, Some(fqdn!("known.example.com")));
        assert_eq!(ctx.canister_id, Some(canister_id));
    }

    #[tokio::test]
    async fn test_middleware_error_context_authority_on_unknown_domain() {
        // The authority must be recorded even when the domain lookup fails, since
        // the alternate-error-domain check depends on it.
        let ctx = ERROR_CONTEXT
            .scope(std::cell::RefCell::default(), async {
                let _ = run(state(None), request("unknown.example.com", "/")).await;
                ERROR_CONTEXT.with(|x| x.borrow().clone())
            })
            .await;

        assert_eq!(ctx.authority, Some(fqdn!("unknown.example.com")));
        assert_eq!(ctx.canister_id, None);
    }

    #[tokio::test]
    async fn test_middleware_verify_flag_propagated() {
        // `verify: false` (a "raw" domain) must reach the handler so that response
        // verification is skipped there.
        let mut lookup = lookup(None, None);
        lookup.verify = false;
        let st = ValidateState::new(Arc::new(TestResolver(Some(lookup))), false, false);

        let seen = run(st, request("known.example.com", "/")).await.unwrap();
        assert!(!seen.ctx.unwrap().verify);
    }

    #[tokio::test]
    async fn test_middleware_error_status_codes() {
        // Sanity-check what the client actually gets
        let router = Router::new()
            .fallback(|| async { StatusCode::OK })
            .layer(from_fn_with_state(state(None), middleware));

        let resp = router
            .oneshot(request("unknown.example.com", "/"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    const CANISTER_DOMAIN: &str = "s6hwe-laaaa-aaaab-qaeba-cai";
    const CANISTER_PATH: &str = "ryjl3-tyaaa-aaaaa-aaaba-cai";
    const CANISTER_OTHER: &str = "rwlgt-iiaaa-aaaaa-aaaaa-cai";

    /// Canister that the layers between `resolve_middleware` and `middleware` saw, like the WAF
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Between(Option<CanisterId>);

    /// Canister that the handler saw
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Handled(Option<CanisterId>);

    /// What came of a request that went through `resolve_middleware` and then `middleware`
    #[derive(Debug)]
    struct SeenResolved {
        /// `None` if the request didn't get there
        between: Option<Between>,
        /// `None` if the request didn't get there
        handled: Option<Handled>,
        error: Option<ErrorCause>,
        response_canister_id: Option<CanisterId>,
    }

    async fn handler(request: Request) -> Response {
        let mut resp = Response::new(Body::empty());
        resp.extensions_mut()
            .insert(Handled(request.extensions().get::<CanisterId>().copied()));
        resp
    }

    /// Runs the request through the layers in the order that the gateway has them in, and
    /// with its API routes, see `setup_router`
    async fn run_resolved(state: ValidateState, request: Request<Body>) -> SeenResolved {
        use axum::{
            middleware::from_fn,
            routing::{get, post},
        };

        use crate::routing::middleware::preprocess::{self, PreprocessState};

        let router_api = Router::new()
            .route("/canister/{principal}/query", post(handler))
            .route("/canister/{principal}/call", post(handler))
            .route("/canister/{principal}/read_state", post(handler))
            .route("/subnet/{principal}/read_state", post(handler))
            .route("/subnet/{principal}/query", post(handler))
            .route("/subnet/{principal}/call", post(handler))
            .route("/status", get(handler));

        let router = Router::new()
            .nest("/api/v2", router_api.clone())
            .nest("/api/v3", router_api.clone())
            .nest("/api/v4", router_api)
            .fallback(handler)
            .layer(from_fn_with_state(state.clone(), middleware))
            .layer(from_fn(|request: Request, next: Next| async move {
                let seen = Between(request.extensions().get::<CanisterId>().copied());
                let mut resp = next.run(request).await;
                resp.extensions_mut().insert(seen);
                resp
            }))
            .layer(from_fn_with_state(state, resolve_middleware))
            // Sets the request type that tells the API calls from the rest
            .layer(from_fn_with_state(
                Arc::new(PreprocessState::new(None, false)),
                preprocess::middleware,
            ));

        let mut response = router.oneshot(request).await.unwrap();

        SeenResolved {
            between: response.extensions_mut().remove::<Between>(),
            handled: response.extensions_mut().remove::<Handled>(),
            error: response.extensions_mut().remove::<ErrorCause>(),
            response_canister_id: response.extensions_mut().remove::<CanisterId>(),
        }
    }

    fn api_request(host: &str, path_and_query: &str) -> Request<Body> {
        let mut req = request(host, path_and_query);
        *req.method_mut() = http::Method::POST;
        req
    }

    fn with_referer(mut request: Request<Body>, canister_id: &str) -> Request<Body> {
        request.headers_mut().insert(
            REFERER,
            HeaderValue::from_str(&format!("http://{canister_id}.example.com/")).unwrap(),
        );
        request
    }

    fn state_with(
        canister_id: Option<&str>,
        from_query_params: bool,
        from_referer: bool,
    ) -> ValidateState {
        ValidateState::new(
            Arc::new(TestResolver(Some(lookup(
                canister_id.map(|x| principal!(x)),
                None,
            )))),
            from_query_params,
            from_referer,
        )
    }

    fn canister(v: &str) -> CanisterId {
        CanisterId(principal!(v))
    }

    /// The requests that aren't IC API calls go to the canister that the domain, the query or
    /// the referer resolve to. That's what the WAF sees, and it's the same as the handler sees.
    #[tokio::test]
    async fn test_resolve_middleware_http() {
        let query = format!("/?canisterId={CANISTER_OTHER}");

        for (state, req, expected) in [
            // From the domain
            (
                state_with(Some(CANISTER_DOMAIN), false, false),
                request("known.example.com", "/index.html"),
                Some(canister(CANISTER_DOMAIN)),
            ),
            // ...which wins over the query & the referer
            (
                state_with(Some(CANISTER_DOMAIN), true, true),
                with_referer(request("known.example.com", &query), CANISTER_PATH),
                Some(canister(CANISTER_DOMAIN)),
            ),
            // From the query, then from the referer
            (
                state_with(None, true, true),
                with_referer(request("known.example.com", &query), CANISTER_PATH),
                Some(canister(CANISTER_OTHER)),
            ),
            (
                state_with(None, true, true),
                with_referer(request("known.example.com", "/"), CANISTER_PATH),
                Some(canister(CANISTER_PATH)),
            ),
            // Not if they're disabled
            (
                state_with(None, false, false),
                with_referer(request("known.example.com", &query), CANISTER_PATH),
                None,
            ),
            // No canister at all
            (
                state_with(None, true, true),
                request("known.example.com", "/"),
                None,
            ),
            // A path that only looks like an API call isn't one
            (
                state_with(Some(CANISTER_DOMAIN), false, false),
                request(
                    "known.example.com",
                    &format!("/foo/api/v2/canister/{CANISTER_PATH}/query"),
                ),
                Some(canister(CANISTER_DOMAIN)),
            ),
        ] {
            let uri = req.uri().clone();
            let seen = run_resolved(state, req).await;

            assert_eq!(seen.between, Some(Between(expected)), "{uri}");
            assert_eq!(seen.handled, Some(Handled(expected)), "{uri}");
            assert_eq!(seen.response_canister_id, expected, "{uri}");
            assert_eq!(seen.error, None, "{uri}");
        }

        // That's for the methods that the HTTP->IC handler serves. Any other one gets a 405
        // from it (which the handler of this router doesn't do) and no canister, wherever
        // it would come from.
        for (method, expected) in [
            (Method::GET, true),
            (Method::HEAD, true),
            (Method::POST, true),
            (Method::PUT, true),
            (Method::DELETE, true),
            (Method::PATCH, true),
            (Method::OPTIONS, true),
            (Method::TRACE, false),
            (Method::CONNECT, false),
            (Method::from_bytes(b"PROPFIND").unwrap(), false),
        ] {
            for (state, req, canister_id) in [
                (
                    state_with(Some(CANISTER_DOMAIN), true, true),
                    request("known.example.com", "/index.html"),
                    CANISTER_DOMAIN,
                ),
                (
                    state_with(None, true, true),
                    request("known.example.com", &query),
                    CANISTER_OTHER,
                ),
                (
                    state_with(None, true, true),
                    with_referer(request("known.example.com", "/"), CANISTER_PATH),
                    CANISTER_PATH,
                ),
            ] {
                let mut req = req;
                *req.method_mut() = method.clone();
                let uri = req.uri().clone();
                let seen = run_resolved(state, req).await;

                assert_eq!(
                    seen.between,
                    Some(Between(expected.then(|| canister(canister_id)))),
                    "{method} {uri}"
                );
            }
        }
    }

    /// The requests that go to something else that the gateway serves get no canister for the
    /// WAF, whichever one their query or referer name. The handlers get it like before.
    #[tokio::test]
    async fn test_resolve_middleware_not_to_canister() {
        let state =
            |api_hostname: Option<&str>, custom_domains: bool, mcp_hostname: Option<&str>| {
                state_with(None, true, true).with_services(
                    FallbackRouting::new(api_hostname.map(|x| fqdn!(x)), custom_domains),
                    mcp_hostname.map(ToString::to_string),
                )
            };

        for (state, path, to_canister) in [
            // Health check of the base domain
            (state(None, false, None), "/health", false),
            (state(None, false, None), "/health/foo", false),
            // Custom domains API of the base domain, if it's served
            (state(None, true, None), "/custom-domains/v1/foo.bar", false),
            (state(None, false, None), "/custom-domains/v1/foo.bar", true),
            // What's under the IC API prefixes and isn't one of their routes
            (state(None, false, None), "/api/v2", false),
            (state(None, false, None), "/api/v2/nope", false),
            (state(None, false, None), "/api/v3/nope", false),
            (state(None, false, None), "/api/v4/nope", false),
            (state(None, false, None), "/api/v2/canister/aaaaa-aa", false),
            (state(None, false, None), "/api/v2/", true),
            (state(None, false, None), "/api/v2x", true),
            (state(None, false, None), "/api/v5/nope", true),
            // Everything on the hostname of our API, and on the one of MCP
            (state(Some("known.example.com"), false, None), "/foo", false),
            (state(None, false, Some("known.example.com")), "/foo", false),
            (state(None, false, Some("Known.EXAMPLE.com")), "/foo", false),
            // The rest goes to the canister
            (
                state(Some("api.example.com"), true, Some("mcp.example.com")),
                "/foo",
                true,
            ),
            (
                state(Some("api.example.com"), true, Some("mcp.example.com")),
                "/",
                true,
            ),
        ] {
            for req in [
                request(
                    "known.example.com",
                    &format!("{path}?canisterId={CANISTER_OTHER}"),
                ),
                with_referer(request("known.example.com", path), CANISTER_OTHER),
            ] {
                let seen = run_resolved(state.clone(), req).await;

                assert_eq!(
                    seen.between,
                    Some(Between(to_canister.then(|| canister(CANISTER_OTHER)))),
                    "{path}"
                );
                assert_eq!(
                    seen.handled,
                    Some(Handled(Some(canister(CANISTER_OTHER)))),
                    "{path}"
                );
            }
        }

        // On the other domains these paths are the canister's own
        let mut lookup = lookup(Some(principal!(CANISTER_DOMAIN)), None);
        lookup.domain.custom = true;
        let st = ValidateState::new(Arc::new(TestResolver(Some(lookup))), true, true)
            .with_services(FallbackRouting::new(None, true), None);
        for path in ["/health", "/custom-domains/v1/foo.bar"] {
            let seen = run_resolved(st.clone(), request("known.example.com", path)).await;
            assert_eq!(
                seen.between,
                Some(Between(Some(canister(CANISTER_DOMAIN)))),
                "{path}"
            );
        }

        // ...unlike what's under the IC API prefixes: that's never served by a canister
        for path in ["/api/v2/nope", "/api/v3/nope", "/api/v4/nope"] {
            let seen = run_resolved(st.clone(), request("known.example.com", path)).await;
            assert_eq!(seen.between, Some(Between(None)), "{path}");
            assert_eq!(
                seen.handled,
                Some(Handled(Some(canister(CANISTER_DOMAIN)))),
                "{path}"
            );
        }

        // MCP gets the API calls for its hostname too, so they aren't calls to the canister
        let api_call = || {
            api_request(
                "known.example.com",
                &format!("/api/v2/canister/{CANISTER_PATH}/query"),
            )
        };
        let seen = run_resolved(state(None, false, Some("known.example.com")), api_call()).await;
        assert_eq!(seen.between, Some(Between(None)));

        // On the hostname of our API they are: the routes come before it
        let seen = run_resolved(state(Some("known.example.com"), false, None), api_call()).await;
        assert_eq!(seen.between, Some(Between(Some(canister(CANISTER_PATH)))));
    }

    /// The IC API calls go to the canister in their path. That's what the WAF sees, whatever
    /// the domain, the query or the referer resolve to, while the handler still gets the latter.
    #[tokio::test]
    async fn test_resolve_middleware_api() {
        let paths = [
            format!("/api/v2/canister/{CANISTER_PATH}/query"),
            format!("/api/v2/canister/{CANISTER_PATH}/call"),
            format!("/api/v2/canister/{CANISTER_PATH}/read_state"),
            format!("/api/v3/canister/{CANISTER_PATH}/query"),
            format!("/api/v3/canister/{CANISTER_PATH}/call"),
            format!("/api/v3/canister/{CANISTER_PATH}/read_state"),
            format!("/api/v4/canister/{CANISTER_PATH}/call"),
            // However the canister is spelled
            format!(
                "/api/v2/canister/{}/query",
                CANISTER_PATH.to_ascii_uppercase()
            ),
            "/api/v2/canister/%72yjl3-tyaaa-aaaaa-aaaba-cai/query".to_string(),
            "/api/v2/canister/ryjl3%2Dtyaaa%2daaaaa-aaaba-cai/query".to_string(),
        ];

        for path in &paths {
            for (state, handled) in [
                // The handler gets the canister of the domain
                (
                    state_with(Some(CANISTER_DOMAIN), true, true),
                    Some(canister(CANISTER_DOMAIN)),
                ),
                // ...or of the query
                (state_with(None, true, true), Some(canister(CANISTER_OTHER))),
                // ...or of the referer
                (
                    state_with(None, false, true),
                    Some(canister(CANISTER_DOMAIN)),
                ),
                // ...or none
                (state_with(None, false, false), None),
            ] {
                let req = with_referer(
                    api_request(
                        "known.example.com",
                        &format!("{path}?canisterId={CANISTER_OTHER}"),
                    ),
                    CANISTER_DOMAIN,
                );
                let seen = run_resolved(state, req).await;

                assert_eq!(
                    seen.between,
                    Some(Between(Some(canister(CANISTER_PATH)))),
                    "{path}"
                );
                assert_eq!(seen.handled, Some(Handled(handled)), "{path}");
                assert_eq!(seen.response_canister_id, handled, "{path}");
                assert_eq!(seen.error, None, "{path}");
            }
        }

        // Only the call (POST) and its CORS preflight (OPTIONS) go by the canister of the path.
        // The other methods get a 405 from the route and no canister, also not the one that
        // the domain, the query or the referer resolve to.
        for path in &paths {
            for (method, expected) in [
                (Method::POST, Some(canister(CANISTER_PATH))),
                (Method::OPTIONS, Some(canister(CANISTER_PATH))),
                (Method::GET, None),
                (Method::HEAD, None),
                (Method::PUT, None),
                (Method::PATCH, None),
                (Method::DELETE, None),
            ] {
                let mut req = with_referer(
                    api_request(
                        "known.example.com",
                        &format!("{path}?canisterId={CANISTER_OTHER}"),
                    ),
                    CANISTER_DOMAIN,
                );
                *req.method_mut() = method.clone();
                let seen = run_resolved(state_with(Some(CANISTER_DOMAIN), true, true), req).await;

                assert_eq!(seen.between, Some(Between(expected)), "{method} {path}");
                // Only the call gets to the handler (the gateway answers the preflight in
                // its CORS layer, which isn't a part of this router)
                assert_eq!(
                    seen.handled.is_some(),
                    method == Method::POST,
                    "{method} {path}"
                );
            }
        }

        // No canister if the path doesn't have a valid one, and if the call isn't to a canister.
        // And not the one that the domain or the referer resolve to instead.
        for path in [
            "/api/v2/canister/not-a-principal/query".to_string(),
            "/api/v2/canister/ryjl3-tyaaa-aaaaa-aaaba-caa/query".to_string(),
            "/api/v2/canister/%ff/query".to_string(),
            format!("/api/v2/subnet/{CANISTER_PATH}/read_state"),
            format!("/api/v3/subnet/{CANISTER_PATH}/read_state"),
            format!("/api/v3/subnet/{CANISTER_PATH}/query"),
            format!("/api/v4/subnet/{CANISTER_PATH}/call"),
        ] {
            for state in [
                state_with(Some(CANISTER_DOMAIN), true, true),
                state_with(None, true, true),
            ] {
                let req = with_referer(api_request("known.example.com", &path), CANISTER_DOMAIN);
                let seen = run_resolved(state, req).await;

                assert_eq!(seen.between, Some(Between(None)), "{path}");
                // Unless the path can't be read at all, the handler still gets the other one
                if path != "/api/v2/canister/%ff/query" {
                    assert_eq!(
                        seen.handled,
                        Some(Handled(Some(canister(CANISTER_DOMAIN)))),
                        "{path}"
                    );
                }
            }
        }

        let req = with_referer(
            request("known.example.com", "/api/v2/status"),
            CANISTER_DOMAIN,
        );
        let seen = run_resolved(state_with(None, true, true), req).await;
        assert_eq!(seen.between, Some(Between(None)));
        assert_eq!(seen.handled, Some(Handled(Some(canister(CANISTER_DOMAIN)))));
    }

    /// `resolve_middleware` passes on the requests that don't resolve, and `middleware` rejects
    /// them like it does on its own
    #[tokio::test]
    async fn test_resolve_middleware_does_not_reject() {
        let no_authority = || Request::builder().uri("/foo").body(Body::empty()).unwrap();
        let st = state_with(None, true, true);

        // On its own everything gets through, without a canister
        for req in [
            no_authority(),
            request("unknown.example.com", "/"),
            request("known.example.com", "/?canisterId=nope"),
        ] {
            let uri = req.uri().clone();
            let router = Router::new()
                .fallback(handler)
                .layer(from_fn_with_state(st.clone(), resolve_middleware));

            let mut resp = router.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            assert_eq!(
                resp.extensions_mut().remove::<Handled>(),
                Some(Handled(None)),
                "{uri}"
            );
        }

        // Then it's rejected, with the same error as without `resolve_middleware`
        for (req, expected) in [
            (
                no_authority as fn() -> Request<Body>,
                ErrorCause::Client(ClientError::NoAuthority),
            ),
            (
                || request("unknown.example.com", "/"),
                ErrorCause::Client(ClientError::UnknownDomain(fqdn!("unknown.example.com"))),
            ),
        ] {
            let seen = run_resolved(st.clone(), req()).await;
            assert_eq!(seen.between, Some(Between(None)));
            assert_eq!(seen.handled, None);
            assert_eq!(seen.response_canister_id, None);
            assert_eq!(seen.error.as_ref(), Some(&expected));

            assert_eq!(run(st.clone(), req()).await.unwrap_err(), expected);
        }

        let seen = run_resolved(
            st.clone(),
            request("known.example.com", "/?canisterId=nope"),
        )
        .await;
        assert_eq!(seen.between, Some(Between(None)));
        assert_eq!(seen.handled, None);
        assert!(
            matches!(
                seen.error,
                Some(ErrorCause::Canister(CanisterError::IdIncorrect(_)))
            ),
            "unexpected error: {:?}",
            seen.error
        );
    }

    /// Counts the lookups of the domains
    #[derive(Debug)]
    struct CountingResolver(TestResolver, std::sync::atomic::AtomicUsize);

    impl ResolvesDomain for CountingResolver {
        fn resolve(&self, host: &Fqdn) -> Option<DomainLookup> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.0.resolve(host)
        }
    }

    /// Before the WAF the domain is resolved only for the requests that need it there: the
    /// ones that match no route. The rest costs no lookup if it's rejected before `middleware`,
    /// and each request that gets there is resolved once.
    #[tokio::test]
    async fn test_resolve_middleware_resolves_when_needed() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::{
            middleware::from_fn,
            routing::{get, post},
        };

        use crate::routing::middleware::preprocess::{self, PreprocessState};

        let router = |st: ValidateState, reject: bool| {
            let router_api = Router::new()
                .route("/canister/{principal}/query", post(handler))
                .route("/subnet/{principal}/read_state", post(handler))
                .route("/status", get(handler));

            Router::new()
                .nest("/api/v2", router_api)
                .fallback(handler)
                .layer(from_fn_with_state(st.clone(), middleware))
                // Stands for the WAF or the load shedder
                .layer(from_fn(move |request: Request, next: Next| async move {
                    if reject {
                        return StatusCode::IM_A_TEAPOT.into_response();
                    }
                    next.run(request).await
                }))
                .layer(from_fn_with_state(st, resolve_middleware))
                .layer(from_fn_with_state(
                    Arc::new(PreprocessState::new(None, false)),
                    preprocess::middleware,
                ))
        };

        let get = |host: &str, path: &str| {
            with_referer(
                request(host, &format!("{path}?canisterId={CANISTER_OTHER}")),
                CANISTER_OTHER,
            )
        };
        let post = |host: &str, path: &str| {
            let mut req = get(host, path);
            *req.method_mut() = http::Method::POST;
            req
        };
        let api_call = format!("/api/v2/canister/{CANISTER_PATH}/query");
        let subnet_call = format!("/api/v2/subnet/{CANISTER_PATH}/read_state");

        for (mcp_hostname, request, before_waf) in [
            // No route is matched: the canister is the one that the request resolves to
            (None, get("known.example.com", "/"), 1),
            (None, get("known.example.com", "/foo"), 1),
            (None, post("known.example.com", "/foo"), 1),
            (None, get("known.example.com", "/api/v2/nope"), 1),
            (None, get("unknown.example.com", "/foo"), 1),
            // The API calls: the canister is in the path, or there's none
            (None, post("known.example.com", &api_call), 0),
            (None, post("unknown.example.com", &api_call), 0),
            (None, post("known.example.com", &subnet_call), 0),
            (None, get("known.example.com", "/api/v2/status"), 0),
            // MCP: no canister, whichever route it is
            (
                Some("known.example.com"),
                get("known.example.com", "/foo"),
                0,
            ),
            (
                Some("known.example.com"),
                post("known.example.com", &api_call),
                0,
            ),
        ] {
            let uri = request.uri().clone();
            let (parts, _) = request.into_parts();
            let request = || Request::from_parts(parts.clone(), Body::empty());

            for (reject, lookups) in [(true, before_waf), (false, 1)] {
                let resolver = Arc::new(CountingResolver(
                    TestResolver(Some(lookup(None, None))),
                    AtomicUsize::new(0),
                ));
                let st = ValidateState::new(resolver.clone(), true, true).with_services(
                    FallbackRouting::default(),
                    mcp_hostname.map(ToString::to_string),
                );

                let resp = router(st, reject).oneshot(request()).await.unwrap();

                assert_eq!(
                    resp.status() == StatusCode::IM_A_TEAPOT,
                    reject,
                    "{uri} {mcp_hostname:?}"
                );
                assert_eq!(
                    resolver.1.load(Ordering::SeqCst),
                    lookups,
                    "{uri} {mcp_hostname:?} {reject}"
                );
            }
        }
    }

    /// `middleware` uses what `resolve_middleware` resolved, and fills in the error context
    /// from it like it does on its own
    #[tokio::test]
    async fn test_resolve_middleware_resolves_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let flags = DomainFlags::new([FLAG_PRERENDER]);
        let resolver = Arc::new(CountingResolver(
            TestResolver(Some(lookup(Some(principal!(CANISTER_DOMAIN)), Some(flags)))),
            AtomicUsize::new(0),
        ));
        let st = ValidateState::new(resolver.clone(), false, false);

        for (host, authority, canister_id, resolved) in [
            (
                "known.example.com",
                fqdn!("known.example.com"),
                Some(principal!(CANISTER_DOMAIN)),
                true,
            ),
            // The authority is there for the error pages when the domain isn't known too
            (
                "unknown.example.com",
                fqdn!("unknown.example.com"),
                None,
                false,
            ),
        ] {
            resolver.1.store(0, Ordering::SeqCst);

            let (ctx, seen_flags) = ERROR_CONTEXT
                .scope(std::cell::RefCell::default(), async {
                    let router = Router::new()
                        .fallback(|request: Request| async move {
                            let mut resp = Response::new(Body::empty());
                            if let Some(v) = request.extensions().get::<DomainFlags>().copied() {
                                resp.extensions_mut().insert(("seen_flags", v));
                            }
                            // Not left in the request for the handlers
                            assert!(request.extensions().get::<Resolution>().is_none());
                            resp
                        })
                        .layer(from_fn_with_state(st.clone(), middleware))
                        .layer(from_fn_with_state(st.clone(), resolve_middleware));

                    let mut resp = router.oneshot(request(host, "/")).await.unwrap();
                    let seen_flags = resp
                        .extensions_mut()
                        .remove::<(&str, DomainFlags)>()
                        .map(|x| x.1);

                    (ERROR_CONTEXT.with(|x| x.borrow().clone()), seen_flags)
                })
                .await;

            assert_eq!(resolver.1.load(Ordering::SeqCst), 1, "{host}");
            assert_eq!(ctx.authority, Some(authority), "{host}");
            assert_eq!(ctx.canister_id, canister_id, "{host}");
            assert_eq!(seen_flags, resolved.then_some(flags), "{host}");
        }
    }
}
