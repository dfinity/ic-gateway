use std::{str::FromStr, sync::Arc, time::Duration};

use anyhow::{Error, anyhow, bail};
use axum::{
    Extension,
    extract::{OriginalUri, Request, State},
    middleware::Next,
    response::Response,
};
use bytes::Bytes;
use derive_new::new;
use fqdn::{FQDN, Fqdn};
use http::{
    HeaderName, HeaderValue, Method, Uri,
    header::{CONNECTION, CONTENT_ENCODING, SERVER, TRANSFER_ENCODING, USER_AGENT},
    uri::PathAndQuery,
};
use http_body_util::Full;
use ic_bn_lib::{
    custom_domains::flags::{DomainFlags, FLAG_PRERENDER},
    hname,
    http::ClientHttp,
    hval,
};
use tokio::time::timeout;
use tracing::info;
use url::Url;

use crate::routing::{
    RequestCtx,
    middleware::{
        is_bot::IsBot,
        validate::{CanisterFromReferer, authority_port},
    },
};

const HEADER_SECRET: HeaderName = hname!("x-worker-secret");
const HEADER_X_PRE_RENDERED: HeaderName = hname!("x-pre-rendered");
const VALUE_1: HeaderValue = hval!("1");

const HEADERS_TO_REMOVE: [HeaderName; 9] = [
    CONTENT_ENCODING,
    TRANSFER_ENCODING,
    CONNECTION,
    SERVER,
    hname!("keep-alive"),
    // Cloudflare-specific headers
    hname!("report-to"),
    hname!("nel"),
    hname!("cf-ray"),
    hname!("alt-svc"),
];

const STATIC_ASSET_EXTENSIONS: &[&str] = &[
    ".js",
    ".mjs",
    ".cjs",
    ".css",
    ".map",
    ".json",
    ".xml",
    ".txt",
    ".webmanifest",
    ".ico",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".avif",
    ".svg",
    ".bmp",
    ".tiff",
    ".heic",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp4",
    ".webm",
    ".ogv",
    ".mov",
    ".mp3",
    ".wav",
    ".ogg",
    ".flac",
    ".pdf",
    ".zip",
    ".gz",
    ".br",
    ".tar",
    ".wasm",
];

fn is_static_asset(path: &str) -> bool {
    STATIC_ASSET_EXTENSIONS.iter().any(|x| path.ends_with(*x))
}

/// Whether the character never needs to be percent-encoded in a URL (RFC 3986, 2.3)
const fn is_unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~')
}

/// Whether URL normalization leaves the path as it is, so that whoever is given the URL
/// requests the very same path.
///
/// Normalization removes the dot segments and decodes the percent-encoded characters that
/// never need encoding (RFC 3986, 6.2.2), and a browser also reads a backslash as a slash.
/// So `/page/../health`, `/page/%2e%2e/health`, `/page\..\health` and `/he%61lth` can all be
/// requested as `/health`.
fn is_normalized(path: &str) -> bool {
    if path.contains('\\') || path.split('/').any(|x| matches!(x, "." | "..")) {
        return false;
    }

    !path.as_bytes().windows(3).any(|x| {
        let decoded = match x {
            [b'%', hi, lo] => (*hi as char)
                .to_digit(16)
                .zip((*lo as char).to_digit(16))
                .and_then(|(hi, lo)| u8::try_from(hi * 16 + lo).ok()),
            _ => None,
        };

        decoded.is_some_and(is_unreserved)
    })
}

#[derive(new)]
pub struct PrerenderState {
    domains: Vec<FQDN>,
    url: Uri,
    secret: HeaderValue,
    timeout: Duration,
    client: Arc<dyn ClientHttp<Full<Bytes>>>,
}

impl PrerenderState {
    /// Whether we should prerender this request or pass it through
    fn should_render(&self, uri: &Uri, request: &Request) -> bool {
        if request.method() != Method::GET {
            return false;
        }

        // The renderer gets the path appended to the authority, so it must start with `/`,
        // otherwise it could make the authority a part of another host (e.g. `@evil.example`).
        // The `http` crate rejects most of such paths already, but e.g. the asterisk-form `*`
        // gets here.
        if !uri.path().starts_with('/') {
            return false;
        }

        if is_static_asset(uri.path()) {
            return false;
        }

        let Some(is_bot) = request.extensions().get::<IsBot>() else {
            return false;
        };

        if !is_bot.0 {
            return false;
        }

        let Some(ctx) = request.extensions().get::<Arc<RequestCtx>>() else {
            return false;
        };

        // The renderer fetches the page by its URL. That doesn't lead to the canister if it
        // came from the referer of the request, so it's not that canister's page that would
        // be rendered: the canister serves such a request itself.
        if request.extensions().get::<CanisterFromReferer>().is_some() {
            return false;
        }

        // The same goes for a path that the renderer wouldn't request as it is: what it
        // requests instead can be something else than the canister's page, e.g. `/health`
        // of the gateway for `/page/../health`. The canister, which the WAF rules were
        // applied for, serves such a request itself too.
        if !is_normalized(uri.path()) {
            return false;
        }

        // ..and for an authority with a port. The canister is asked for `host:port` then (the
        // handler sends it the authority with its port as `Host`), while the renderer is
        // given the URL without one: the client doesn't choose the port that the renderer
        // connects to. So it would request the page of the default port instead.
        //
        // It's the port of the authority that the gateway goes by, like everywhere else: with
        // `X-Forwarded-Host` in the request neither the URI nor `Host` are looked at. Behind
        // a proxy these two can name the gateway as the proxy's backend, with the port that
        // it listens on (`ic-http-lb` sets the URI to its backend's), which says nothing
        // about the page.
        if authority_port(uri, request.headers()).is_some_and(|x| x != 443) {
            return false;
        }

        if ctx
            .authority
            .labels()
            .next()
            .is_some_and(|x| x.contains("-draft"))
        {
            return false;
        }

        // Check if there's a pre-render flag present
        if let Some(v) = request.extensions().get::<DomainFlags>()
            && v.has_flag(FLAG_PRERENDER)
        {
            return true;
        }

        // Check that authority is a subdomain of any of configured domains.
        // It matches only if it's max 1 level deeper than a subdomain.
        // E.g. if the configured domain is `bar` then `foo.bar` will match,
        // while `baz.foo.bar` will not.
        self.domains
            .iter()
            .any(|x| ctx.authority.depth() <= (x.depth() + 1) && ctx.authority.is_subdomain_of(x))
    }

    /// Builds the URL of the page to render from the validated authority and the path & query
    /// of the request, encodes it to be usable as a query parameter and attaches it to the
    /// render URI.
    ///
    /// The scheme is always `https`, whatever the client sent (or didn't, in an origin-form
    /// HTTP/1.1 request). The renderer is sent the gateway's secret, so the URL is checked to
    /// point to the validated host and nothing else.
    fn create_renderer_uri(&self, original_uri: &Uri, authority: &Fqdn) -> Result<Uri, Error> {
        let path_and_query = original_uri
            .path_and_query()
            .map_or("/", PathAndQuery::as_str);
        if !path_and_query.starts_with('/') {
            bail!("path doesn't start with '/'");
        }

        let authority = authority.to_string();
        let url = format!("https://{authority}{path_and_query}");

        let parsed = Url::parse(&url)?;
        if parsed.host_str() != Some(authority.as_str())
            || parsed.port().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(anyhow!("URL doesn't point to the authority"));
        }

        let url_encoded = urlencoding::encode(&url);
        let renderer_uri = Uri::from_str(&format!("{}?url={url_encoded}", self.url))?;

        Ok(renderer_uri)
    }

    /// Executes the render request with fallbacks
    async fn render_request(
        &self,
        render_request: Request<Full<Bytes>>,
        request: Request,
        next: Next,
    ) -> Response {
        let uri = render_request.uri().clone();
        let render_result = timeout(self.timeout, self.client.execute(render_request)).await;
        match render_result {
            Ok(Ok(mut v)) => {
                // If the request succeeded - check return code
                if !v.status().is_success() {
                    // Otherwise pass the request as usual
                    return next.run(request).await;
                }

                // Remove certain headers from the response
                for x in HEADERS_TO_REMOVE {
                    v.headers_mut().remove(x);
                }

                // Add marker to show that it was pre-rendered
                v.headers_mut().insert(HEADER_X_PRE_RENDERED, VALUE_1);

                v
            }

            Ok(Err(e)) => {
                info!("{uri}: pre-render request failed: {e:#}");
                next.run(request).await
            }

            Err(_) => {
                info!("{uri}: pre-render request timed out");
                next.run(request).await
            }
        }
    }
}

pub async fn middleware(
    State(state): State<Arc<PrerenderState>>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    OriginalUri(uri): OriginalUri,
    request: Request,
    next: Next,
) -> Response {
    if !state.should_render(&uri, &request) {
        return next.run(request).await;
    }

    // Prepare the request to send to the renderer.
    // If there's no safe URL to render, the request is just passed on.
    let renderer_uri = match state.create_renderer_uri(&uri, &ctx.authority) {
        Ok(v) => v,
        Err(e) => {
            info!("{uri}: not pre-rendering: {e:#}");
            return next.run(request).await;
        }
    };
    let mut render_request = Request::new(Full::new(Bytes::new()));
    *render_request.uri_mut() = renderer_uri;
    *render_request.method_mut() = Method::GET;
    render_request
        .headers_mut()
        .insert(HEADER_SECRET, state.secret.clone());
    if let Some(v) = request.headers().get(USER_AGENT) {
        render_request.headers_mut().insert(USER_AGENT, v.clone());
    }

    // Execute the render request
    state.render_request(render_request, request, next).await
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use crate::{
        routing::{
            RequestType,
            domain::{CustomDomainStorage, Domain, DomainResolver},
            middleware::{
                is_bot::{self, IsBotState},
                validate::{self, ValidateState},
            },
        },
        test::{FakeDomainProvider, TestClient},
    };
    use async_trait::async_trait;
    use axum::{
        Router, body::Body, extract::Request, middleware::from_fn_with_state,
        response::IntoResponse,
    };
    use fqdn::fqdn;
    use http::StatusCode;
    use http_body_util::BodyExt;
    use ic_bn_lib::{http::Error as HttpError, hval};
    use prometheus::Registry;
    use tower::{ServiceBuilder, ServiceExt};

    use super::*;

    #[test]
    fn test_is_static_asset() {
        for path in [
            "/foo/img.png",
            "/foo/img.gif",
            "/bar/img.png?a=b",
            "/foo/img.woff2?a=b&c=d#foo",
        ] {
            assert!(is_static_asset(Uri::from_str(path).unwrap().path()));
        }

        for path in [
            "/script.php",
            "/bar/foo.dat",
            "/foo/x.foo",
            "/foo/bar.faz2?a=b&c=d#foo",
        ] {
            assert!(!is_static_asset(Uri::from_str(path).unwrap().path()));
        }
    }

    #[test]
    fn test_is_normalized() {
        for path in [
            "/",
            "/page",
            "/foo/bar/baz",
            "/foo/bar/",
            "//foo",
            // Dots that aren't a segment of their own
            "/...",
            "/.well-known/ic-domains",
            "/foo..bar/a.b./.c/d..",
            // Percent-encoding of what needs it
            "/a%20b",
            "/caf%C3%A9",
            "/a%2Fb",
            "/a%5Cb",
            "/a%25b",
            "/a%3Fb%23c",
            "/a%2B%26%3D%3A%40b",
            // ..and what only looks like it
            "/a%",
            "/a%4",
            "/a%zzb",
            "/a%4zb",
            "/100%/done",
            // An encoded percent sign isn't decoded twice
            "/a%2541b",
            "/page/%252e%252e/health",
            // Characters that get percent-encoded, which doesn't make it another path
            "/a{b}\"c^d|e",
            "/café",
        ] {
            assert!(is_normalized(path), "{path}");
        }

        for path in [
            // Dot segments
            "/.",
            "/..",
            "/./health",
            "/page/../health",
            "/page/..",
            "/page/.",
            "/a/./b",
            "/a//../b",
            // ..percent-encoded
            "/page/%2e%2e/health",
            "/page/%2E%2E/health",
            "/page/.%2e/health",
            "/page/%2E./health",
            "/%2e/health",
            "/page/%2e%2e",
            // Backslashes
            "/page\\..\\health",
            "/page\\health",
            "/\\",
            // Percent-encoding of what never needs it
            "/he%61lth",
            "/%68ealth",
            "/healt%68",
            "/a%41b",
            "/a%5Ab",
            "/a%5ab",
            "/a%30b",
            "/a%2Db",
            "/a%2eb",
            "/a%5Fb",
            "/a%7Eb",
            "/a%7eb",
            "/%%41",
            "/a%2541%41",
        ] {
            assert!(!is_normalized(path), "{path}");
        }
    }

    fn make_request(is_bot: bool, authority: FQDN, method: Method) -> Request {
        let ctx = RequestCtx {
            authority: authority.clone(),
            domain: Domain {
                name: authority,
                custom: true,
                http: true,
                api: false,
            },
            verify: false,
            request_type: RequestType::Http,
        };

        let mut r = Request::new(Body::empty());
        *r.method_mut() = method;
        r.extensions_mut().insert(Arc::new(ctx));
        r.extensions_mut().insert(IsBot(is_bot));

        r
    }

    fn make_request_with_flags(
        is_bot: bool,
        authority: FQDN,
        method: Method,
        flags: Option<DomainFlags>,
    ) -> Request {
        let mut req = make_request(is_bot, authority, method);
        if let Some(v) = flags {
            req.extensions_mut().insert(v);
        }

        req
    }

    #[test]
    fn test_should_render() {
        let state = PrerenderState::new(
            vec![fqdn!("caffeine.xyz"), fqdn!("caffeine.abc")],
            Uri::from_str("http://foo/bar").unwrap(),
            hval!(""),
            Duration::ZERO,
            Arc::new(TestClient(1)),
        );

        // ok
        assert!(state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("caffeine.xyz"), Method::GET)
        ));
        assert!(state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("foo.caffeine.xyz"), Method::GET)
        ));
        assert!(state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("bar.caffeine.xyz"), Method::GET)
        ));

        // wrong domain
        assert!(!state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("foo.caffeine.foo"), Method::GET)
        ));
        assert!(!state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("xyz"), Method::GET)
        ));

        // too deep domain
        assert!(!state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("bar.foo.caffeine.xyz"), Method::GET)
        ));

        // static asset
        assert!(!state.should_render(
            &Uri::from_static("http://foo/logo.png"),
            &make_request(true, fqdn!("foo.caffeine.xyz"), Method::GET)
        ));

        // not bot
        assert!(!state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(false, fqdn!("foo.caffeine.xyz"), Method::GET)
        ));

        // wrong method
        assert!(!state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("foo.caffeine.xyz"), Method::POST)
        ));

        // the canister is from the referer
        let mut req = make_request(true, fqdn!("foo.caffeine.xyz"), Method::GET);
        req.extensions_mut().insert(CanisterFromReferer);
        assert!(!state.should_render(&Uri::from_static("http://foo/script.php"), &req));

        // the path isn't normalized
        for uri in [
            "http://foo/a/../script.php",
            "http://foo/a/%2e%2e/script.php",
            "http://foo/./script.php",
            "http://foo/a\\..\\script.php",
            "http://foo/s%63ript.php",
        ] {
            assert!(
                !state.should_render(
                    &Uri::from_static(uri),
                    &make_request(true, fqdn!("foo.caffeine.xyz"), Method::GET)
                ),
                "{uri}"
            );
        }

        // the authority has a port other than the default one, in the URI..
        for (uri, expected) in [
            ("http://foo:8443/script.php", false),
            ("http://foo:80/script.php", false),
            ("http://foo:443/script.php", true),
        ] {
            assert_eq!(
                state.should_render(
                    &Uri::from_static(uri),
                    &make_request(true, fqdn!("foo.caffeine.xyz"), Method::GET)
                ),
                expected,
                "{uri}"
            );
        }

        // ..or in the headers
        for (name, value, expected) in [
            (http::header::HOST, "foo.caffeine.xyz:8443", false),
            (http::header::HOST, "foo.caffeine.xyz:443", true),
            (http::header::HOST, "foo.caffeine.xyz", true),
            (hname!("x-forwarded-host"), "foo.caffeine.xyz:8443", false),
            (hname!("x-forwarded-host"), "foo.caffeine.xyz", true),
        ] {
            let mut req = make_request(true, fqdn!("foo.caffeine.xyz"), Method::GET);
            req.headers_mut()
                .insert(name.clone(), HeaderValue::from_static(value));
            assert_eq!(
                state.should_render(&Uri::from_static("/script.php"), &req),
                expected,
                "{name}: {value}"
            );
        }

        // With `X-Forwarded-Host` it's only its port that counts, as for the host: behind a
        // proxy the URI and `Host` name the gateway itself, not the page
        for (uri, host, forwarded_host, expected) in [
            (
                "/script.php",
                "foo.caffeine.xyz:8443",
                "foo.caffeine.xyz",
                true,
            ),
            (
                "/script.php",
                "gateway.internal:8443",
                "foo.caffeine.xyz",
                true,
            ),
            (
                "https://gateway.internal:8443/script.php",
                "gateway.internal:8443",
                "foo.caffeine.xyz",
                true,
            ),
            (
                "/script.php",
                "foo.caffeine.xyz",
                "foo.caffeine.xyz:8443",
                false,
            ),
            (
                "https://foo.caffeine.xyz/script.php",
                "foo.caffeine.xyz:443",
                "foo.caffeine.xyz:8443",
                false,
            ),
        ] {
            let mut req = make_request(true, fqdn!("foo.caffeine.xyz"), Method::GET);
            req.headers_mut()
                .insert(http::header::HOST, HeaderValue::from_static(host));
            req.headers_mut().insert(
                hname!("x-forwarded-host"),
                HeaderValue::from_static(forwarded_host),
            );
            assert_eq!(
                state.should_render(&Uri::from_static(uri), &req),
                expected,
                "{uri} {host} {forwarded_host}"
            );
        }

        // ..which the query has nothing to do with
        assert!(state.should_render(
            &Uri::from_static("http://foo/script.php?a=/../b&c=%61&d=\\"),
            &make_request(true, fqdn!("foo.caffeine.xyz"), Method::GET)
        ));

        // draft
        assert!(!state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("foo-draft.caffeine.xyz"), Method::GET)
        ));

        assert!(!state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request(true, fqdn!("foo-draft-foo.caffeine.xyz"), Method::GET)
        ));

        // prerender flag set, but wrong method
        assert!(!state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request_with_flags(
                true,
                fqdn!("foo.caffeine.xyz"),
                Method::POST,
                Some(DomainFlags::new([FLAG_PRERENDER]))
            )
        ));

        // prerender flag, unconfigured domain
        assert!(state.should_render(
            &Uri::from_static("http://foo/script.php"),
            &make_request_with_flags(
                true,
                fqdn!("foo.zoo"),
                Method::GET,
                Some(DomainFlags::new([FLAG_PRERENDER]))
            )
        ));
    }

    #[test]
    fn test_create_render_uri() {
        let state = PrerenderState::new(
            vec![fqdn!("caffeine.xyz")],
            Uri::from_str("https://prerenderer.caffeine.tech/render").unwrap(),
            hval!(""),
            Duration::ZERO,
            Arc::new(TestClient(1)),
        );

        // ok
        assert_eq!(
            state
                .create_renderer_uri(
                    &Uri::from_static("https://foo/bar/baz?q=1"),
                    &fqdn!("foo.caffeine.xyz")
                )
                .unwrap(),
            "https://prerenderer.caffeine.tech/render?url=https%3A%2F%2Ffoo.caffeine.xyz%2Fbar%2Fbaz%3Fq%3D1"
        );

        // The scheme is always https, also when the request has another one or none
        // (origin-form HTTP/1.1), and the authority is always the validated one
        for uri in [
            "http://foo/bar/baz?q=1",
            "ftp://evil.example/bar/baz?q=1",
            "/bar/baz?q=1",
        ] {
            assert_eq!(
                state
                    .create_renderer_uri(&Uri::from_str(uri).unwrap(), &fqdn!("foo.caffeine.abc"))
                    .unwrap(),
                "https://prerenderer.caffeine.tech/render?url=https%3A%2F%2Ffoo.caffeine.abc%2Fbar%2Fbaz%3Fq%3D1",
                "{uri}"
            );
        }

        // Only a path that starts with `/` keeps the authority as the host
        for path in ["*", "?q=1"] {
            let mut parts = http::uri::Parts::default();
            parts.path_and_query = Some(PathAndQuery::from_static(path));
            let uri = Uri::from_parts(parts).unwrap();

            assert!(
                state
                    .create_renderer_uri(&uri, &fqdn!("foo.caffeine.xyz"))
                    .is_err(),
                "{path}"
            );
        }

        // The `http` crate doesn't even let a path that would make the authority a part of
        // another host (as user-info, a label or with a port) into a URI
        for path in ["@evil.example/x", ".evil.example/x", ":1234/x"] {
            assert!(PathAndQuery::from_maybe_shared(path).is_err(), "{path}");
        }
    }

    #[derive(Debug)]
    pub struct TestClientPrerender(StatusCode, String, bool);

    #[async_trait]
    impl ClientHttp<Full<Bytes>> for TestClientPrerender {
        async fn execute(&self, _req: Request<Full<Bytes>>) -> Result<Response, HttpError> {
            if self.2 {
                return Err(HttpError::BodyTimedOut);
            }

            Ok((self.0, self.1.clone()).into_response())
        }
    }

    fn create_router(cli: Arc<dyn ClientHttp<Full<Bytes>>>) -> Router {
        let resolver = DomainResolver::new(
            vec![fqdn!("caffeine.xyz"), fqdn!("caffeine.ai")],
            vec![],
            vec![],
            Arc::new(CustomDomainStorage::new(
                vec![Arc::new(FakeDomainProvider(vec![]))],
                &Registry::new(),
            )),
            false,
        );

        let svc = ServiceBuilder::new()
            .layer(from_fn_with_state(
                ValidateState::new(Arc::new(resolver), false, false),
                validate::middleware,
            ))
            .layer(from_fn_with_state(
                Arc::new(IsBotState::default()),
                is_bot::middleware,
            ))
            .layer(from_fn_with_state(
                Arc::new(PrerenderState::new(
                    vec![fqdn!("caffeine.xyz")],
                    Uri::from_str("https://prerenderer.caffeine.tech/render").unwrap(),
                    hval!(""),
                    Duration::ZERO,
                    cli,
                )),
                middleware,
            ));

        Router::new().fallback(|| async { "direct" }).layer(svc)
    }

    #[tokio::test]
    async fn test_prerender_middleware_prerender_normal() {
        let cli = Arc::new(TestClientPrerender(
            StatusCode::OK,
            "pre-rendered".into(),
            false,
        ));

        let router = create_router(cli);

        let mut req = Request::new(Body::empty());
        *req.uri_mut() = Uri::from_static("https://caffeine.xyz/foo/bar/baz?a=b&c=d");
        req.headers_mut()
            .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));

        let resp = router.oneshot(req).await.unwrap();
        assert!(resp.status().is_success());
        let body = resp.into_body();
        assert_eq!(
            String::from_utf8_lossy(body.collect().await.unwrap().to_bytes().as_ref()),
            "pre-rendered"
        );
    }

    #[tokio::test]
    async fn test_prerender_middleware_prerenderer_error() {
        let cli = Arc::new(TestClientPrerender(
            StatusCode::OK,
            "pre-rendered".into(),
            true,
        ));

        let router = create_router(cli);

        let mut req = Request::new(Body::empty());
        *req.uri_mut() = Uri::from_static("https://caffeine.xyz/foo/bar/baz?a=b&c=d");
        req.headers_mut()
            .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));

        let resp = router.oneshot(req).await.unwrap();
        assert!(resp.status().is_success());
        let body = resp.into_body();
        assert_eq!(
            String::from_utf8_lossy(body.collect().await.unwrap().to_bytes().as_ref()),
            "direct"
        );
    }

    #[tokio::test]
    async fn test_prerender_middleware_prerenderer_bad_status() {
        let cli = Arc::new(TestClientPrerender(
            StatusCode::BAD_GATEWAY,
            "pre-rendered".into(),
            false,
        ));

        let router = create_router(cli);

        let mut req = Request::new(Body::empty());
        *req.uri_mut() = Uri::from_static("https://caffeine.xyz/foo/bar/baz?a=b&c=d");
        req.headers_mut()
            .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));

        let resp = router.oneshot(req).await.unwrap();
        assert!(resp.status().is_success());
        let body = resp.into_body();
        assert_eq!(
            String::from_utf8_lossy(body.collect().await.unwrap().to_bytes().as_ref()),
            "direct"
        );
    }

    #[tokio::test]
    async fn test_prerender_middleware_direct_other_domain() {
        let cli = Arc::new(TestClientPrerender(
            StatusCode::OK,
            "pre-rendered".into(),
            false,
        ));

        let router = create_router(cli);

        let mut req = Request::new(Body::empty());
        *req.uri_mut() = Uri::from_static("https://caffeine.ai/foo/bar/baz?a=b&c=d");
        req.headers_mut()
            .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));

        let resp = router.oneshot(req).await.unwrap();
        assert!(resp.status().is_success());
        let body = resp.into_body();
        assert_eq!(
            String::from_utf8_lossy(body.collect().await.unwrap().to_bytes().as_ref()),
            "direct"
        );
    }

    #[tokio::test]
    async fn test_prerender_middleware_direct_not_bot() {
        let cli = Arc::new(TestClientPrerender(
            StatusCode::OK,
            "pre-rendered".into(),
            false,
        ));

        let router = create_router(cli);

        let mut req = Request::new(Body::empty());
        *req.uri_mut() = Uri::from_static("https://caffeine.xyz/foo/bar/baz?a=b&c=d");
        req.headers_mut().insert(
            USER_AGENT,
            hval!("Mozilla/5.0 (Windows NT 6.3; WOW64; Trident/7.0; rv:11.0) like Gecko"),
        );

        let resp = router.oneshot(req).await.unwrap();
        assert!(resp.status().is_success());
        let body = resp.into_body();
        assert_eq!(
            String::from_utf8_lossy(body.collect().await.unwrap().to_bytes().as_ref()),
            "direct"
        );
    }

    /// Renderer that records the URIs it was called with
    #[derive(Debug, Default)]
    struct RecordingRenderer(std::sync::Mutex<Vec<Uri>>);

    #[async_trait]
    impl ClientHttp<Full<Bytes>> for RecordingRenderer {
        async fn execute(&self, req: Request<Full<Bytes>>) -> Result<Response, HttpError> {
            self.0.lock().unwrap().push(req.uri().clone());
            Ok("pre-rendered".into_response())
        }
    }

    async fn body_string(resp: Response) -> String {
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into()
    }

    /// An origin-form request (without scheme & authority in the URI, as in HTTP/1.1)
    /// is pre-rendered with the https URL of its host, instead of failing
    #[tokio::test]
    async fn test_prerender_middleware_origin_form() {
        let renderer = Arc::new(RecordingRenderer::default());
        let router = create_router(renderer.clone());

        let mut req = Request::new(Body::empty());
        *req.uri_mut() = Uri::from_static("/foo?a=b");
        req.headers_mut()
            .insert(http::header::HOST, hval!("caffeine.xyz"));
        req.headers_mut()
            .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_string(resp).await, "pre-rendered");
        assert_eq!(
            renderer.0.lock().unwrap().clone(),
            vec![Uri::from_static(
                "https://prerenderer.caffeine.tech/render?url=https%3A%2F%2Fcaffeine.xyz%2Ffoo%3Fa%3Db"
            )]
        );
    }

    /// The renderer is always given an https URL, whatever scheme the client sent
    /// (e.g. in the HTTP/2 `:scheme`)
    #[tokio::test]
    async fn test_prerender_middleware_client_scheme() {
        let renderer = Arc::new(RecordingRenderer::default());
        let router = create_router(renderer.clone());

        for uri in ["http://caffeine.xyz/foo", "ftp://caffeine.xyz/foo"] {
            let mut req = Request::new(Body::empty());
            *req.uri_mut() = Uri::from_static(uri);
            req.headers_mut()
                .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));

            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(body_string(resp).await, "pre-rendered", "{uri}");
        }

        let expected = Uri::from_static(
            "https://prerenderer.caffeine.tech/render?url=https%3A%2F%2Fcaffeine.xyz%2Ffoo",
        );
        assert_eq!(
            renderer.0.lock().unwrap().clone(),
            vec![expected.clone(), expected]
        );
    }

    /// A path that the renderer wouldn't request as it is isn't pre-rendered: the request is
    /// passed on as usual
    #[tokio::test]
    async fn test_prerender_middleware_not_normalized_path() {
        let renderer = Arc::new(RecordingRenderer::default());
        let router = create_router(renderer.clone());

        let request = |path: &str| {
            let mut req = Request::new(Body::empty());
            *req.uri_mut() = Uri::from_str(&format!("https://caffeine.xyz{path}")).unwrap();
            req.headers_mut()
                .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));
            req
        };

        for path in [
            "/page/../health",
            "/page/%2e%2E/health",
            "/./health",
            "/page\\..\\health",
            "/he%61lth",
            "/page/..?a=b",
        ] {
            let resp = router.clone().oneshot(request(path)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
            assert_eq!(body_string(resp).await, "direct", "{path}");
            assert!(renderer.0.lock().unwrap().is_empty(), "{path}");
        }

        // The renderer gets a normalized path as it is, with whatever is in the query
        for (path, url) in [
            (
                "/a%20b/caf%C3%A9",
                "https%3A%2F%2Fcaffeine.xyz%2Fa%2520b%2Fcaf%25C3%25A9",
            ),
            (
                "/page?a=/../b&c=%61&d=\\",
                "https%3A%2F%2Fcaffeine.xyz%2Fpage%3Fa%3D%2F..%2Fb%26c%3D%2561%26d%3D%5C",
            ),
        ] {
            let resp = router.clone().oneshot(request(path)).await.unwrap();
            assert_eq!(body_string(resp).await, "pre-rendered", "{path}");
            assert_eq!(
                std::mem::take(&mut *renderer.0.lock().unwrap()),
                vec![
                    Uri::from_str(&format!(
                        "https://prerenderer.caffeine.tech/render?url={url}"
                    ))
                    .unwrap()
                ],
                "{path}"
            );
        }
    }

    /// A request for another port than the default one isn't pre-rendered: the renderer would
    /// fetch the page from the default port
    #[tokio::test]
    async fn test_prerender_middleware_authority_port() {
        let renderer = Arc::new(RecordingRenderer::default());
        let router = create_router(renderer.clone());

        let request = |uri: &str, host: Option<&'static str>| {
            let mut req = Request::new(Body::empty());
            *req.uri_mut() = Uri::from_str(uri).unwrap();
            req.headers_mut()
                .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));
            if let Some(v) = host {
                req.headers_mut()
                    .insert(http::header::HOST, HeaderValue::from_static(v));
            }
            req
        };

        for (uri, host) in [
            ("https://caffeine.xyz:8443/foo", None),
            ("https://caffeine.xyz:80/foo", None),
            ("/foo", Some("caffeine.xyz:8443")),
        ] {
            let resp = router.clone().oneshot(request(uri, host)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri} {host:?}");
            assert_eq!(body_string(resp).await, "direct", "{uri} {host:?}");
            assert!(renderer.0.lock().unwrap().is_empty(), "{uri} {host:?}");
        }

        // The default port is the one that the renderer fetches from
        for (uri, host) in [
            ("https://caffeine.xyz:443/foo", None),
            ("/foo", Some("caffeine.xyz:443")),
        ] {
            let resp = router.clone().oneshot(request(uri, host)).await.unwrap();
            assert_eq!(body_string(resp).await, "pre-rendered", "{uri} {host:?}");
            assert_eq!(
                std::mem::take(&mut *renderer.0.lock().unwrap()),
                vec![Uri::from_static(
                    "https://prerenderer.caffeine.tech/render?url=https%3A%2F%2Fcaffeine.xyz%2Ffoo"
                )],
                "{uri} {host:?}"
            );
        }
    }

    /// A request that passes `should_render()` but has no safe URL to render
    /// (a query-only path, which reads as `/`) is passed on as usual instead of failing
    #[tokio::test]
    async fn test_prerender_middleware_no_renderer_url() {
        let renderer = Arc::new(RecordingRenderer::default());
        let router = create_router(renderer.clone());

        let mut parts = Uri::from_static("https://caffeine.xyz/").into_parts();
        parts.path_and_query = Some(PathAndQuery::from_static("?q=1"));
        let uri = Uri::from_parts(parts).unwrap();
        assert_eq!(uri.path(), "/");

        let mut req = Request::new(Body::empty());
        *req.uri_mut() = uri;
        req.headers_mut()
            .insert(USER_AGENT, hval!("Googlebot-Image/1.0"));

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(body_string(resp).await, "direct");
        assert!(renderer.0.lock().unwrap().is_empty());
    }
}
