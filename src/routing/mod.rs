pub mod domain;
pub mod error_cause;
pub mod ic;
pub mod middleware;
pub mod proxy;

use std::{str::FromStr, sync::Arc, time::Duration};

use anyhow::{Context, Error, anyhow};
use axum::{
    Extension, Router,
    extract::Request,
    middleware::{from_fn, from_fn_with_state},
    response::{IntoResponse, Redirect},
    routing::{get, post},
};
use axum_extra::{either::Either, middleware::option_layer};
use bytes::Bytes;
use fqdn::FQDN;
use http::{HeaderValue, StatusCode, method::Method};
use http_body_util::Full;
#[cfg(feature = "mcp")]
use ic_bn_lib::ic_agent::Agent;
use ic_bn_lib::{
    RequestType as RequestTypeApi,
    health::HealthManager,
    http::{
        Client, ClientHttp,
        cache::CacheBuilder,
        extract_authority,
        middleware::{request_meta, waf::WafLayer},
        shed::{
            ShardedOptions, ShedResponse, TypeExtractor,
            sharded::ShardedLittleLoadShedderLayer,
            system::{SystemInfo, SystemLoadShedderLayer},
        },
    },
    hval,
    ic_agent::agent::route_provider::RouteProvider,
    tasks::TaskManager,
    vector::client::Vector,
};
use prometheus::Registry;
use strum::Display;
use tokio_util::sync::CancellationToken;
use tower::{
    ServiceBuilder, ServiceExt, limit::GlobalConcurrencyLimitLayer, util::MapResponseLayer,
};
use tracing::warn;
use tracing_subscriber::{EnvFilter, reload::Handle};

use crate::{
    api::setup_api_router,
    cli::Cli,
    metrics::{self},
    routing::{
        ic::routing_table_manager::LooksUpSubnetType,
        middleware::{
            canister_match, cors, headers,
            is_bot::{self, IsBotState},
            preprocess,
            prerender::{self, PrerenderState},
            validate,
        },
    },
};
use domain::{CustomDomainStorage, DomainResolver};
use middleware::{
    cache,
    cors::{ALLOW_HEADERS, ALLOW_HEADERS_HTTP, ALLOW_METHODS_HTTP},
    preprocess::PreprocessState,
    validate::ValidateState,
};

use self::middleware::denylist;

use {
    domain::{Domain, ResolvesDomain},
    error_cause::ErrorCause,
    ic::handler,
};

pub const CONTENT_TYPE_JSON: HeaderValue = hval!("application/json");

/// Canister that the request is routed to, from the request & response extensions
pub use ic_bn_lib::ic::CanisterId;

#[derive(Debug, Default, Clone, Copy, Display, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[strum(serialize_all = "snake_case")]
pub enum RequestType {
    Http,
    Health,
    Registrations,
    CustomDomains,
    #[strum(transparent)]
    Api(RequestTypeApi),
    #[default]
    Unknown,
}

// Strum can't handle FromStr for nested types (Api) the way we want.
// See https://github.com/Peternator7/strum/pull/331
impl FromStr for RequestType {
    type Err = ic_bn_lib::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "http" => Self::Http,
            "health" => Self::Health,
            "registrations" => Self::Registrations,
            "custom_domains" => Self::CustomDomains,
            "unknown" => Self::Unknown,
            _ => Self::Api(RequestTypeApi::from_str(s).context("unable to parse API type")?),
        })
    }
}

// Derive request type from the matched path if there's one
impl From<Option<&str>> for RequestType {
    fn from(path: Option<&str>) -> Self {
        let Some(path) = path else {
            return Self::Http;
        };

        if path.starts_with("/custom-domains/v1/") {
            return Self::CustomDomains;
        }

        match path {
            "/api/v2/canister/{principal}/query" => Self::Api(RequestTypeApi::QueryV2),
            "/api/v3/canister/{principal}/query" => Self::Api(RequestTypeApi::QueryV3),
            "/api/v2/canister/{principal}/call" => Self::Api(RequestTypeApi::CallV2),
            "/api/v3/canister/{principal}/call" => Self::Api(RequestTypeApi::CallV3),
            "/api/v4/canister/{principal}/call" => Self::Api(RequestTypeApi::CallV4),
            "/api/v2/canister/{principal}/read_state" => Self::Api(RequestTypeApi::ReadStateV2),
            "/api/v3/canister/{principal}/read_state" => Self::Api(RequestTypeApi::ReadStateV3),
            "/api/v2/subnet/{principal}/read_state" => Self::Api(RequestTypeApi::ReadStateSubnetV2),
            "/api/v3/subnet/{principal}/read_state" => Self::Api(RequestTypeApi::ReadStateSubnetV3),
            "/api/v2/status" => Self::Api(RequestTypeApi::Status),
            "/health" => Self::Health,
            "/registrations" | "/registrations/{id}" => Self::Registrations,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestCtx {
    // HTTP2 authority or HTTP1 Host header
    pub authority: FQDN,
    pub domain: Domain,
    pub verify: bool,
    pub request_type: RequestType,
}

/// Returns `true` if the authority is one of our base domains itself:
/// not a subdomain of it, and not a custom domain
fn is_base_domain(authority: &FQDN, domain: &Domain) -> bool {
    !domain.custom && *authority == domain.name
}

/// Returns `true` if the request is for the hostname, by the authority that it's routed by
pub fn is_for_hostname<B>(request: &http::Request<B>, hostname: &str) -> bool {
    extract_authority(request).is_some_and(|x| x.eq_ignore_ascii_case(hostname))
}

/// Prefixes that the IC API routers are nested under, see `setup_router`
const API_PREFIXES: [&str; 3] = ["/api/v2", "/api/v3", "/api/v4"];

/// Returns `true` if the path is under one of the IC API prefixes.
///
/// The prefix with only a slash after it (`/api/v2/`) isn't: the router never took it for
/// a path of the API, so it's served like any other one.
fn is_api_path(path: &str) -> bool {
    API_PREFIXES.iter().any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || (rest.len() > 1 && rest.starts_with('/')))
    })
}

/// Returns `true` if the HTTP->IC handler serves the method.
///
/// See `router_http` in `setup_router` (`HEAD` goes with `GET` there). A request with any
/// other one gets a 405 from it, so it isn't a request to a canister.
pub const fn is_http_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::DELETE
            | Method::PATCH
            | Method::OPTIONS
    )
}

/// Where a request goes that doesn't match any of the routes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// Nowhere, it gets a 404: under the IC API prefixes only their routes are served
    NotFound,
    /// Our own API: everything on its hostname, and the health check on the base domains
    Api,
    /// Custom domains API
    CustomDomains,
    /// Redirect to the dashboard
    Dashboard,
    /// HTTP->IC handler: the only one of these that is a request to a canister
    Http,
}

/// Decides where the requests go that don't match any of the routes.
///
/// Shared by the router and `validate::resolve_middleware`: the latter has to tell before
/// the WAF whether a request goes to a canister, and they mustn't disagree on that.
#[derive(Debug, Clone, Default, derive_new::new)]
pub struct FallbackRouting {
    /// Hostname of our own API, if it's enabled
    api_hostname: Option<FQDN>,
    /// Whether the custom domains API is served
    custom_domains: bool,
}

impl FallbackRouting {
    pub fn route(
        &self,
        authority: &FQDN,
        domain: &Domain,
        path: &str,
        has_canister: bool,
    ) -> Fallback {
        // An unknown endpoint under a known IC API version isn't served, whatever the host:
        // it must not fall through to the HTTP->IC handler
        if is_api_path(path) {
            return Fallback::NotFound;
        }

        // Check if API is enabled & the request's host matches API hostname
        if self.api_hostname.as_ref().is_some_and(|x| x == authority) {
            return Fallback::Api;
        }

        let base_domain = is_base_domain(authority, domain);

        // If the custom domains are enabled and the request came to the base domain
        if self.custom_domains && base_domain && path.starts_with("/custom-domains") {
            return Fallback::CustomDomains;
        }

        // Required for bootstrapping of the dynamic routing feature in agent-rs
        if path.starts_with("/health") && base_domain {
            return Fallback::Api;
        }

        // Redirect to the dashboard if the request is to the root of the base domain
        // or to a bare "raw" subdomain w/o canister id.
        // Do so only if canister id wasn't resolved.
        if path == "/"
            && (base_domain || authority.labels().next().is_some_and(|x| x == "raw"))
            && !has_canister
        {
            return Fallback::Dashboard;
        }

        // Otherwise request goes to the HTTP->IC handler
        Fallback::Http
    }
}

#[derive(Clone, Debug)]
struct RequestTypeExtractor;
impl TypeExtractor for RequestTypeExtractor {
    type Type = RequestType;
    type Request = Request;

    fn extract(&self, req: &Self::Request) -> Option<Self::Type> {
        req.extensions()
            .get::<Arc<RequestCtx>>()
            .map(|x| x.request_type)
    }
}

// TODO: make it less horrible by using maybe builder pattern or just a struct
#[allow(clippy::too_many_arguments)]
#[allow(clippy::cognitive_complexity)]
pub async fn setup_router(
    cli: &Cli,
    custom_domain_storage: Arc<CustomDomainStorage>,
    log_handle: Handle<EnvFilter, tracing_subscriber::registry::Registry>,
    tasks: &mut TaskManager,
    health_manager: Arc<HealthManager>,
    http_client: Arc<dyn Client>,
    http_client_hyper: Arc<dyn ClientHttp<Full<Bytes>>>,
    #[cfg(feature = "mcp")] ic_agent: Agent,
    #[cfg(feature = "mcp")] mcp_shared_agent: Option<Agent>,
    route_provider: Arc<dyn RouteProvider>,
    registry: &Registry,
    shutdown_token: CancellationToken,
    vector: Option<Arc<Vector>>,
    waf_layer: Option<WafLayer>,
    custom_domains_router: Option<Router>,
    subnet_type_lookup: Option<Arc<dyn LooksUpSubnetType>>,
) -> Result<Router, Error> {
    // Setup API router
    let router_api = setup_api_router(
        cli,
        log_handle,
        health_manager.clone(),
        shutdown_token,
        waf_layer.clone(),
    );

    // Check custom domains health if requested
    if cli.misc.custom_domain_provider_critical {
        health_manager.add(custom_domain_storage.clone());
    }

    // Prepare domain resolver to resolve domains & infer canister_id from requests
    let mut domains_base = cli.domain.domain.clone();
    domains_base.extend_from_slice(&cli.domain.domain_app);
    domains_base.extend_from_slice(&cli.domain.domain_system);

    let domain_resolver = Arc::new(DomainResolver::new(
        domains_base,
        cli.domain.domain_api.clone(),
        cli.domain.domain_canister_alias.clone(),
        custom_domain_storage,
        cli.domain.domain_skip_authority_validation,
    )) as Arc<dyn ResolvesDomain>;

    // Denylist
    let denylist_mw = option_layer(
        (cli.policy.policy_denylist_seed.is_some() || cli.policy.policy_denylist_url.is_some())
            .then(|| -> Result<_, Error> {
                let state = denylist::DenylistState::new(
                    cli.policy.policy_denylist_url.clone(),
                    cli.policy.policy_denylist_seed.clone(),
                    cli.policy.policy_denylist_allowlist.clone(),
                    http_client.clone(),
                    registry,
                )?;

                // Only run periodic job if an URL was given
                if cli.policy.policy_denylist_url.is_some() {
                    tasks.add_interval(
                        "denylist_updater",
                        Arc::new(state.clone()),
                        cli.policy.policy_denylist_poll_interval,
                    );
                }

                Ok(from_fn_with_state(state, denylist::middleware))
            })
            .transpose()
            .context("unable to init Denylisting")?,
    );

    // Domain-Canister Matching
    // CLI makes sure that domains_system is also set
    let canister_match_mw = option_layer(
        (!cli.domain.domain_app.is_empty())
            .then(|| {
                subnet_type_lookup.map(|x| -> Result<_, Error> {
                    Ok(from_fn_with_state(
                        canister_match::CanisterMatcherState::new(cli, x)?,
                        canister_match::middleware,
                    ))
                })
            })
            .flatten()
            .transpose()
            .context("unable to init Domain-Canister matcher")?,
    );

    // Metrics
    let metrics_state = Arc::new(metrics::HttpMetrics::new(
        registry,
        cli.log.log_requests,
        vector,
        cli.metrics.metrics_max_label_sets,
    ));
    let metrics_mw = from_fn_with_state(metrics_state, metrics::middleware);

    // Concurrency.
    // `Router::layer()` applies the layer to each route separately, and `ConcurrencyLimitLayer`
    // would create a semaphore for each of them, multiplying the limit by the number of routes.
    // This one shares a single semaphore between all of them.
    let concurrency_limit_mw = option_layer(
        cli.load
            .load_max_concurrency
            .map(GlobalConcurrencyLimitLayer::new),
    );

    // Load shedders

    // We need to map the generic response of a shedder to an Axum's Response
    let shed_map_response = MapResponseLayer::new(|resp| match resp {
        ShedResponse::Inner(inner) => inner,
        ShedResponse::Overload(_) => ErrorCause::LoadShed.into_response(),
    });

    let load_shedder_system_mw = option_layer({
        let opts = &[
            cli.shed_system.shed_system_cpu,
            cli.shed_system.shed_system_memory,
            cli.shed_system.shed_system_load_avg_1,
            cli.shed_system.shed_system_load_avg_5,
            cli.shed_system.shed_system_load_avg_15,
        ];

        opts.iter().any(|x| x.is_some()).then(|| {
            warn!("System load shedder enabled ({:?})", cli.shed_system);

            ServiceBuilder::new()
                .layer(shed_map_response.clone())
                .layer(SystemLoadShedderLayer::new(
                    cli.shed_system.shed_system_ewma,
                    cli.shed_system.clone().into(),
                    SystemInfo::new(),
                ))
        })
    });

    let load_shedder_latency_mw = option_layer(
        (!cli.shed_latency.shed_sharded_latency.is_empty()).then(|| {
            warn!("Latency load shedder enabled ({:?})", cli.shed_latency);

            ServiceBuilder::new().layer(shed_map_response).layer(
                ShardedLittleLoadShedderLayer::new(ShardedOptions {
                    extractor: RequestTypeExtractor,
                    ewma_alpha: cli.shed_latency.shed_sharded_ewma,
                    passthrough_count: cli.shed_latency.shed_sharded_passthrough,
                    latencies: cli.shed_latency.shed_sharded_latency.clone(),
                }),
            )
        }),
    );

    // Prepare the HTTP->IC library
    let ic_client = ic::setup(cli, http_client_hyper.clone(), route_provider.clone())
        .await
        .context("unable to init IC client")?;

    // Prepare the states
    let state_handler = Arc::new(handler::HandlerState::new(
        ic_client,
        !cli.ic.ic_unsafe_disable_response_verification,
        cli.ic.ic_reject_unverified_responses,
        cli.ic.ic_max_verified_streamed_body_size,
        cli.ic.ic_max_verified_streamed_body_callbacks,
        cli.ic.ic_min_response_verification_version,
        cli.ic.ic_strip_uncertified_headers,
        cli.http_server.http_server_body_read_timeout,
        cli.ic.ic_request_max_size,
        cli.ic.ic_request_timeout,
    ));
    let state_api = Arc::new(proxy::ApiProxyState::new(
        http_client_hyper.clone(),
        route_provider,
        cli.ic.ic_request_retries,
        cli.ic.ic_request_retry_interval,
        cli.ic.ic_request_max_size,
        cli.ic.ic_request_body_timeout,
    ));

    let cors_base = cors::layer(cli.cors.cors_max_age, cli.cors.cors_allow_origin.clone());

    // Common CORS layers
    let cors_post = cors_base.clone().allow_methods([Method::POST]);
    let cors_get = cors_base.clone().allow_methods([Method::HEAD, Method::GET]);

    let api_proxy_handler = post(proxy::api_proxy).layer(cors_post);

    // IC API proxy routers.
    // They have no fallback of their own: what matches none of their routes gets to the one
    // of the top-level router, where `FallbackRouting` answers it with a 404.
    let router_api_v2 = Router::new()
        .route("/canister/{principal}/query", api_proxy_handler.clone())
        .route("/canister/{principal}/call", api_proxy_handler.clone())
        .route(
            "/canister/{principal}/read_state",
            api_proxy_handler.clone(),
        )
        .route("/subnet/{principal}/read_state", api_proxy_handler.clone())
        .route("/status", get(proxy::api_proxy).layer(cors_get))
        .with_state(state_api.clone());

    let router_api_v3 = Router::new()
        .route("/canister/{principal}/query", api_proxy_handler.clone())
        .route("/canister/{principal}/call", api_proxy_handler.clone())
        .route(
            "/canister/{principal}/read_state",
            api_proxy_handler.clone(),
        )
        .route("/subnet/{principal}/read_state", api_proxy_handler.clone())
        .route("/subnet/{principal}/query", api_proxy_handler.clone())
        .with_state(state_api.clone());

    let router_api_v4 = Router::new()
        .route("/canister/{principal}/call", api_proxy_handler.clone())
        .route("/subnet/{principal}/call", api_proxy_handler)
        .with_state(state_api);

    // Caching middleware
    let cache_middleware = option_layer(
        cli.cache
            .cache_size
            .map(|v| -> Result<_, Error> {
                let builder = CacheBuilder::new(cache::KeyExtractorCanister)
                    .cache_size(v)
                    .max_item_size(cli.cache.cache_max_item_size)
                    .obey_cache_control(!cli.cache.cache_disregard_cache_control)
                    .ttl(cli.cache.cache_ttl)
                    .max_ttl(cli.cache.cache_max_ttl)
                    .lock_timeout(cli.cache.cache_lock_timeout)
                    .body_timeout(cli.cache.cache_body_timeout)
                    .xfetch_beta(cli.cache.cache_xfetch_beta)
                    .credential_headers(&cache::credential_headers(
                        &cli.cache.cache_credential_headers,
                    ))
                    .registry(registry);

                let cache = Arc::new(builder.build().context("unable to build cache")?);
                tasks.add_interval("cache", cache.clone(), Duration::from_secs(5));

                // Keeps the responses whose caching policy is unknown, or that weren't verified,
                // out of the cache
                Ok(ServiceBuilder::new()
                    .layer(from_fn_with_state(cache, cache::middleware))
                    .layer(from_fn(cache::cache_policy_middleware))
                    .into_inner())
            })
            .transpose()
            .context("unable to init cache")?,
    );

    // Use either static CORS layer or a dynamic one
    let cors_http = if cli.cors.cors_canister_passthrough {
        Either::E1(from_fn_with_state(
            Arc::new(
                cors::CorsStateHttp::new(
                    cli.cors.cors_invalid_canisters_max,
                    cli.cors.cors_invalid_canisters_ttl,
                    cli.cors.cors_allow_origin.clone(),
                    cli.cors.cors_max_age,
                )
                .context("unable to init CORS")?,
            ),
            cors::middleware,
        ))
    } else {
        Either::E2(
            cors_base
                .clone()
                .allow_methods(ALLOW_METHODS_HTTP)
                .allow_headers([ALLOW_HEADERS.as_slice(), ALLOW_HEADERS_HTTP.as_slice()].concat()),
        )
    };

    let prerender_mw = if cli.prerender.prerender_domains.is_empty() {
        None
    } else {
        let url = cli
            .prerender
            .prerender_url
            .clone()
            .ok_or_else(|| anyhow!("Prerender requires an URL"))?;
        let secret = cli
            .prerender
            .prerender_secret
            .clone()
            .ok_or_else(|| anyhow!("Prerender requires a secret"))?;

        let state = PrerenderState::new(
            cli.prerender.prerender_domains.clone(),
            url,
            secret,
            cli.prerender.prerender_timeout,
            http_client_hyper,
        );

        Some(from_fn_with_state(Arc::new(state), prerender::middleware))
    };

    // Layers for the main HTTP->IC route.
    // Prerendering must come after the policy layers (denylist, canister match)
    // since it can answer the request without passing it further.
    let http_layers = ServiceBuilder::new()
        .layer(cors_http)
        .layer(denylist_mw)
        .layer(canister_match_mw)
        .layer(option_layer(prerender_mw))
        .layer(cache_middleware);

    // The methods are the ones of `is_http_method`: keep them the same
    let router_http = Router::new().fallback(
        post(handler::handler)
            .get(handler::handler)
            .put(handler::handler)
            .delete(handler::handler)
            .patch(handler::handler)
            .options(handler::handler)
            .layer(http_layers)
            .with_state(state_handler),
    );

    // Where the requests go that match none of the routes
    let fallback_routing = FallbackRouting::new(
        cli.api.api_hostname.clone(),
        custom_domains_router.is_some(),
    );

    // Request type state for alternate error domain configuration
    let request_type_state = Arc::new(PreprocessState::new(
        cli.misc.alternate_error_domain.clone(),
        cli.misc.disable_html_error_messages,
    ));

    // MCP: intercepts the requests to the MCP hostname and routes them to the MCP router directly.
    // It's placed after the protective layers (client IP resolution, logging, WAF, load shedding,
    // concurrency limit) so that they apply to MCP too, but before the domain validation since
    // the MCP hostname isn't one of the domains that we serve.
    #[cfg(feature = "mcp")]
    let (mcp_mw, mcp_hostname) = if let Some(v) = &cli.mcp.mcp_ii_instance {
        use crate::mcp;

        warn!(
            "Starting MCP at {} (II {v})",
            cli.mcp.mcp_public_url.as_ref().unwrap(),
        );

        let state = mcp::setup_mcp(
            &cli.mcp,
            ic_agent.clone(),
            mcp_shared_agent,
            registry,
            &mut *tasks,
        )
        .await
        .context("unable to set up MCP")?;

        let hostname = state.hostname().to_string();

        (
            Some(from_fn_with_state(Arc::new(state), mcp::middleware)),
            Some(hostname),
        )
    } else {
        (None, None)
    };
    #[cfg(not(feature = "mcp"))]
    let (mcp_mw, mcp_hostname): (Option<tower::layer::util::Identity>, Option<String>) =
        (None, None);

    let validate_state = ValidateState::new(
        domain_resolver,
        cli.domain.domain_canister_id_from_query_params,
        cli.domain.domain_canister_id_from_referer,
    )
    .with_services(fallback_routing.clone(), mcp_hostname);

    // Resolves the canister before the WAF, so that its rules can match on it. Without the WAF
    // nothing needs it that early: `validate::middleware` then resolves by itself, behind
    // the load shedder & the concurrency limit, so what they reject isn't resolved at all.
    let resolve_mw = waf_layer
        .is_some()
        .then(|| from_fn_with_state(validate_state.clone(), validate::resolve_middleware));

    // Common layers for all routes
    let common_layers = ServiceBuilder::new()
        .layer(from_fn_with_state(
            Arc::new(
                request_meta::RequestMetaState::new_with_geoip_db(
                    cli.network.network_trust_x_real_ip_from.clone(),
                    cli.network.network_trust_x_request_id_from.clone(),
                    cli.misc.geoip_db.clone(),
                )
                .context("unable to build RequestMeta state")?,
            ),
            request_meta::middleware,
        ))
        .layer(from_fn(headers::middleware))
        .layer(from_fn_with_state(
            request_type_state,
            preprocess::middleware,
        ))
        .layer(metrics_mw)
        .layer(option_layer(resolve_mw))
        .layer(option_layer(waf_layer))
        .layer(load_shedder_system_mw)
        .layer(concurrency_limit_mw)
        .layer(option_layer(mcp_mw))
        .layer(from_fn_with_state(validate_state, validate::middleware))
        .layer(load_shedder_latency_mw)
        .layer(from_fn_with_state(
            Arc::new(IsBotState::default()),
            is_bot::middleware,
        ));

    let custom_domains_router = custom_domains_router.map(|x| {
        Router::new()
            .nest("/custom-domains", x)
            .layer(cors_base.allow_methods([
                Method::HEAD,
                Method::GET,
                Method::POST,
                Method::DELETE,
                Method::PATCH,
            ]))
    });

    // Top-level router
    #[allow(unused_mut)]
    let mut router = Router::new()
        .nest("/api/v2", router_api_v2)
        .nest("/api/v3", router_api_v3)
        .nest("/api/v4", router_api_v4)
        .fallback(
            |Extension(ctx): Extension<Arc<RequestCtx>>, request: Request| async move {
                let target = fallback_routing.route(
                    &ctx.authority,
                    &ctx.domain,
                    request.uri().path(),
                    request.extensions().get::<CanisterId>().is_some(),
                );

                match (target, custom_domains_router) {
                    (Fallback::NotFound, _) => Ok(StatusCode::NOT_FOUND.into_response()),
                    (Fallback::Api, _) => router_api.oneshot(request).await,
                    (Fallback::CustomDomains, Some(v)) => v.oneshot(request).await,
                    (Fallback::Dashboard, _) => Ok(Redirect::temporary(
                        "https://dashboard.internetcomputer.org/",
                    )
                    .into_response()),
                    // `CustomDomains` only comes if there's a router for them
                    (Fallback::Http | Fallback::CustomDomains, _) => {
                        router_http.oneshot(request).await
                    }
                }
            },
        )
        .layer(common_layers);

    #[cfg(all(target_os = "linux", feature = "sev-snp"))]
    if cli.sev_snp.sev_snp_enable {
        use ic_bn_lib::http::middleware::rate_limiter::{Bypasser, NeverBypasser, TokenBypasser};

        /// Uses either `TokenBypasser` or `NeverBypasser` depending on whether a
        /// bypass token is configured. Needed because bypasser is generic and we need a single type.
        #[derive(Clone)]
        enum RateLimitBypasser {
            Token(TokenBypasser),
            Never(NeverBypasser),
        }

        impl Bypasser for RateLimitBypasser {
            fn should_bypass<B>(&self, req: &Request<B>) -> bool {
                match self {
                    Self::Token(b) => b.should_bypass(req),
                    Self::Never(b) => b.should_bypass(req),
                }
            }
        }

        let router_sev_snp = Router::new().route(
            "/sev-snp/report",
            post(ic_bn_lib::sev_snp::handler)
                .with_state(
                    ic_bn_lib::sev_snp::SevSnpState::new(
                        cli.sev_snp.sev_snp_cache_ttl,
                        cli.sev_snp.sev_snp_cache_size,
                    )
                    .context("unable to init SEV-SNP")?,
                )
                .layer(ic_bn_lib::http::middleware::rate_limiter::layer_global(
                    50,
                    100,
                    crate::routing::error_cause::RateLimitCause::Normal,
                    cli.rate_limit.bypass_token().map_or_else(
                        || RateLimitBypasser::Never(NeverBypasser),
                        |x| RateLimitBypasser::Token(TokenBypasser::new(x.clone())),
                    ),
                )?),
        );

        router = router.merge(router_sev_snp);
    }

    Ok(router)
}

#[cfg(test)]
mod test {
    use axum::body::{Body, to_bytes};
    use http::{HeaderValue, Uri};
    use ic_bn_lib::{
        geoip::CountryCode,
        http::{
            headers::{X_REAL_IP, X_REQUEST_ID},
            middleware::{RemoteAddr, RequestId},
            server::conn::ConnInfo,
        },
        network::Addr,
        uuid::Uuid,
    };
    use rand::seq::IndexedRandom;
    use std::{
        net::{IpAddr, SocketAddr},
        str::FromStr,
    };
    use tower::Service;

    use crate::test::setup_test_router;
    #[cfg(feature = "mcp")]
    use crate::test::{TestClient, setup_test_router_with_http_client};

    use super::*;

    #[test]
    fn test_request_type() {
        assert_eq!(RequestType::Http, RequestType::from_str("http").unwrap());
        assert_eq!(
            RequestType::Health,
            RequestType::from_str("health").unwrap()
        );
        assert_eq!(
            RequestType::Registrations,
            RequestType::from_str("registrations").unwrap()
        );
        assert_eq!(
            RequestType::Unknown,
            RequestType::from_str("unknown").unwrap()
        );

        assert_eq!(
            RequestType::Api(RequestTypeApi::QueryV2),
            RequestType::from_str("query_v2").unwrap()
        );
        assert_eq!(
            RequestType::Api(RequestTypeApi::CallV2),
            RequestType::from_str("call_v2").unwrap()
        );
        assert_eq!(
            RequestType::Api(RequestTypeApi::CallV3),
            RequestType::from_str("call_v3").unwrap()
        );
        assert_eq!(
            RequestType::Api(RequestTypeApi::Status),
            RequestType::from_str("status").unwrap()
        );
        assert_eq!(
            RequestType::Api(RequestTypeApi::ReadStateV2),
            RequestType::from_str("read_state_v2").unwrap()
        );
        assert_eq!(
            RequestType::Api(RequestTypeApi::ReadStateSubnetV2),
            RequestType::from_str("read_state_subnet_v2").unwrap()
        );
    }

    #[test]
    fn test_request_type_derive() {
        let cases = [
            (
                "/api/v2/canister/{principal}/query",
                RequestType::Api(RequestTypeApi::QueryV2),
            ),
            (
                "/api/v3/canister/{principal}/query",
                RequestType::Api(RequestTypeApi::QueryV3),
            ),
            (
                "/api/v2/canister/{principal}/call",
                RequestType::Api(RequestTypeApi::CallV2),
            ),
            (
                "/api/v3/canister/{principal}/call",
                RequestType::Api(RequestTypeApi::CallV3),
            ),
            (
                "/api/v4/canister/{principal}/call",
                RequestType::Api(RequestTypeApi::CallV4),
            ),
            (
                "/api/v2/canister/{principal}/read_state",
                RequestType::Api(RequestTypeApi::ReadStateV2),
            ),
            (
                "/api/v3/canister/{principal}/read_state",
                RequestType::Api(RequestTypeApi::ReadStateV3),
            ),
            (
                "/api/v2/subnet/{principal}/read_state",
                RequestType::Api(RequestTypeApi::ReadStateSubnetV2),
            ),
            (
                "/api/v3/subnet/{principal}/read_state",
                RequestType::Api(RequestTypeApi::ReadStateSubnetV3),
            ),
            ("/api/v2/status", RequestType::Api(RequestTypeApi::Status)),
            ("/health", RequestType::Health),
            ("/registrations", RequestType::Registrations),
            ("/custom-domains/v1/foo.bar", RequestType::CustomDomains),
            (
                "/custom-domains/v1/foo.bar/validate",
                RequestType::CustomDomains,
            ),
            ("", RequestType::Unknown),
        ];

        for (path, rt) in cases {
            assert_eq!(RequestType::from(Some(path)), rt);
        }

        assert_eq!(RequestType::from(None), RequestType::Http);
    }

    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn test_setup_router() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut rng = rand::rng();

        // Create the test router
        let mut tasks = TaskManager::new();
        let (mut router, domains) = setup_test_router(&mut tasks).await;
        // Start the tasks and give them some time to finish
        tasks.start();
        tokio::time::sleep(Duration::from_secs(1)).await;

        // Pick some random domain & create request
        let domain = domains.choose(&mut rng).unwrap();
        let mut req = axum::extract::Request::new(Body::from(""));
        *req.uri_mut() = Uri::try_from(format!("http://{domain}")).unwrap();
        let mut conn_info = ConnInfo::default();
        conn_info.remote_addr = Addr::Tcp(SocketAddr::from_str("127.0.0.1:12345").unwrap());
        let conn_info = Arc::new(conn_info);
        req.extensions_mut().insert(conn_info);

        // Some Swiss IP
        let remote_addr = IpAddr::from_str("77.109.180.4").unwrap();
        req.headers_mut().insert(
            X_REAL_IP,
            HeaderValue::from_str(&remote_addr.to_string()).unwrap(),
        );

        // Send request id
        let request_id = Uuid::from_str("7373F02E-9560-4E16-AC6D-4974300C827B").unwrap();
        req.headers_mut().insert(
            X_REQUEST_ID,
            HeaderValue::from_str(&request_id.to_string()).unwrap(),
        );

        // Make sure that we get right answer
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.extensions().get::<RemoteAddr>().unwrap().0,
            remote_addr,
        );
        assert_eq!(
            resp.extensions().get::<CountryCode>().copied().unwrap(),
            CountryCode("CH".try_into().unwrap()),
        );
        assert_eq!(resp.extensions().get::<RequestId>().unwrap().0, request_id);

        let body = resp.into_body();
        let body = to_bytes(body, 1024).await.unwrap();
        assert_eq!(body, b"X".repeat(512));
    }

    /// Client that records the URIs it was called with. It answers the renderer's
    /// requests with a canned page and all the others like the IC would.
    #[derive(Debug, Default)]
    struct RenderRecordingClient(std::sync::Mutex<Vec<Uri>>);

    #[async_trait::async_trait]
    impl ClientHttp<Full<Bytes>> for RenderRecordingClient {
        async fn execute(
            &self,
            req: http::Request<Full<Bytes>>,
        ) -> Result<axum::response::Response, ic_bn_lib::http::Error> {
            self.0.lock().unwrap().push(req.uri().clone());

            if req.uri().host() == Some("renderer.test") {
                return Ok(axum::response::Response::new(Body::from("prerendered")));
            }

            Ok(crate::test::generate_response(512))
        }
    }

    impl RenderRecordingClient {
        /// Takes the URIs that the renderer was called with since the last time
        fn take_rendered(&self) -> Vec<String> {
            std::mem::take(&mut *self.0.lock().unwrap())
                .into_iter()
                .filter(|x| x.host() == Some("renderer.test"))
                .map(|x| x.to_string())
                .collect()
        }
    }

    /// Router that prerenders the pages of `ic0.app` & its subdomains for the bots, and takes
    /// the canister also from the query and the referer. Its WAF passes the requests for the
    /// canister `passed` and blocks the ones of [`bot_request`] with 418 otherwise.
    async fn setup_prerender_router_with_waf(
        tasks: &mut TaskManager,
        passed: &str,
    ) -> (Router, Arc<RenderRecordingClient>) {
        use ic_bn_lib::http::middleware::waf::{Ruleset, WafCli};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let waf = WafLayer::new_from_cli(
            &WafCli {
                waf_enable: true,
                waf_api: true,
                waf_url: None,
                waf_file: None,
                waf_interval: Duration::from_secs(10),
                waf_fail_open: None,
            },
            None,
        )
        .unwrap();
        let ruleset: Ruleset = serde_json::from_value(serde_json::json!({
            "requests": [
                {"action": "pass", "match": {"canister_ids": [passed]}},
                {"action": "block:418", "match": {"headers": [{"name": "x-evil", "regex": "^1$"}]}},
            ]
        }))
        .unwrap();
        assert!(waf.set_ruleset(ruleset));

        let client = Arc::new(RenderRecordingClient::default());
        let (router, _) = crate::test::setup_test_router_with_waf(
            tasks,
            client.clone(),
            &[
                "--domain-canister-id-from-query-params",
                "--domain-canister-id-from-referer",
                "--prerender-domains",
                "ic0.app",
                "--prerender-url",
                "http://renderer.test/render",
                "--prerender-secret",
                "s3cret",
            ],
            Some(waf),
        )
        .await;

        (router, client)
    }

    /// Request of a bot that the last rule of the WAF of [`setup_prerender_router_with_waf`]
    /// blocks, unless an earlier one applies. The referer is the domain of the given canister.
    fn bot_request(host: &str, path: &str, referer: Option<&str>) -> Request {
        use http::header::{REFERER, USER_AGENT};

        let mut req = plain_request(Method::GET, host, path);
        req.headers_mut().insert(
            USER_AGENT,
            HeaderValue::from_static("Googlebot/2.1 (+http://www.google.com/bot.html)"),
        );
        req.headers_mut()
            .insert("x-evil", HeaderValue::from_static("1"));
        if let Some(v) = referer {
            req.headers_mut().insert(
                REFERER,
                HeaderValue::from_str(&format!("https://{v}.icp0.io/")).unwrap(),
            );
        }
        req
    }

    /// A bot User-Agent must not let a client from a country where a canister is
    /// denylisted get the canister's pages through the prerender path.
    #[tokio::test]
    async fn test_prerender_respects_denylist() {
        // Blocked in CH & US only
        const CANISTER_BLOCKED_CH: &str = "jgpia-yaaaa-aaaap-aalia-cai";
        // Not in the denylist
        const CANISTER_OK: &str = "qoctq-giaaa-aaaaa-aaaea-cai";

        fn request(canister_id: &str) -> Request {
            let mut req = Request::new(Body::empty());
            *req.uri_mut() = Uri::try_from(format!("http://{canister_id}.ic0.app/page")).unwrap();
            req.headers_mut().insert(
                http::header::USER_AGENT,
                HeaderValue::from_static("Googlebot/2.1 (+http://www.google.com/bot.html)"),
            );
            // Some Swiss IP
            req.headers_mut()
                .insert(X_REAL_IP, HeaderValue::from_static("77.109.180.4"));
            let conn_info = Arc::new(ConnInfo {
                remote_addr: Addr::Tcp(SocketAddr::from_str("127.0.0.1:12345").unwrap()),
                ..Default::default()
            });
            req.extensions_mut().insert(conn_info);
            req
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let client = Arc::new(RenderRecordingClient::default());
        let mut tasks = TaskManager::new();
        let (mut router, _) = crate::test::setup_test_router_with_http_client(
            &mut tasks,
            client.clone(),
            &[
                "--prerender-domains",
                "ic0.app",
                "--prerender-url",
                "http://renderer.test/render",
                "--prerender-secret",
                "s3cret",
            ],
        )
        .await;

        // Denylisted for the client's country: denied before the renderer is called
        let resp = router.call(request(CANISTER_BLOCKED_CH)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS);
        assert!(resp.headers().get("x-pre-rendered").is_none());
        assert!(
            client.0.lock().unwrap().is_empty(),
            "no outbound request expected"
        );

        // Not denylisted: the page is prerendered as usual
        let resp = router.call(request(CANISTER_OK)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-pre-rendered").unwrap(), "1");
        let uris = client.0.lock().unwrap().clone();
        assert_eq!(uris.len(), 1);
        assert_eq!(uris[0].host(), Some("renderer.test"));
    }

    /// A request whose canister comes from its referer is served by that canister, also to
    /// the bots: the renderer would fetch the URL, which doesn't lead to the canister. So the
    /// WAF rules for the canister apply to what gets to it, not to a render of something else.
    #[tokio::test]
    async fn test_prerender_skips_canister_from_referer() {
        const PASSED: &str = "qoctq-giaaa-aaaaa-aaaea-cai";
        const OTHER: &str = "rdmx6-jaaaa-aaaaa-aaadq-cai";
        const EVIL: StatusCode = StatusCode::IM_A_TEAPOT;

        let mut tasks = TaskManager::new();
        let (mut router, client) = setup_prerender_router_with_waf(&mut tasks, PASSED).await;
        let request = bot_request;
        let rendered = || client.take_rendered();

        // The canister is from the referer: the exempted one serves the request itself,
        // on the hosts that are prerendered otherwise
        for host in ["foo.ic0.app", "ic0.app"] {
            let resp = router
                .call(request(host, "/page", Some(PASSED)))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{host}");
            assert!(resp.headers().get("x-pre-rendered").is_none(), "{host}");
            assert_eq!(
                resp.headers().get("x-ic-canister-id").unwrap(),
                PASSED,
                "{host}"
            );
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            assert_eq!(body.len(), 512, "{host}");
            assert_eq!(rendered(), Vec::<String>::new(), "{host}");

            // ...and the one that isn't exempted doesn't get there at all
            let resp = router
                .call(request(host, "/page", Some(OTHER)))
                .await
                .unwrap();
            assert_eq!(resp.status(), EVIL, "{host}");
            assert_eq!(rendered(), Vec::<String>::new(), "{host}");
        }

        // The canister is in the URL: that's what the renderer gets, so the page is the canister's
        for (host, path, url) in [
            (
                format!("{PASSED}.ic0.app"),
                "/page".to_string(),
                format!("https%3A%2F%2F{PASSED}.ic0.app%2Fpage"),
            ),
            (
                "ic0.app".to_string(),
                format!("/page?canisterId={PASSED}"),
                format!("https%3A%2F%2Fic0.app%2Fpage%3FcanisterId%3D{PASSED}"),
            ),
            // The referer doesn't matter then
            (
                format!("{PASSED}.ic0.app"),
                "/page".to_string(),
                format!("https%3A%2F%2F{PASSED}.ic0.app%2Fpage"),
            ),
        ] {
            let resp = router
                .call(request(&host, &path, Some(OTHER)))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{host}{path}");
            assert_eq!(
                resp.headers().get("x-pre-rendered").unwrap(),
                "1",
                "{host}{path}"
            );
            assert_eq!(
                rendered(),
                vec![format!("http://renderer.test/render?url={url}")],
                "{host}{path}"
            );
        }
    }

    /// A request for another port than the default one is served by the canister, also to
    /// the bots: the renderer would fetch the page from the default port.
    #[tokio::test]
    async fn test_prerender_skips_authority_with_port() {
        const PASSED: &str = "qoctq-giaaa-aaaaa-aaaea-cai";

        let mut tasks = TaskManager::new();
        let (mut router, client) = setup_prerender_router_with_waf(&mut tasks, PASSED).await;

        for host in [
            format!("{PASSED}.ic0.app:8443"),
            format!("{PASSED}.ic0.app:80"),
        ] {
            let resp = router
                .call(bot_request(&host, "/page", None))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{host}");
            assert!(resp.headers().get("x-pre-rendered").is_none(), "{host}");
            assert_eq!(
                resp.headers().get("x-ic-canister-id").unwrap(),
                PASSED,
                "{host}"
            );
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            assert_eq!(body.len(), 512, "{host}");
            assert_eq!(client.take_rendered(), Vec::<String>::new(), "{host}");
        }

        // With `X-Forwarded-Host` (e.g. behind `ic-http-lb`) the authority is the one in it,
        // and so is the port: the URI and `Host` name the gateway then, not the page
        let forwarded = |uri_host: &str, host: Option<&str>, forwarded_host: &str| {
            let mut req = bot_request(uri_host, "/page", None);
            if let Some(v) = host {
                req.headers_mut()
                    .insert(http::header::HOST, HeaderValue::from_str(v).unwrap());
            }
            req.headers_mut().insert(
                "x-forwarded-host",
                HeaderValue::from_str(forwarded_host).unwrap(),
            );
            req
        };

        let page = format!("{PASSED}.ic0.app");
        let page_port = format!("{PASSED}.ic0.app:8443");

        for (uri_host, host, forwarded_host) in [
            ("gateway.internal:8443", None, &page),
            (
                "gateway.internal:8443",
                Some("gateway.internal:8443"),
                &page,
            ),
            (page_port.as_str(), Some(page_port.as_str()), &page),
        ] {
            let resp = router
                .call(forwarded(uri_host, host, forwarded_host))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri_host} {host:?}");
            assert_eq!(
                resp.headers().get("x-pre-rendered").unwrap(),
                "1",
                "{uri_host} {host:?}"
            );
            assert_eq!(
                client.take_rendered(),
                vec![format!(
                    "http://renderer.test/render?url=https%3A%2F%2F{PASSED}.ic0.app%2Fpage"
                )],
                "{uri_host} {host:?}"
            );
        }

        for (uri_host, host) in [
            (page.as_str(), None),
            (page.as_str(), Some(page.as_str())),
            ("gateway.internal", Some("gateway.internal:443")),
        ] {
            let resp = router
                .call(forwarded(uri_host, host, &page_port))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri_host} {host:?}");
            assert!(
                resp.headers().get("x-pre-rendered").is_none(),
                "{uri_host} {host:?}"
            );
            assert_eq!(
                resp.headers().get("x-ic-canister-id").unwrap(),
                PASSED,
                "{uri_host} {host:?}"
            );
            assert_eq!(
                client.take_rendered(),
                Vec::<String>::new(),
                "{uri_host} {host:?}"
            );
        }

        // The page is prerendered from the default port, with or without it in the authority
        for host in [format!("{PASSED}.ic0.app:443"), format!("{PASSED}.ic0.app")] {
            let resp = router
                .call(bot_request(&host, "/page", None))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{host}");
            assert_eq!(resp.headers().get("x-pre-rendered").unwrap(), "1", "{host}");
            assert_eq!(
                client.take_rendered(),
                vec![format!(
                    "http://renderer.test/render?url=https%3A%2F%2F{PASSED}.ic0.app%2Fpage"
                )],
                "{host}"
            );
        }
    }

    /// A path that the renderer wouldn't request as it is (it gets normalized first) is served
    /// by the canister that the WAF rules were applied for, also to the bots: what the renderer
    /// would request instead isn't always that canister's.
    #[tokio::test]
    async fn test_prerender_skips_not_normalized_paths() {
        const PASSED: &str = "qoctq-giaaa-aaaaa-aaaea-cai";
        const EVIL: StatusCode = StatusCode::IM_A_TEAPOT;

        let mut tasks = TaskManager::new();
        let (mut router, client) = setup_prerender_router_with_waf(&mut tasks, PASSED).await;

        let on_base_domain =
            |path: &str| ("ic0.app".to_string(), format!("{path}?canisterId={PASSED}"));
        let on_canister_domain = |path: &str| (format!("{PASSED}.ic0.app"), path.to_string());

        // What the paths below normalize to isn't served by the canister, so the WAF doesn't
        // pass it
        for (host, path) in [
            on_base_domain("/health"),
            on_canister_domain("/api/v2/status"),
        ] {
            let resp = router.call(bot_request(&host, &path, None)).await.unwrap();
            assert_eq!(resp.status(), EVIL, "{host}{path}");
        }

        // The paths themselves are for the canister: it gets them, and the renderer doesn't
        for (host, path) in [
            on_base_domain("/page/../health"),
            on_base_domain("/page/%2e%2e/health"),
            on_base_domain("/page/.%2E/health"),
            on_base_domain("/./health"),
            on_base_domain("/page\\..\\health"),
            on_base_domain("/he%61lth"),
            on_canister_domain("/page/../api/v2/status"),
            on_canister_domain("/%2e/api/v2/status"),
            on_canister_domain("/page\\..\\api\\v2\\status"),
            on_canister_domain("/%61pi/v2/status"),
        ] {
            let resp = router.call(bot_request(&host, &path, None)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{host}{path}");
            assert!(
                resp.headers().get("x-pre-rendered").is_none(),
                "{host}{path}"
            );
            assert_eq!(
                resp.headers().get("x-ic-canister-id").unwrap(),
                PASSED,
                "{host}{path}"
            );
            let body = to_bytes(resp.into_body(), 1024).await.unwrap();
            assert_eq!(body.len(), 512, "{host}{path}");
            assert_eq!(client.take_rendered(), Vec::<String>::new(), "{host}{path}");
        }

        // A normalized path is prerendered there
        for ((host, path), url) in [
            (
                on_base_domain("/page/health"),
                format!("https%3A%2F%2Fic0.app%2Fpage%2Fhealth%3FcanisterId%3D{PASSED}"),
            ),
            (
                on_canister_domain("/page/api/v2/status"),
                format!("https%3A%2F%2F{PASSED}.ic0.app%2Fpage%2Fapi%2Fv2%2Fstatus"),
            ),
        ] {
            let resp = router.call(bot_request(&host, &path, None)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{host}{path}");
            assert_eq!(
                resp.headers().get("x-pre-rendered").unwrap(),
                "1",
                "{host}{path}"
            );
            assert_eq!(
                client.take_rendered(),
                vec![format!("http://renderer.test/render?url={url}")],
                "{host}{path}"
            );
        }
    }

    #[cfg(feature = "mcp")]
    #[tokio::test]
    async fn test_mcp() {
        use http::header::{
            ACCESS_CONTROL_ALLOW_METHODS, AUTHORIZATION, CACHE_CONTROL, LOCATION, WWW_AUTHENTICATE,
        };

        // Deliberately doesn't overlap with any base domain (e.g. ic0.app) to make sure MCP
        // works on an arbitrary hostname rather than base domain or under it.
        const MCP_HOST: &str = "mcp.example.com";
        const ISSUER: &str = "https://mcp.example.com/mcp";
        const PROTECTED_RESOURCE_URL: &str =
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";

        fn request(method: Method, host: &str, path_and_query: &str) -> Request {
            let mut req = Request::new(Body::from(""));
            *req.method_mut() = method;
            *req.uri_mut() = Uri::try_from(format!("http://{host}{path_and_query}")).unwrap();
            let conn_info = Arc::new(ConnInfo {
                remote_addr: Addr::Tcp(SocketAddr::from_str("127.0.0.1:12345").unwrap()),
                ..Default::default()
            });
            req.extensions_mut().insert(conn_info);
            req
        }

        async fn json_body(resp: axum::response::Response) -> serde_json::Value {
            let body = to_bytes(resp.into_body(), 8192).await.unwrap();
            serde_json::from_slice(&body).unwrap()
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut tasks = TaskManager::new();
        let (mut router, _domains) = setup_test_router_with_http_client(
            &mut tasks,
            Arc::new(TestClient(512)),
            &[
                "--mcp-ii-instance",
                "prod",
                "--mcp-public-url",
                "https://mcp.example.com",
                "--mcp-state-dir",
                "/tmp/ic-gateway-test-mcp-state",
                "--mcp-root-redirect",
                "https://internetcomputer.org/mcp",
            ],
        )
        .await;
        tasks.start();

        // Any request to the MCP hostname that doesn't match a real MCP/OAuth/well-known
        // route falls through to a permanent redirect to the configured root-redirect URL —
        // regardless of method (the fallback matches on path only). The path and query of
        // the original request are appended to the root-redirect URL, so the target site
        // sees where the client was actually headed.
        for (method, path, location) in [
            (Method::GET, "/", "https://internetcomputer.org/mcp/"),
            (Method::POST, "/", "https://internetcomputer.org/mcp/"),
            (
                Method::GET,
                "/?foo=bar",
                "https://internetcomputer.org/mcp/?foo=bar",
            ),
            (
                Method::GET,
                "/some/unknown/path?a=1&b=2",
                "https://internetcomputer.org/mcp/some/unknown/path?a=1&b=2",
            ),
            // Path matching is case-sensitive: doesn't hit the /mcp mount.
            (Method::GET, "/MCP", "https://internetcomputer.org/mcp/MCP"),
        ] {
            let resp = router.call(request(method, MCP_HOST, path)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT, "path {path}");
            assert_eq!(
                resp.headers().get(LOCATION).unwrap(),
                location,
                "path {path}",
            );
        }

        // A trailing slash on the configured root-redirect URL is trimmed before the path
        // is appended, so the redirect target never ends up with a doubled slash.
        {
            let mut tasks = TaskManager::new();
            let (mut router, _domains) = setup_test_router_with_http_client(
                &mut tasks,
                Arc::new(TestClient(512)),
                &[
                    "--mcp-ii-instance",
                    "prod",
                    "--mcp-public-url",
                    "https://mcp.example.com",
                    "--mcp-state-dir",
                    "/tmp/ic-gateway-test-mcp-state-slash",
                    "--mcp-root-redirect",
                    "https://internetcomputer.org/",
                ],
            )
            .await;

            for (path, location) in [
                ("/", "https://internetcomputer.org/"),
                ("/foo?a=1", "https://internetcomputer.org/foo?a=1"),
            ] {
                let resp = router
                    .call(request(Method::GET, MCP_HOST, path))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT, "path {path}");
                assert_eq!(
                    resp.headers().get(LOCATION).unwrap(),
                    location,
                    "path {path}",
                );
            }
        }

        // MCP requests go through the common layers like any other request:
        // client address resolution, request id, response headers.
        {
            let mut req = request(Method::GET, MCP_HOST, "/");
            req.headers_mut()
                .insert(X_REAL_IP, HeaderValue::from_static("77.109.180.4"));
            let resp = router.call(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
            assert_eq!(
                resp.extensions().get::<RemoteAddr>().unwrap().0,
                IpAddr::from_str("77.109.180.4").unwrap(),
            );
            assert!(resp.extensions().get::<RequestId>().is_some());
            assert!(
                resp.headers()
                    .contains_key(http::header::STRICT_TRANSPORT_SECURITY)
            );
        }

        // A client blocked by the WAF is blocked on the MCP hostname as well
        {
            use ic_bn_lib::http::middleware::waf::{Ruleset, WafCli};

            let waf = WafLayer::new_from_cli(
                &WafCli {
                    waf_enable: true,
                    waf_api: true,
                    waf_url: None,
                    waf_file: None,
                    waf_interval: Duration::from_secs(10),
                    waf_fail_open: None,
                },
                None,
            )
            .unwrap();
            let ruleset: Ruleset = serde_json::from_value(serde_json::json!({
                "requests": [{
                    "action": "block:403",
                    "match": {"headers": [{"name": "x-evil", "regex": "^1$"}]},
                }]
            }))
            .unwrap();
            assert!(waf.set_ruleset(ruleset));

            let mut tasks = TaskManager::new();
            let (mut router, _domains) = crate::test::setup_test_router_with_waf(
                &mut tasks,
                Arc::new(TestClient(512)),
                &[
                    "--mcp-ii-instance",
                    "prod",
                    "--mcp-public-url",
                    "https://mcp.example.com",
                    "--mcp-state-dir",
                    "/tmp/ic-gateway-test-mcp-state-waf",
                    "--mcp-root-redirect",
                    "https://internetcomputer.org/mcp",
                ],
                Some(waf),
            )
            .await;

            for path in [
                "/",
                "/mcp/oauth/register",
                "/.well-known/oauth-protected-resource",
            ] {
                let mut req = request(Method::GET, MCP_HOST, path);
                req.headers_mut()
                    .insert("x-evil", HeaderValue::from_static("1"));
                let resp = router.call(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::FORBIDDEN, "path {path}");

                // Without the matching header the request reaches MCP
                let resp = router
                    .call(request(Method::GET, MCP_HOST, path))
                    .await
                    .unwrap();
                assert_ne!(resp.status(), StatusCode::FORBIDDEN, "path {path}");
            }
        }

        // A request to some other hostname is untouched by MCP entirely: it falls through to
        // the ordinary gateway logic instead (here, the base-domain-root dashboard redirect).
        let resp = router
            .call(request(Method::GET, "ic0.app", "/"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            resp.headers().get(LOCATION).unwrap(),
            "https://dashboard.internetcomputer.org/",
        );

        // -- Discovery documents (RFC 8414 authorization-server metadata, RFC 9728
        // protected-resource metadata) --

        // Root discovery documents (this is the only/default MCP instance on the origin).
        let resp = router
            .call(request(
                Method::GET,
                MCP_HOST,
                "/.well-known/oauth-authorization-server",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["issuer"], ISSUER);
        assert_eq!(
            body["authorization_endpoint"],
            format!("{ISSUER}/oauth/authorize")
        );
        assert_eq!(body["token_endpoint"], format!("{ISSUER}/oauth/token"));
        assert_eq!(
            body["registration_endpoint"],
            format!("{ISSUER}/oauth/register")
        );

        let resp = router
            .call(request(
                Method::GET,
                MCP_HOST,
                "/.well-known/oauth-protected-resource",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["resource"], ISSUER);
        assert_eq!(body["authorization_servers"], serde_json::json!([ISSUER]));

        // Path-inserted authorization-server metadata: both the RFC 8414 location and the
        // OIDC-style alternate living inside the /mcp mount serve the same document.
        for well_known in [
            "/.well-known/oauth-authorization-server/mcp",
            "/mcp/.well-known/oauth-authorization-server",
        ] {
            let resp = router
                .call(request(Method::GET, MCP_HOST, well_known))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "well-known {well_known}");
            let body = json_body(resp).await;
            assert_eq!(body["issuer"], ISSUER, "well-known {well_known}");
        }

        let resp = router
            .call(request(
                Method::GET,
                MCP_HOST,
                "/.well-known/oauth-protected-resource/mcp",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["resource"], ISSUER);

        // II's connect-callback allow-list (dfinity/internet-identity#4091): must declare
        // this instance's callback verbatim and forbid caching by any intermediary.
        let resp = router
            .call(request(
                Method::GET,
                MCP_HOST,
                "/.well-known/ii-auth-callbacks",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        let body = json_body(resp).await;
        assert_eq!(
            body["callbacks"],
            serde_json::json!([format!("{ISSUER}/oauth/connect/callback")]),
        );

        // A wrong method on a GET-only discovery route is a plain 405 — the redirect
        // fallback only fires for paths that match no route at all.
        let resp = router
            .call(request(
                Method::POST,
                MCP_HOST,
                "/.well-known/oauth-authorization-server",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        // -- The bearer-gated MCP resource itself --

        // No Authorization header at all: 401 with a bare WWW-Authenticate challenge (no
        // `error=`, per RFC 6750 — that's reserved for a token that WAS presented but is
        // bad). Both the bare mount path and its trailing-slash form hit the same gate
        // rather than the redirect fallback.
        for path in ["/mcp", "/mcp/"] {
            let resp = router
                .call(request(Method::GET, MCP_HOST, path))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path {path}");
            let challenge = resp
                .headers()
                .get(WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            assert!(
                challenge.contains(&format!("resource_metadata=\"{PROTECTED_RESOURCE_URL}\"")),
                "path {path}: {challenge}"
            );
            assert!(!challenge.contains("error="), "path {path}: {challenge}");
        }

        // A bad bearer token: still 401, but now the challenge carries
        // `error="invalid_token"` so a client can tell "expired/invalid -> reconnect" apart
        // from "no token yet -> just authenticate".
        let mut req = request(Method::GET, MCP_HOST, "/mcp");
        req.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer bogus-token"),
        );
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let challenge = resp
            .headers()
            .get(WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(challenge.contains("error=\"invalid_token\""), "{challenge}");
        assert!(
            challenge.contains(&format!("resource_metadata=\"{PROTECTED_RESOURCE_URL}\"")),
            "{challenge}"
        );

        // CORS preflight is answered before authentication: an OPTIONS request never
        // reaches the bearer gate, even with no token and no Origin header at all.
        let resp = router
            .call(request(Method::OPTIONS, MCP_HOST, "/mcp"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(WWW_AUTHENTICATE).is_none());
        assert!(
            resp.headers()
                .get(ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("POST")
        );
    }

    /// Reads the `error_type` out of a JSON error reply.
    ///
    /// Note the `x-ic-error-cause` header can't be used here: `headers::middleware`
    /// strips it on the way out, together with the `ic-boundary` service headers.
    async fn error_type(resp: axum::response::Response) -> String {
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        json["error_type"].as_str().unwrap().to_string()
    }

    /// Builds a request the common middleware chain will accept
    fn plain_request(method: Method, host: &str, path_and_query: &str) -> Request {
        let mut req = Request::new(Body::empty());
        *req.method_mut() = method;
        *req.uri_mut() = Uri::try_from(format!("http://{host}{path_and_query}")).unwrap();
        let conn_info = Arc::new(ConnInfo {
            remote_addr: Addr::Tcp(SocketAddr::from_str("127.0.0.1:12345").unwrap()),
            ..Default::default()
        });
        req.extensions_mut().insert(conn_info);
        req
    }

    /// The `/` of a base domain (and of a bare `raw.` subdomain) redirects to the
    /// dashboard, but only when no canister was resolved.
    #[tokio::test]
    async fn test_router_dashboard_redirect() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut tasks = TaskManager::new();
        let (mut router, _) = setup_test_router(&mut tasks).await;

        for host in ["ic0.app", "raw.ic0.app"] {
            let resp = router
                .call(plain_request(Method::GET, host, "/"))
                .await
                .unwrap();

            assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT, "host {host}");
            assert_eq!(
                resp.headers().get(http::header::LOCATION).unwrap(),
                "https://dashboard.internetcomputer.org/",
                "host {host}",
            );
        }

        // Any other path on the base domain goes to the HTTP->IC handler, which
        // has no canister id to work with.
        let resp = router
            .call(plain_request(Method::GET, "ic0.app", "/index.html"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error_type(resp).await, "canister_id_not_resolved");

        // With a canister id resolved, `/` is served by the handler instead of
        // being redirected away.
        let resp = router
            .call(plain_request(Method::GET, "aaaaa-aa.ic0.app", "/"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn test_fallback_routing() {
        use fqdn::fqdn;

        let domain = |name: &str, custom: bool| Domain {
            name: fqdn!(name),
            custom,
            http: true,
            api: true,
        };
        let base = domain("ic0.app", false);
        let custom = domain("foo.bar", true);

        let all = FallbackRouting::new(Some(fqdn!("admin.ic0.app")), true);
        let none = FallbackRouting::default();

        for (routing, authority, domain, path, has_canister, expected) in [
            // Everything on the API hostname, if there's one
            (&all, "admin.ic0.app", &base, "/", false, Fallback::Api),
            (&all, "admin.ic0.app", &base, "/foo", true, Fallback::Api),
            (
                &all,
                "admin.ic0.app",
                &base,
                "/custom-domains/v1/x",
                true,
                Fallback::Api,
            ),
            (&none, "admin.ic0.app", &base, "/foo", true, Fallback::Http),
            // Custom domains API on the base domain, if it's served
            (
                &all,
                "ic0.app",
                &base,
                "/custom-domains/v1/x",
                false,
                Fallback::CustomDomains,
            ),
            (
                &all,
                "ic0.app",
                &base,
                "/custom-domains/v1/x",
                true,
                Fallback::CustomDomains,
            ),
            (
                &none,
                "ic0.app",
                &base,
                "/custom-domains/v1/x",
                true,
                Fallback::Http,
            ),
            (
                &all,
                "aaaaa-aa.ic0.app",
                &base,
                "/custom-domains/v1/x",
                true,
                Fallback::Http,
            ),
            (
                &all,
                "foo.bar",
                &custom,
                "/custom-domains/v1/x",
                true,
                Fallback::Http,
            ),
            // Health check on the base domain
            (&all, "ic0.app", &base, "/health", false, Fallback::Api),
            (&all, "ic0.app", &base, "/health", true, Fallback::Api),
            (&none, "ic0.app", &base, "/health", true, Fallback::Api),
            (
                &all,
                "aaaaa-aa.ic0.app",
                &base,
                "/health",
                true,
                Fallback::Http,
            ),
            (&all, "foo.bar", &custom, "/health", true, Fallback::Http),
            // Dashboard for the root of the base domain and of a bare `raw`, without a canister
            (&all, "ic0.app", &base, "/", false, Fallback::Dashboard),
            (&all, "raw.ic0.app", &base, "/", false, Fallback::Dashboard),
            (&all, "ic0.app", &base, "/", true, Fallback::Http),
            (&all, "raw.ic0.app", &base, "/", true, Fallback::Http),
            (&all, "ic0.app", &base, "/foo", false, Fallback::Http),
            (&all, "foo.bar", &custom, "/", false, Fallback::Http),
            // Under the IC API prefixes nothing is served but their routes, on any host
            (&all, "ic0.app", &base, "/api/v2", false, Fallback::NotFound),
            (
                &all,
                "ic0.app",
                &base,
                "/api/v2/x",
                false,
                Fallback::NotFound,
            ),
            (
                &all,
                "ic0.app",
                &base,
                "/api/v3/x",
                true,
                Fallback::NotFound,
            ),
            (
                &all,
                "ic0.app",
                &base,
                "/api/v4/x",
                true,
                Fallback::NotFound,
            ),
            (
                &all,
                "ic0.app",
                &base,
                "/api/v4//",
                true,
                Fallback::NotFound,
            ),
            (
                &none,
                "ic0.app",
                &base,
                "/api/v2/x",
                true,
                Fallback::NotFound,
            ),
            (
                &all,
                "aaaaa-aa.ic0.app",
                &base,
                "/api/v2/x",
                true,
                Fallback::NotFound,
            ),
            (
                &all,
                "foo.bar",
                &custom,
                "/api/v3",
                true,
                Fallback::NotFound,
            ),
            (
                &all,
                "admin.ic0.app",
                &base,
                "/api/v2/x",
                true,
                Fallback::NotFound,
            ),
            (
                &all,
                "ic0.app",
                &base,
                "/api/v2/health",
                true,
                Fallback::NotFound,
            ),
            (
                &all,
                "ic0.app",
                &base,
                "/api/v2/custom-domains/v1/x",
                true,
                Fallback::NotFound,
            ),
            // ...which the prefix with only a slash isn't, nor what just starts like one
            (&all, "foo.bar", &custom, "/api/v2/", true, Fallback::Http),
            (&all, "foo.bar", &custom, "/api/v2x", true, Fallback::Http),
            (&all, "foo.bar", &custom, "/api/v5/x", true, Fallback::Http),
            (&all, "foo.bar", &custom, "/api", true, Fallback::Http),
            (&all, "foo.bar", &custom, "/API/v2/x", true, Fallback::Http),
            (
                &all,
                "foo.bar",
                &custom,
                "/x/api/v2/x",
                true,
                Fallback::Http,
            ),
            (
                &all,
                "admin.ic0.app",
                &base,
                "/api/v2/",
                true,
                Fallback::Api,
            ),
            // The rest is for the HTTP->IC handler
            (&all, "aaaaa-aa.ic0.app", &base, "/", true, Fallback::Http),
            (
                &all,
                "aaaaa-aa.ic0.app",
                &base,
                "/foo",
                true,
                Fallback::Http,
            ),
        ] {
            assert_eq!(
                routing.route(&fqdn!(authority), domain, path, has_canister),
                expected,
                "{authority}{path} {has_canister}"
            );
        }
    }

    /// The WAF rules on the canister apply to the requests that are routed to it: over HTTP,
    /// however the canister was resolved, and to the IC API calls for it
    #[tokio::test]
    async fn test_router_waf_canister_ids() {
        use http::header::REFERER;
        use ic_bn_lib::http::middleware::waf::{Ruleset, WafCli};

        use crate::test::{TestClient, setup_test_router_with_waf};

        const BLOCKED: &str = "ryjl3-tyaaa-aaaaa-aaaba-cai";
        const PASSED: &str = "qoctq-giaaa-aaaaa-aaaea-cai";
        const OTHER: &str = "rdmx6-jaaaa-aaaaa-aaadq-cai";
        const BLOCK: StatusCode = StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS;
        const EVIL: StatusCode = StatusCode::IM_A_TEAPOT;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let waf = WafLayer::new_from_cli(
            &WafCli {
                waf_enable: true,
                waf_api: true,
                waf_url: None,
                waf_file: None,
                waf_interval: Duration::from_secs(10),
                waf_fail_open: None,
            },
            None,
        )
        .unwrap();
        let ruleset: Ruleset = serde_json::from_value(serde_json::json!({
            "requests": [
                {"action": "block:451", "match": {"canister_ids": [BLOCKED]}},
                {"action": "pass", "match": {"canister_ids": [PASSED]}},
                {"action": "block:418", "match": {"headers": [{"name": "x-evil", "regex": "^1$"}]}},
            ]
        }))
        .unwrap();
        assert!(waf.set_ruleset(ruleset));

        let mut tasks = TaskManager::new();
        let (mut router, _) = setup_test_router_with_waf(
            &mut tasks,
            Arc::new(TestClient(512)),
            &[
                "--domain-canister-id-from-query-params",
                "--domain-canister-id-from-referer",
                "--api-hostname",
                "admin.ic0.app",
                "--api-token",
                "deadbeef",
            ],
            Some(waf.clone()),
        )
        .await;

        let request = |method: Method, host: &str, path: &str, referer: Option<&str>| {
            let mut req = plain_request(method, host, path);
            // Caught by the last rule, unless an earlier one applies
            req.headers_mut()
                .insert("x-evil", HeaderValue::from_static("1"));
            if let Some(v) = referer {
                req.headers_mut().insert(
                    REFERER,
                    HeaderValue::from_str(&format!("https://{v}.ic0.app/")).unwrap(),
                );
            }
            req
        };
        let host = |canister_id: &str| format!("{canister_id}.ic0.app");
        let api = |canister_id: &str| format!("/api/v2/canister/{canister_id}/query");

        // Over HTTP, by the canister that the request resolves to
        for (host, path, referer, expected) in [
            (host(BLOCKED), "/".to_string(), None, Some(BLOCK)),
            (host(BLOCKED), "/foo?bar".to_string(), None, Some(BLOCK)),
            (
                format!("{BLOCKED}.raw.ic0.app"),
                "/".to_string(),
                None,
                Some(BLOCK),
            ),
            (
                "ic0.app".to_string(),
                format!("/?canisterId={BLOCKED}"),
                None,
                Some(BLOCK),
            ),
            (
                "ic0.app".to_string(),
                "/foo.js".to_string(),
                Some(BLOCKED),
                Some(BLOCK),
            ),
            // The domain wins over the query & the referer
            (
                host(OTHER),
                format!("/?canisterId={BLOCKED}"),
                Some(BLOCKED),
                Some(EVIL),
            ),
            (
                host(BLOCKED),
                format!("/?canisterId={PASSED}"),
                Some(PASSED),
                Some(BLOCK),
            ),
            // Exempted from the later rules
            (host(PASSED), "/".to_string(), None, None),
            (
                "ic0.app".to_string(),
                "/foo.js".to_string(),
                Some(PASSED),
                None,
            ),
            // What doesn't go to a canister isn't exempted by the one that it names,
            // nor blocked by it: the health check and our API
            (
                "ic0.app".to_string(),
                format!("/health?canisterId={PASSED}"),
                None,
                Some(EVIL),
            ),
            (
                "ic0.app".to_string(),
                "/health".to_string(),
                Some(PASSED),
                Some(EVIL),
            ),
            (
                "ic0.app".to_string(),
                format!("/health?canisterId={BLOCKED}"),
                Some(BLOCKED),
                Some(EVIL),
            ),
            (
                "admin.ic0.app".to_string(),
                "/health".to_string(),
                Some(PASSED),
                Some(EVIL),
            ),
            (
                "admin.ic0.app".to_string(),
                format!("/foo?canisterId={PASSED}"),
                None,
                Some(EVIL),
            ),
            (
                "admin.ic0.app".to_string(),
                format!("/foo?canisterId={BLOCKED}"),
                None,
                Some(EVIL),
            ),
            // No rule for the canister, or no canister
            (host(OTHER), "/".to_string(), None, Some(EVIL)),
            (
                "ic0.app".to_string(),
                "/foo.js".to_string(),
                None,
                Some(EVIL),
            ),
        ] {
            let resp = router
                .call(request(Method::GET, &host, &path, referer))
                .await
                .unwrap();
            match expected {
                Some(v) => assert_eq!(resp.status(), v, "{host}{path} {referer:?}"),
                None => {
                    assert!(
                        ![BLOCK, EVIL].contains(&resp.status()),
                        "{host}{path} {referer:?}: {}",
                        resp.status()
                    );
                }
            }
        }

        // The HTTP->IC handler serves these methods, and the rules for the canister apply to
        // them all. Any other one gets a 405 from it, which isn't a request to a canister: the
        // rules for the one that it resolves to don't apply, neither to exempt it nor to block it.
        let served = [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::DELETE,
            Method::PATCH,
            Method::OPTIONS,
        ];
        let not_served = [
            Method::TRACE,
            Method::CONNECT,
            Method::from_bytes(b"PROPFIND").unwrap(),
            Method::from_bytes(b"PURGE").unwrap(),
        ];
        for (method, is_served) in served
            .iter()
            .map(|x| (x, true))
            .chain(not_served.iter().map(|x| (x, false)))
        {
            assert_eq!(is_http_method(method), is_served, "{method}");

            for (host, path, referer, canister_id) in [
                (host(PASSED), "/".to_string(), None, PASSED),
                (
                    "ic0.app".to_string(),
                    format!("/foo?canisterId={PASSED}"),
                    None,
                    PASSED,
                ),
                (
                    "ic0.app".to_string(),
                    "/foo.js".to_string(),
                    Some(PASSED),
                    PASSED,
                ),
                (host(BLOCKED), "/".to_string(), None, BLOCKED),
                (
                    "ic0.app".to_string(),
                    format!("/foo?canisterId={BLOCKED}"),
                    None,
                    BLOCKED,
                ),
            ] {
                let resp = router
                    .call(request(method.clone(), &host, &path, referer))
                    .await
                    .unwrap();
                let expected = match (is_served, canister_id) {
                    (true, BLOCKED) => BLOCK,
                    (true, _) => StatusCode::OK,
                    (false, _) => EVIL,
                };
                assert_eq!(resp.status(), expected, "{method} {host}{path} {referer:?}");

                // Without the header that the last rule blocks, the handler's answer shows
                // whether it serves the method
                let mut req = request(method.clone(), &host, &path, referer);
                req.headers_mut().remove("x-evil");
                let resp = router.call(req).await.unwrap();
                let expected = match (is_served, canister_id) {
                    (true, BLOCKED) => BLOCK,
                    (true, _) => StatusCode::OK,
                    (false, _) => StatusCode::METHOD_NOT_ALLOWED,
                };
                assert_eq!(resp.status(), expected, "{method} {host}{path} {referer:?}");
            }
        }

        // IC API calls, by the canister in the path: whatever the domain or the referer name
        for (host, path, referer, expected) in [
            ("ic0.app".to_string(), api(BLOCKED), None, Some(BLOCK)),
            (
                "ic0.app".to_string(),
                format!("/api/v3/canister/{BLOCKED}/call"),
                None,
                Some(BLOCK),
            ),
            (
                "ic0.app".to_string(),
                format!("/api/v4/canister/{BLOCKED}/call"),
                None,
                Some(BLOCK),
            ),
            (
                "ic0.app".to_string(),
                format!("/api/v2/canister/{BLOCKED}/read_state"),
                None,
                Some(BLOCK),
            ),
            // However it's spelled
            (
                "ic0.app".to_string(),
                api(&BLOCKED.to_ascii_uppercase()),
                None,
                Some(BLOCK),
            ),
            (
                "ic0.app".to_string(),
                api("%72yjl3-tyaaa-aaaaa-aaaba-cai"),
                None,
                Some(BLOCK),
            ),
            // The exempted canister doesn't exempt the calls to the other ones
            (host(PASSED), api(BLOCKED), Some(PASSED), Some(BLOCK)),
            (host(PASSED), api(OTHER), Some(PASSED), Some(EVIL)),
            ("ic0.app".to_string(), api(OTHER), Some(PASSED), Some(EVIL)),
            (
                "ic0.app".to_string(),
                format!("{}?canisterId={PASSED}", api(OTHER)),
                None,
                Some(EVIL),
            ),
            // ...nor the calls that aren't to a canister
            (
                host(PASSED),
                format!("/api/v2/subnet/{PASSED}/read_state"),
                Some(PASSED),
                Some(EVIL),
            ),
            (
                host(PASSED),
                format!("/api/v3/subnet/{PASSED}/query"),
                Some(PASSED),
                Some(EVIL),
            ),
            (
                host(PASSED),
                "/api/v2/canister/not-a-principal/query".to_string(),
                Some(PASSED),
                Some(EVIL),
            ),
            // And the calls to it are exempted, while the blocked one doesn't block the others
            ("ic0.app".to_string(), api(PASSED), None, None),
            (host(BLOCKED), api(PASSED), Some(BLOCKED), None),
            (host(BLOCKED), api(OTHER), Some(BLOCKED), Some(EVIL)),
        ] {
            let resp = router
                .call(request(Method::POST, &host, &path, referer))
                .await
                .unwrap();
            match expected {
                Some(v) => assert_eq!(resp.status(), v, "{host}{path} {referer:?}"),
                None => {
                    assert!(
                        ![BLOCK, EVIL].contains(&resp.status()),
                        "{host}{path} {referer:?}: {}",
                        resp.status()
                    );
                }
            }
        }

        // The CORS preflight of a call goes by the canister of the path like the call does:
        // the call doesn't get through if a rule fails its preflight
        for path in [
            "/api/v2/canister/{}/query",
            "/api/v2/canister/{}/call",
            "/api/v2/canister/{}/read_state",
            "/api/v3/canister/{}/query",
            "/api/v3/canister/{}/call",
            "/api/v3/canister/{}/read_state",
            "/api/v4/canister/{}/call",
        ] {
            let path = |canister_id: &str| path.replace("{}", canister_id);

            for (host, canister_id, referer, expected) in [
                ("ic0.app".to_string(), PASSED, None, StatusCode::OK),
                (host(BLOCKED), PASSED, Some(BLOCKED), StatusCode::OK),
                ("ic0.app".to_string(), BLOCKED, None, BLOCK),
                (host(PASSED), BLOCKED, Some(PASSED), BLOCK),
                ("ic0.app".to_string(), OTHER, None, EVIL),
                (host(PASSED), OTHER, Some(PASSED), EVIL),
            ] {
                let path = path(canister_id);
                let resp = router
                    .call(request(Method::OPTIONS, &host, &path, referer))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), expected, "{host}{path} {referer:?}");
            }

            // Any other method gets a 405 from the route. That's not a request to a canister:
            // the rules for the one in the path don't apply, nor the ones for the canister
            // that the domain or the referer name.
            for method in [
                Method::GET,
                Method::HEAD,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
            ] {
                for (host, canister_id, referer) in [
                    ("ic0.app".to_string(), PASSED, None),
                    (host(PASSED), PASSED, Some(PASSED)),
                    ("ic0.app".to_string(), BLOCKED, None),
                    (host(BLOCKED), BLOCKED, Some(BLOCKED)),
                ] {
                    let path = path(canister_id);
                    let resp = router
                        .call(request(method.clone(), &host, &path, referer))
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), EVIL, "{method} {host}{path} {referer:?}");

                    // ..which is what it gets without the header that the last rule blocks
                    let mut req = request(method.clone(), &host, &path, referer);
                    req.headers_mut().remove("x-evil");
                    let resp = router.call(req).await.unwrap();
                    assert_eq!(
                        resp.status(),
                        StatusCode::METHOD_NOT_ALLOWED,
                        "{method} {host}{path} {referer:?}"
                    );
                }
            }
        }

        // Under the IC API prefixes only their routes are served. The rest is a 404 of ours and
        // not a request to a canister, whichever one the domain, the query or the referer name.
        for version in ["v2", "v3", "v4"] {
            let nope = format!("/api/{version}/nope");

            for method in [Method::GET, Method::POST] {
                for (host, path, referer) in [
                    (
                        "ic0.app".to_string(),
                        format!("{nope}?canisterId={PASSED}"),
                        None,
                    ),
                    ("ic0.app".to_string(), nope.clone(), Some(PASSED)),
                    (host(PASSED), nope.clone(), None),
                    (host(PASSED), format!("/api/{version}"), Some(PASSED)),
                    (
                        host(PASSED),
                        format!("/api/{version}/canister/{PASSED}"),
                        Some(PASSED),
                    ),
                    (
                        "admin.ic0.app".to_string(),
                        format!("{nope}?canisterId={PASSED}"),
                        Some(PASSED),
                    ),
                    // Nor is it blocked by the canister
                    (host(BLOCKED), nope.clone(), Some(BLOCKED)),
                    (
                        "ic0.app".to_string(),
                        format!("{nope}?canisterId={BLOCKED}"),
                        None,
                    ),
                ] {
                    let resp = router
                        .call(request(method.clone(), &host, &path, referer))
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), EVIL, "{method} {host}{path} {referer:?}");
                }

                // The prefix with only a slash after it is the canister's own path
                let path = format!("/api/{version}/");
                let resp = router
                    .call(request(method.clone(), &host(BLOCKED), &path, None))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), BLOCK, "{method} {path}");

                let resp = router
                    .call(request(method.clone(), &host(PASSED), &path, None))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "{method} {path}");
            }
        }

        // Neither is what MCP gets, on a hostname that resolves like the canisters' ones
        #[cfg(feature = "mcp")]
        {
            let mut tasks = TaskManager::new();
            let (mut router, _) = setup_test_router_with_waf(
                &mut tasks,
                Arc::new(TestClient(512)),
                &[
                    "--domain-canister-id-from-query-params",
                    "--domain-canister-id-from-referer",
                    "--mcp-ii-instance",
                    "prod",
                    "--mcp-public-url",
                    "https://mcp.ic0.app",
                    "--mcp-state-dir",
                    "/tmp/ic-gateway-test-mcp-state-waf-canister",
                    "--mcp-root-redirect",
                    "https://internetcomputer.org/mcp",
                ],
                Some(waf),
            )
            .await;

            for (method, path, referer) in [
                (Method::GET, "/".to_string(), Some(PASSED)),
                (Method::GET, format!("/?canisterId={PASSED}"), None),
                (
                    Method::GET,
                    format!("/?canisterId={BLOCKED}"),
                    Some(BLOCKED),
                ),
                (Method::POST, api(PASSED), None),
                (Method::POST, api(BLOCKED), None),
            ] {
                let resp = router
                    .call(request(method, "mcp.ic0.app", &path, referer))
                    .await
                    .unwrap();
                assert_eq!(resp.status(), EVIL, "{path} {referer:?}");
            }

            // The canisters next to it are still matched
            let resp = router
                .call(request(Method::GET, &host(BLOCKED), "/", None))
                .await
                .unwrap();
            assert_eq!(resp.status(), BLOCK);
        }
    }

    /// `/health` on the base domain must work without a token - agent-rs uses it
    /// to bootstrap dynamic routing.
    #[tokio::test]
    async fn test_router_health_bootstrap() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut tasks = TaskManager::new();
        let (mut router, domains) = setup_test_router(&mut tasks).await;

        let resp = router
            .call(plain_request(Method::GET, "ic0.app", "/health"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        // Not on a custom domain though - that's the canister's own path
        let resp = router
            .call(plain_request(Method::GET, &domains[0], "/health"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// An unknown host is rejected before reaching any handler.
    #[tokio::test]
    async fn test_router_unknown_domain() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut tasks = TaskManager::new();
        let (mut router, _) = setup_test_router(&mut tasks).await;

        let resp = router
            .call(plain_request(Method::GET, "not-served.example.com", "/"))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error_type(resp).await, "client_unknown_domain");
    }

    /// When an API hostname is configured, requests to it are served by the
    /// management API rather than the gateway.
    #[tokio::test]
    async fn test_router_api_hostname() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut tasks = TaskManager::new();
        let (mut router, _) = crate::test::setup_test_router_with_http_client(
            &mut tasks,
            Arc::new(crate::test::TestClient(512)),
            &["--api-hostname", "admin.ic0.app", "--api-token", "deadbeef"],
        )
        .await;

        // Unauthenticated privileged endpoint
        let resp = router
            .call(plain_request(Method::GET, "admin.ic0.app", "/shutdown"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Health is open
        let resp = router
            .call(plain_request(Method::GET, "admin.ic0.app", "/health"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);

        // The same path on a non-API host is not the API
        let resp = router
            .call(plain_request(Method::GET, "ic0.app", "/shutdown"))
            .await
            .unwrap();
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    /// The `/api/v*` routers only expose the documented endpoints.
    #[tokio::test]
    async fn test_router_api_paths() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut tasks = TaskManager::new();
        let (mut router, _) = setup_test_router(&mut tasks).await;

        // An unknown endpoint under a known API version is a 404, not a
        // fallthrough to the HTTP->IC handler.
        for path in ["/api/v2/nope", "/api/v3/nope", "/api/v4/nope"] {
            let resp = router
                .call(plain_request(Method::POST, "ic0.app", path))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path {path}");
        }

        // A bad principal is rejected before any upstream call
        let resp = router
            .call(plain_request(
                Method::POST,
                "ic0.app",
                "/api/v2/canister/not-a-principal/query",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(error_type(resp).await, "client_incorrect_principal");

        // GET on a POST-only endpoint
        let resp = router
            .call(plain_request(
                Method::GET,
                "ic0.app",
                "/api/v2/canister/aaaaa-aa/call",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// Under the IC API prefixes only their endpoints are served, on any of our hosts: the rest
    /// is a 404 of ours. What's next to the prefixes is served like any other path.
    #[tokio::test]
    async fn test_router_api_unknown_paths() {
        use crate::test::{TestClient, setup_test_router_with_http_client};

        const CANISTER_HOST: &str = "ryjl3-tyaaa-aaaaa-aaaba-cai.ic0.app";

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut tasks = TaskManager::new();
        let (mut router, _) = setup_test_router_with_http_client(
            &mut tasks,
            Arc::new(TestClient(512)),
            &[
                "--domain-canister-id-from-query-params",
                "--api-hostname",
                "admin.ic0.app",
                "--api-token",
                "deadbeef",
            ],
        )
        .await;

        let mut call = async |method: &Method, host: &str, path: &str| {
            let resp = router
                .call(plain_request(method.clone(), host, path))
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
            (status, body.len())
        };

        for version in ["v2", "v3", "v4"] {
            for method in [Method::GET, Method::POST] {
                for host in ["ic0.app", CANISTER_HOST, "admin.ic0.app"] {
                    for rest in [
                        "",
                        "?x=1",
                        "//",
                        "/nope",
                        "/nope/",
                        "/%6eope",
                        "/nope?canisterId=ryjl3-tyaaa-aaaaa-aaaba-cai",
                        "/canister/aaaaa-aa",
                        "/canister/aaaaa-aa/query/x",
                        "/health",
                        "/custom-domains/v1/x",
                    ] {
                        let path = format!("/api/{version}{rest}");
                        assert_eq!(
                            call(&method, host, &path).await,
                            (StatusCode::NOT_FOUND, 0),
                            "{method} {host}{path}"
                        );
                    }
                }

                // The prefix with only a slash after it was never a path of the API, nor is
                // what only starts like the prefix: it's the canister's, if there's one
                for path in [
                    format!("/api/{version}/"),
                    format!("/api/{version}/?x=1"),
                    format!("/api/{version}x"),
                    format!("/API/{version}/nope"),
                ] {
                    assert_eq!(
                        call(&method, CANISTER_HOST, &path).await,
                        (StatusCode::OK, 512),
                        "{method} {path}"
                    );
                    assert_eq!(
                        call(&method, "ic0.app", &path).await.0,
                        StatusCode::BAD_REQUEST,
                        "{method} {path}"
                    );
                }
            }
        }

        // Same for the versions that there are no routers for
        for path in ["/api", "/api/", "/api/v1/nope", "/api/v5/nope"] {
            assert_eq!(
                call(&Method::GET, CANISTER_HOST, path).await,
                (StatusCode::OK, 512),
                "{path}"
            );
        }

        // The endpoints themselves are still there
        assert_eq!(
            call(&Method::GET, "ic0.app", "/api/v2/status").await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&Method::POST, "ic0.app", "/api/v2/status").await.0,
            StatusCode::METHOD_NOT_ALLOWED
        );

        // The hosts that we don't serve are rejected first
        for path in ["/api/v2", "/api/v2/nope", "/api/v2/status"] {
            assert_eq!(
                call(&Method::GET, "unknown.example", path).await.0,
                StatusCode::BAD_REQUEST,
                "{path}"
            );
        }
    }

    /// Upstream client that takes a while to answer and records how many requests it had at once
    #[derive(Debug, Default)]
    struct SlowClient {
        inflight: std::sync::atomic::AtomicUsize,
        max_inflight: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl ic_bn_lib::http::ClientHttp<http_body_util::Full<bytes::Bytes>> for SlowClient {
        async fn execute(
            &self,
            _req: Request<http_body_util::Full<bytes::Bytes>>,
        ) -> Result<axum::response::Response, ic_bn_lib::http::Error> {
            use std::sync::atomic::Ordering;

            let now = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_inflight.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            self.inflight.fetch_sub(1, Ordering::SeqCst);

            Ok(crate::test::generate_response(16))
        }
    }

    /// `--load-max-concurrency` limits the requests in progress across all routes,
    /// not on each of them
    #[tokio::test]
    async fn test_router_concurrency_limit_is_global() {
        use std::sync::atomic::Ordering;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let client = Arc::new(SlowClient::default());
        let mut tasks = TaskManager::new();
        let (router, domains) = crate::test::setup_test_router_with_http_client(
            &mut tasks,
            client.clone(),
            &["--load-max-concurrency", "1"],
        )
        .await;

        // The HTTP->IC fallback, an IC API route & another API version's route
        let requests = [
            plain_request(Method::GET, &domains[0], "/"),
            plain_request(Method::GET, "ic0.app", "/api/v2/status"),
            plain_request(Method::POST, "ic0.app", "/api/v3/canister/aaaaa-aa/query"),
        ];
        let responses =
            futures::future::join_all(requests.into_iter().map(|req| router.clone().oneshot(req)))
                .await;

        for resp in responses {
            assert_eq!(resp.unwrap().status(), StatusCode::OK);
        }
        assert_eq!(client.max_inflight.load(Ordering::SeqCst), 1);
    }

    /// The service headers that `ic-boundary` sets must never reach the client,
    /// on any route.
    #[tokio::test]
    async fn test_router_strips_service_headers() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut tasks = TaskManager::new();
        let (mut router, domains) = setup_test_router(&mut tasks).await;

        let resp = router
            .call(plain_request(Method::GET, &domains[0], "/"))
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        for h in [
            "x-ic-node-id",
            "x-ic-subnet-id",
            "x-ic-subnet-type",
            "x-ic-canister-id-cbor",
            "x-ic-sender",
            "x-ic-method-name",
            "x-ic-error-cause",
            "x-ic-retries",
            "x-ic-cache-status",
            "x-ic-cache-bypass-reason",
            "x-ic-country-code",
        ] {
            assert!(!resp.headers().contains_key(h), "header {h} leaked");
        }

        // ...but HSTS and the resolved canister id are present
        assert!(resp.headers().contains_key("strict-transport-security"));
        assert_eq!(resp.headers().get("x-ic-canister-id").unwrap(), "aaaaa-aa");
    }
}
