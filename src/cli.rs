#![allow(clippy::struct_field_names)]
#![allow(clippy::struct_excessive_bools)]

use std::{net::SocketAddr, path::PathBuf, time::Duration};

#[cfg(feature = "mcp")]
use candid::Principal;
use clap::{Args, Parser, builder::RangedU64ValueParser};
use fqdn::FQDN;
use http::{HeaderName, HeaderValue, Uri};
#[cfg(feature = "smtp")]
use ic_bn_lib::smtp::cli::SmtpServerCli;
#[cfg(feature = "acme")]
use ic_bn_lib::tls::acme::{
    AcmeUrl, Challenge, DnsBackend, dns::cloudflare::DEFAULT_CLOUDFLARE_URL,
};
use ic_bn_lib::{
    custom_domains::base::cli::CustomDomainsCli,
    dns::cli::DnsCli,
    http::{
        client::cli::HttpClientCli,
        middleware::waf::WafCli,
        server::{ProxyProtocolMode, cli::HttpServerCli},
        shed::{ShedShardedCli, ShedSystemCli},
    },
    ipnet::IpNet,
    parse_duration, parse_size, parse_size_decimal, parse_size_usize,
    vector::cli::VectorCli,
};
use reqwest::Url;

use crate::{
    core::{AUTHOR_NAME, SERVICE_NAME},
    routing::{
        RequestType,
        domain::{CanisterAlias, CustomDomainHttpProvider},
    },
};

/// Clap does not support prefixes due to macro limitations.
/// So the names are a bit redundant (e.g. cli.http_client.http_client_...) to
/// make it consistent with env vars naming etc.

#[derive(Parser)]
#[clap(name = SERVICE_NAME)]
#[clap(author = AUTHOR_NAME)]
pub struct Cli {
    #[command(flatten, next_help_heading = "DNS Resolver")]
    pub dns: DnsCli,

    #[command(flatten, next_help_heading = "Listening")]
    pub listen: Listen,

    #[command(flatten, next_help_heading = "Network")]
    pub network: Network,

    #[command(flatten, next_help_heading = "HTTP Client")]
    pub http_client: HttpClientCli,

    #[command(flatten, next_help_heading = "HTTP Server")]
    pub http_server: HttpServerCli,

    #[command(flatten, next_help_heading = "IC")]
    pub ic: Ic,

    #[command(flatten, next_help_heading = "Certificates")]
    pub cert: Cert,

    #[command(flatten, next_help_heading = "Domains")]
    pub domain: Domain,

    #[command(flatten, next_help_heading = "Custom Domains")]
    pub custom_domains: Option<CustomDomainsCli>,

    #[command(flatten, next_help_heading = "Policy")]
    pub policy: Policy,

    #[command(flatten, next_help_heading = "Load")]
    pub load: Load,

    #[command(flatten, next_help_heading = "API")]
    pub api: Api,

    #[command(flatten, next_help_heading = "WAF")]
    pub waf: WafCli,

    #[cfg(feature = "acme")]
    #[command(flatten, next_help_heading = "ACME")]
    pub acme: Acme,

    #[command(flatten, next_help_heading = "Metrics")]
    pub metrics: Metrics,

    #[command(flatten, next_help_heading = "Logging")]
    pub log: Log,

    #[command(flatten, next_help_heading = "Misc")]
    pub misc: Misc,

    #[command(flatten, next_help_heading = "CORS")]
    pub cors: Cors,

    #[command(flatten, next_help_heading = "Rate limiting")]
    pub rate_limit: RateLimit,

    #[command(flatten, next_help_heading = "Cache")]
    pub cache: CacheConfig,

    #[command(flatten, next_help_heading = "Shedding System")]
    pub shed_system: ShedSystemCli,

    #[command(flatten, next_help_heading = "Shedding Latency")]
    pub shed_latency: ShedShardedCli<RequestType>,

    #[command(flatten, next_help_heading = "Prerender")]
    pub prerender: Prerender,

    #[cfg(feature = "smtp")]
    #[command(flatten, next_help_heading = "SMTP Server")]
    pub smtp_server: SmtpServerCli,

    #[cfg(feature = "mcp")]
    #[command(flatten, next_help_heading = "MCP")]
    pub mcp: McpCli,

    #[cfg(all(target_os = "linux", feature = "sev-snp"))]
    #[command(flatten, next_help_heading = "SEV-SNP")]
    pub sev_snp: ic_bn_lib::sev_snp::SevSnpCli,
}

#[derive(Args)]
pub struct Network {
    /// Number of HTTP clients to create to spread the load over
    #[clap(env, long, default_value = "4", value_parser = clap::value_parser!(u16).range(1..))]
    pub network_http_client_count: u16,

    /// Bypass verification of TLS certificates for all outgoing requests.
    /// *** Dangerous *** - use only for testing.
    #[clap(env, long)]
    pub network_http_client_insecure_bypass_tls_verification: bool,

    /// Trust `x-request-id` header from these networks.
    #[clap(env, long, value_delimiter = ',')]
    pub network_trust_x_request_id_from: Vec<IpNet>,

    /// Trust `x-real-ip` header from these networks.
    #[clap(env, long, value_delimiter = ',')]
    pub network_trust_x_real_ip_from: Vec<IpNet>,
}

#[derive(Args)]
pub struct Listen {
    /// Where to listen for HTTP
    #[clap(env, long, default_value = "127.0.0.1:8080")]
    pub listen_plain: SocketAddr,

    /// Where to listen for HTTPS
    #[clap(env, long, default_value = "127.0.0.1:8443")]
    pub listen_tls: SocketAddr,

    /// Option to only serve HTTP instead for testing
    #[clap(env, long)]
    pub listen_insecure_serve_http_only: bool,
}

#[derive(Args)]
pub struct Ic {
    /// URLs to use to connect to the IC network
    #[clap(env, long, value_delimiter = ',')]
    pub ic_url: Vec<Url>,

    /// Whether to use static URLs or dynamically discovered URLs for routing.
    /// For the dynamic routing case, provided argument `ic-url` is used as a seed list of API Nodes.
    #[clap(env, long)]
    pub ic_use_discovery: bool,

    /// Dynamic routing mode: limits routing to the K top-scored API nodes (ranked by latency and availability).
    /// If not set, routing uses all healthy API nodes.
    #[clap(env, long)]
    pub ic_use_k_top_api_nodes: Option<usize>,

    /// Dynamic routing mode: how frequently to update healthy node list when no health state changes occur.
    #[clap(env, long, default_value = "5s", value_parser = parse_duration)]
    pub ic_discovery_idle_interval: Duration,

    /// Dynamic routing mode: how frequently to health check each node
    #[clap(env, long, default_value = "1s", value_parser = parse_duration)]
    pub ic_discovery_health_check_interval: Duration,

    /// Dynamic routing mode: health check timeout
    #[clap(env, long, default_value = "3s", value_parser = parse_duration)]
    pub ic_discovery_health_check_timeout: Duration,

    /// Dynamic routing mode: how frequently to fetch a fresh list of API BNs
    #[clap(env, long, default_value = "5m", value_parser = parse_duration)]
    pub ic_discovery_node_fetch_interval: Duration,

    /// Dynamic routing mode: maximum time a single fetch of the API BN list may take,
    /// including reading the response. A fetch that exceeds it fails and the previous list is kept.
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub ic_discovery_node_fetch_timeout: Duration,

    /// Dynamic routing mode: EWMA alpha parameter, should be between 0.0 and 1.0.
    /// The lower the value - the higher recent observations are valued over older ones.
    #[clap(env, long, default_value = "0.5")]
    pub ic_discovery_ewma_alpha: f64,

    /// Dynamic routing mode: weight of the reliability metric, relative to the latency,
    /// should be between 0.0 and 1.0. The weight of the latency metric will be (1.0 - reliability_weight).
    #[clap(env, long, default_value = "0.9")]
    pub ic_discovery_reliability_weight: f64,

    /// Path to an IC root key. Must be DER-encoded.
    /// If not specified - hardcoded or fetched (see `--ic-unsafe-root-key-fetch`) will be used.
    #[clap(env, long)]
    pub ic_root_key: Option<PathBuf>,

    /// Fetches the IC root key instead of using hardcoded/provided one.
    /// Unsafe, should be used only in test environments.
    /// If `ic_root_key` is specified then this option is ignored.
    #[clap(env, long)]
    pub ic_unsafe_root_key_fetch: bool,

    /// Maximum number of request retries for connection failures and HTTP code 429.
    /// First attempt is not counted.
    #[clap(env, long, default_value = "4", value_parser = RangedU64ValueParser::<usize>::new().range(1..))]
    pub ic_request_retries: usize,

    /// How long to wait between retries.
    /// With each retry this duration will be doubled.
    /// E.g. first delay 25ms, next 50ms and so on.
    #[clap(env, long, default_value = "25ms", value_parser = parse_duration)]
    pub ic_request_retry_interval: Duration,

    /// Max request body size to allow from the client
    #[clap(env, long, default_value = "10MB", value_parser = parse_size_usize)]
    pub ic_request_max_size: usize,

    /// Maximum time to spend waiting for the request body.
    /// Used by the API proxy which buffers the request for later retries.
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub ic_request_body_timeout: Duration,

    /// Max response size to allow from the IC
    #[clap(env, long, default_value = "3MB", value_parser = parse_size_usize)]
    pub ic_response_max_size: usize,

    /// Disable response verification for the IC requests.
    #[clap(env, long)]
    pub ic_unsafe_disable_response_verification: bool,

    /// Reject responses on certified (non-raw) domains that the HTTP gateway library returned
    /// without verifying them, i.e. bodies streamed with the legacy callback strategy that don't
    /// end within `--ic-max-verified-streamed-body-size` or
    /// `--ic-max-verified-streamed-body-callbacks`, or callback chunks following an update call
    /// (they're uncertified queries).
    /// They get a 503 response verification error instead. By default such responses are served
    /// as unverified responses, i.e. with `Cache-Control: no-store`, never cached and, with
    /// `--ic-strip-uncertified-headers`, without the headers that have side effects.
    /// Partial responses verified with v1 are rejected regardless of this option.
    /// Has no effect with `--ic-unsafe-disable-response-verification`.
    #[clap(env, long)]
    pub ic_reject_unverified_responses: bool,

    /// Largest body of a response streamed with the legacy callback strategy that is verified on
    /// certified (non-raw) domains. Longer ones are streamed without verification, see
    /// `--ic-reject-unverified-responses`.
    /// The body is collected before the response is served: up to this many bytes, plus one
    /// streamed chunk (see `--ic-response-max-size`), are held in memory for each such response,
    /// and verifying them takes a copy.
    /// Collecting it takes one query call per chunk, one after the other, before the response
    /// head is sent, so `--ic-max-verified-streamed-body-callbacks` limits them too.
    /// The default takes the bodies that the HTTP gateway library verified before it had this
    /// limit (the first chunk and 4 more), e.g. 5 chunks of the asset canister (1.9MB each).
    #[clap(env, long, default_value = "10MB", value_parser = parse_size_usize)]
    pub ic_max_verified_streamed_body_size: usize,

    /// Most callbacks made to collect a body streamed with the legacy callback strategy to
    /// verify it, see `--ic-max-verified-streamed-body-size`. They're query calls made one after
    /// the other before the response head is sent, and within `--ic-request-timeout`, so a body
    /// in many small chunks would otherwise delay the response, or fail with a `backend_timeout`
    /// error if collecting it took longer than that. A body that doesn't end within them is
    /// streamed without verification, like one over the size limit.
    /// The default lets the size limit decide for chunks of about 1MB or more (e.g. the asset
    /// canister's 1.9MB ones), while the wait before the response head stays bounded.
    #[clap(env, long, default_value = "10")]
    pub ic_max_verified_streamed_body_callbacks: usize,

    /// Lowest response verification version accepted on certified (non-raw) domains: 1 or 2.
    /// v1 certifies only the body, so whoever answers the query (an API boundary node or
    /// a replica) could serve a genuine body with a status & headers of its own. With 2 such
    /// responses get a 503 response verification error instead. With 1 they're served with
    /// their headers as they came, unless `--ic-strip-uncertified-headers` removes the ones that
    /// have side effects in the browser (e.g. `Set-Cookie`, `Refresh`).
    /// The others, `Content-Type` included, are uncertified anyway: e.g. a text file holding
    /// HTML could be served as `text/html`. Only 2 rules that out, at the cost of rejecting the
    /// canisters that certify their responses with v1 only. The responses that weren't verified
    /// at all (e.g. legacy callback streaming) are a separate case: they're served the same way
    /// unless `--ic-reject-unverified-responses` is set too.
    /// Has no effect with `--ic-unsafe-disable-response-verification`.
    #[clap(env, long, default_value = "1", value_parser = RangedU64ValueParser::<u16>::new().range(1..=2))]
    pub ic_min_response_verification_version: u16,

    /// Remove the uncertified response headers that have side effects in the browser
    /// on certified (non-raw) domains: from the responses verified with v1, which certifies only
    /// the body, and from the unverified ones (see `--ic-reject-unverified-responses`).
    /// Whoever answers the query (an API boundary node or a replica) could otherwise add them
    /// to a genuine body. These are the headers that set cookies, navigate, wipe the origin's
    /// storage, prompt for credentials, preload resources or point the origin's connections
    /// or reports elsewhere (`Set-Cookie`, `Refresh`, `Location`, `Clear-Site-Data`,
    /// `WWW-Authenticate`, `Link`, `Alt-Svc`, `Report-To`, `NEL`, etc.), the caching ones
    /// (`Expires`, `Last-Modified`, `ETag`, `CDN-Cache-Control`, etc.), the reporting directives of
    /// `Content-Security-Policy` and a `Referrer-Policy` that sends full URLs to other origins.
    /// The credential permission (`Access-Control-Allow-Credentials`) goes too, from the
    /// unverified responses and the v1 responses to preflights.
    /// Off by default, since the canisters that certify their responses with v1 might depend
    /// on these headers. Has no effect with `--ic-unsafe-disable-response-verification`.
    #[clap(env, long)]
    pub ic_strip_uncertified_headers: bool,

    /// Maximum time to process an HTTP request to a canister, the update call that its query
    /// might be upgraded to included. The canister decides how long that call takes, so
    /// without a limit it could hold the gateway's resources for as long as the Agent polls
    /// for its result. Past it the request fails with a `backend_timeout` error.
    /// It also limits how long the Agent polls for the result of such update calls.
    /// It covers getting the response (its head), which includes collecting a body streamed with
    /// the legacy callback strategy to verify it (see `--ic-max-verified-streamed-body-callbacks`),
    /// not streaming its body afterwards: that's paced by the client, and each chunk that it
    /// takes to fetch is bounded by the HTTP client's timeouts (`--http-client-timeout`), so
    /// large assets can take longer to download.
    #[clap(env, long, default_value = "60s", value_parser = parse_duration)]
    pub ic_request_timeout: Duration,

    /// Enable replica-signed queries in the agent.
    /// Since the responses' certificates are anyway validated - it makes the signed queries redundant.
    #[clap(env, long)]
    pub ic_enable_replica_signed_queries: bool,

    /// How frequently to poll the NNS for subnet routing table and type information
    #[clap(env, long, default_value = "1m", value_parser = parse_duration)]
    pub ic_routing_table_poll_interval: Duration,

    /// Maximum time a single fetch of the routing table and subnet types may take, including
    /// reading the responses. If the list of subnets doesn't arrive by then, the whole update
    /// fails and the previous table is kept. The subnets whose data doesn't arrive by then
    /// count as failed and keep their data from earlier updates, if any: the table is published
    /// if there's data for at least 2/3 of the listed subnets, the earlier data included.
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub ic_routing_table_fetch_timeout: Duration,
}

#[derive(Args)]
pub struct Cert {
    /// Read certificates from given files.
    /// Each file should be PEM-encoded concatenated certificate chain with a private key.
    #[clap(env, long, value_delimiter = ',')]
    pub cert_provider_file: Vec<PathBuf>,

    /// Read certificates from given directories
    /// Each certificate should be a pair .pem + .key files with the same base name.
    #[clap(env, long, value_delimiter = ',')]
    pub cert_provider_dir: Vec<PathBuf>,

    /// How frequently to poll providers for certificates
    #[clap(env, long, default_value = "5s", value_parser = parse_duration)]
    pub cert_provider_poll_interval: Duration,

    /// Default certificate to serve when there's no SNI in the request.
    /// Tries to find a certificate that covers given FQDN.
    /// If not found or not specified - picks the first one available.
    #[clap(env, long)]
    pub cert_default: Option<FQDN>,
}

#[derive(Args)]
pub struct Domain {
    /// Specify domains that will be served. This affects the routing, canister extraction, ACME certificate issuing etc.
    #[clap(env, long, value_delimiter = ',')]
    pub domain: Vec<FQDN>,

    /// List of domains that will serve only IC API (no HTTP)
    #[clap(env, long, value_delimiter = ',')]
    pub domain_api: Vec<FQDN>,

    /// List of domains that we serve system subnets from.
    /// This enables domain-canister matching for these domains & adds them to the
    /// list of served domains above, do not list them there separately.
    /// Requires --domain-app.
    #[clap(env, long, requires = "domain_app", value_delimiter = ',')]
    pub domain_system: Vec<FQDN>,

    /// List of domains that we serve app subnets from. See --domain-system above for details.
    /// Requires --domain-system.
    #[clap(env, long, requires = "domain_system", value_delimiter = ',')]
    pub domain_app: Vec<FQDN>,

    /// List of domains that serve cloud engines only
    #[clap(env, long, requires = "domain_app", value_delimiter = ',')]
    pub domain_engine: Vec<FQDN>,

    /// List of canister aliases in format '<alias>:<canister_id>'
    #[clap(env, long, value_delimiter = ',')]
    pub domain_canister_alias: Vec<CanisterAlias>,

    /// List of generic custom domain provider URLs.
    /// Expects a JSON object in form '{"domain.bar": "aaaaa-aa"}' in response to a GET request.
    #[clap(env, long, value_delimiter = ',')]
    pub domain_custom_provider: Vec<CustomDomainHttpProvider>,

    /// List of generic timestamped custom domain provider URLs.
    /// Expects a JSON object in form '{"timestamp": 1234, "url": "https://foo/bar"}' in response to a GET request.
    /// When the timestamp changes - the provider gets the list of domains from the URL provided in response.
    /// The JSON format there should be the same as for the normal generic provider (see above).
    #[clap(env, long, value_delimiter = ',')]
    pub domain_custom_provider_timestamped: Vec<CustomDomainHttpProvider>,

    /// List of generic differential custom domain provider URLs.
    /// It first downloads the full seed and then only applies incremental updates to it using a timestamp.
    #[clap(env, long, value_delimiter = ',')]
    pub domain_custom_provider_diff: Vec<CustomDomainHttpProvider>,

    /// How frequently to poll custom domain providers for updates
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub domain_custom_provider_poll_interval: Duration,

    /// Timeout for the outgoing HTTP calls made to fetch custom domains
    #[clap(env, long, default_value = "30s", value_parser = parse_duration)]
    pub domain_custom_provider_timeout: Duration,

    /// Local file path to use as custom domain provider.
    ///
    /// # Example File Format
    ///
    /// ```text
    /// example.com:aaaaa-aa
    /// test.org:qoctq-giaaa-aaaaa-aaaea-cai
    /// my-domain.net:ryjl3-tyaaa-aaaaa-aaaba-cai
    /// another-domain.com:2vxsx-fae
    /// ```
    #[clap(env, long)]
    pub domain_custom_provider_local_file: Option<String>,

    /// Whether to try to resolve canister id from URI's query params.
    /// If canister id is present both in hostname and query params - then the hostname takes precedence.
    #[clap(env, long)]
    pub domain_canister_id_from_query_params: bool,

    /// Whether to try to resolve canister id from the requests referer.
    /// If a canister ID is present in multiple locations (hostname, query params, and referer),
    /// then the resolution precedence is: hostname > query parameters > referer.
    #[clap(env, long)]
    pub domain_canister_id_from_referer: bool,

    /// Whether to skip authority validation.
    /// If enabled, the authority will not be validated by checking that the request belongs to one of configured domains.
    /// Instead, the request will be processed as-is.
    /// This flag should only be used for testing purposes.
    #[clap(env, long)]
    pub domain_skip_authority_validation: bool,
}

#[derive(Args)]
pub struct Policy {
    /// Path to a list of pre-isolation canisters, one canister per line
    #[clap(env, long)]
    pub policy_pre_isolation_canisters: Option<PathBuf>,

    /// Denylist URL
    #[clap(env, long)]
    pub policy_denylist_url: Option<Url>,

    /// Path to a list of whitelisted canisters
    #[clap(env, long)]
    pub policy_denylist_allowlist: Option<PathBuf>,

    /// Path to a local denylist cache for initial seeding
    #[clap(env, long)]
    pub policy_denylist_seed: Option<PathBuf>,

    /// How frequently to poll denlylist for updates
    #[clap(env, long, default_value = "1m", value_parser = parse_duration)]
    pub policy_denylist_poll_interval: Duration,
}

#[cfg(feature = "acme")]
#[derive(Args)]
pub struct Acme {
    /// If specified we'll try to obtain the certificate that is valid for all served domains using given ACME challenge.
    /// Currently supported:
    /// - alpn: all served domains must resolve to the host where this service is running.
    /// - dns: allows to request wildcard certificates, requires DNS backend to be configured.
    /// - dns_persist: allows to request wildcard certificates and requires no DNS-interaction.
    #[clap(env, long, requires = "acme_cache_path")]
    pub acme_challenge: Option<Challenge>,

    /// Path to a directory where to store ACME cache (account and certificates).
    /// Directory structure is different when using ALPN and DNS, but it shouldn't collide (I hope).
    /// Must be specified if --acme-challenge is set.
    #[clap(env, long)]
    pub acme_cache_path: Option<PathBuf>,

    /// Domain names to request during certificate issuance, in addition to
    /// those listed in the base domains.
    #[clap(env, long, value_delimiter = ',')]
    pub acme_additional_names: Vec<FQDN>,

    /// ACME account credentials in JSON format.
    /// If not provided - new account will be created.
    #[clap(env)]
    pub acme_account_creds: Option<String>,

    /// DNS backend to use when using DNS challenge.
    /// Currently only "cloudflare" and "ic_dns_lb" are supported.
    #[clap(env, long, default_value = "cloudflare")]
    pub acme_dns_backend: DnsBackend,

    /// Cloudflare API URL.
    /// Makes sense only when the DNS backend is set to `cloudflare`.
    #[clap(env, long, default_value = DEFAULT_CLOUDFLARE_URL)]
    pub acme_dns_cloudflare_url: Url,

    /// Cloudflare token to use.
    /// Makes sense only when the DNS backend is set to `cloudflare`.
    #[clap(env)]
    pub acme_dns_cloudflare_token: Option<String>,

    /// IC-DNS-LB API URLs.
    /// Makes sense only when the DNS backend is set to `ic_dns_lb`.
    #[clap(env, long, value_delimiter = ',')]
    pub acme_dns_ic_dns_lb_urls: Vec<Url>,

    /// IC-DNS-LB API token to use.
    /// Makes sense only when the DNS backend is set to `ic_dns_lb`.
    #[clap(env, long)]
    pub acme_dns_ic_dns_lb_token: Option<String>,

    /// Asks ACME client to request a wildcard certificate for each of the domains configured.
    /// So in addition to `foo.app` the certificate will be also valid for `*.foo.app`.
    /// For obvious reasons this works only with DNS/DNS-PERSIST challenge, has no effect with ALPN.
    #[clap(env, long)]
    pub acme_wildcard: bool,

    /// Attempt to renew the certificates when less than this duration is left until expiration.
    /// This works only with DNS/DNS-PERSIST challenge, ALPN currently starts to renew after half of certificate
    /// lifetime has passed (45d for LetsEncrypt)
    #[clap(env, long, value_parser = parse_duration, default_value = "30d")]
    pub acme_renew_before: Duration,

    /// Which ACME provider URL to use. Can be "le_stag", "le_prod" for LetsEncrypt, or a custom URL.
    /// Defaults to "le_stag".
    #[clap(env, long, default_value = "le_stag")]
    pub acme_url: AcmeUrl,

    /// E-Mail to use when creating an ACME account
    #[clap(env, long, default_value = "boundary-nodes@dfinity.org")]
    pub acme_contact: String,
}

#[derive(Args)]
pub struct Metrics {
    /// Where to listen for Prometheus metrics scraping
    #[clap(env, long)]
    pub metrics_listen: Option<SocketAddr>,

    /// Maximum number of distinct label sets of the per-request HTTP metrics.
    /// Clients and canisters choose most of the label values, so otherwise they could make
    /// the number of series grow without bound. Past it, requests with a label set that wasn't
    /// seen before are recorded with all labels but the status set to `overflow` and counted in
    /// `http_labels_overflow_total`. The `http_total` counter so has at most this many series,
    /// and each of the 4 per-request histograms (with fewer labels, capped apart) at most this
    /// many children, plus one overflow series or child for each status label value (up to 28).
    #[clap(env, long, default_value = "10000", value_parser = RangedU64ValueParser::<usize>::new().range(1..))]
    pub metrics_max_label_sets: usize,

    /// Proxy Protocol mode for the metrics endpoint.
    /// Allows for separate configuration and overrides the value of HTTP server configuration.
    #[clap(env, long, default_value = "off")]
    pub metrics_proxy_protocol_mode: ProxyProtocolMode,
}

#[derive(Args)]
pub struct Log {
    /// Logging level to use
    #[clap(env, long, default_value = "warn")]
    pub log_level: tracing::Level,

    /// Enables logging to stdout
    #[clap(env, long)]
    pub log_stdout: bool,

    /// Enables logging to stdout in JSON
    #[clap(env, long)]
    pub log_stdout_json: bool,

    /// Enables logging to Journald
    #[clap(env, long)]
    pub log_journald: bool,

    /// Enables logging to /dev/null (to benchmark logging)
    #[clap(env, long)]
    pub log_null: bool,

    /// Enables the Tokio console.
    /// It's listening on 127.0.0.1:6669
    #[cfg(all(tokio_unstable, feature = "tokio_console"))]
    #[clap(env, long)]
    pub log_tokio_console: bool,

    /// Enables logging of HTTP requests to stdout/journald/null.
    /// This does not affect Vector logging targets -
    /// if they're enabled they'll log the requests in any case.
    #[clap(env, long)]
    pub log_requests: bool,

    #[command(flatten, next_help_heading = "Vector")]
    pub vector: VectorCli,
}

#[derive(Args)]
pub struct Load {
    /// Maximum number of concurrent requests to process.
    /// If more are coming in - they will be throttled.
    #[clap(env, long)]
    pub load_max_concurrency: Option<usize>,
}

#[derive(Args)]
pub struct Api {
    /// Specify a hostname on which to respond to API requests.
    /// If not specified - API isn't enabled.
    #[clap(env, long)]
    pub api_hostname: Option<FQDN>,

    /// Set an API authentication token.
    /// Required for certain API endpoints.
    #[clap(env, long)]
    pub api_token: Option<String>,
}

#[derive(Args)]
pub struct Misc {
    /// Environment we run in to specify in the logs
    #[clap(env, long, default_value = "dev")]
    pub env: String,

    /// Local hostname to identify in e.g. logs.
    /// If not specified - tries to obtain it.
    #[clap(env, long, default_value = hostname::get().unwrap().into_string().unwrap())]
    pub hostname: String,

    /// Path to a GeoIP database.
    /// If set, the client's country code is also passed to the canisters
    /// in the `X-Country-Code` request header.
    #[clap(env, long)]
    pub geoip_db: Option<PathBuf>,

    /// Number of Tokio threads to use to serve requests.
    /// Defaults to the number of CPUs
    #[clap(env, long)]
    pub threads: Option<usize>,

    /// Domain for which to show alternate error page for unknown domain errors.
    /// If not specified, the default error page will be shown for all domains.
    #[clap(env, long)]
    pub alternate_error_domain: Option<FQDN>,

    /// Whether to consider Custom Domain Providers as critical for health self-assessment.
    /// If enabled - requires all providers to report healthy status for `ic-gateway` to be healthy.
    #[clap(env, long)]
    pub custom_domain_provider_critical: bool,

    /// Disable generation of nice user-friendly HTML error messages.
    /// Instead it produces more detailed JSON-encoded errors.
    #[clap(env, long)]
    pub disable_html_error_messages: bool,

    /// Disable fetching of the subnet routing table from the registry.
    /// This also disables domain canister matching.
    #[clap(env, long)]
    pub disable_routing_table_fetcher: bool,
}

#[derive(Args)]
pub struct CacheConfig {
    /// Maximum size of in-memory cache in bytes. Specify a size to enable caching.
    /// Currently the cache key is method+authority+path+query+canister_id+verification_mode,
    /// the hosts that the request names (`Host`, `X-Forwarded-Host`, with the port) and the `Range`,
    /// `If-Range`, `Accept-Encoding`, `Origin` & CORS preflight request headers.
    ///
    /// Requests with credentials (`Authorization`, `Proxy-Authorization`, `Cookie`, `x-oc-jwt`,
    /// `x-oc-api-key` and `--cache-credential-headers`) always bypass the cache.
    /// Regardless of `--cache-disregard-cache-control` the responses with `Set-Cookie`,
    /// `Vary` on request headers outside of the key, or `Cache-Control: private`, `no-store`
    /// or `no-cache` are never cached.
    /// Responses verified with response verification v1 are never cached, since v1 doesn't
    /// certify headers and their `Cache-Control` is stripped.
    #[clap(env, long, value_parser = parse_size)]
    pub cache_size: Option<u64>,

    /// Request headers that carry the client's credentials, in addition to `Authorization`,
    /// `Proxy-Authorization`, `Cookie`, `x-oc-jwt` & `x-oc-api-key`, e.g. `x-api-key` if canisters
    /// authenticate clients with it. Requests with any of them bypass the cache.
    #[clap(env, long, value_delimiter = ',')]
    pub cache_credential_headers: Vec<HeaderName>,

    /// Maximum size of a single cached response item in bytes. Should be less than cache_size.
    #[clap(env, long, default_value = "10MB", value_parser = parse_size_usize)]
    pub cache_max_item_size: usize,

    /// Whether to disregard the TTL that `Cache-Control` response headers set with `s-maxage=N`
    /// or `max-age=N`, and use `--cache-ttl` for all responses instead.
    /// `no-store`, `no-cache` & `private` are honored regardless, see `--cache-size`.
    #[clap(env, long)]
    pub cache_disregard_cache_control: bool,

    /// Default time-to-live for the cache entries
    #[clap(env, long, default_value = "10s", value_parser = parse_duration)]
    pub cache_ttl: Duration,

    /// Maximum time-to-live for the cache entries.
    /// If `Cache-Control` header sets `s-maxage` or `max-age` higher than this - it will be capped.
    /// Doesn't do anything when `--cache-disregard-cache-control` is enabled.
    #[clap(env, long, default_value = "1d", value_parser = parse_duration)]
    pub cache_max_ttl: Duration,

    /// For how long to wait for the request to populate the cache if there are concurrent requests for the same resource.
    /// After the timeout the request will continue as-is.
    #[clap(env, long, default_value = "5s", value_parser = parse_duration)]
    pub cache_lock_timeout: Duration,

    /// Timeout for fetching the response body
    #[clap(env, long, default_value = "60s", value_parser = parse_duration)]
    pub cache_body_timeout: Duration,

    /// `beta` parameter of an x-fetch algorithm which influences if earlier or later refreshing of the cache entry is performed.
    /// Values >1 favor earlier refreshes, <1 - later.
    /// Value of 0.0 would effectively disable the x-fetch algorithm.
    #[clap(env, long, default_value = "3.0")]
    pub cache_xfetch_beta: f64,
}

#[derive(Args)]
pub struct Cors {
    /// Default value for Access-Control-Allow-Origin header
    #[clap(env, long, default_value = "*")]
    pub cors_allow_origin: Vec<HeaderValue>,

    /// Default value for Access-Control-Max-Age header. Usually capped to 2h by the browser.
    #[clap(env, long, default_value = "2h", value_parser = parse_duration)]
    pub cors_max_age: Duration,

    /// Whether to forward CORS requests to the canisters.
    /// If the CORS reply from the canister is incorrect then it will be replaced with a default one.
    #[clap(env, long)]
    pub cors_canister_passthrough: bool,

    /// Maximum number of preflight requests to cache that the canisters replied to incorrectly.
    /// Each entry is a canister and a hash of the preflight's authority, path & query, the verification mode
    /// and all the headers forwarded to the canister (including the client's IP in `X-Real-IP`), so the entries
    /// are effectively per client. Only well-formed preflights without a body are cached.
    #[clap(env, long, default_value = "10m", value_parser = parse_size_decimal)]
    pub cors_invalid_canisters_max: u64,

    /// Timeout for expiring invalid canisters from the cache
    #[clap(env, long, default_value = "1d", value_parser = parse_duration)]
    pub cors_invalid_canisters_ttl: Duration,
}

#[derive(Args)]
pub struct RateLimit {
    /// Bypass token for rate-limiter that should be sent in `x-ratelimit-bypass-token` header.
    /// An empty one (e.g. a blank environment variable) means no bypass.
    #[clap(env, long)]
    pub rate_limit_bypass_token: Option<String>,
}

impl RateLimit {
    /// The bypass token, if a non-blank one is set. A blank one counts as unset: it would let
    /// any request with an empty `x-ratelimit-bypass-token` header bypass the rate limits.
    pub fn bypass_token(&self) -> Option<&String> {
        self.rate_limit_bypass_token
            .as_ref()
            .filter(|x| !x.trim().is_empty())
    }
}

#[derive(Args)]
pub struct Prerender {
    /// Domains that are eligible for pre-prender.
    /// If no domains specified - pre-render is not active.
    /// This also matches all subdomains one level below,
    /// e.g. if domain "foo" is specified then "bar.foo" is also matched,
    /// while "baz.bar.foo" is not.
    #[clap(env, long)]
    pub prerender_domains: Vec<FQDN>,

    /// URL of the server-side renderer.
    /// Argument "?url=..." is appended to it with an encoded URL to pre-render.
    #[clap(env, long)]
    pub prerender_url: Option<Uri>,

    /// Secret to authenticate with a pre-renderer
    #[clap(env, long)]
    pub prerender_secret: Option<HeaderValue>,

    /// Timeout for executing pre-render request
    #[clap(env, long, default_value = "1m", value_parser = parse_duration)]
    pub prerender_timeout: Duration,
}

#[cfg(feature = "mcp")]
#[derive(Args)]
pub struct McpCli {
    /// Which II instance to use to authenticate with MCP ("beta" or "prod")
    /// Enables MCP.
    #[clap(env, long, requires = "mcp_public_url", requires = "mcp_state_dir")]
    pub mcp_ii_instance: Option<crate::mcp::IiType>,

    /// MCP Public URL, required if MCP is enabled.
    #[clap(env, long, requires = "mcp_ii_instance")]
    pub mcp_public_url: Option<Url>,

    /// URL to redirect to when a user requests the root of the MCP public URL
    #[clap(env, long, default_value = "https://internetcomputer.org/mcp")]
    pub mcp_root_redirect: Url,

    /// MCP URL path
    #[clap(env, long, default_value = "/mcp")]
    pub mcp_url_path: String,

    /// Folder where to store MCP state files.
    /// Required if MCP is enabled.
    #[clap(env, long)]
    pub mcp_state_dir: Option<PathBuf>,

    /// Maximum number of MCP deploys running at once across all sessions (each session runs
    /// one at a time). Past it a deploy is refused. Each running deploy can hold a sync plugin
    /// run (see `--mcp-deploy-plugin-max-memory`) and a bundle.
    #[clap(env, long, default_value = "2", value_parser = RangedU64ValueParser::<usize>::new().range(1..))]
    pub mcp_deploy_max_concurrent: usize,

    /// Maximum size of an uploaded (compressed) MCP deploy archive.
    /// imcp2 caps it at `--mcp-deploy-max-extracted-size`: a larger value is read as that.
    #[clap(env, long, default_value = "128MB", value_parser = parse_size_usize)]
    pub mcp_deploy_max_upload_size: usize,

    /// Maximum size of one MCP deploy's bundle once extracted, along with the copy of each
    /// canister's module that the deploy keeps
    #[clap(env, long, default_value = "512MB", value_parser = parse_size_usize)]
    pub mcp_deploy_max_extracted_size: usize,

    /// Maximum size of all the MCP deploy bundles held at once (under the state directory).
    /// By default it's one bundle for each deploy running at once plus one.
    /// Must be at least `--mcp-deploy-max-extracted-size`.
    /// It doesn't count the scratch copies of the modules that each running deploy holds while
    /// it builds, so size the state directory for it plus the extracted size limit times the
    /// maximum concurrent deploys: about 2.5 GiB with the defaults.
    #[clap(env, long, value_parser = parse_size_usize)]
    pub mcp_deploy_max_stored_size: Option<usize>,

    /// SHA-256 (hex) of extra sync plugins that MCP deploys may run, e.g. releases newer than
    /// the ones imcp2 knows. A sync plugin runs code from the uploaded bundle inside the
    /// gateway's process, so adding one is vouching for it.
    /// The plugins that imcp2 knows always run, and this can't disable them: they include
    /// icp-cli-quickjs-plugin 0.1.0, the static-site plugins and the asset canister plugin.
    #[clap(env, long, value_delimiter = ',')]
    pub mcp_deploy_allowed_plugins: Vec<String>,

    /// Maximum linear memory of each sync plugin run. The runs take place inside the gateway's
    /// process, up to `--mcp-deploy-max-concurrent` at once, so size it for that many to fit
    /// with headroom: the runtime's own allocations come on top of it.
    #[clap(env, long, default_value = "1GB", value_parser = parse_size)]
    pub mcp_deploy_plugin_max_memory: u64,

    /// Maximum CPU time of each sync plugin run (in whole seconds). The time it spends waiting
    /// on canister calls isn't counted, see `--mcp-deploy-plugin-max-wall-clock`.
    #[clap(env, long, default_value = "60s", value_parser = parse_duration)]
    pub mcp_deploy_plugin_max_compute: Duration,

    /// Maximum time each sync plugin run may take from start to finish, waiting included
    #[clap(env, long, default_value = "10m", value_parser = parse_duration)]
    pub mcp_deploy_plugin_max_wall_clock: Duration,

    /// How long an `icp_deploy` MCP call follows its deploy before it answers with how far the
    /// deploy has got. The deploy itself runs on, and the same call made again follows it.
    /// Keep it under the time that the MCP clients give a tool call (a minute for the hosted
    /// AI products), with room for the answer to travel.
    #[clap(env, long, default_value = "25s", value_parser = parse_duration)]
    pub mcp_deploy_answer_within: Duration,

    /// How long an MCP deploy may last before it's interrupted. No call holds a deploy, so
    /// nothing else ends one that hangs, and it would occupy one of
    /// `--mcp-deploy-max-concurrent` forever.
    #[clap(env, long, default_value = "30m", value_parser = parse_duration)]
    pub mcp_deploy_max_duration: Duration,

    /// Canister ID of the MCP session canister. Enables the sharing of the MCP sessions between
    /// all the gateways that point to the same canister, so that any of them can serve any
    /// step of a sign-in and any request of a signed-in client (no session affinity needed).
    /// The gateways must have the same `--mcp-public-url`, `--mcp-url-path` and
    /// `--mcp-ii-instance`, otherwise they'd refuse each other's sessions.
    /// Without it the sessions are kept in the memory of the gateway that created them.
    #[clap(
        env,
        long,
        requires = "mcp_ii_instance",
        requires = "mcp_shared_ic_identity",
        requires = "mcp_shared_keys_file"
    )]
    pub mcp_shared_canister_id: Option<Principal>,

    /// Path to a PEM file with an IC identity (secp256k1) that the gateway calls the MCP
    /// session canister with. Its principal must be in the canister's list of authorized
    /// principals. It must not be a controller of the canister.
    /// Required if `--mcp-shared-canister-id` is set.
    #[clap(env, long, requires = "mcp_shared_canister_id")]
    pub mcp_shared_ic_identity: Option<PathBuf>,

    /// Path to a file with the keyring that the shared MCP sessions are sealed with (the
    /// canister never sees them in the clear). It consists of `kid:key` entries separated by
    /// commas or newlines, where `kid` is a number in 1..=255 and `key` is 32 bytes in Base64.
    /// New sessions are sealed with the first key whose key check is published in the canister.
    /// It must be the same on all the gateways that share the sessions.
    /// Required if `--mcp-shared-canister-id` is set.
    #[clap(env, long, requires = "mcp_shared_canister_id")]
    pub mcp_shared_keys_file: Option<PathBuf>,

    /// Maximum number of the shared MCP sessions that the gateway mirrors from the canister
    /// (about 300 bytes each). Past it the sessions that expire the soonest are dropped from
    /// the mirror, they're read from the canister again on their next use.
    #[clap(env, long, default_value = "500000", value_parser = RangedU64ValueParser::<usize>::new().range(1000..=5_000_000))]
    pub mcp_shared_mirror_cap: usize,

    /// Maximum number of the shared MCP sessions that the gateway keeps opened at once.
    /// At the limit a session that was idle for 15 minutes makes room for a new one, and if
    /// all of them are active then the requests of the new ones get a 503.
    #[clap(env, long, default_value = "50000", value_parser = RangedU64ValueParser::<usize>::new().range(100..=500_000))]
    pub mcp_shared_adopted_cap: usize,

    /// Gateways that run the MCP deploys together (the deploy fleet), this one included, as a
    /// comma-separated list of `name=https://host:port` where `host:port` is where the
    /// `--mcp-deploy-peer-listen` of that gateway is reached. The names (`[a-z0-9-]`, up to 32
    /// characters) and the list must be the same on all the gateways.
    /// An MCP deploy consists of several requests which need the state (the uploaded bundle)
    /// that only one gateway has, so without session affinity they would fail. In a fleet
    /// each gateway forwards such requests to the gateway that has the state, and each
    /// uploaded bundle is copied to several gateways so that a deploy survives a restart.
    /// The gateways authenticate each other with the keys derived from
    /// `--mcp-shared-keys-file`, so it requires `--mcp-shared-canister-id`.
    #[clap(
        env,
        long,
        requires = "mcp_shared_canister_id",
        requires = "mcp_deploy_self",
        requires = "mcp_deploy_peer_listen"
    )]
    pub mcp_deploy_peers: Option<String>,

    /// Name of this gateway in `--mcp-deploy-peers`.
    /// Required if `--mcp-deploy-peers` is set.
    #[clap(env, long, requires = "mcp_deploy_peers")]
    pub mcp_deploy_self: Option<String>,

    /// Where to listen for the requests of the other gateways from `--mcp-deploy-peers`.
    /// It speaks mutual TLS with the keys derived from `--mcp-shared-keys-file`, the gateway's
    /// certificates aren't involved. It must be reachable by the other gateways.
    /// Required if `--mcp-deploy-peers` is set.
    #[clap(env, long, requires = "mcp_deploy_peers")]
    pub mcp_deploy_peer_listen: Option<SocketAddr>,

    /// How many gateways of `--mcp-deploy-peers` hold each uploaded MCP deploy bundle, the one
    /// that received it included. 1 keeps no copies.
    /// The copies count against `--mcp-deploy-max-stored-size` of the gateways that hold them,
    /// so size it for about this many times of what one gateway needs for its own deploys.
    #[clap(env, long, default_value = "3", value_parser = clap::value_parser!(u8).range(1..))]
    pub mcp_deploy_upload_copies: u8,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_cli() {
        let args: Vec<&str> = vec![];
        Cli::parse_from(args);
    }

    /// Custom domains are set up only if their options are given: the defaults of the others
    /// (e.g. `--custom-domains-canister-min-download-interval`) don't turn them on
    #[test]
    fn test_custom_domains_are_opt_in() {
        assert!(Cli::parse_from(["ic-gateway"]).custom_domains.is_none());

        let cli = Cli::parse_from([
            "ic-gateway",
            "--custom-domains-ic-identity",
            "identity.pem",
            "--custom-domains-canister-id",
            "aaaaa-aa",
            "--custom-domains-cloudflare-token",
            "token",
            "--custom-domains-encryption-key",
            "key",
            "--custom-domains-acme-account",
            "account.json",
        ]);
        let custom_domains = cli.custom_domains.unwrap();
        assert_eq!(
            custom_domains.custom_domains_canister_min_download_interval,
            Duration::from_secs(30)
        );
        // Follows the CA of the ACME account
        assert_eq!(custom_domains.custom_domains_acme_caa_issuers, None);
    }

    #[test]
    fn test_reject_unverified_responses_is_opt_in() {
        assert!(
            !Cli::parse_from(["ic-gateway"])
                .ic
                .ic_reject_unverified_responses
        );
        assert!(
            Cli::parse_from(["ic-gateway", "--ic-reject-unverified-responses"])
                .ic
                .ic_reject_unverified_responses
        );
    }

    #[test]
    fn test_max_verified_streamed_body_callbacks() {
        let parse = |args: &[&str]| {
            Cli::parse_from(std::iter::once(&"ic-gateway").chain(args))
                .ic
                .ic_max_verified_streamed_body_callbacks
        };

        assert_eq!(parse(&[]), 10);
        assert_eq!(
            parse(&["--ic-max-verified-streamed-body-callbacks", "20"]),
            20
        );
    }

    #[test]
    fn test_max_verified_streamed_body_size() {
        let parse = |args: &[&str]| {
            Cli::parse_from(std::iter::once(&"ic-gateway").chain(args))
                .ic
                .ic_max_verified_streamed_body_size
        };

        // Binary units, so the default is 10 MiB
        assert_eq!(parse(&[]), 10 * 1024 * 1024);
        assert_eq!(
            parse(&["--ic-max-verified-streamed-body-size", "8MB"]),
            8 * 1024 * 1024
        );
        assert_eq!(parse(&["--ic-max-verified-streamed-body-size", "123"]), 123);
    }

    #[test]
    fn test_strip_uncertified_headers_is_opt_in() {
        assert!(
            !Cli::parse_from(["ic-gateway"])
                .ic
                .ic_strip_uncertified_headers
        );
        assert!(
            Cli::parse_from(["ic-gateway", "--ic-strip-uncertified-headers"])
                .ic
                .ic_strip_uncertified_headers
        );
    }

    #[test]
    fn test_min_response_verification_version() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once(&"ic-gateway").chain(args))
                .map(|x| x.ic.ic_min_response_verification_version)
        };

        // v1 is accepted by default
        assert_eq!(parse(&[]).unwrap(), 1);
        for v in ["1", "2"] {
            assert_eq!(
                parse(&["--ic-min-response-verification-version", v])
                    .unwrap()
                    .to_string(),
                v
            );
        }
        for v in ["0", "3"] {
            assert!(parse(&["--ic-min-response-verification-version", v]).is_err());
        }
    }

    #[test]
    fn test_blank_bypass_token_is_unset() {
        let token = |v: &str| {
            Cli::parse_from(["ic-gateway", "--rate-limit-bypass-token", v])
                .rate_limit
                .bypass_token()
                .cloned()
        };

        assert_eq!(token(""), None);
        assert_eq!(token("   "), None);
        assert_eq!(token("foo"), Some("foo".into()));
        assert_eq!(
            Cli::parse_from(["ic-gateway"]).rate_limit.bypass_token(),
            None
        );
    }

    // The duration flags are parsed by `ic_bn_lib::parse_duration`, a port of
    // `humantime::parse_duration`. The expected values below are what humantime 2.4.0 returns.

    #[test]
    fn test_duration_defaults() {
        let cli = Cli::parse_from(["ic-gateway"]);
        let secs = Duration::from_secs;

        assert_eq!(cli.ic.ic_discovery_idle_interval, secs(5));
        assert_eq!(cli.ic.ic_discovery_health_check_interval, secs(1));
        assert_eq!(cli.ic.ic_discovery_health_check_timeout, secs(3));
        assert_eq!(cli.ic.ic_discovery_node_fetch_interval, secs(300));
        assert_eq!(cli.ic.ic_discovery_node_fetch_timeout, secs(30));
        assert_eq!(cli.ic.ic_request_retry_interval, Duration::from_millis(25));
        assert_eq!(cli.ic.ic_request_body_timeout, secs(30));
        assert_eq!(cli.ic.ic_request_timeout, secs(60));
        assert_eq!(cli.ic.ic_routing_table_poll_interval, secs(60));
        assert_eq!(cli.ic.ic_routing_table_fetch_timeout, secs(30));
        assert_eq!(cli.cert.cert_provider_poll_interval, secs(5));
        assert_eq!(cli.domain.domain_custom_provider_poll_interval, secs(30));
        assert_eq!(cli.domain.domain_custom_provider_timeout, secs(30));
        assert_eq!(cli.policy.policy_denylist_poll_interval, secs(60));
        #[cfg(feature = "acme")]
        assert_eq!(cli.acme.acme_renew_before, secs(30 * 86400));
        assert_eq!(cli.cache.cache_ttl, secs(10));
        assert_eq!(cli.cache.cache_max_ttl, secs(86400));
        assert_eq!(cli.cache.cache_lock_timeout, secs(5));
        assert_eq!(cli.cache.cache_body_timeout, secs(60));
        assert_eq!(cli.cors.cors_max_age, secs(7200));
        assert_eq!(cli.cors.cors_invalid_canisters_ttl, secs(86400));
        assert_eq!(cli.prerender.prerender_timeout, secs(60));
    }

    #[test]
    fn test_duration_syntax() {
        let parse = |v: &str| {
            Cli::try_parse_from(["ic-gateway".into(), format!("--cache-ttl={v}")])
                .map(|x| x.cache.cache_ttl)
                .map_err(|e| e.to_string())
        };

        for (input, expected) in [
            ("0", Duration::ZERO),
            ("1h 30min", Duration::from_mins(90)),
            ("1h  30m", Duration::from_mins(90)),
            ("2h30m", Duration::from_mins(150)),
            ("1.5h", Duration::from_mins(90)),
            ("2days", Duration::from_hours(48)),
            ("3 days", Duration::from_hours(72)),
            ("1w", Duration::from_hours(168)),
            ("1M", Duration::from_secs(2_630_016)),
            ("1y", Duration::from_hours(8766)),
            ("10sec", Duration::from_secs(10)),
            ("15minutes", Duration::from_mins(15)),
            ("1hour", Duration::from_hours(1)),
            ("100ms 5us 3ns", Duration::from_nanos(100_005_003)),
            ("1\u{b5}s", Duration::from_micros(1)),
            (
                "18446744073709551615s",
                Duration::from_secs(18_446_744_073_709_551_615),
            ),
        ] {
            assert_eq!(parse(input), Ok(expected), "input {input:?}");
        }

        for (input, error) in [
            ("", "value was empty"),
            ("x", "expected number at 0"),
            ("-1s", "expected number at 0"),
            ("5", "time unit needed, for example 5sec or 5ms"),
            (
                "5x",
                "unknown time unit \"x\", supported units: ns, us/\u{b5}s, ms, sec, min, hours, \
                 days, weeks, months, years (and few variations)",
            ),
            ("1h,30m", "invalid character at 2"),
            (
                "18446744073709551616s",
                "number is too large or cannot be represented without a lack of precision \
                 (values below 1ns are not supported)",
            ),
            // humantime 2.4.0 panics here, the port returns an error
            (
                "18446744073709551615s 1000000000ns",
                "number is too large or cannot be represented without a lack of precision \
                 (values below 1ns are not supported)",
            ),
        ] {
            let err = parse(input).unwrap_err();
            assert!(
                err.contains(&format!(
                    "invalid value '{input}' for '--cache-ttl <CACHE_TTL>': {error}\n"
                )),
                "input {input:?}: {err}"
            );
        }
    }
}
