pub mod runner;

use std::{
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use ahash::{AHashSet, RandomState};

use axum::{
    Router,
    body::Body,
    extract::{Extension, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use http::header::{CONTENT_TYPE, ORIGIN, REFERER, USER_AGENT};
use ic_bn_lib::{
    SerializeOption,
    geoip::CountryCode,
    http::{
        body::CountingBody,
        cache::CacheStatus,
        calc_headers_size, extract_host, http_method, http_version,
        middleware::{RemoteAddr, RequestId},
        server::conn::ConnInfo,
    },
    ic_agent::agent::route_provider::RouteProvider,
    network::TlsInfo,
    show_option::ShowOption,
    tasks::TaskManager,
    vector::client::Vector,
};
use prometheus::{
    HistogramVec, IntCounterVec, Registry, register_histogram_vec_with_registry,
    register_int_counter_vec_with_registry,
};
use tower_http::compression::CompressionLayer;
use tracing::info;

use crate::{
    core::{ENV, HOSTNAME},
    routing::{
        CanisterId, RequestCtx,
        error_cause::ErrorCause,
        ic::{BNRequestMetadata, BNResponseMetadata, IcResponseStatus},
    },
};

const KB: f64 = 1024.0;

pub const HTTP_DURATION_BUCKETS: &[f64] = &[0.05, 0.2, 1.0, 2.0];
pub const HTTP_REQUEST_SIZE_BUCKETS: &[f64] = &[128.0, KB, 2.0 * KB, 4.0 * KB, 8.0 * KB];
pub const HTTP_RESPONSE_SIZE_BUCKETS: &[f64] = &[1.0 * KB, 8.0 * KB, 64.0 * KB, 256.0 * KB];

/// Max length in bytes of each client-controlled string (path, headers etc) in the request log.
/// The client could otherwise make the log entry arbitrarily large.
const LOG_FIELD_MAX_LEN: usize = 2048;

/// Truncates the string to at most `max` bytes on a char boundary
fn truncate_str(s: &str, max: usize) -> &str {
    &s[..s.floor_char_boundary(max)]
}

/// Returns a bounded label value for the response status.
///
/// The status can be chosen by an untrusted upstream (e.g. a canister can return any code
/// in 100..=999), so using it verbatim as a label would allow an unbounded number of series.
/// Well-known codes are kept as-is, all others are collapsed into their class.
fn status_label(status: &http::StatusCode) -> &str {
    match status.as_u16() {
        200 | 202 | 204 | 206 | 301 | 302 | 304 | 307 | 308 | 400 | 401 | 403 | 404 | 405 | 408
        | 413 | 429 | 451 | 500 | 502 | 503 | 504 => status.as_str(),
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

/// Returns a bounded label value for the response verification version
const fn verification_version_label(version: Option<u16>) -> &'static str {
    match version {
        None => "none",
        Some(1) => "1",
        Some(2) => "2",
        Some(_) => "other",
    }
}

/// Labels of the per-request counter
const LABELS_HTTP: &[&str] = &[
    "tls",
    "method",
    "http",
    "status",
    "error",
    "cache_status",
    "cache_bypass_reason",
    "response_verification_version",
    "upstream",
];

/// Number of the leading [`LABELS_HTTP`] that the per-request histograms have.
/// Each histogram child is a dozen series, so they leave out the labels that multiply
/// their number the most: the cache bypass reason, the verification version and above all
/// the API boundary node (`upstream`). The HTTP client records the latency of each node
/// (`http_client_request_duration_sec`).
const LABELS_HTTP_HISTOGRAM: usize = 6;

/// Value of the labels of the requests that [`LabelSets`] doesn't admit, but the status
const LABEL_OVERFLOW: &str = "overflow";

/// Index of the status in [`LABELS_HTTP`], which the overflow labels keep.
/// It takes a few bounded values (see `status_label()`), and the error rates stay visible.
const LABEL_STATUS: usize = 3;
// The histograms have it too
const _: () = assert!(LABEL_STATUS < LABELS_HTTP_HISTOGRAM);

/// Caps the number of distinct label sets of the per-request metrics.
///
/// Clients and canisters choose most of the label values (e.g. the method or the status),
/// and the metrics' children are never removed, so otherwise they could make the gateway keep
/// an ever growing number of series, and spend ever more time encoding them.
/// Once the cap is reached, the requests with a label set that isn't known yet are recorded
/// with all labels but the status set to [`LABEL_OVERFLOW`] instead. That's at most one more
/// label set for each value of the status.
struct LabelSets {
    /// Hashes of the admitted label sets
    seen: RwLock<AHashSet<u64>>,
    hasher: RandomState,
    max: usize,
}

impl LabelSets {
    fn new(max: usize) -> Self {
        Self {
            seen: RwLock::new(AHashSet::new()),
            hasher: RandomState::new(),
            max,
        }
    }

    /// Whether the label set is admitted: it is if it's known already or if there's room for it
    fn admit(&self, labels: &[&str]) -> bool {
        let hash = self.hasher.hash_one(labels);

        // Nothing is ever removed, so once the set is full the unknown label sets are rejected
        // under the read lock: the write lock is taken only to admit a new one
        {
            let seen = self.seen.read().unwrap();
            if seen.contains(&hash) {
                return true;
            }
            if seen.len() >= self.max {
                return false;
            }
        }

        let mut seen = self.seen.write().unwrap();
        // It might have been added, or the set filled up, while we waited for the lock
        if seen.len() < self.max {
            seen.insert(hash);
            return true;
        }

        seen.contains(&hash)
    }
}

pub fn setup(
    registry: &Registry,
    tasks: &mut TaskManager,
    route_provider: Arc<dyn RouteProvider>,
) -> Router {
    let cache = Arc::new(runner::MetricsCache::new());
    let runner = Arc::new(runner::MetricsRunner::new(
        cache.clone(),
        registry,
        route_provider,
    ));
    tasks.add_interval("metrics_runner", runner, Duration::from_secs(5));

    Router::new()
        .route("/metrics", get(runner::handler))
        .layer(
            CompressionLayer::new()
                .gzip(true)
                .br(true)
                .zstd(true)
                .deflate(true),
        )
        .with_state(cache)
}

#[derive(Clone)]
pub struct HttpMetrics {
    pub log_requests: bool,

    pub requests: IntCounterVec,
    pub duration: HistogramVec,
    pub duration_full: HistogramVec,
    pub request_size: HistogramVec,
    pub response_size: HistogramVec,
    /// Requests recorded under the overflow labels (see [`LabelSets`]), broken down by the
    /// metric family that ran out of room for their label set: `http_total` or the histograms
    pub labels_overflow: IntCounterVec,
    /// Label sets of `http_total`
    label_sets: Arc<LabelSets>,
    /// Label sets of the histograms, which are a part of the former. They're tracked apart,
    /// so that the histograms keep their children when the counter runs out of room.
    label_sets_histogram: Arc<LabelSets>,

    pub vector: Option<Arc<Vector>>,
}

impl HttpMetrics {
    /// `max_label_sets` caps the number of distinct label sets of `http_total`,
    /// and that of the histograms, see [`LabelSets`]
    pub fn new(
        registry: &Registry,
        log_requests: bool,
        vector: Option<Arc<Vector>>,
        max_label_sets: usize,
    ) -> Self {
        let labels_histogram = &LABELS_HTTP[..LABELS_HTTP_HISTOGRAM];

        let labels_overflow = register_int_counter_vec_with_registry!(
            "http_labels_overflow_total",
            "Counts the requests recorded with the overflow labels since there were too many distinct label sets",
            &["metrics"],
            registry
        )
        .unwrap();
        // Have them exported from the start, so that their first increase can be seen
        for x in ["http_total", "histograms"] {
            labels_overflow.with_label_values(&[x]);
        }

        Self {
            log_requests,
            vector,
            label_sets: Arc::new(LabelSets::new(max_label_sets)),
            label_sets_histogram: Arc::new(LabelSets::new(max_label_sets)),

            labels_overflow,

            requests: register_int_counter_vec_with_registry!(
                "http_total",
                "Counts occurrences of requests",
                LABELS_HTTP,
                registry
            )
            .unwrap(),

            duration: register_histogram_vec_with_registry!(
                "http_duration_sec",
                "Records the duration of request processing in seconds",
                labels_histogram,
                HTTP_DURATION_BUCKETS.to_vec(),
                registry
            )
            .unwrap(),

            duration_full: register_histogram_vec_with_registry!(
                "http_duration_full_sec",
                "Records the full duration of request processing including response streaming in seconds",
                labels_histogram,
                HTTP_DURATION_BUCKETS.to_vec(),
                registry
            )
            .unwrap(),

            request_size: register_histogram_vec_with_registry!(
                "http_request_size",
                "Records the size of requests",
                labels_histogram,
                HTTP_REQUEST_SIZE_BUCKETS.to_vec(),
                registry
            )
            .unwrap(),

            response_size: register_histogram_vec_with_registry!(
                "http_response_size",
                "Records the size of responses",
                labels_histogram,
                HTTP_RESPONSE_SIZE_BUCKETS.to_vec(),
                registry
            )
            .unwrap(),
        }
    }

    /// Records a request with the given labels, see [`LABELS_HTTP`]
    fn observe(
        &self,
        labels: &[&str; LABELS_HTTP.len()],
        duration: Duration,
        duration_full: Duration,
        request_size: u64,
        response_size: u64,
    ) {
        let mut overflow = [LABEL_OVERFLOW; LABELS_HTTP.len()];
        overflow[LABEL_STATUS] = labels[LABEL_STATUS];

        let labels_histogram = &labels[..LABELS_HTTP_HISTOGRAM];
        let labels_histogram = if self.label_sets_histogram.admit(labels_histogram) {
            labels_histogram
        } else {
            self.labels_overflow
                .with_label_values(&["histograms"])
                .inc();
            &overflow[..LABELS_HTTP_HISTOGRAM]
        };

        let labels = if self.label_sets.admit(labels) {
            labels
        } else {
            self.labels_overflow
                .with_label_values(&["http_total"])
                .inc();
            &overflow
        };

        self.requests.with_label_values(labels).inc();
        self.duration
            .with_label_values(labels_histogram)
            .observe(duration.as_secs_f64());
        self.duration_full
            .with_label_values(labels_histogram)
            .observe(duration_full.as_secs_f64());
        #[allow(clippy::cast_precision_loss)]
        self.request_size
            .with_label_values(labels_histogram)
            .observe(request_size as f64);
        #[allow(clippy::cast_precision_loss)]
        self.response_size
            .with_label_values(labels_histogram)
            .observe(response_size as f64);
    }
}

pub async fn middleware(
    State(state): State<Arc<HttpMetrics>>,
    Extension(conn_info): Extension<Arc<ConnInfo>>,
    Extension(request_id): Extension<RequestId>,
    mut request: Request,
    next: Next,
) -> impl IntoResponse {
    let remote_addr = request.extensions_mut().get::<RemoteAddr>().copied();
    let tls_info = request.extensions().get::<Arc<TlsInfo>>().cloned();
    let country_code = request.extensions_mut().get::<CountryCode>().copied();

    // Prepare to execute the request and count its body size
    let (parts, body) = request.into_parts();
    let (body, rx) = CountingBody::new(body);
    let body = Body::new(body);
    let request = Request::from_parts(parts, body);

    // Gather needed stuff from request before it's consumed
    let method: &'static str = http_method(request.method());
    let http_version: &'static str = http_version(request.version());
    let request_size_headers = calc_headers_size(request.headers()) as u64;
    let uri = request.uri().clone();

    // Some headers for logging
    let header_origin = request
        .headers()
        .get(ORIGIN)
        .and_then(|x| x.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let header_referer = request
        .headers()
        .get(REFERER)
        .and_then(|x| x.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let header_user_agent = request
        .headers()
        .get(USER_AGENT)
        .and_then(|x| x.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let header_content_type = request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|x| x.to_str().ok())
        .unwrap_or_default()
        .to_string();

    // Execute the request
    let start = Instant::now();
    let timestamp = time::OffsetDateTime::now_utc();
    let mut response = next.run(request).await;
    let duration = start.elapsed();

    let ctx = response.extensions_mut().remove::<Arc<RequestCtx>>();
    let canister_id = response.extensions_mut().get::<CanisterId>().copied();
    let error_cause = response.extensions_mut().remove::<ErrorCause>();
    let ic_status = response.extensions_mut().remove::<IcResponseStatus>();
    let status = response.status();

    // IC request metadata
    let req_meta = response
        .extensions_mut()
        .remove::<BNRequestMetadata>()
        .unwrap_or_default();

    // IC response metadata
    let resp_meta = response
        .extensions_mut()
        .remove::<BNResponseMetadata>()
        .unwrap_or_default();

    // Gather cache info
    let cache_status = response
        .extensions_mut()
        .remove::<CacheStatus>()
        .unwrap_or_default();

    let cache_bypass_reason_str: &'static str = match &cache_status {
        CacheStatus::Bypass(v) => v.clone().into_str(),
        _ => "none",
    };

    let response_verification_version = verification_version_label(
        ic_status
            .as_ref()
            .and_then(|x| x.metadata.response_verification_version),
    );

    let cache_status_str: &'static str = cache_status.into();
    // Strum IntoStaticStr doesn't respect to_string macro option, so fall back to allocation for now
    let request_type = ctx
        .as_ref()
        .map_or_else(|| "unknown".into(), |x| x.request_type.to_string());

    // By this time the channel should already have the data
    // since the response headers are already received -> request body was for sure read (or an error happened)
    let request_size = rx.await.unwrap_or(Ok(0)).unwrap_or(0) + request_size_headers;

    let (parts, body) = response.into_parts();
    let (body, rx) = CountingBody::new(body);

    // Fire up a task that will receive the size of the body when it's done streaming and will log the results
    tokio::spawn(async move {
        // Wait for the streaming to finish
        let response_size = rx.await.unwrap_or(Ok(0)).unwrap_or(0);
        let duration_full = start.elapsed();

        let (tls_version, tls_cipher, tls_handshake) =
            tls_info.as_ref().map_or(("", "", Duration::ZERO), |x| {
                (
                    x.protocol.as_str().unwrap(),
                    x.cipher.as_str().unwrap(),
                    x.handshake_dur,
                )
            });
        let domain = ctx
            .as_ref()
            .map_or_else(String::new, |x| x.domain.name.to_string());

        let (error_cause, error_cause_details) = error_cause
            .clone()
            .map_or_else(|| (String::new(), None), |x| (x.to_string(), x.details()));

        let status_upstream = resp_meta.status.map_or_default(|x| x.as_u16());
        let upstream = req_meta
            .upstream
            .as_ref()
            .and_then(|x| extract_host(x))
            .unwrap_or_default();

        let labels = &[
            tls_version,
            method,
            http_version,
            status_label(&status),
            &error_cause,
            cache_status_str,
            cache_bypass_reason_str,
            response_verification_version,
            upstream,
        ];

        // Update metrics
        state.observe(labels, duration, duration_full, request_size, response_size);

        let host = uri.host().unwrap_or("");
        let path = uri.path();
        let canister_id = canister_id.map_or_else(String::new, |x| x.0.to_string());

        let conn_id = conn_info.id.to_string();
        let conn_rcvd = conn_info.traffic.rcvd();
        let conn_sent = conn_info.traffic.sent();
        let conn_reqs = conn_info.req_count();

        let (ic_http_streaming, ic_http_upgrade) = ic_status.as_ref().map_or((false, false), |x| {
            (x.streaming, x.metadata.upgraded_to_update_call)
        });

        // Log the request
        if state.log_requests {
            let trunc = |x| truncate_str(x, LOG_FIELD_MAX_LEN);

            info!(
                request_id = %request_id,
                conn_id,
                method,
                http = http_version,
                status = %status,
                status_upstream,
                tls_version,
                tls_cipher,
                tls_handshake = tls_handshake.as_millis(),
                domain,
                host = trunc(host),
                path = trunc(path),
                canister_id,
                country_code = %country_code.show_or(""),
                header_origin = trunc(&header_origin),
                header_referer = trunc(&header_referer),
                header_user_agent = trunc(&header_user_agent),
                header_content_type = trunc(&header_content_type),
                ic_http_streaming,
                ic_http_upgrade,
                ic_node_id = resp_meta.node_id,
                ic_subnet_id = resp_meta.subnet_id,
                ic_subnet_type = resp_meta.subnet_type,
                ic_method_name = resp_meta.method_name,
                ic_sender = resp_meta.sender,
                ic_canister_id_cbor = resp_meta.canister_id_cbor,
                ic_error_cause = resp_meta.error_cause,
                ic_retries = resp_meta.retries,
                ic_cache_status = resp_meta.cache_status,
                ic_cache_bypass_reason = resp_meta.cache_bypass_reason,
                error = error_cause,
                error_details = error_cause_details.as_deref().map(trunc),
                remote_addr = %remote_addr.show_or("unknown"),
                req_size = request_size,
                request_type,
                resp_size = response_size,
                dur = duration.as_millis(),
                dur_full = duration_full.as_millis(),
                dur_conn = conn_info.accepted_at.elapsed().as_millis(),
                conn_rcvd,
                conn_sent,
                conn_reqs,
                cache_status = cache_status_str,
                cache_bypass_reason = cache_bypass_reason_str,
                upstream,
            );
        }

        if let Some(v) = &state.vector {
            // TODO use proper names when the DB is updated

            let val = serde_json::json!({
                "bytes_sent": response_size,
                "cache_status": cache_status_str,
                "cache_bypass_reason": cache_bypass_reason_str,
                "conn_id": conn_id,
                "conn_reqs": conn_reqs,
                "conn_rcvd": conn_rcvd,
                "conn_sent": conn_sent,
                "content_type": header_content_type,
                "env": ENV.get().unwrap().as_str(),
                "error_cause": error_cause,
                "error_details": error_cause_details,
                "geo_country_code": country_code.serialize_or(""),
                "hostname": HOSTNAME.get().unwrap().as_str(),
                "http_host": host,
                "http_origin": header_origin,
                "http_referer": header_referer,
                "http_user_agent": header_user_agent,
                "ic_cache_status": resp_meta.cache_status,
                "ic_cache_bypass_reason": resp_meta.cache_bypass_reason,
                "ic_canister_id": canister_id,
                "ic_canister_id_cbor": resp_meta.canister_id_cbor,
                "ic_error_cause": resp_meta.error_cause,
                "ic_method_name": resp_meta.method_name,
                "ic_node_id": resp_meta.node_id,
                "ic_request_type": request_type,
                "ic_sender": resp_meta.sender,
                "ic_streaming": ic_http_streaming,
                "ic_subnet_id": resp_meta.subnet_id,
                "ic_upgrade": ic_http_upgrade,
                "msec": timestamp.unix_timestamp(),
                "query_string": uri.query().unwrap_or_default(),
                "request_length": request_size,
                "request_uri": uri.path_and_query().map_or_default(|x| x.as_str()),
                "retries": resp_meta.retries,
                "remote_addr": remote_addr.serialize_or("unknown"),
                "request_id": request_id,
                "request_method": method,
                "request_time": duration_full.as_secs_f64(),
                "server_protocol": http_version,
                "ssl_protocol": tls_version,
                "ssl_cipher": tls_cipher,
                "status": status.as_str(),
                "status_upstream": status_upstream,
                "tls_handshake_msec": tls_handshake.as_millis(),
                "upstream": upstream,
            });

            v.send(val);
        }
    });

    Response::from_parts(parts, body)
}

#[cfg(test)]
mod test {
    use std::collections::HashSet;

    use http::StatusCode;

    use super::*;

    #[test]
    fn test_truncate_str() {
        assert_eq!(truncate_str("", 5), "");
        assert_eq!(truncate_str("abc", 5), "abc");
        assert_eq!(truncate_str("abcdef", 5), "abcde");

        // Never cuts a multi-byte char in half: "ä" is 2 bytes
        assert_eq!(truncate_str("ääää", 5), "ää");
        assert_eq!(truncate_str("ääää", 4), "ää");

        let long = "x".repeat(LOG_FIELD_MAX_LEN * 100);
        assert_eq!(
            truncate_str(&long, LOG_FIELD_MAX_LEN).len(),
            LOG_FIELD_MAX_LEN
        );
    }

    #[test]
    fn test_status_label_bounded() {
        let labels = (100..=999)
            .map(|x| status_label(&StatusCode::from_u16(x).unwrap()).to_string())
            .collect::<HashSet<_>>();
        assert_eq!(labels.len(), 28);

        assert_eq!(status_label(&StatusCode::OK), "200");
        assert_eq!(status_label(&StatusCode::SERVICE_UNAVAILABLE), "503");
        assert_eq!(status_label(&StatusCode::from_u16(299).unwrap()), "2xx");
        assert_eq!(status_label(&StatusCode::IM_A_TEAPOT), "4xx");
        assert_eq!(status_label(&StatusCode::from_u16(999).unwrap()), "other");
    }

    #[test]
    fn test_verification_version_label() {
        assert_eq!(verification_version_label(None), "none");
        assert_eq!(verification_version_label(Some(1)), "1");
        assert_eq!(verification_version_label(Some(2)), "2");
        assert_eq!(verification_version_label(Some(3)), "other");
        assert_eq!(verification_version_label(Some(u16::MAX)), "other");
    }

    #[test]
    fn test_label_sets() {
        let sets = LabelSets::new(2);

        assert!(sets.admit(&["a", "b"]));
        assert!(sets.admit(&["a", "c"]));
        // Full
        assert!(!sets.admit(&["a", "d"]));
        assert!(!sets.admit(&["ab", ""]));
        // ...but the known ones are still admitted
        assert!(sets.admit(&["a", "b"]));
        assert!(sets.admit(&["a", "c"]));
    }

    /// Number of children (label sets) of the metric family with the given name
    fn children(registry: &Registry, name: &str) -> usize {
        registry
            .gather()
            .iter()
            .find(|x| x.name() == name)
            .map_or(0, |x| x.get_metric().len())
    }

    const HISTOGRAMS: [&str; 4] = [
        "http_duration_sec",
        "http_duration_full_sec",
        "http_request_size",
        "http_response_size",
    ];

    /// Labels of each child of the metric family with the given name
    fn labels_of(
        registry: &Registry,
        name: &str,
    ) -> Vec<std::collections::HashMap<String, String>> {
        registry
            .gather()
            .iter()
            .find(|x| x.name() == name)
            .unwrap()
            .get_metric()
            .iter()
            .map(|x| {
                x.get_label()
                    .iter()
                    .map(|l| (l.name().to_string(), l.value().to_string()))
                    .collect()
            })
            .collect()
    }

    #[test]
    fn test_label_status_index() {
        assert_eq!(LABELS_HTTP[LABEL_STATUS], "status");
    }

    /// Number of lines of the encoded metrics, i.e. of series (and their descriptions)
    fn encoded_lines(registry: &Registry) -> usize {
        std::str::from_utf8(&runner::encode(registry).unwrap())
            .unwrap()
            .lines()
            .count()
    }

    /// The histograms have their own label sets cap
    #[test]
    fn test_http_metrics_histograms_bounded() {
        const MAX: usize = 10;

        let registry = Registry::new();
        let metrics = HttpMetrics::new(&registry, false, None, MAX);

        // Both overflow counters are exported before anything overflows
        assert_eq!(children(&registry, "http_labels_overflow_total"), 2);

        for i in 0..100 {
            let error = format!("error{i}");
            let labels = ["", "GET", "HTTP/1.1", "503", &error, "", "", "", ""];
            metrics.observe(&labels, Duration::ZERO, Duration::ZERO, 0, 0);
        }

        // One overflow child, which has the status
        for name in HISTOGRAMS {
            assert_eq!(children(&registry, name), MAX + 1, "{name}");
        }
        let overflow = labels_of(&registry, "http_duration_sec")
            .into_iter()
            .find(|x| x["method"] == LABEL_OVERFLOW)
            .unwrap();
        assert_eq!(overflow["status"], "503");
        assert_eq!(overflow["error"], LABEL_OVERFLOW);
        assert_eq!(
            metrics
                .labels_overflow
                .with_label_values(&["histograms"])
                .get(),
            90
        );
    }

    /// Whatever combinations of labels the clients, canisters & API boundary nodes produce,
    /// the number of series stays bounded
    #[test]
    fn test_http_metrics_series_bounded() {
        const MAX: usize = 1000;

        let registry = Registry::new();
        let metrics = HttpMetrics::new(&registry, false, None, MAX);

        let statuses = (100..=999)
            .map(|x| status_label(&StatusCode::from_u16(x).unwrap()).to_string())
            .collect::<HashSet<_>>();
        let upstreams = (0..30).map(|x| format!("node{x}")).collect::<Vec<_>>();

        // Many more combinations than fit, most of which differ only in the labels
        // that the histograms don't have
        let methods = ["GET", "POST", "PUT", "DELETE", "PATCH", ""];
        let mut combinations = 0;
        for status in &statuses {
            for method in methods {
                for (version, upstream) in ["none", "1", "2"]
                    .iter()
                    .flat_map(|v| upstreams.iter().map(move |u| (v, u)))
                {
                    let labels = [
                        "TLSv1_3",
                        method,
                        "HTTP/2.0",
                        status.as_str(),
                        "",
                        "MISS",
                        "none",
                        version,
                        upstream,
                    ];
                    metrics.observe(&labels, Duration::ZERO, Duration::ZERO, 0, 0);
                    combinations += 1;
                }
            }
        }
        assert!(combinations > MAX);

        let overflows =
            |metrics_: &str| metrics.labels_overflow.with_label_values(&[metrics_]).get();

        // At most `MAX` label sets, plus an overflow one for some of the statuses
        let overflow_children = children(&registry, "http_total") - MAX;
        assert!(
            (1..=statuses.len()).contains(&overflow_children),
            "{overflow_children}"
        );
        assert_eq!(overflows("http_total"), (combinations - MAX) as u64);
        // ...which keep the status
        for labels in labels_of(&registry, "http_total") {
            if labels["method"] == LABEL_OVERFLOW {
                assert!(statuses.contains(&labels["status"]), "{labels:?}");
                assert_eq!(labels["upstream"], LABEL_OVERFLOW);
            }
        }
        // ...while the histograms, which have fewer labels, have room for all of theirs
        for name in HISTOGRAMS {
            assert_eq!(
                children(&registry, name),
                statuses.len() * methods.len(),
                "{name}"
            );
        }
        assert_eq!(overflows("histograms"), 0);

        // Further requests with new labels don't add any series, besides the overflow one
        // of their status, and the histograms keep recording them under the children they have
        let observe = |upstream: &str| {
            let labels = [
                "TLSv1_3", "GET", "HTTP/2.0", "200", "", "MISS", "none", "x", upstream,
            ];
            metrics.observe(&labels, Duration::ZERO, Duration::ZERO, 0, 0);
        };
        observe("new");
        let (lines, total) = (encoded_lines(&registry), children(&registry, "http_total"));
        for upstream in &upstreams {
            observe(upstream);
        }
        assert_eq!(children(&registry, "http_total"), total);
        assert_eq!(encoded_lines(&registry), lines);
        assert_eq!(overflows("histograms"), 0);

        // The histograms don't have the per-node label
        let families = registry.gather();
        let histogram = families
            .iter()
            .find(|x| x.name() == "http_duration_sec")
            .unwrap();
        for metric in histogram.get_metric() {
            assert!(metric.get_label().iter().all(|x| x.name() != "upstream"));
        }
    }
}
