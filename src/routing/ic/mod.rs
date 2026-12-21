#![allow(clippy::declare_interior_mutable_const)]
#![allow(clippy::borrow_interior_mutable_const)]

pub mod handler;
pub mod http_service;
pub mod route_provider;
pub mod routing_table_manager;

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Error};
use bytes::Bytes;
use http::{HeaderMap, StatusCode, header::HeaderName};
use http_body_util::{Either, Full};
use ic_bn_lib::{
    http::{
        ClientHttp,
        headers::{
            X_IC_CACHE_BYPASS_REASON, X_IC_CACHE_STATUS, X_IC_CANISTER_ID_CBOR, X_IC_ERROR_CAUSE,
            X_IC_METHOD_NAME, X_IC_NODE_ID, X_IC_RETRIES, X_IC_SENDER, X_IC_SUBNET_ID,
            X_IC_SUBNET_TYPE,
        },
    },
    ic_agent::{
        Agent,
        agent::{HttpService, route_provider::RouteProvider},
        identity::Secp256k1Identity,
    },
};
use ic_http_gateway_protocol::{
    HttpGatewayClient, HttpGatewayClientBuilder, HttpGatewayResponse, HttpGatewayResponseMetadata,
};
use tracing::warn;

use crate::Cli;

/// Metadata about the request to an API Boundary Node (ic-boundary)
#[derive(Clone, Debug, Default)]
pub struct BNRequestMetadata {
    pub upstream: Option<String>,
}

/// Metadata about the response from an API Boundary Node (ic-boundary)
#[derive(Clone, Debug)]
pub struct BNResponseMetadata {
    pub node_id: String,
    pub subnet_id: String,
    pub subnet_type: String,
    pub canister_id_cbor: String,
    pub sender: String,
    pub method_name: String,
    pub error_cause: String,
    pub retries: String,
    pub cache_status: String,
    pub cache_bypass_reason: String,
    pub status: Option<StatusCode>,
}

// This defaults to all fields as ""
impl Default for BNResponseMetadata {
    fn default() -> Self {
        let mut map = HeaderMap::new();
        Self::from(&mut map)
    }
}

impl From<&mut HeaderMap> for BNResponseMetadata {
    fn from(v: &mut HeaderMap) -> Self {
        let mut extract = |h: &HeaderName| -> String {
            v.remove(h)
                // It seems there's no way to get the inner Bytes from HeaderValue,
                // so we'll have to accept the allocation
                .and_then(|x| x.to_str().ok().map(|x| x.to_string()))
                .unwrap_or_default()
        };

        Self {
            node_id: extract(&X_IC_NODE_ID),
            subnet_id: extract(&X_IC_SUBNET_ID),
            subnet_type: extract(&X_IC_SUBNET_TYPE),
            canister_id_cbor: extract(&X_IC_CANISTER_ID_CBOR),
            sender: extract(&X_IC_SENDER),
            method_name: extract(&X_IC_METHOD_NAME),
            error_cause: extract(&X_IC_ERROR_CAUSE),
            retries: extract(&X_IC_RETRIES),
            cache_status: extract(&X_IC_CACHE_STATUS),
            cache_bypass_reason: extract(&X_IC_CACHE_BYPASS_REASON),
            status: None,
        }
    }
}

/// Response information from IC HTTP Gateway Library
#[derive(Clone)]
pub struct IcResponseStatus {
    pub streaming: bool,
    pub metadata: HttpGatewayResponseMetadata,
}

impl From<&HttpGatewayResponse> for IcResponseStatus {
    fn from(value: &HttpGatewayResponse) -> Self {
        Self {
            streaming: matches!(value.canister_response.body(), Either::Left(_)),
            metadata: value.metadata.clone(),
        }
    }
}

/// Marks a response that wasn't verified although its domain requires verification.
/// Such responses are served only without `--ic-reject-unverified-responses`,
/// and are never stored in the cache.
#[derive(Clone, Copy, Debug)]
pub struct UnverifiedResponse;

/// Creates an Agent. `max_polling_time` limits how long it polls for the result
/// of an update call, the Agent's default (5 min) applies if it's `None`.
pub async fn create_agent(
    cli: &Cli,
    http_service: Arc<dyn HttpService>,
    route_provider: Arc<dyn RouteProvider>,
    identity: Option<Secp256k1Identity>,
    max_polling_time: Option<Duration>,
) -> Result<Agent, Error> {
    create_agent_with_query_verification(
        cli,
        http_service,
        route_provider,
        identity,
        max_polling_time,
        cli.ic.ic_enable_replica_signed_queries,
    )
    .await
}

/// Same as `create_agent`, but with the verification of the query signatures stated.
///
/// `create_agent` takes it from `--ic-enable-replica-signed-queries`, which is off by default
/// since the HTTP gateway protocol verifies the responses by their certificates anyway.
/// That isn't the case for the other users of the queries.
pub async fn create_agent_with_query_verification(
    cli: &Cli,
    http_service: Arc<dyn HttpService>,
    route_provider: Arc<dyn RouteProvider>,
    identity: Option<Secp256k1Identity>,
    max_polling_time: Option<Duration>,
    verify_query_signatures: bool,
) -> Result<Agent, Error> {
    let mut builder = Agent::builder()
        .with_arc_http_middleware(http_service)
        // Just some very large number
        .with_max_concurrent_requests(200_000_000)
        .with_max_response_body_size(cli.ic.ic_response_max_size)
        .with_max_tcp_error_retries(cli.ic.ic_request_retries)
        .with_arc_route_provider(route_provider)
        .with_verify_query_signatures(verify_query_signatures);

    if let Some(identity) = identity {
        builder = builder.with_identity(identity);
    }

    if let Some(v) = max_polling_time {
        builder = builder.with_max_polling_time(v);
    }

    let agent = builder.build().context("unable to build Agent")?;

    if let Some(v) = &cli.ic.ic_root_key {
        let key = tokio::fs::read(v)
            .await
            .context("unable to read IC root key")?;
        agent.set_root_key(key);
    } else if cli.ic.ic_unsafe_root_key_fetch {
        warn!("Fetching IC root key (UNSAFE)");
        agent
            .fetch_root_key()
            .await
            .context("unable to fetch IC root key")?;
    }

    Ok(agent)
}

pub async fn setup(
    cli: &Cli,
    http_client: Arc<dyn ClientHttp<Full<Bytes>>>,
    route_provider: Arc<dyn RouteProvider>,
) -> Result<HttpGatewayClient, Error> {
    let http_service = Arc::new(http_service::AgentHttpService::new(
        http_client,
        cli.ic.ic_request_retry_interval,
        cli.ic.ic_response_max_size,
    ));

    // The canister decides how long the update call that a query is upgraded to takes,
    // so don't poll for its result past the time the handler waits for it anyway.
    let agent = create_agent(
        cli,
        http_service,
        route_provider,
        None,
        Some(cli.ic.ic_request_timeout),
    )
    .await?;

    let client = HttpGatewayClientBuilder::new()
        .with_agent(agent)
        .build()
        .context("unable to build HTTP gateway client")?;

    Ok(client)
}

#[cfg(test)]
mod test {
    use http::HeaderValue;
    use ic_bn_lib::{http::headers::X_IC_CANISTER_ID, hval};

    use super::*;

    #[test]
    fn test_bn_response_metadata_default() {
        let m = BNResponseMetadata::default();

        assert_eq!(m.node_id, "");
        assert_eq!(m.subnet_id, "");
        assert_eq!(m.subnet_type, "");
        assert_eq!(m.canister_id_cbor, "");
        assert_eq!(m.sender, "");
        assert_eq!(m.method_name, "");
        assert_eq!(m.error_cause, "");
        assert_eq!(m.retries, "");
        assert_eq!(m.cache_status, "");
        assert_eq!(m.cache_bypass_reason, "");
        assert_eq!(m.status, None);
    }

    /// The extraction must also *remove* the headers, since these are internal
    /// and must not be forwarded to the client.
    #[test]
    fn test_bn_response_metadata_extract_and_remove() {
        let mut hm = HeaderMap::new();
        hm.insert(X_IC_NODE_ID, hval!("node"));
        hm.insert(X_IC_SUBNET_ID, hval!("subnet"));
        hm.insert(X_IC_SUBNET_TYPE, hval!("system"));
        hm.insert(X_IC_CANISTER_ID_CBOR, hval!("cbor"));
        hm.insert(X_IC_SENDER, hval!("sender"));
        hm.insert(X_IC_METHOD_NAME, hval!("method"));
        hm.insert(X_IC_ERROR_CAUSE, hval!("cause"));
        hm.insert(X_IC_RETRIES, hval!("3"));
        hm.insert(X_IC_CACHE_STATUS, hval!("hit"));
        hm.insert(X_IC_CACHE_BYPASS_REASON, hval!("none"));
        // Headers that aren't ours to consume
        hm.insert(X_IC_CANISTER_ID, hval!("aaaaa-aa"));

        let m = BNResponseMetadata::from(&mut hm);

        assert_eq!(m.node_id, "node");
        assert_eq!(m.subnet_id, "subnet");
        assert_eq!(m.subnet_type, "system");
        assert_eq!(m.canister_id_cbor, "cbor");
        assert_eq!(m.sender, "sender");
        assert_eq!(m.method_name, "method");
        assert_eq!(m.error_cause, "cause");
        assert_eq!(m.retries, "3");
        assert_eq!(m.cache_status, "hit");
        assert_eq!(m.cache_bypass_reason, "none");
        // Status is not carried in a header - the caller fills it in
        assert_eq!(m.status, None);

        // Everything consumed is gone, everything else stays
        assert_eq!(hm.len(), 1);
        assert_eq!(hm.get(X_IC_CANISTER_ID).unwrap(), "aaaaa-aa");
    }

    /// Non-UTF8 header values can't be represented, so they read as empty rather
    /// than panicking - but they must still be removed.
    #[test]
    fn test_bn_response_metadata_non_utf8() {
        let mut hm = HeaderMap::new();
        hm.insert(
            X_IC_ERROR_CAUSE,
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );

        let m = BNResponseMetadata::from(&mut hm);
        assert_eq!(m.error_cause, "");
        assert!(hm.is_empty());
    }

    #[test]
    fn test_bn_request_metadata_default() {
        assert_eq!(BNRequestMetadata::default().upstream, None);
    }
}
