#![allow(clippy::missing_panics_doc)]

use std::{
    net::SocketAddr,
    str::FromStr,
    sync::{Arc, Mutex},
};

use anyhow::Error;
use async_trait::async_trait;
use axum::{Router, body::Body as AxumBody, response::Response};
use bytes::Bytes;
use candid::{CandidType, Decode, Encode};
use clap::Parser;
use fqdn::fqdn;
use http::{
    HeaderName, HeaderValue, Request, StatusCode, Uri,
    header::{CONTENT_LENGTH, CONTENT_TYPE},
};
use http_body_util::{BodyExt, Full};
#[cfg(feature = "mcp")]
use ic_bn_lib::ic_agent::Agent;
use ic_bn_lib::{
    custom_domains::{CustomDomain, ProvidesCustomDomains},
    health::HealthManager,
    http::{
        Client, ClientHttp, Error as HttpError, middleware::waf::WafLayer, server::conn::ConnInfo,
    },
    ic_agent::agent::{ReplyResponse, route_provider::RoundRobinRouteProvider},
    ic_transport_types::{Envelope, EnvelopeContent, QueryResponse},
    network::Addr,
    principal,
    tasks::TaskManager,
};
use ic_http_certification::HttpResponse;
use prometheus::Registry;
use rand::{RngExt, rngs::SmallRng};
use serde::Deserialize;
use serde_cbor_2::to_vec;
use tokio_util::sync::CancellationToken;
use tower::Service;
use tracing_subscriber::{EnvFilter, reload};

use crate::{
    Cli, log,
    routing::{domain::CustomDomainStorage, setup_router},
};

/// The NNS (root) subnet ID for the test fixtures in src/routing/ic/testdata/.
/// Captured from a testnet (system subnet) where subnet type info is populated.
pub const TEST_ROOT_SUBNET_ID: &str =
    "x4o6u-54cx4-m6ajt-n3rvt-ztxgq-22nxu-gmzgo-dp6d7-wea57-fvmrf-wqe";

#[derive(Debug)]
pub struct FakeDomainProvider(pub Vec<CustomDomain>);

#[async_trait]
impl ProvidesCustomDomains for FakeDomainProvider {
    async fn get_custom_domains(&self) -> Result<Vec<CustomDomain>, Error> {
        Ok(self.0.clone())
    }
}

pub fn generate_response(response_size: usize) -> Response<AxumBody> {
    let response = HttpResponse::builder()
        .with_headers(vec![(CONTENT_TYPE.to_string(), "text/plain".into())])
        .with_body(b"X".repeat(response_size))
        .build();

    let response_body = Encode!(&response).unwrap();
    let response_data = QueryResponse::Replied {
        reply: ReplyResponse { arg: response_body },
        signatures: vec![],
    };

    let cbor_data = to_vec(&response_data).unwrap();
    let content_length = cbor_data.len();

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/cbor")
        .header(CONTENT_LENGTH, content_length)
        .body(AxumBody::new(
            Full::new(Bytes::from(cbor_data)).map_err(|_| HttpError::BodyTimedOut),
        ))
        .expect("Failed to build response")
}

#[derive(Debug, Clone)]
pub struct TestClient(pub usize);

#[async_trait]
impl Client for TestClient {
    async fn execute(&self, _req: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
        Ok(Response::builder().body("").unwrap().into())
    }
}

#[async_trait]
impl ClientHttp<Full<Bytes>> for TestClient {
    async fn execute(&self, _req: Request<Full<Bytes>>) -> Result<Response<AxumBody>, HttpError> {
        Ok(generate_response(self.0))
    }
}

#[async_trait]
impl ClientHttp<AxumBody> for TestClient {
    async fn execute(&self, _req: Request<AxumBody>) -> Result<Response<AxumBody>, HttpError> {
        Ok(generate_response(self.0))
    }
}

/// Creates a test router with some defaults and returns it along with a list of random custom domains that it serves
pub async fn setup_test_router(tasks: &mut TaskManager) -> (Router, Vec<String>) {
    setup_test_router_with_http_client(tasks, Arc::new(TestClient(512)), &[]).await
}

/// Same as [`setup_test_router`] but allows supplying a custom client for the requests that
/// the router proxies upstream (e.g. to inspect the headers it was called with).
///
/// `extra_args` are appended to the CLI arguments used to build the router (e.g. to enable MCP).
pub async fn setup_test_router_with_http_client(
    tasks: &mut TaskManager,
    http_client_hyper: Arc<dyn ClientHttp<Full<Bytes>>>,
    extra_args: &[&str],
) -> (Router, Vec<String>) {
    setup_test_router_with_waf(tasks, http_client_hyper, extra_args, None).await
}

/// Same as [`setup_test_router_with_http_client`] but also allows supplying a WAF layer
pub async fn setup_test_router_with_waf(
    tasks: &mut TaskManager,
    http_client_hyper: Arc<dyn ClientHttp<Full<Bytes>>>,
    extra_args: &[&str],
    waf_layer: Option<WafLayer>,
) -> (Router, Vec<String>) {
    setup_test_router_inner(tasks, http_client_hyper, extra_args, waf_layer, false).await
}

/// Same as [`setup_test_router_with_waf`], with response verification enabled if `verify`.
/// It's disabled otherwise, since the responses of the fake ICs aren't certified.
async fn setup_test_router_inner(
    tasks: &mut TaskManager,
    http_client_hyper: Arc<dyn ClientHttp<Full<Bytes>>>,
    extra_args: &[&str],
    waf_layer: Option<WafLayer>,
    verify: bool,
) -> (Router, Vec<String>) {
    // SmallRng is Send which we require
    let mut rng: SmallRng = rand::make_rng();

    // Generate 1k custom domains
    let rgx_domains =
        rand_regex::Regex::compile(r"[a-z]{1,20}\.[a-z]{1,20}\.[a-z]{1,3}", 20).unwrap();
    let domains = (&mut rng)
        .sample_iter(&rgx_domains)
        .take(1000)
        .collect::<Vec<String>>();

    let args = vec![
        "",
        "--network-trust-x-request-id-from",
        "127.0.0.0/8,::1/128",
        "--network-trust-x-real-ip-from",
        "127.0.0.0/8,::1/128",
        "--cache-size",
        "2gb",
        "--domain",
        "ic0.app",
        "--policy-pre-isolation-canisters",
        "test_data/pre_isolation_canisters.txt",
        "--policy-denylist-seed",
        "test_data/denylist.json",
        "--policy-denylist-allowlist",
        "test_data/allowlist.txt",
        "--geoip-db",
        "test_data/GeoLite2-Country.mmdb",
        "--log-vector-url",
        "http://127.0.0.1/vector",
    ]
    .into_iter()
    .chain((!verify).then_some("--ic-unsafe-disable-response-verification"))
    .chain(extra_args.iter().copied())
    .collect::<Vec<_>>();
    let cli = Cli::parse_from(args);

    let custom_domains = domains
        .clone()
        .into_iter()
        .map(|x| CustomDomain::new(fqdn!(&x), principal!("aaaaa-aa")))
        .collect::<Vec<_>>();

    let http_client = Arc::new(TestClient(512));
    let route_provider = RoundRobinRouteProvider::new(vec!["http://foo"]).unwrap();

    let health_manager = Arc::new(HealthManager::default());
    let (_, reload_handle) =
        reload::Layer::new(EnvFilter::new(format!("warn,{}", log::LOG_LEVEL_OVERRIDES)));

    let custom_domain_storage = CustomDomainStorage::new(
        vec![Arc::new(FakeDomainProvider(custom_domains))],
        &Registry::new(),
    );
    custom_domain_storage.refresh().await;

    let router = setup_router(
        &cli,
        Arc::new(custom_domain_storage),
        reload_handle,
        tasks,
        health_manager,
        http_client,
        http_client_hyper,
        #[cfg(feature = "mcp")]
        Agent::builder().with_url("https://foo").build().unwrap(),
        #[cfg(feature = "mcp")]
        None,
        Arc::new(route_provider),
        &Registry::new(),
        CancellationToken::new(),
        None,
        waf_layer,
        None,
        None,
    )
    .await
    .unwrap();

    (router, domains)
}

/// The fields of the canister's `http_request` argument that we're interested in
#[derive(CandidType, Deserialize)]
struct HttpRequestArgs {
    url: String,
    headers: Vec<(String, String)>,
}

/// Fake IC that records the `http_request` queries and answers them, e.g. to inspect
/// the request that the canister gets.
///
/// The headers of the canister's response depend on the path (see the cache tests),
/// and its responses to the `/numbered*` URLs carry their number in the body.
#[derive(Debug, Default)]
pub struct CanisterClient {
    /// URL & headers of each request
    requests: Mutex<Vec<(String, Vec<(String, String)>)>>,
}

impl CanisterClient {
    /// Number of requests for the URL
    pub fn calls(&self, url: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|x| x.0 == url)
            .count()
    }

    /// Value of the given header in each request for the URL
    pub fn header(&self, url: &str, name: &str) -> Vec<Option<String>> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|x| x.0 == url)
            .map(|x| {
                x.1.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.clone())
            })
            .collect()
    }

    /// Value of the `Host` header in each request for the URL
    pub fn hosts(&self, url: &str) -> Vec<Option<String>> {
        self.header(url, "host")
    }
}

#[async_trait]
impl ClientHttp<Full<Bytes>> for CanisterClient {
    async fn execute(&self, req: Request<Full<Bytes>>) -> Result<Response<AxumBody>, HttpError> {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let envelope: Envelope = serde_cbor_2::from_slice(&body).unwrap();
        let EnvelopeContent::Query { arg, .. } = envelope.content.into_owned() else {
            return Ok(generate_response(16));
        };

        let request = Decode!(&arg, HttpRequestArgs).unwrap();
        let calls = {
            let mut requests = self.requests.lock().unwrap();
            requests.push((request.url.clone(), request.headers.clone()));
            requests.iter().filter(|x| x.0 == request.url).count()
        };

        let headers = match request.url.as_str() {
            "/set-cookie" => vec![("set-cookie", "session=secret")],
            "/proxy-control" => vec![
                ("x-accel-redirect", "/internal/secret"),
                ("x-sendfile", "/etc/passwd"),
                ("x-lighttpd-send-file", "/etc/passwd"),
                ("connection", "strict-transport-security"),
                ("x-accel-buffering", "no"),
            ],
            "/private" => vec![("cache-control", "private, max-age=60")],
            "/vary" => vec![("vary", "accept-language")],
            "/vary-encoding" => vec![("vary", "Accept-Encoding")],
            "/public" => vec![("cache-control", "public, max-age=60")],
            "/public-no-store" => vec![("cache-control", "public, max-age=60, no-store")],
            "/max-age-no-store" => vec![("cache-control", "max-age=60, no-store")],
            "/upper-max-age" => vec![("cache-control", "public, MAX-AGE=0")],
            "/quoted-max-age" => vec![(
                "cache-control",
                "public, ext=\"a, max-age=60, b\", max-age=0",
            )],
            _ => vec![],
        };

        let response = HttpResponse::builder()
            .with_headers(
                headers
                    .into_iter()
                    .map(|(k, v)| (k.into(), v.into()))
                    .collect(),
            )
            .with_body(if request.url.starts_with("/numbered") {
                format!("response {calls}").into_bytes()
            } else {
                b"hello".to_vec()
            })
            .build();

        let reply = QueryResponse::Replied {
            reply: ReplyResponse {
                arg: Encode!(&response).unwrap(),
            },
            signatures: vec![],
        };

        Ok(Response::builder()
            .header(CONTENT_TYPE, "application/cbor")
            .body(AxumBody::from(serde_cbor_2::to_vec(&reply).unwrap()))
            .unwrap())
    }
}

/// Sends a GET request with the given headers from localhost and checks that it succeeded
pub async fn get(router: &mut Router, uri: &str, headers: &[(HeaderName, &str)]) -> Response {
    let resp = request(router, uri, headers).await;
    assert_eq!(resp.status(), StatusCode::OK, "{uri}");
    resp
}

/// Sends a GET request with the given headers from localhost
pub async fn request(router: &mut Router, uri: &str, headers: &[(HeaderName, &str)]) -> Response {
    let mut req = Request::new(AxumBody::empty());
    *req.uri_mut() = Uri::try_from(uri).unwrap();
    for (k, v) in headers {
        req.headers_mut()
            .insert(k.clone(), HeaderValue::from_str(v).unwrap());
    }
    req.extensions_mut().insert(Arc::new(ConnInfo {
        remote_addr: Addr::Tcp(SocketAddr::from_str("127.0.0.1:12345").unwrap()),
        ..Default::default()
    }));

    router.call(req).await.unwrap()
}

/// Creates a test router that queries a [`CanisterClient`] and returns it along with
/// one of the domains that it serves and the client
pub async fn setup_test_router_with_canister(
    extra_args: &[&str],
) -> (Router, String, Arc<CanisterClient>) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let client = Arc::new(CanisterClient::default());
    let (router, domains) =
        setup_test_router_with_http_client(&mut TaskManager::new(), client.clone(), extra_args)
            .await;

    (router, domains[0].clone(), client)
}

/// Creates a test router with response verification enabled that sends its requests to the
/// given fake IC, and returns it along with one of the domains that it serves
pub async fn setup_test_router_with_verification(
    http_client_hyper: Arc<dyn ClientHttp<Full<Bytes>>>,
    extra_args: &[&str],
) -> (Router, String) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let (router, domains) = setup_test_router_inner(
        &mut TaskManager::new(),
        http_client_hyper,
        extra_args,
        None,
        true,
    )
    .await;

    (router, domains[0].clone())
}

/// Certificates for the responses of a fake IC, signed with a test root key.
/// Only built for tests, since it uses dev-dependencies.
#[cfg(test)]
pub mod certifier {
    use std::{
        fmt,
        io::Write,
        time::{SystemTime, UNIX_EPOCH},
    };

    use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
    use candid::Principal;
    use ic_bn_lib::ic_transport_types::{
        Envelope, ReadStateResponse, TransportCallResponse, to_request_id,
    };
    use ic_certification::{Certificate, HashTree, empty, fork, labeled, leaf};
    use ic_http_certification::{
        CERTIFICATE_EXPRESSION_HEADER_NAME, DefaultCelBuilder, DefaultCelExpression,
        DefaultResponseCertification, HttpCertification, HttpCertificationPath,
        HttpCertificationTree, HttpCertificationTreeEntry, HttpResponse,
        utils::add_v2_certificate_header,
    };
    use ic_verify_bls_signature::PrivateKey;
    use sha2::{Digest, Sha256};
    use tempfile::NamedTempFile;

    /// The DER prefix of a BLS12-381 root public key
    const DER_PREFIX: &[u8] = b"\x30\x81\x82\x30\x1d\x06\x0d\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x01\x02\x01\x06\x0c\x2b\x06\x01\x04\x01\x82\xdc\x7c\x05\x03\x02\x01\x03\x61\x00";

    /// Signs certificates with a fixed test key, whose public key the gateway is given with
    /// `--ic-root-key` (see [`TestCertifier::root_key_file`])
    pub struct TestCertifier {
        key: PrivateKey,
    }

    impl fmt::Debug for TestCertifier {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("TestCertifier").finish_non_exhaustive()
        }
    }

    impl Default for TestCertifier {
        fn default() -> Self {
            let mut key = [0; PrivateKey::BYTES];
            key[PrivateKey::BYTES - 1] = 42;
            Self {
                key: PrivateKey::deserialize(&key).unwrap(),
            }
        }
    }

    impl TestCertifier {
        /// Writes the DER-encoded root key to verify the certificates with to a file, to pass
        /// to the gateway with `--ic-root-key`
        #[must_use]
        pub fn root_key_file(&self) -> NamedTempFile {
            let mut file = NamedTempFile::new().unwrap();
            file.write_all(&[DER_PREFIX, &self.key.public_key().serialize()].concat())
                .unwrap();
            file
        }

        /// Returns a CBOR-encoded certificate of `tree`, whose labels must sort before "time",
        /// for the current time
        fn certificate_of(&self, tree: HashTree) -> Vec<u8> {
            let mut time = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
            )
            .unwrap();
            let mut time_leb128 = vec![];
            loop {
                let byte = u8::try_from(time & 0x7f).unwrap();
                time >>= 7;
                if time == 0 {
                    time_leb128.push(byte);
                    break;
                }
                time_leb128.push(byte | 0x80);
            }

            let tree = fork(tree, labeled("time", leaf(time_leb128)));
            let message = [b"\x0Dic-state-root".as_slice(), &tree.digest()].concat();
            let signature = self.key.sign(&message).serialize().to_vec();
            serde_cbor_2::to_vec(&Certificate {
                tree,
                signature,
                delegation: None,
            })
            .unwrap()
        }

        /// Returns the response verification v1 header (`IC-Certificate`) that certifies `body`
        /// as the asset at `path` of `canister_id`. v1 certifies neither the status code nor
        /// any other header.
        #[must_use]
        pub fn certify_v1(
            &self,
            canister_id: Principal,
            path: &str,
            body: &[u8],
        ) -> (String, String) {
            let tree: HashTree = labeled(
                "http_assets",
                labeled(path.as_bytes(), leaf(Sha256::digest(body).to_vec())),
            );
            let certificate = self.certificate_of(labeled(
                "canister",
                labeled(
                    canister_id.as_slice(),
                    labeled("certified_data", leaf(tree.digest().to_vec())),
                ),
            ));
            (
                "IC-Certificate".into(),
                format!(
                    "certificate=:{}:, tree=:{}:",
                    BASE64.encode(certificate),
                    BASE64.encode(serde_cbor_2::to_vec(&tree).unwrap())
                ),
            )
        }

        /// Adds the response verification v2 headers that certify `response`, with the given
        /// `headers` of it, for a request to `path` of `canister_id`. The request isn't
        /// certified.
        pub fn certify_v2_response(
            &self,
            canister_id: Principal,
            path: &str,
            response: &mut HttpResponse<'static>,
            headers: &[&str],
        ) {
            let cel_expr = DefaultCelBuilder::response_only_certification()
                .with_response_certification(
                    DefaultResponseCertification::certified_response_headers(headers.to_vec()),
                )
                .build();
            response.add_header((
                CERTIFICATE_EXPRESSION_HEADER_NAME.to_string(),
                DefaultCelExpression::ResponseOnly(cel_expr.clone()).to_string(),
            ));
            let certification =
                HttpCertification::response_only(&cel_expr, response, None).unwrap();
            let cert_path = HttpCertificationPath::exact(path);
            let entry = HttpCertificationTreeEntry::new(cert_path.clone(), certification);
            let mut tree = HttpCertificationTree::default();
            tree.insert(&entry);
            let witness = tree.witness(&entry, path).unwrap();
            let certificate = self.certificate_of(labeled(
                "canister",
                labeled(
                    canister_id.as_slice(),
                    labeled("certified_data", leaf(tree.root_hash().to_vec())),
                ),
            ));
            add_v2_certificate_header(&certificate, response, &witness, &cert_path.to_expr_path());
        }

        /// Returns the CBOR-encoded response of the `call` endpoint to the update call in
        /// `envelope`: a certificate stating that the call was replied to with `reply`
        #[must_use]
        pub fn call_reply(&self, envelope: &Envelope, reply: &[u8]) -> Vec<u8> {
            let request_id = to_request_id(envelope.content.as_ref()).unwrap();
            let certificate = self.certificate_of(labeled(
                "request_status",
                labeled(
                    &request_id[..],
                    fork(
                        labeled("reply", leaf(reply.to_vec())),
                        labeled("status", leaf(b"replied".to_vec())),
                    ),
                ),
            ));
            serde_cbor_2::to_vec(&TransportCallResponse::Replied { certificate }).unwrap()
        }

        /// Returns the CBOR-encoded response of the `read_state` endpoint for `canister_id`:
        /// a certificate stating that the canister has no metadata. The HTTP gateway library
        /// looks up the response verification versions that a canister lists there
        /// (`supported_certificate_versions`) before it accepts a response verified with a
        /// lower version than the highest one, so this is a canister that lists none.
        #[must_use]
        pub fn read_state_no_metadata(&self, canister_id: Principal) -> Vec<u8> {
            let certificate = self.certificate_of(labeled(
                "canister",
                labeled(canister_id.as_slice(), labeled("metadata", empty())),
            ));
            serde_cbor_2::to_vec(&ReadStateResponse { certificate }).unwrap()
        }
    }
}
