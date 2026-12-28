use std::{
    fmt::Display,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Error, anyhow, bail};
use async_trait::async_trait;
use axum::{
    Router,
    extract::{Request, State},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use candid::Principal;
use http::{
    StatusCode, Uri,
    header::{CACHE_CONTROL, CONTENT_TYPE},
};
use ic_bn_lib::{
    ic_agent::{
        agent::{HttpService, route_provider::RouteProvider},
        identity::Secp256k1Identity,
    },
    tasks::{Run, TaskManager},
};
use imcp2::{
    Agent, IiInstance, McpConfig, McpServer, SealingKeys, SharedSessions, SharedSessionsConfig,
    auth_callbacks_router,
    deploy::{DeployConfig, PluginLimits},
    deploy_fleet::{Fleet, FleetConfig, FleetConfigError},
    metrics::{Metrics, write_request_metrics},
};
use itertools::Itertools;
use prometheus::Registry;
use tokio::{net::TcpListener, task::JoinHandle, time::timeout};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tracing::{error, warn};
use url::Url;

use crate::{
    cli::{Cli, McpCli},
    routing::{ic::create_agent_with_query_verification, is_for_hostname},
};

/// Path on the MCP hostname that tells if the gateway can serve the shared MCP sessions
const READY_SHARED_PATH: &str = "/ready/shared";

/// How long the shutdown waits for the activity reports of the shared sessions to be sent
const SHARED_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the shutdown waits for the messages to the other gateways of the deploy fleet
const FLEET_FLUSH_TIMEOUT: Duration = Duration::from_secs(3);

/// How long the shutdown waits for the connections of the other gateways of the deploy fleet
/// to finish the requests that they carry, once the deploys have ended
const PEER_DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone)]
pub enum IiType {
    Prod,
    Beta,
    Custom(IiInstance),
}

impl Display for IiType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Prod => write!(f, "prod"),
            Self::Beta => write!(f, "beta"),
            Self::Custom(instance) => write!(
                f,
                "{}:{}:{}",
                instance.name, instance.ii_canister, instance.ii_url
            ),
        }
    }
}

impl FromStr for IiType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "prod" => Self::Prod,
            "beta" => Self::Beta,
            _ => {
                let (canister_id, url) = s.splitn(2, ':').collect_tuple().ok_or_else(|| {
                    anyhow!("invalid custom II instance format, expected canister_id:url")
                })?;

                let canister_id =
                    Principal::from_str(canister_id).context("invalid canister id")?;
                let url = Url::parse(url).context("invalid URL")?;

                Self::Custom(IiInstance {
                    name: "custom",
                    ii_canister: canister_id,
                    ii_url: url.to_string(),
                })
            }
        })
    }
}

/// What the gateway serves to the other gateways of its deploy fleet: the deploy requests
/// that they forward to it and the fleet's own routes (health, the copies of the uploads).
struct PeerServer {
    fleet: Arc<Fleet>,
    /// It's bound at the startup so that an address that can't be listened on fails it.
    /// Taken when the task starts.
    listener: Mutex<Option<TcpListener>>,
    router: Router,
    /// Paths that the MCP endpoints in the `router` are mounted at
    mounts: Vec<String>,
}

struct McpWrapper {
    mcp: McpServer,
    shared: Option<SharedSessions>,
    peers: Option<PeerServer>,
}

#[async_trait]
impl Run for McpWrapper {
    async fn run(&self, token: CancellationToken) -> Result<(), Error> {
        // Also starts the deploy sweeper and, if the sessions are shared,
        // the loop that syncs them with the session canister.
        self.mcp.spawn_session_reaper();

        // Serve the other gateways of the deploy fleet.
        // It's stopped by its own token: it has to keep serving until the deploys have ended,
        // the answers of the ones that the others forwarded here travel through it.
        let peer_token = CancellationToken::new();
        let peer_server = self.peers.as_ref().and_then(|x| {
            let listener = x.listener.lock().unwrap().take()?;

            Some(tokio::spawn(x.fleet.clone().serve(
                listener,
                x.router.clone(),
                x.mounts.clone(),
                peer_token.clone(),
            )))
        });

        let peer_server = wait_for_shutdown(&token, peer_server).await;

        // Tell the running deploys to stop and give them a (bounded) time to answer
        // with the canisters they've created before the MCP transport is cancelled.
        // In a fleet it also hands the uploads that wait here over to the gateways
        // that hold their copies.
        let deploys = self.mcp.deploys();
        deploys.stop();

        // Meanwhile send the pending activity reports of the shared sessions to the canister.
        // They only keep the sessions from being purged as idle (if the canister is configured
        // to do so), so a canister that doesn't answer must not hold the shutdown.
        let flush = async {
            if let Some(v) = &self.shared
                && timeout(SHARED_FLUSH_TIMEOUT, v.flush()).await.is_err()
            {
                warn!("MCP: the activity reports of the shared sessions were not sent in time");
            }
        };

        let (stopped, ()) = tokio::join!(deploys.stopped(), flush);
        if !stopped {
            warn!("MCP: a deploy had not ended when the server stopped waiting for it");
        }

        // Let the messages to the other gateways (e.g. the uploads handed over)
        // go out before closing the connections with them.
        if let Some(v) = &self.peers {
            v.fleet.flush(FLEET_FLUSH_TIMEOUT).await;
        }

        peer_token.cancel();
        if let Some(v) = peer_server {
            close_peer_server(v, PEER_DRAIN_TIMEOUT).await;
        }

        // Also detaches the server from the shared sessions which stops their sync loop
        self.mcp.shutdown();
        Ok(())
    }
}

/// Waits until the shutdown is requested.
///
/// Returns the task that serves the other gateways of the deploy fleet if it still runs then.
/// It only ends when it's told to, so if it does it before that then it has failed: the other
/// gateways can't forward the deploy requests here anymore. That's reported, the MCP sessions
/// of this gateway's own clients are served on.
async fn wait_for_shutdown(
    token: &CancellationToken,
    peer_server: Option<JoinHandle<()>>,
) -> Option<JoinHandle<()>> {
    let Some(mut peer_server) = peer_server else {
        token.cancelled().await;
        return None;
    };

    tokio::select! {
        biased;

        () = token.cancelled() => Some(peer_server),

        res = &mut peer_server => {
            match res {
                Ok(()) => error!(
                    "MCP: the listener of the deploy fleet has stopped, \
                    the other gateways can't forward the deploy requests here"
                ),
                Err(e) => error!(
                    "MCP: the listener of the deploy fleet has failed, \
                    the other gateways can't forward the deploy requests here: {e}"
                ),
            }

            token.cancelled().await;
            None
        }
    }
}

/// Waits for the task that serves the other gateways of the deploy fleet to end, once it was
/// told to stop. If it doesn't do it in time then it's aborted along with the connections
/// that it still holds, so that nothing of it outlives the MCP server.
async fn close_peer_server(mut peer_server: JoinHandle<()>, within: Duration) {
    match timeout(within, &mut peer_server).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("MCP: the listener of the deploy fleet has failed while closing: {e}"),
        Err(_) => {
            warn!("MCP: the connections of the deploy fleet had not closed in time");
            peer_server.abort();
            let _ = peer_server.await;
        }
    }
}

struct MetricsWrapper(Metrics);

#[async_trait]
impl Run for MetricsWrapper {
    async fn run(&self, _token: CancellationToken) -> Result<(), Error> {
        self.0.refresh().await;
        Ok(())
    }
}

pub struct McpState {
    hostname: String,
    router: Router,
}

impl McpState {
    /// Hostname that MCP is served on: it gets all the requests for it, see `middleware`
    pub fn hostname(&self) -> &str {
        &self.hostname
    }
}

pub async fn middleware(
    State(state): State<Arc<McpState>>,
    request: Request,
    next: Next,
) -> Response {
    // If the request is for the MCP hostname, route it to the MCP router directly.
    // `validate::resolve_middleware` checks the same to tell that it doesn't go to a canister.
    if is_for_hostname(&request, &state.hostname) {
        return state.router.clone().oneshot(request).await.into_response();
    }

    next.run(request).await.into_response()
}

/// Limits of the MCP deploy tools, from the CLI.
///
/// They're used by a shared server where anyone with an Internet Identity can deploy,
/// and the sync plugins run code from the uploaded bundles inside the gateway's process.
/// So unlike the icp CLI's own defaults (4 GiB of memory and no limit on the duration),
/// each plugin run gets a memory limit sized for several of them to run at once, and a deadline.
fn deploy_config(cli: &McpCli) -> Result<DeployConfig, Error> {
    let allowed_plugins = cli
        .mcp_deploy_allowed_plugins
        .iter()
        .map(|x| x.trim().to_ascii_lowercase())
        .filter(|x| !x.is_empty())
        .collect::<Vec<_>>();
    if let Some(v) = allowed_plugins
        .iter()
        .find(|x| x.len() != 64 || !x.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        bail!("invalid MCP deploy plugin hash, expected hex-encoded SHA-256: {v}");
    }

    if cli.mcp_deploy_plugin_max_memory == 0 {
        bail!("MCP deploy plugin memory limit must be more than zero");
    }
    if cli.mcp_deploy_plugin_max_compute.as_secs() == 0 {
        bail!("MCP deploy plugin CPU time limit must be at least 1s");
    }
    if cli.mcp_deploy_plugin_max_wall_clock.is_zero() {
        bail!("MCP deploy plugin wall clock limit must be more than zero");
    }
    if cli.mcp_deploy_answer_within.is_zero() {
        bail!("MCP deploy answer time must be more than zero");
    }
    if cli.mcp_deploy_max_duration.is_zero() {
        bail!("MCP deploy duration limit must be more than zero");
    }
    if cli.mcp_deploy_max_upload_size == 0 {
        bail!("MCP deploy upload size limit must be more than zero");
    }
    if cli.mcp_deploy_max_extracted_size == 0 {
        bail!("MCP deploy extracted size limit must be more than zero");
    }
    if cli.mcp_deploy_max_stored_size == Some(0) {
        bail!("MCP deploy stored size limit must be more than zero");
    }
    // imcp2 would silently raise it to that, past the configured limit
    if cli
        .mcp_deploy_max_stored_size
        .is_some_and(|x| x < cli.mcp_deploy_max_extracted_size)
    {
        bail!("MCP deploy stored size limit must be at least the extracted size limit");
    }

    Ok(DeployConfig {
        concurrent: cli.mcp_deploy_max_concurrent,
        max_upload_bytes: cli.mcp_deploy_max_upload_size,
        max_extracted_bytes: cli.mcp_deploy_max_extracted_size,
        max_stored_bytes: cli.mcp_deploy_max_stored_size,
        allowed_plugins,
        plugin_limits: PluginLimits {
            memory_bytes: Some(cli.mcp_deploy_plugin_max_memory),
            compute_secs: Some(cli.mcp_deploy_plugin_max_compute.as_secs()),
            wall_clock: Some(cli.mcp_deploy_plugin_max_wall_clock),
        },
        answer_within: cli.mcp_deploy_answer_within,
        max_duration: cli.mcp_deploy_max_duration,
    })
}

/// Creates the IC Agent that the MCP session canister is called with if the sharing of the
/// MCP sessions is enabled.
///
/// It's separate from the Agent that MCP makes the canister calls of its users with:
/// - It's signed by the gateway's own identity, which the canister authorizes.
/// - It always verifies the signatures of the query responses whatever
///   `--ic-enable-replica-signed-queries` says, as imcp2 asks for. The gateway follows the
///   canister's changes with queries, and they aren't certified: the signatures are what
///   tells that an answer comes from a replica of the canister's subnet.
pub async fn create_shared_agent(
    cli: &Cli,
    http_service: Arc<dyn HttpService>,
    route_provider: Arc<dyn RouteProvider>,
) -> Result<Option<Agent>, Error> {
    if cli.mcp.mcp_shared_canister_id.is_none() {
        return Ok(None);
    }

    let path = cli
        .mcp
        .mcp_shared_ic_identity
        .as_ref()
        .ok_or_else(|| anyhow!("MCP shared sessions IC identity not specified"))?;

    let key = tokio::fs::read(path)
        .await
        .context("unable to read MCP shared sessions IC identity from file")?;
    let identity = Secp256k1Identity::from_pem(key.as_slice())
        .context("failed to create MCP shared sessions IC identity")?;

    let agent = create_agent_with_query_verification(
        cli,
        http_service,
        route_provider,
        Some(identity),
        None,
        true,
    )
    .await?;

    Ok(Some(agent))
}

/// Sets up the engine that shares the MCP sessions with the other gateways through the
/// session canister.
///
/// It makes no canister calls, they start with the MCP task. A canister that can't be reached
/// doesn't fail the startup: it leaves the gateway running, but not ready to serve the shared
/// sessions until the canister answers.
fn setup_shared_sessions(
    cli: &McpCli,
    agent: Agent,
    registry: &Registry,
) -> Result<SharedSessions, Error> {
    let canister_id = cli
        .mcp_shared_canister_id
        .ok_or_else(|| anyhow!("MCP session canister ID not specified"))?;

    // A canister ID ends with 0x01. This catches e.g. the principal of the gateway's identity
    // put here by mistake: both are needed to set the sharing up.
    if canister_id.as_slice().last() != Some(&0x01) {
        bail!("MCP session canister ID is not a canister ID: {canister_id}");
    }

    let keys_file = cli
        .mcp_shared_keys_file
        .as_ref()
        .ok_or_else(|| anyhow!("MCP shared sessions keyring not specified"))?;

    // The error names the entry that is at fault, it never contains a key
    let keys =
        SealingKeys::from_file(keys_file).context("unable to load MCP shared sessions keyring")?;

    // The principal has to be authorized in the canister, and the fingerprints tell if the
    // gateways hold the same keys (they're derived from the key checks which are public).
    let principal = agent.get_principal().map_err(Error::msg)?;
    let keyring = keys
        .kids()
        .map(|x| format!("{x}:{}", keys.fingerprint(x).unwrap_or_default()))
        .join(", ");
    warn!(
        "MCP: sharing sessions through canister {canister_id} as {principal} (key fingerprints: {keyring})"
    );

    let mut config = SharedSessionsConfig::new(agent, canister_id, keys);
    config.mirror_cap = cli.mcp_shared_mirror_cap;
    config.adopted_cap = cli.mcp_shared_adopted_cap;

    let shared = SharedSessions::new(config);
    shared
        .register_metrics(registry)
        .context("unable to register MCP shared sessions metrics")?;

    Ok(shared)
}

/// Sets up the gateway's part in the deploy fleet if it's configured
fn setup_fleet(
    cli: &McpCli,
    shared: Option<&SharedSessions>,
    public_url: &str,
) -> Result<Option<Arc<Fleet>>, Error> {
    let Some(peers) = &cli.mcp_deploy_peers else {
        return Ok(None);
    };

    // The gateways of a fleet authenticate each other with the keys derived from the keyring
    let shared =
        shared.ok_or_else(|| anyhow!("MCP deploy fleet requires the MCP sessions to be shared"))?;

    let own = cli
        .mcp_deploy_self
        .as_ref()
        .ok_or_else(|| anyhow!("MCP deploy fleet: name of this gateway not specified"))?;
    let listen = cli
        .mcp_deploy_peer_listen
        .ok_or_else(|| anyhow!("MCP deploy fleet: listen address not specified"))?;

    let config = FleetConfig::parse(
        peers,
        own,
        &listen.to_string(),
        Some(&cli.mcp_deploy_upload_copies.to_string()),
    )
    .map_err(|e| {
        let option = match e {
            FleetConfigError::Peers(_) => "--mcp-deploy-peers",
            FleetConfigError::Own(_) => "--mcp-deploy-self",
            FleetConfigError::Listen(_) => "--mcp-deploy-peer-listen",
            FleetConfigError::Copies(_) => "--mcp-deploy-upload-copies",
        };

        anyhow!("invalid {option}: {e}")
    })?;

    warn!(
        "MCP: running deploys in a fleet of {} as '{own}', each upload is held by {} of them",
        config.names().join(", "),
        config.copies_in_effect(),
    );

    let fleet =
        Fleet::new(config, shared, public_url).context("unable to set up MCP deploy fleet")?;

    Ok(Some(fleet))
}

/// Tells if the gateway can serve the shared MCP sessions.
///
/// It's meant for a load balancer to pick the gateways to send the MCP requests to, and for
/// nothing else: a gateway stays ready when the canister is down (it still serves all the
/// sessions that it mirrors), so the gateways aren't taken out all at once.
/// It's not a part of the gateway's own health check for the same reason.
async fn ready_shared(State(shared): State<SharedSessions>) -> Response {
    let (status, body) = if shared.ready() {
        (StatusCode::OK, "ready\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    };

    (
        status,
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// Inject MCP routes into Router.
///
/// `shared_agent` is the Agent to call the session canister with (see `create_shared_agent`),
/// the MCP sessions are shared with the other gateways if it's given.
pub async fn setup_mcp(
    cli: &McpCli,
    agent: Agent,
    shared_agent: Option<Agent>,
    registry: &Registry,
    tasks: &mut TaskManager,
) -> Result<McpState, Error> {
    let ii_instance = match cli.mcp_ii_instance.as_ref().unwrap() {
        IiType::Beta => IiInstance::beta().map_err(Error::msg)?,
        IiType::Prod => IiInstance::prod().map_err(Error::msg)?,
        IiType::Custom(instance) => instance.clone(),
    };

    let state_dir = cli
        .mcp_state_dir
        .clone()
        .ok_or_else(|| anyhow!("MCP State directory not specified"))?;

    let public_url = cli
        .mcp_public_url
        .as_ref()
        .ok_or_else(|| anyhow!("MCP Public URL not specified"))?
        .to_string()
        .trim_end_matches('/')
        .to_string();

    let shared = shared_agent
        .map(|x| setup_shared_sessions(cli, x, registry))
        .transpose()?;

    let config = McpConfig {
        agent,
        instance: ii_instance,
        public_url: public_url.clone(),
        mcp_path: cli.mcp_url_path.clone(),
        state_dir,
        require_resource: true,
        cimd_enabled: true,
        // With the defaults the state directory needs about 2.5 GiB: (2 + 1) bundles of
        // 512 MiB held at once, plus a scratch copy of the modules (up to a bundle's size)
        // for each running deploy, which isn't counted in `max_stored_bytes`.
        deploy: deploy_config(cli)?,
    };

    // Also sets up the deploy tools state (under the state directory), before the
    // metrics are created so that the deploy metrics are registered too.
    let mcp = match &shared {
        Some(v) => McpServer::with_shared_sessions(config, v),
        None => McpServer::new(config),
    }
    .context("unable to set up MCP server")?;

    // The fleet has to be joined before the routers are created (they read it then)
    // and before the metrics are, for the fleet metrics to be registered.
    let fleet = setup_fleet(cli, shared.as_ref(), &public_url)?;
    if let Some(v) = &fleet {
        mcp.deploys().join_fleet(v.clone());
    }

    let metrics = Metrics::new(
        registry,
        env!("CARGO_PKG_VERSION"),
        option_env!("GIT_SHA").unwrap_or("unknown"),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        &[&mcp],
    )
    .context("unable to create MCP metrics")?;

    let mcp_redirect_url = cli
        .mcp_root_redirect
        .to_string()
        .trim_end_matches('/')
        .to_string();
    let hostname = cli
        .mcp_public_url
        .as_ref()
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();

    // The other gateways of the fleet get the MCP endpoint (they're let through only to its
    // deploy requests) and the fleet's own routes. They're served by a listener of its own
    // with the fleet's TLS, so they don't pass through the gateway's middlewares.
    let peers = match fleet {
        Some(fleet) => {
            let addr = fleet.config().listen;
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("unable to listen on {addr} for MCP deploy fleet"))?;

            Some(PeerServer {
                router: Router::new()
                    .nest_service(mcp.mcp_path(), mcp.mcp_router())
                    .merge(fleet.routes()),
                mounts: vec![mcp.mcp_path().to_string()],
                listener: Mutex::new(Some(listener)),
                fleet,
            })
        }
        None => None,
    };

    let mut router = Router::new()
        .nest_service(mcp.mcp_path(), mcp.mcp_router())
        .merge(mcp.well_known_router())
        .merge(mcp.root_well_known_router())
        .merge(auth_callbacks_router(&[&mcp]));

    if let Some(v) = &shared {
        router = router.route(READY_SHARED_PATH, get(ready_shared).with_state(v.clone()));
    }

    let router = router
        .fallback(|uri: Uri| async move {
            // Preserve path & query of the original request
            let redirect_url = uri.query().map_or_else(
                || format!("{}{}", mcp_redirect_url, uri.path()),
                |query| format!("{}{}?{query}", mcp_redirect_url, uri.path()),
            );

            Redirect::permanent(&redirect_url)
        })
        .layer(from_fn_with_state(metrics.clone(), write_request_metrics));

    tasks.add("mcp", Arc::new(McpWrapper { mcp, shared, peers }));
    tasks.add_interval(
        "mcp-metrics-refresh",
        Arc::new(MetricsWrapper(metrics)),
        Duration::from_secs(5),
    );

    Ok(McpState { hostname, router })
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_ii_type_from_str_prod() {
        assert!(matches!(IiType::from_str("prod").unwrap(), IiType::Prod));
    }

    #[test]
    fn test_ii_type_from_str_beta() {
        assert!(matches!(IiType::from_str("beta").unwrap(), IiType::Beta));
    }

    #[test]
    fn test_ii_type_from_str_custom() {
        let s = "aaaaa-aa:https://example.com";
        let ii_type = IiType::from_str(s).unwrap();

        let IiType::Custom(instance) = ii_type else {
            panic!("expected IiType::Custom");
        };

        assert_eq!(instance.name, "custom");
        assert_eq!(
            instance.ii_canister,
            Principal::from_str("aaaaa-aa").unwrap()
        );
        assert_eq!(instance.ii_url, "https://example.com/");
    }

    #[test]
    fn test_ii_type_from_str_custom_invalid_format() {
        assert!(IiType::from_str("no-colon-here").is_err());
    }

    #[test]
    fn test_ii_type_from_str_custom_invalid_canister_id() {
        assert!(IiType::from_str("not-a-canister-id:https://example.com").is_err());
    }

    #[test]
    fn test_ii_type_from_str_custom_invalid_url() {
        assert!(IiType::from_str("aaaaa-aa:not a url").is_err());
    }

    fn deploy_config_from(args: &[&str]) -> Result<DeployConfig, Error> {
        use clap::Parser;

        let cli = crate::Cli::try_parse_from(std::iter::once(&"ic-gateway").chain(args))?;
        deploy_config(&cli.mcp)
    }

    #[test]
    fn test_deploy_config_defaults() {
        let config = deploy_config_from(&[]).unwrap();

        assert_eq!(config.concurrent, 2);
        assert_eq!(config.max_upload_bytes, 128 * 1024 * 1024);
        assert_eq!(config.max_extracted_bytes, 512 * 1024 * 1024);
        assert_eq!(config.max_stored_bytes, None);
        // No extra plugins: the QuickJS one is among those that imcp2 knows
        // (`imcp2_core::deploy::KNOWN_PLUGINS`)
        assert_eq!(config.allowed_plugins, Vec::<String>::new());

        // Each plugin run is bounded in memory, CPU time & duration
        assert_eq!(config.plugin_limits.memory_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(config.plugin_limits.compute_secs, Some(60));
        assert_eq!(
            config.plugin_limits.wall_clock,
            Some(Duration::from_mins(10))
        );

        // These follow the defaults of imcp2
        let default = DeployConfig::default();
        assert_eq!(config.answer_within, Duration::from_secs(25));
        assert_eq!(config.answer_within, default.answer_within);
        assert_eq!(config.max_duration, Duration::from_mins(30));
        assert_eq!(config.max_duration, default.max_duration);
    }

    #[test]
    fn test_deploy_config_args() {
        let config = deploy_config_from(&[
            "--mcp-deploy-max-concurrent",
            "1",
            "--mcp-deploy-max-upload-size",
            "16MB",
            "--mcp-deploy-max-extracted-size",
            "64MB",
            "--mcp-deploy-max-stored-size",
            "256MB",
            "--mcp-deploy-allowed-plugins",
            &format!("{},{}", "A".repeat(64), "b".repeat(64)),
            "--mcp-deploy-plugin-max-memory",
            "256MB",
            "--mcp-deploy-plugin-max-compute",
            "10s",
            "--mcp-deploy-plugin-max-wall-clock",
            "2m",
            "--mcp-deploy-answer-within",
            "40s",
            "--mcp-deploy-max-duration",
            "1h",
        ])
        .unwrap();

        assert_eq!(config.concurrent, 1);
        assert_eq!(config.max_upload_bytes, 16 * 1024 * 1024);
        assert_eq!(config.max_extracted_bytes, 64 * 1024 * 1024);
        assert_eq!(config.max_stored_bytes, Some(256 * 1024 * 1024));
        assert_eq!(config.allowed_plugins, vec!["a".repeat(64), "b".repeat(64)]);
        assert_eq!(config.plugin_limits.memory_bytes, Some(256 * 1024 * 1024));
        assert_eq!(config.plugin_limits.compute_secs, Some(10));
        assert_eq!(
            config.plugin_limits.wall_clock,
            Some(Duration::from_mins(2))
        );
        assert_eq!(config.answer_within, Duration::from_secs(40));
        assert_eq!(config.max_duration, Duration::from_hours(1));

        // An empty value adds no extra plugins either
        let config = deploy_config_from(&["--mcp-deploy-allowed-plugins", ""]).unwrap();
        assert_eq!(config.allowed_plugins, Vec::<String>::new());

        // Invalid values
        for args in [
            &["--mcp-deploy-max-concurrent", "0"][..],
            &["--mcp-deploy-allowed-plugins", "foo"],
            &["--mcp-deploy-allowed-plugins", &"g".repeat(64)],
            &["--mcp-deploy-plugin-max-memory", "0"],
            &["--mcp-deploy-plugin-max-compute", "500ms"],
            &["--mcp-deploy-plugin-max-wall-clock", "0s"],
            &["--mcp-deploy-answer-within", "0s"],
            &["--mcp-deploy-max-duration", "0s"],
            // Less than the extracted size limit (512 MiB by default)
            &["--mcp-deploy-max-stored-size", "256MB"],
        ] {
            assert!(deploy_config_from(args).is_err(), "{args:?}");
        }

        // A zero size limit is rejected with an error that names it
        for (flag, name) in [
            ("--mcp-deploy-max-upload-size", "upload"),
            ("--mcp-deploy-max-extracted-size", "extracted"),
            ("--mcp-deploy-max-stored-size", "stored"),
        ] {
            let Err(e) = deploy_config_from(&[flag, "0"]) else {
                panic!("{flag} 0 was accepted");
            };
            assert_eq!(
                e.to_string(),
                format!("MCP deploy {name} size limit must be more than zero")
            );
        }
    }

    const CANISTER_ID: &str = "rdmx6-jaaaa-aaaaa-aaadq-cai";
    const IDENTITY: &str = "test_data/test_ic_identity.pem";
    const PEERS: &str = "gw-a=https://127.0.0.1:8443,gw-b=https://127.0.0.2:8443";

    // Test keys, they're the ones from the test vectors of imcp2
    const KEY_1: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const KEY_2: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

    /// Arguments that enable MCP with the given state directory
    fn mcp_args(state_dir: &str) -> Vec<&str> {
        vec![
            "--mcp-ii-instance",
            "prod",
            "--mcp-public-url",
            "https://mcp.example.com",
            "--mcp-state-dir",
            state_dir,
        ]
    }

    /// Arguments that also enable the sharing of the MCP sessions with the given keyring file
    fn shared_args<'a>(state_dir: &'a str, keys_file: &'a str) -> Vec<&'a str> {
        let mut args = mcp_args(state_dir);
        args.extend([
            "--mcp-shared-canister-id",
            CANISTER_ID,
            "--mcp-shared-ic-identity",
            IDENTITY,
            "--mcp-shared-keys-file",
            keys_file,
        ]);
        args
    }

    fn parse_cli(args: &[&str]) -> Result<crate::Cli, clap::Error> {
        use clap::Parser;

        crate::Cli::try_parse_from(std::iter::once(&"ic-gateway").chain(args))
    }

    /// Creates an Agent with the test identity that points to nowhere
    fn shared_agent() -> Agent {
        let key = std::fs::read(IDENTITY).unwrap();

        Agent::builder()
            .with_url("http://127.0.0.1:9")
            .with_identity(Secp256k1Identity::from_pem(key.as_slice()).unwrap())
            .build()
            .unwrap()
    }

    fn metric_names(registry: &Registry) -> Vec<String> {
        registry
            .gather()
            .iter()
            .map(|x| x.name().to_string())
            .collect()
    }

    async fn get(router: &Router, path: &str) -> Response {
        let request = Request::get(format!("http://mcp.example.com{path}"))
            .body(axum::body::Body::empty())
            .unwrap();

        router.clone().oneshot(request).await.unwrap()
    }

    #[test]
    fn test_shared_cli() {
        let cli = parse_cli(&mcp_args("/tmp")).unwrap();
        assert_eq!(cli.mcp.mcp_shared_canister_id, None);
        assert_eq!(cli.mcp.mcp_deploy_peers, None);

        let mut args = shared_args("/tmp", "keys");
        let cli = parse_cli(&args).unwrap();
        assert_eq!(
            cli.mcp.mcp_shared_canister_id,
            Some(Principal::from_text(CANISTER_ID).unwrap())
        );
        assert_eq!(cli.mcp.mcp_shared_mirror_cap, 500_000);
        assert_eq!(cli.mcp.mcp_shared_adopted_cap, 50_000);
        assert_eq!(cli.mcp.mcp_deploy_upload_copies, 3);

        args.extend([
            "--mcp-shared-mirror-cap",
            "1000",
            "--mcp-shared-adopted-cap",
            "100",
            "--mcp-deploy-peers",
            PEERS,
            "--mcp-deploy-self",
            "gw-a",
            "--mcp-deploy-peer-listen",
            "[::]:8443",
            "--mcp-deploy-upload-copies",
            "2",
        ]);
        let cli = parse_cli(&args).unwrap();
        assert_eq!(cli.mcp.mcp_shared_mirror_cap, 1000);
        assert_eq!(cli.mcp.mcp_shared_adopted_cap, 100);
        assert_eq!(cli.mcp.mcp_deploy_peers.as_deref(), Some(PEERS));
        assert_eq!(cli.mcp.mcp_deploy_self.as_deref(), Some("gw-a"));
        assert_eq!(
            cli.mcp.mcp_deploy_peer_listen,
            Some("[::]:8443".parse().unwrap())
        );
        assert_eq!(cli.mcp.mcp_deploy_upload_copies, 2);

        // The options that depend on each other are refused when given apart
        let with = |extra: &[&'static str]| {
            let mut args = mcp_args("/tmp");
            args.extend(extra);
            parse_cli(&args).map(|_| ())
        };
        for extra in [
            // The canister needs the identity & the keyring, and they need the canister
            &["--mcp-shared-canister-id", CANISTER_ID][..],
            &[
                "--mcp-shared-canister-id",
                CANISTER_ID,
                "--mcp-shared-ic-identity",
                IDENTITY,
            ],
            &[
                "--mcp-shared-canister-id",
                CANISTER_ID,
                "--mcp-shared-keys-file",
                "keys",
            ],
            &["--mcp-shared-ic-identity", IDENTITY],
            &["--mcp-shared-keys-file", "keys"],
            // The fleet needs the sessions to be shared
            &[
                "--mcp-deploy-peers",
                PEERS,
                "--mcp-deploy-self",
                "gw-a",
                "--mcp-deploy-peer-listen",
                "[::]:8443",
            ],
            // Out of the bounds
            &["--mcp-shared-mirror-cap", "999"],
            &["--mcp-shared-mirror-cap", "5000001"],
            &["--mcp-shared-adopted-cap", "99"],
            &["--mcp-shared-adopted-cap", "500001"],
            &["--mcp-deploy-upload-copies", "0"],
            &["--mcp-deploy-upload-copies", "256"],
        ] {
            assert!(with(extra).is_err(), "{extra:?}");
        }

        // The fleet needs all three of its options
        let fleet = [
            ("--mcp-deploy-peers", PEERS),
            ("--mcp-deploy-self", "gw-a"),
            ("--mcp-deploy-peer-listen", "[::]:8443"),
        ];
        for skip in 0..fleet.len() {
            let mut args = shared_args("/tmp", "keys");
            for (i, (k, v)) in fleet.iter().enumerate() {
                if i != skip {
                    args.extend([*k, *v]);
                }
            }
            assert!(parse_cli(&args).is_err(), "without {}", fleet[skip].0);
        }

        // Sharing can't be enabled without MCP itself
        assert!(parse_cli(&shared_args("/tmp", "keys")[6..]).is_err());
    }

    #[test]
    fn test_setup_shared_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let keys_file = dir.path().join("keys");
        let keys_file = keys_file.to_str().unwrap();
        let setup = |args: &[&str]| {
            let cli = parse_cli(args).unwrap();
            setup_shared_sessions(&cli.mcp, shared_agent(), &Registry::new()).map(|_| ())
        };

        // Several keys, separated by commas or newlines
        std::fs::write(keys_file, format!("2:{KEY_2}\n1:{KEY_1}\n")).unwrap();
        setup(&shared_args("/tmp", keys_file)).unwrap();
        std::fs::write(keys_file, format!("2:{KEY_2},1:{KEY_1}")).unwrap();
        setup(&shared_args("/tmp", keys_file)).unwrap();

        // The metrics of the shared sessions are registered
        let cli = parse_cli(&shared_args("/tmp", keys_file)).unwrap();
        let registry = Registry::new();
        setup_shared_sessions(&cli.mcp, shared_agent(), &registry).unwrap();
        let names = metric_names(&registry);
        for name in [
            "imcp2_shared_up",
            "imcp2_shared_ready",
            "imcp2_shared_key_info",
        ] {
            assert!(names.iter().any(|x| x == name), "{name}: {names:?}");
        }

        // Bad keyrings are refused, and the error doesn't contain the keys
        for keys in [
            String::new(),
            "foo".to_string(),
            format!("0:{KEY_1}"),
            format!("1:{KEY_1},1:{KEY_2}"),
            format!("1:{}", &KEY_1[..40]),
        ] {
            std::fs::write(keys_file, &keys).unwrap();
            let Err(e) = setup(&shared_args("/tmp", keys_file)) else {
                panic!("keyring {keys:?} was accepted");
            };
            let e = format!("{e:#}");
            assert!(
                e.starts_with("unable to load MCP shared sessions keyring"),
                "{e}"
            );
            assert!(!e.contains(&KEY_1[..40]) && !e.contains(KEY_2), "{e}");
        }

        // So is a keyring that can't be read
        let missing = dir.path().join("missing");
        assert!(setup(&shared_args("/tmp", missing.to_str().unwrap())).is_err());

        // Principals that aren't canister IDs are refused: the management canister,
        // the anonymous one & a self-authenticating one (the one of the test identity)
        std::fs::write(keys_file, format!("1:{KEY_1}")).unwrap();
        let own = shared_agent().get_principal().unwrap().to_text();
        for id in ["aaaaa-aa", "2vxsx-fae", own.as_str()] {
            let mut args = shared_args("/tmp", keys_file);
            args[7] = id;
            let Err(e) = setup(&args) else {
                panic!("{id} was accepted");
            };
            assert_eq!(
                e.to_string(),
                format!("MCP session canister ID is not a canister ID: {id}")
            );
        }
    }

    #[test]
    fn test_setup_fleet() {
        let dir = tempfile::tempdir().unwrap();
        let keys_file = dir.path().join("keys");
        let keys_file = keys_file.to_str().unwrap();
        std::fs::write(keys_file, format!("1:{KEY_1}")).unwrap();

        let fleet_args = |peers: &'static str, own: &'static str| {
            let mut args = shared_args("/tmp", keys_file);
            args.extend([
                "--mcp-deploy-peers",
                peers,
                "--mcp-deploy-self",
                own,
                "--mcp-deploy-peer-listen",
                "127.0.0.1:8443",
            ]);
            args
        };
        let setup = |args: &[&str]| {
            let cli = parse_cli(args).unwrap();
            let shared = setup_shared_sessions(&cli.mcp, shared_agent(), &Registry::new())?;
            setup_fleet(&cli.mcp, Some(&shared), "https://mcp.example.com")
        };

        // No fleet without the peers
        assert!(setup(&shared_args("/tmp", keys_file)).unwrap().is_none());

        let fleet = setup(&fleet_args(PEERS, "gw-b")).unwrap().unwrap();
        assert_eq!(fleet.own(), "gw-b");
        assert_eq!(fleet.config().names(), ["gw-a", "gw-b"]);
        assert_eq!(fleet.config().listen, "127.0.0.1:8443".parse().unwrap());
        // There are only two gateways to hold the copies
        assert_eq!(fleet.config().copies, 3);
        assert_eq!(fleet.config().copies_in_effect(), 2);

        let mut args = fleet_args(PEERS, "gw-a");
        args.extend(["--mcp-deploy-upload-copies", "1"]);
        let fleet = setup(&args).unwrap().unwrap();
        assert_eq!(fleet.config().copies_in_effect(), 1);

        // The errors name the option that is at fault
        for (peers, own, error) in [
            ("gw-a", "gw-a", "invalid --mcp-deploy-peers: "),
            // The peers are reached over TLS only
            (
                "gw-a=http://127.0.0.1:8443",
                "gw-a",
                "invalid --mcp-deploy-peers: ",
            ),
            (
                "gw-a=https://127.0.0.1:8443,gw-a=https://127.0.0.2:8443",
                "gw-a",
                "invalid --mcp-deploy-peers: ",
            ),
            (
                "GW_A=https://127.0.0.1:8443",
                "gw-a",
                "invalid --mcp-deploy-peers: ",
            ),
            // This gateway must be among the peers
            (PEERS, "gw-c", "invalid --mcp-deploy-self: "),
        ] {
            let Err(e) = setup(&fleet_args(peers, own)) else {
                panic!("{peers} / {own} was accepted");
            };
            assert!(e.to_string().starts_with(error), "{e}");
        }

        // A fleet can't be set up without the shared sessions
        let cli = parse_cli(&fleet_args(PEERS, "gw-a")).unwrap();
        assert!(setup_fleet(&cli.mcp, None, "https://mcp.example.com").is_err());
    }

    /// A peer server that fails
    fn failing() -> JoinHandle<()> {
        tokio::spawn(async { panic!("the peer server has failed") })
    }

    #[tokio::test]
    async fn test_wait_for_shutdown() {
        const SHORT: Duration = Duration::from_millis(50);

        // Without a peer server it's just the shutdown that is waited for
        let token = CancellationToken::new();
        let mut wait = Box::pin(wait_for_shutdown(&token, None));
        assert!(timeout(SHORT, &mut wait).await.is_err());
        token.cancel();
        assert!(wait.await.is_none());

        // The peer server that still runs at the shutdown is given back to be closed
        let token = CancellationToken::new();
        let server = tokio::spawn(std::future::pending::<()>());
        let mut wait = Box::pin(wait_for_shutdown(&token, Some(server)));
        assert!(timeout(SHORT, &mut wait).await.is_err());
        token.cancel();
        let server = wait.await.expect("the peer server was not given back");
        assert!(!server.is_finished());
        server.abort();

        // The one that has ended or failed before that doesn't end the wait:
        // the MCP server has to be shut down in the same way when the time comes.
        for server in [tokio::spawn(async {}), failing()] {
            let token = CancellationToken::new();
            let mut wait = Box::pin(wait_for_shutdown(&token, Some(server)));
            assert!(timeout(SHORT, &mut wait).await.is_err());
            token.cancel();
            assert!(wait.await.is_none());
        }
    }

    #[tokio::test]
    async fn test_close_peer_server() {
        const LONG: Duration = Duration::from_secs(30);

        // The peer server that ends in time (or fails doing so) is only waited for
        let token = CancellationToken::new();
        let server = tokio::spawn(token.clone().cancelled_owned());
        token.cancel();
        close_peer_server(server, LONG).await;
        close_peer_server(failing(), LONG).await;

        // The one that doesn't is aborted: nothing that it holds is left behind
        let held = Arc::new(());
        let server = tokio::spawn({
            let held = held.clone();
            async move {
                std::future::pending::<()>().await;
                drop(held);
            }
        });
        assert_eq!(Arc::strong_count(&held), 2);
        close_peer_server(server, Duration::from_millis(50)).await;
        assert_eq!(Arc::strong_count(&held), 1);
    }

    #[tokio::test]
    async fn test_setup_mcp() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let state_dir = state_dir.to_str().unwrap();
        let agent = || Agent::builder().with_url("https://foo").build().unwrap();

        // Without the sharing there's no readiness route, it gets redirected as any other path
        let cli = parse_cli(&mcp_args(state_dir)).unwrap();
        let registry = Registry::new();
        let mut tasks = TaskManager::new();
        let state = setup_mcp(&cli.mcp, agent(), None, &registry, &mut tasks)
            .await
            .unwrap();
        assert_eq!(state.hostname, "mcp.example.com");
        let response = get(&state.router, READY_SHARED_PATH).await;
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
        let names = metric_names(&registry);
        assert!(names.iter().all(|x| !x.starts_with("imcp2_shared_")));
        assert!(names.iter().all(|x| x != "imcp2_deploy_peers_up"));
        // The state directory is locked while the server exists
        drop((state, tasks));

        // With the sharing & a fleet
        let keys_file = dir.path().join("keys");
        let keys_file = keys_file.to_str().unwrap();
        std::fs::write(keys_file, format!("2:{KEY_2}\n1:{KEY_1}\n")).unwrap();

        let mut args = shared_args(state_dir, keys_file);
        args.extend([
            "--mcp-deploy-peers",
            PEERS,
            "--mcp-deploy-self",
            "gw-a",
            // Any free port
            "--mcp-deploy-peer-listen",
            "127.0.0.1:0",
        ]);
        let cli = parse_cli(&args).unwrap();
        let registry = Registry::new();
        let mut tasks = TaskManager::new();
        let state = setup_mcp(
            &cli.mcp,
            agent(),
            Some(shared_agent()),
            &registry,
            &mut tasks,
        )
        .await
        .unwrap();

        // The metrics of the shared sessions & of the fleet are registered along with the rest
        let names = metric_names(&registry);
        for name in [
            "imcp2_build_info",
            "imcp2_shared_ready",
            "imcp2_deploy_peers_up",
        ] {
            assert!(names.iter().any(|x| x == name), "{name}: {names:?}");
        }

        // The canister can't be reached, so the gateway isn't ready to serve the shared sessions
        tasks.start();
        let response = get(&state.router, READY_SHARED_PATH).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], b"not ready\n");

        // The rest of the MCP hostname works as without the sharing
        let response = get(&state.router, "/.well-known/oauth-protected-resource/mcp").await;
        assert_eq!(response.status(), StatusCode::OK);
        let response = get(&state.router, "/foo").await;
        assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);

        // A canister that doesn't answer doesn't hold the shutdown
        timeout(Duration::from_secs(30), tasks.stop())
            .await
            .expect("MCP didn't stop in time");

        // The address of the fleet's listener that is taken fails the setup
        drop((state, tasks));
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let taken_addr = taken.local_addr().unwrap().to_string();
        let last = args.len() - 1;
        args[last] = &taken_addr;
        let cli = parse_cli(&args).unwrap();
        let Err(e) = setup_mcp(
            &cli.mcp,
            agent(),
            Some(shared_agent()),
            &Registry::new(),
            &mut TaskManager::new(),
        )
        .await
        else {
            panic!("an address in use was accepted");
        };
        assert!(
            e.to_string()
                .starts_with(&format!("unable to listen on {taken_addr}")),
            "{e}"
        );
    }
}
