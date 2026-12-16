use std::{
    fmt::Display,
    str::FromStr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Error, anyhow, bail};
use async_trait::async_trait;
use axum::{
    Router,
    extract::{Request, State},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Redirect, Response},
};
use candid::Principal;
use http::Uri;
use ic_bn_lib::{
    http::extract_authority,
    tasks::{Run, TaskManager},
};
use imcp2::{
    Agent, IiInstance, McpConfig, McpServer, auth_callbacks_router,
    deploy::{DeployConfig, PluginLimits},
    metrics::{Metrics, write_request_metrics},
};
use itertools::Itertools;
use prometheus::Registry;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tracing::warn;
use url::Url;

use crate::cli::McpCli;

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

struct McpWrapper(McpServer);

#[async_trait]
impl Run for McpWrapper {
    async fn run(&self, token: CancellationToken) -> Result<(), Error> {
        // Also starts the deploy sweeper
        self.0.spawn_session_reaper();
        token.cancelled().await;

        // Tell the running deploys to stop and give them a (bounded) time to answer
        // with the canisters they've created before the MCP transport is cancelled.
        self.0.deploys().stop();
        if !self.0.deploys().stopped().await {
            warn!("MCP: a deploy had not ended when the server stopped waiting for it");
        }

        self.0.shutdown();
        Ok(())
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

pub async fn middleware(
    State(state): State<Arc<McpState>>,
    request: Request,
    next: Next,
) -> Response {
    // If the request is for the MCP hostname, route it to the MCP router directly
    if let Some(authority) = extract_authority(&request)
        && authority.eq_ignore_ascii_case(&state.hostname)
    {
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
    })
}

/// Inject MCP routes into Router
pub fn setup_mcp(
    cli: &McpCli,
    agent: Agent,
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

    let config = McpConfig {
        agent,
        instance: ii_instance,
        public_url: cli
            .mcp_public_url
            .as_ref()
            .ok_or_else(|| anyhow!("MCP Public URL not specified"))?
            .to_string()
            .trim_end_matches('/')
            .into(),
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
    let mcp = McpServer::new(config).context("unable to set up MCP server")?;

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

    let router = Router::new()
        .nest_service(mcp.mcp_path(), mcp.mcp_router())
        .merge(mcp.well_known_router())
        .merge(mcp.root_well_known_router())
        .merge(auth_callbacks_router(&[&mcp]))
        .fallback(|uri: Uri| async move {
            // Preserve path & query of the original request
            let redirect_url = uri.query().map_or_else(
                || format!("{}{}", mcp_redirect_url, uri.path()),
                |query| format!("{}{}?{query}", mcp_redirect_url, uri.path()),
            );

            Redirect::permanent(&redirect_url)
        })
        .layer(from_fn_with_state(metrics.clone(), write_request_metrics));

    tasks.add("mcp", Arc::new(McpWrapper(mcp)));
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
}
