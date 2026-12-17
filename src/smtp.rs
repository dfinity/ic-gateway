use std::{sync::Arc, time::Duration};

use anyhow::Context;
use async_trait::async_trait;
use ic_bn_lib::{
    SerializeOption,
    custom_domains::LooksUpCustomDomain,
    http::Client,
    ic_agent::Agent,
    mail_auth::{
        MessageAuthenticator,
        hickory_resolver::config::{ResolverConfig, ResolverOpts},
    },
    smtp::{
        self, DeliveryError, EmailMessage, MessageError, ProtocolError, ReceivesSmtpNotifications,
        SessionMeta,
        ic::{
            self, DestCanister, ReceivesIcSmtpNotifications, delivery_agent::IcSmtpDeliveryAgent,
            upload::IcSmtpUploadConfig,
        },
        inbound::{SessionConfig, SessionError, SessionTlsMode},
        server::Server,
    },
    tasks::TaskManager,
    vector::{
        VectorOptions,
        client::{Metrics, Vector},
    },
};
use prometheus::Registry;
use rustls::ServerConfig;
use serde_json::json;
use time::OffsetDateTime;

use crate::{
    Cli,
    core::{ENV, HOSTNAME},
};

#[derive(Debug)]
struct SmtpNotificationHandler {
    env: String,
    hostname: String,
    vector: Arc<Vector>,
}

impl SmtpNotificationHandler {
    pub fn new(vector: Arc<Vector>) -> Self {
        let env = ENV.get().unwrap().clone();
        let hostname = HOSTNAME.get().unwrap().clone();

        Self {
            env,
            hostname,
            vector,
        }
    }
}

#[async_trait]
impl ReceivesSmtpNotifications for SmtpNotificationHandler {
    async fn notify_message(
        &self,
        meta: SessionMeta,
        message: Arc<EmailMessage>,
        latency: Duration,
        error: Option<MessageError>,
    ) {
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();
        let error_type: &'static str = error.as_ref().map_or("", |x| x.into());

        let event = json!({
            "type": "message",
            "env": &self.env,
            "hostname": &self.hostname,
            "timestamp": timestamp,
            "message_id": message.id,
            "session_id": meta.id,
            "remote_addr": meta.remote_ip,
            "ehlo_hostname": meta.ehlo_hostname.serialize_or(""),
            "from": message.mail_from,
            "to": message.rcpt_to,
            "size": message.body.len(),
            "latency": latency.as_secs_f64(),
            "error_type": error_type,
            "error_details": error.serialize_or(""),
        });

        self.vector.send(event);
    }

    async fn notify_protocol_error(&self, meta: SessionMeta, error: ProtocolError) {
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();
        let error_type: &'static str = (&error).into();

        let event = json!({
            "type": "error",
            "env": &self.env,
            "hostname": &self.hostname,
            "timestamp": timestamp,
            "session_id": meta.id,
            "remote_addr": meta.remote_ip,
            "ehlo_hostname": &meta.ehlo_hostname.serialize_or(""),
            "error_type": error_type,
            "error_details": error,
        });

        self.vector.send(event);
    }

    async fn notify_session_finish(&self, meta: SessionMeta, error: Option<SessionError>) {
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();
        let (tls_version, tls_cipher, tls_handshake) =
            meta.tls_info
                .as_ref()
                .map_or(("", "", Duration::ZERO), |x| {
                    (
                        x.protocol.as_str().unwrap_or_default(),
                        x.cipher.as_str().unwrap_or_default(),
                        x.handshake_dur,
                    )
                });

        let error_type: &'static str = error.as_ref().map_or("", |x| x.into());

        let event = json!({
            "type": "session",
            "env": &self.env,
            "hostname": &self.hostname,
            "timestamp": timestamp,
            "session_id": meta.id,
            "remote_addr": meta.remote_ip,
            "ehlo_hostname": &meta.ehlo_hostname.serialize_or(""),
            "tls_version": tls_version,
            "tls_cipher": tls_cipher,
            "tls_handshake": tls_handshake.as_secs_f64(),
            "bytes_rx": meta.counters.bytes_rx,
            "bytes_tx": meta.counters.bytes_tx,
            "commands": meta.counters.commands,
            "errors": meta.counters.errors,
            "duration": meta.counters.started.elapsed().as_secs_f64(),
            "error_type": error_type,
            "error_details": error.serialize_or(""),
        });

        self.vector.send(event);
    }
}

#[async_trait]
impl ReceivesIcSmtpNotifications for SmtpNotificationHandler {
    async fn notify_ic_message(
        &self,
        meta: Arc<SessionMeta>,
        message: Arc<EmailMessage>,
        dest: DestCanister,
        latency: Duration,
        error: Option<DeliveryError>,
    ) {
        let timestamp = OffsetDateTime::now_utc().unix_timestamp();
        let error_type: &'static str = error.as_ref().map_or("", |x| x.into());

        let event = json!({
            "type": "ic_message",
            "env": &self.env,
            "hostname": &self.hostname,
            "timestamp": timestamp,
            "message_id": message.id,
            "session_id": meta.id,
            "remote_addr": meta.remote_ip,
            "ehlo_hostname": &meta.ehlo_hostname.serialize_or(""),
            "from": message.mail_from,
            "to": message.rcpt_to,
            "size": message.body.len(),
            "canister_id": dest.orig,
            "canister_id_smtp": dest.smtp,
            "custom_domain": dest.custom_domain,
            "latency": latency.as_secs_f64(),
            "error_type": error_type,
            "error_details": error.serialize_or(""),
        });

        self.vector.send(event);
    }
}

/// Sets up SMTP server
#[allow(clippy::too_many_arguments)]
pub fn setup_smtp_server(
    cli: &Cli,
    tls_config: Option<Arc<ServerConfig>>,
    ic_agent: Agent,
    http_client: Arc<dyn Client>,
    custom_domains: Arc<dyn LooksUpCustomDomain>,
    tasks: &mut TaskManager,
    registry: &Registry,
    vector_metrics: Metrics,
) -> Result<Option<Arc<Vector>>, anyhow::Error> {
    let mut cfg = SessionConfig::try_from(&cli.smtp_server)?;
    if let Some(v) = tls_config {
        if cli.smtp_server.smtp_server_tls_required {
            cfg.tls_mode = SessionTlsMode::Required(v);
        } else {
            cfg.tls_mode = SessionTlsMode::Allowed(v);
        }
    }

    let vector = if let Some(v) = &cli.smtp_server.smtp_server_vector_url {
        let mut opts =
            VectorOptions::try_from(&cli.log.vector).context("unable to parse Vector options")?;
        opts.url = v.clone();
        opts.user
            .clone_from(&cli.smtp_server.smtp_server_vector_user);
        opts.pass
            .clone_from(&cli.smtp_server.smtp_server_vector_pass);

        let vector = Arc::new(Vector::new_with_metrics(
            opts,
            http_client.clone(),
            "smtp",
            vector_metrics,
        ));

        Some(vector)
    } else {
        None
    };

    let notification_handler = vector.as_ref().map(|x| {
        let handler = Arc::new(SmtpNotificationHandler::new(x.clone()));
        cfg.notifications_handler = Some(handler.clone());

        handler as Arc<dyn ReceivesIcSmtpNotifications>
    });

    let authenticator =
        MessageAuthenticator::new(ResolverConfig::from(&cli.dns), ResolverOpts::from(&cli.dns))
            .context("unable to create SMTP Message Authenticator")?;

    let upload_cfg = IcSmtpUploadConfig::try_from(&cli.smtp_server)
        .context("unable to parse SMTP delivery options")?;

    let ic_delivery_agent = Arc::new(
        IcSmtpDeliveryAgent::new_with_agent(
            ic_agent,
            custom_domains,
            http_client,
            &cli.smtp_server.smtp_server_ic_base_domain,
            cli.smtp_server.smtp_server_canister_cache_ttl,
            cli.smtp_server.smtp_server_canister_cache_capacity,
            ic::Metrics::new(registry),
            notification_handler,
        )
        // Mail addressed to `<canister id>.<domain>` is only accepted for these domains
        .with_recipient_domains(
            cli.smtp_server
                .smtp_server_ic_recipient_domains
                .iter()
                .cloned(),
        )
        // The delivery calls' limits, sizes & timeouts, the agent's defaults otherwise
        .with_upload_config(upload_cfg),
    );

    cfg.authenticator = Arc::new(authenticator);
    cfg.delivery_agent = ic_delivery_agent.clone();
    cfg.recipient_resolver = ic_delivery_agent;

    let smtp_server = Server::new(
        cli.smtp_server.smtp_server_listen.unwrap(),
        cfg,
        smtp::Metrics::new(registry),
    )
    .context("unable to create SMTP server")?;
    tasks.add("smtp_server", Arc::new(smtp_server));

    Ok(vector)
}

#[cfg(test)]
mod test {
    use clap::Parser;

    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::parse_from(
            [
                "ic-gateway",
                "--smtp-server-listen",
                "127.0.0.1:25",
                "--smtp-server-hostname",
                "smtp.example.com",
            ]
            .iter()
            .chain(args),
        )
    }

    /// The SMTP server's options convert to the configs of the session and of the delivery
    /// agent, which are checked for consistency
    #[test]
    fn test_smtp_options() {
        let cli = parse(&[]);
        SessionConfig::try_from(&cli.smtp_server).unwrap();
        IcSmtpUploadConfig::try_from(&cli.smtp_server).unwrap();
        assert_eq!(
            cli.smtp_server.smtp_server_ic_recipient_domains,
            ["icp0.io", "ic0.app", "raw.icp0.io", "raw.ic0.app"]
                .map(|x| x.parse::<fqdn::FQDN>().unwrap())
        );

        let cli = parse(&[
            "--smtp-server-ic-upload-chunk-size",
            "512KB",
            "--smtp-server-ic-delivery-timeout",
            "2m",
        ]);
        let upload_cfg = IcSmtpUploadConfig::try_from(&cli.smtp_server).unwrap();
        assert_eq!(upload_cfg.chunk_size, 512 * 1024);
        assert_eq!(upload_cfg.delivery_timeout, Duration::from_secs(120));

        // Inconsistent ones are refused
        let cli = parse(&["--smtp-server-ic-upload-client-concurrency", "16"]);
        assert!(IcSmtpUploadConfig::try_from(&cli.smtp_server).is_err());
    }
}
