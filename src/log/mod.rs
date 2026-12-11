use std::{
    os::unix::net::UnixDatagram,
    sync::LazyLock,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Error};
use prometheus::IntCounter;
use serde::ser::{SerializeMap, Serializer as _};
use serde_json::Serializer;
use tracing::{Event, Level, Subscriber};
use tracing_serde::AsSerde;
use tracing_subscriber::{
    EnvFilter,
    fmt::layer,
    layer::{Context as TracingContext, Layer, SubscriberExt},
    registry::{LookupSpan, Registry},
    reload::{self, Handle},
};

use crate::cli::Log;

// The console layer needs `--cfg tokio_unstable` too, without it the crate is unused
#[cfg(all(feature = "tokio_console", not(tokio_unstable)))]
use console_subscriber as _;

// 1k is an average request log message which is a vast majority of log entries
const LOG_ENTRY_SIZE: usize = 1024;
const JOURNALD_PATH: &str = "/run/systemd/journal/socket";

/// EnvFilter suffix to suppress hickory_proto DNSSEC warnings (use with a level, e.g. `"warn,{this}"`).
pub const LOG_LEVEL_OVERRIDES: &str = "hickory_proto::dnssec=error";

/// Max size of the JSON message that we send to Journald as-is.
/// A datagram can't be larger than the socket's send buffer (`net.core.wmem_default`,
/// usually ~208KB), so keep well below that. Larger messages are replaced with
/// a truncated version that's explicitly marked as such.
const JOURNALD_MAX_MESSAGE_SIZE: usize = 64 * 1024;

/// How much of the original message to keep in the truncated one
const JOURNALD_TRUNCATED_PREFIX_SIZE: usize = 8 * 1024;

/// Counts the events that couldn't be sent to Journald.
/// Logging is set up before the metrics registry, so it's registered there later.
pub static JOURNALD_SEND_ERRORS: LazyLock<IntCounter> = LazyLock::new(|| {
    IntCounter::new(
        "log_journald_send_errors",
        "Number of log events that could not be sent to Journald",
    )
    .unwrap()
});

// Journald protocol helper functions, stolen from tracing-journald crate
fn put_value(buf: &mut Vec<u8>, value: &[u8]) {
    buf.extend_from_slice(&(value.len() as u64).to_le_bytes());
    buf.extend_from_slice(value);
    buf.push(b'\n');
}

fn put_field_wellformed(buf: &mut Vec<u8>, name: &str, value: &[u8]) {
    buf.extend_from_slice(name.as_bytes());
    buf.push(b'\n');
    put_value(buf, value);
}

fn put_priority(buf: &mut Vec<u8>, meta: &tracing_core::Metadata) {
    put_field_wellformed(
        buf,
        "PRIORITY",
        match *meta.level() {
            Level::ERROR => b"3",
            Level::WARN => b"4",
            Level::INFO => b"5",
            Level::DEBUG => b"6",
            Level::TRACE => b"7",
        },
    );
}

// Prepare the JSON-serialized message from a tracing event
fn event_to_json(event: &Event) -> Result<Vec<u8>, Error> {
    let mut msg = Vec::with_capacity(LOG_ENTRY_SIZE);
    let mut ser = Serializer::new(&mut msg);
    let mut ser = ser.serialize_map(None)?;

    // Set level/timestamp
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ser.serialize_entry("timestamp", &timestamp)?;
    ser.serialize_entry("level", &event.metadata().level().as_serde())?;

    // Set other fields
    let mut visitor = tracing_serde::SerdeMapVisitor::new(ser);
    event.record(&mut visitor);
    ser = visitor.take_serializer()?;

    // Finish serializing
    ser.end()?;

    Ok(msg)
}

/// Replaces a message that's too large to be sent to Journald with a smaller one that is
/// marked as truncated and carries the original size and the beginning of the original message.
/// The beginning holds the first fields of the event (e.g. the request id of an access log entry).
fn truncate_message(msg: &[u8], level: Level) -> Result<Vec<u8>, Error> {
    // Our messages are always UTF-8 since they're produced by serde_json
    let msg_str = std::str::from_utf8(msg).unwrap_or_default();
    let prefix = &msg_str[..msg_str.floor_char_boundary(JOURNALD_TRUNCATED_PREFIX_SIZE)];

    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let out = serde_json::to_vec(&serde_json::json!({
        "timestamp": timestamp,
        "level": level.as_str(),
        "truncated": true,
        "original_size": msg.len(),
        "message_prefix": prefix,
    }))?;

    Ok(out)
}

/// Builds the Journald datagram
fn journald_packet(meta: &tracing_core::Metadata, msg: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(msg.len() + 64);
    put_priority(&mut buf, meta);
    put_field_wellformed(&mut buf, "MESSAGE", msg);
    buf
}

// tracing_subscriber Layer implementation that logs the events to Journald in JSON format
struct JournaldLayer {
    socket: UnixDatagram,
}

impl JournaldLayer {
    fn new() -> Result<Self, Error> {
        let socket = UnixDatagram::unbound()?;
        socket.connect(JOURNALD_PATH)?;
        // Ping journald to check the connection
        socket.send(&[])?;
        Ok(Self { socket })
    }
}

impl<S> Layer<S> for JournaldLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_event(&self, event: &Event, _ctx: TracingContext<'_, S>) {
        // Do stuff in closure to simplify error handling
        let send = || -> Result<(), Error> {
            let mut msg = event_to_json(event)?;

            // Make sure the message fits into a datagram, otherwise it would be silently lost
            if msg.len() > JOURNALD_MAX_MESSAGE_SIZE {
                msg = truncate_message(&msg, *event.metadata().level())?;
            }

            // Send it
            self.socket.send(&journald_packet(event.metadata(), &msg))?;

            Ok(())
        };

        // We can't log the error since we're the logger, but make the failure observable
        if send().is_err() {
            JOURNALD_SEND_ERRORS.inc();
        }
    }
}

// Sets up logging
pub fn setup_logging(cli: &Log) -> Result<Handle<EnvFilter, Registry>, Error> {
    // Create an EnvFilter with the base log level and suppress hickory_proto DNSSEC warnings
    let env_filter = EnvFilter::new(format!("{},{}", cli.log_level, LOG_LEVEL_OVERRIDES));
    let (env_filter, reload_handle) = reload::Layer::new(env_filter);

    let journald_layer = if cli.log_journald {
        Some(
            JournaldLayer::new()
                .context("unable to setup Journald")?
                .boxed(),
        )
    } else {
        None
    };

    #[cfg(all(tokio_unstable, feature = "tokio_console"))]
    let tokio_console_layer = if cli.log_tokio_console {
        Some(console_subscriber::spawn())
    } else {
        None
    };

    let null_layer = if cli.log_null {
        Some(
            layer()
                .with_writer(std::io::sink)
                .json()
                .flatten_event(true)
                .boxed(),
        )
    } else {
        None
    };

    let stdout_layer = if cli.log_stdout {
        if cli.log_stdout_json {
            Some(layer().json().flatten_event(true).boxed())
        } else {
            Some(layer().boxed())
        }
    } else {
        None
    };

    let subscriber = Registry::default();

    #[cfg(tokio_unstable)]
    let subscriber = subscriber.with(tokio_console_layer);

    let subscriber = subscriber
        .with(env_filter)
        .with(journald_layer)
        .with(stdout_layer)
        .with(null_layer);

    tracing::subscriber::set_global_default(subscriber)
        .context("unable to set global subscriber")?;

    Ok(reload_handle)
}

#[cfg(test)]
mod test {
    use super::*;

    /// Parses the datagram back: returns the MESSAGE field
    #[cfg(target_os = "linux")]
    fn parse_packet(buf: &[u8]) -> Vec<u8> {
        let prio = b"PRIORITY\n";
        assert!(buf.starts_with(prio));
        let mut buf = &buf[prio.len()..];
        let len = usize::try_from(u64::from_le_bytes(buf[..8].try_into().unwrap())).unwrap();
        buf = &buf[8 + len + 1..];

        let msg = b"MESSAGE\n";
        assert!(buf.starts_with(msg));
        buf = &buf[msg.len()..];
        let len = usize::try_from(u64::from_le_bytes(buf[..8].try_into().unwrap())).unwrap();
        assert_eq!(buf.len(), 8 + len + 1);
        buf[8..8 + len].to_vec()
    }

    #[test]
    fn test_truncate_message() {
        // Multi-byte chars right at the cut point must not break it
        let big = format!(
            r#"{{"request_id":"abc","path":"{}"}}"#,
            "ä".repeat(JOURNALD_MAX_MESSAGE_SIZE)
        );
        assert!(big.len() > JOURNALD_MAX_MESSAGE_SIZE);

        let out = truncate_message(big.as_bytes(), Level::INFO).unwrap();
        assert!(out.len() < JOURNALD_TRUNCATED_PREFIX_SIZE + 1024);

        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["truncated"], true);
        assert_eq!(v["level"], "INFO");
        assert_eq!(v["original_size"], big.len());
        let prefix = v["message_prefix"].as_str().unwrap();
        assert!(prefix.starts_with(r#"{"request_id":"abc""#));
        assert!(prefix.len() <= JOURNALD_TRUNCATED_PREFIX_SIZE);
    }

    /// End-to-end through the layer: an oversized event still produces
    /// a (truncated) record instead of vanishing.
    /// Linux-only (like Journald): e.g. macOS limits Unix datagrams to 2KB by default.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_journald_layer_oversized_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sock");
        let server = UnixDatagram::bind(&path).unwrap();

        let socket = UnixDatagram::unbound().unwrap();
        socket.connect(&path).unwrap();
        let layer = JournaldLayer { socket };

        let subscriber = Registry::default().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(
                request_id = "req-1",
                header_user_agent = "x".repeat(300 * 1024)
            );
            tracing::info!(request_id = "req-2", path = "/small");
        });

        let mut buf = vec![0u8; 256 * 1024];

        // Oversized one: truncated & marked
        let n = server.recv(&mut buf).unwrap();
        assert!(n < JOURNALD_MAX_MESSAGE_SIZE);
        let msg = parse_packet(&buf[..n]);
        let v: serde_json::Value = serde_json::from_slice(&msg).unwrap();
        assert_eq!(v["truncated"], true);
        assert!(v["original_size"].as_u64().unwrap() > 300 * 1024);
        assert!(
            v["message_prefix"]
                .as_str()
                .unwrap()
                .contains(r#""request_id":"req-1""#)
        );

        // Small one: as-is
        let n = server.recv(&mut buf).unwrap();
        let msg = parse_packet(&buf[..n]);
        let v: serde_json::Value = serde_json::from_slice(&msg).unwrap();
        assert_eq!(v["request_id"], "req-2");
        assert_eq!(v["path"], "/small");
        assert!(v.get("truncated").is_none());
    }

    /// Send failures are counted instead of being silently dropped
    #[test]
    fn test_journald_layer_counts_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.sock");
        let server = UnixDatagram::bind(&path).unwrap();

        let socket = UnixDatagram::unbound().unwrap();
        socket.connect(&path).unwrap();
        let layer = JournaldLayer { socket };

        // The receiving end is gone
        drop(server);
        std::fs::remove_file(&path).unwrap();

        let before = JOURNALD_SEND_ERRORS.get();
        let subscriber = Registry::default().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(foo = "bar");
        });

        assert!(JOURNALD_SEND_ERRORS.get() > before);
    }
}
