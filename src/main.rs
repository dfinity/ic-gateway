#![deny(clippy::all)]
#![warn(clippy::pedantic)]
#![warn(clippy::nursery)]
#![allow(clippy::format_push_string)]
#![allow(clippy::redundant_closure_for_method_calls)]
#![allow(clippy::manual_string_new)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::type_complexity)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::similar_names)]
// False positive on `#[derive(new)]` (derive-new) since clippy 1.99
#![allow(clippy::redundant_field_names)]
// Needed for certain macros
#![recursion_limit = "256"]

use anyhow::{Context, Error};
use clap::Parser;
use tikv_jemallocator::Jemalloc;
use tracing::warn;

use crate::cli::Cli;

mod api;
mod cli;
mod core;
mod engine_domains;
mod log;
#[cfg(feature = "mcp")]
mod mcp;
mod metrics;
mod policy;
mod routing;
#[cfg(feature = "smtp")]
mod smtp;
#[cfg(any(test, feature = "bench"))]
pub mod test;
mod tls;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() -> Result<(), Error> {
    let cli = Cli::parse();
    let reload_handle = log::setup_logging(&cli.log).context("unable to setup logging")?;
    warn!("Env: {}, Hostname: {}", cli.misc.env, cli.misc.hostname);

    let threads = if let Some(v) = cli.misc.threads {
        v
    } else {
        std::thread::available_parallelism()
            .context("unable to get the number of CPUs")?
            .get()
    };

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(threads)
        .build()?
        .block_on(core::main(&cli, reload_handle))
}
