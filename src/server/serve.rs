use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, ValueEnum};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::spawn;
use tokio_util::sync::CancellationToken;
use tracing_error::ErrorLayer;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

use crate::server::{config, gc, run_api_server, run_migrations};

#[derive(Debug, Parser)]
pub struct ServeArgs {
    /// Socket address to listen on (overrides `listen` in config).
    #[clap(short = 'l', long)]
    pub listen: Option<SocketAddr>,

    /// Mode to run.
    #[clap(long, default_value = "monolithic")]
    pub mode: ServerMode,

    /// Enable tokio-console on its default port.
    #[clap(long)]
    pub tokio_console: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ServerMode {
    Monolithic,
    ApiServer,
    GarbageCollector,
    DbMigrations,
    GarbageCollectorOnce,
    CheckConfig,
}

pub async fn run(config_path: Option<PathBuf>, args: ServeArgs) -> Result<()> {
    init_logging(args.tokio_console);
    dump_version();

    let config =
        config::load_config(config_path.as_deref(), args.mode == ServerMode::Monolithic).await?;

    match args.mode {
        ServerMode::Monolithic => {
            run_migrations(config.clone()).await?;

            let shutdown = run_shutdown_handler();
            let gc_handle = spawn(gc::run_garbage_collection(config.clone(), shutdown.clone()));

            let api_server = run_api_server(args.listen, config.clone(), shutdown.clone()).await;

            shutdown.cancel();
            let _ = gc_handle.await;

            api_server?;
        }
        ServerMode::ApiServer => {
            let shutdown = run_shutdown_handler();
            run_api_server(args.listen, config, shutdown).await?;
        }
        ServerMode::GarbageCollector => {
            let shutdown = run_shutdown_handler();
            gc::run_garbage_collection(config.clone(), shutdown).await;
        }
        ServerMode::DbMigrations => {
            run_migrations(config).await?;
        }
        ServerMode::GarbageCollectorOnce => {
            gc::run_garbage_collection_once(config).await?;
        }
        ServerMode::CheckConfig => {}
    }

    Ok(())
}

fn run_shutdown_handler() -> CancellationToken {
    async fn wait_for_signal(shutdown: CancellationToken) {
        let mut sigterm = signal(SignalKind::terminate()).expect("Could not listen for SIGTERM");
        let mut sigint = signal(SignalKind::interrupt()).expect("Could not listen for SIGINT");

        tokio::select! {
            _ = sigterm.recv() => {
                eprintln!("Received SIGTERM, exiting gracefully...");
            }
            _ = sigint.recv() => {
                eprintln!("Received SIGINT, exiting gracefully...");
            }
            _ = shutdown.cancelled() => {
                return;
            }
        }

        shutdown.cancel();
    }

    let shutdown = CancellationToken::new();

    spawn({
        let shutdown = shutdown.clone();
        async move {
            wait_for_signal(shutdown).await;
        }
    });

    shutdown
}

fn init_logging(tokio_console: bool) {
    let env_filter = EnvFilter::from_default_env();
    let fmt_layer = tracing_subscriber::fmt::layer().with_filter(env_filter);
    let error_layer = ErrorLayer::default();

    let console_layer = if tokio_console {
        let (layer, server) = console_subscriber::ConsoleLayer::new();
        spawn(server.serve());
        Some(layer)
    } else {
        None
    };

    tracing_subscriber::registry()
        .with(fmt_layer)
        .with(error_layer)
        .with(console_layer)
        .init();
}

fn dump_version() {
    if env::var("ATTIC_DUMP_VERSION").is_ok() {
        eprintln!("attic {}", env!("CARGO_PKG_VERSION"));
    }
}
