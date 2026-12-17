pub mod api;
pub mod cache;
pub mod cli;
pub mod command;
pub mod config;
pub mod nix_config;
pub mod nix_netrc;
pub mod push;
pub mod version;

use std::path::PathBuf;

use anyhow::Result;

use cache::ServerName;

pub fn init_logging() -> Result<()> {
    tracing_subscriber::fmt::init();
    Ok(())
}

pub async fn run_command(
    config: Option<PathBuf>,
    server: Option<ServerName>,
    json: bool,
    command: cli::Command,
) -> Result<()> {
    let opts = cli::Opts {
        config,
        server,
        json,
        command,
    };
    cli::dispatch(opts).await
}
