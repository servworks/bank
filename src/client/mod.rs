pub mod api;
pub mod cache;
pub mod cli;
pub mod command;
pub mod config;
pub mod nix_config;
pub mod nix_netrc;
pub mod push;
pub mod version;

use anyhow::Result;

pub fn init_logging() -> Result<()> {
    tracing_subscriber::fmt::init();
    Ok(())
}

pub async fn run_command(command: cli::Command) -> Result<()> {
    let opts = cli::Opts { command };
    cli::dispatch(opts).await
}
