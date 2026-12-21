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
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    Ok(())
}
