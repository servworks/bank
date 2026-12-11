use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand};

use crate::client::cache::ServerName;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Manage configured Bank servers.
#[derive(Debug, Parser)]
pub struct ServerCmd {
    #[clap(subcommand)]
    pub action: ServerAction,
}

#[derive(Debug, Subcommand)]
pub enum ServerAction {
    /// Set the default Bank server in client config.
    Use {
        /// Server name configured via `bank login`.
        name: ServerName,
    },
}

pub async fn run(opts: Opts) -> Result<()> {
    let cmd = opts.command.as_server().unwrap();
    match &cmd.action {
        ServerAction::Use { name } => {
            let mut config = Config::load_from(opts.config.as_deref())?;
            if !config.servers.contains_key(name) {
                return Err(anyhow!("Server \"{}\" does not exist", name.as_str()));
            }
            {
                let mut guard = config.as_mut();
                guard.default_server = Some(name.clone());
            }
            eprintln!("Default server set to \"{}\"", name.as_str());
            Ok(())
        }
    }
}
