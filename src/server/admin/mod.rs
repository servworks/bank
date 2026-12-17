pub mod command;

use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;

use crate::server::{config, gc, run_migrations};
use command::inspect::{self, CacheCmd, ObjectCmd, StatsCmd};
use command::make_token::{self, MakeToken};
use command::token::{self, TokenAction, TokenCmd};

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Generate, create, list, or revoke PQ JWS tokens.
    Token(TokenCmd),
    /// Generate a new token (legacy alias for `token create`).
    MakeToken(MakeToken),
    /// Create, configure, inspect, or destroy caches.
    Cache(CacheCmd),
    /// Inspect, delete, or prune cached store paths.
    Object(ObjectCmd),
    /// Show chunk and NAR storage statistics.
    Stats(StatsCmd),
    /// Run database migrations.
    Db {
        #[clap(subcommand)]
        command: DbCommand,
    },
    /// Run garbage collection once.
    Gc,
    /// Validate server configuration.
    CheckConfig,
}

#[derive(Debug, Subcommand)]
pub enum DbCommand {
    Migrate,
}

pub async fn run(config_path: Option<PathBuf>, json: bool, command: AdminCommand) -> Result<()> {
    if let AdminCommand::Token(TokenCmd {
        action: TokenAction::Keygen { alg, out },
    }) = command
    {
        return token::run_keygen(alg, out);
    }

    let config = config::load_config(config_path.as_deref(), false).await?;

    match command {
        AdminCommand::Token(cmd) => token::run(config, cmd.action, json).await?,
        AdminCommand::MakeToken(cmd) => make_token::run(config, cmd).await?,
        AdminCommand::Cache(cmd) => inspect::run_cache(config, cmd, json).await?,
        AdminCommand::Object(cmd) => inspect::run_object(config, cmd, json).await?,
        AdminCommand::Stats(cmd) => inspect::run_stats(config, cmd, json).await?,
        AdminCommand::Db {
            command: DbCommand::Migrate,
        } => run_migrations(config).await?,
        AdminCommand::Gc => gc::run_garbage_collection_once(config).await?,
        AdminCommand::CheckConfig => println!("configuration is valid"),
    }

    Ok(())
}
