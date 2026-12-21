pub mod command;

use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, emit_output, print_kv};
use serde_json::json;

use crate::server::{config, gc, run_migrations};
use command::inspect::{self, CacheCmd, ObjectCmd, StatsCmd};
use command::make_token::{self, MakeToken};
use command::token::{self, TokenAction, TokenCmd};

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Generate, create, list, or revoke PQ JWS tokens.
    Token(TokenCmd),
    /// Generate a new token (legacy alias for `token create`).
    #[clap(hide = true)]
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

pub async fn run(global: &GlobalArgs, command: AdminCommand) -> Result<()> {
    if let AdminCommand::Token(TokenCmd {
        action: TokenAction::Keygen { alg, out },
    }) = command
    {
        return token::run_keygen(global, alg, out);
    }

    let config = config::load_config(global.config.as_deref(), false).await?;

    match command {
        AdminCommand::Token(cmd) => token::run(config, cmd.action, global).await?,
        AdminCommand::MakeToken(cmd) => make_token::run(config, cmd, global).await?,
        AdminCommand::Cache(cmd) => inspect::run_cache(config, cmd, global).await?,
        AdminCommand::Object(cmd) => inspect::run_object(config, cmd, global).await?,
        AdminCommand::Stats(cmd) => inspect::run_stats(config, cmd, global).await?,
        AdminCommand::Db {
            command: DbCommand::Migrate,
        } => {
            run_migrations(config).await?;
            let out = json!({ "migrated": true });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Status", "migrations applied".to_owned())], fmt);
            })?;
        }
        AdminCommand::Gc => {
            gc::run_garbage_collection_once(config).await?;
            let out = json!({ "gc": "ok" });
            emit_output(global, &out, |fmt| {
                print_kv(&[("GC", "completed".to_owned())], fmt);
            })?;
        }
        AdminCommand::CheckConfig => {
            let out = json!({ "valid": true });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Config", "valid".to_owned())], fmt);
            })?;
        }
    }

    Ok(())
}
