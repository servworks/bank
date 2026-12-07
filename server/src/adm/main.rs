mod command;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use enum_as_inner::EnumAsInner;

use attic_server::config;
use command::inspect::{self, CacheCmd, ObjectCmd, StatsCmd};
use command::make_token::{self, MakeToken};

/// Attic server administration utilities.
#[derive(Debug, Parser)]
#[clap(version, author = "Zhaofeng Li <hello@zhaofeng.li>")]
#[clap(propagate_version = true)]
pub struct Opts {
    /// Path to the config file.
    #[clap(short = 'f', long, global = true)]
    config: Option<PathBuf>,

    /// The sub-command.
    #[clap(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, EnumAsInner)]
pub enum Command {
    MakeToken(MakeToken),
    /// Inspect caches.
    Cache(CacheCmd),
    /// Inspect, delete, or prune cached store paths.
    Object(ObjectCmd),
    /// Show chunk and NAR storage statistics.
    Stats(StatsCmd),
}

#[tokio::main]
async fn main() -> Result<()> {
    let opts = Opts::parse();
    let config = config::load_config(opts.config.as_deref(), false).await?;

    match opts.command {
        Command::MakeToken(_) => make_token::run(config, opts).await?,
        Command::Cache(cmd) => inspect::run_cache(config, cmd).await?,
        Command::Object(cmd) => inspect::run_object(config, cmd).await?,
        Command::Stats(cmd) => inspect::run_stats(config, cmd).await?,
    }

    Ok(())
}
