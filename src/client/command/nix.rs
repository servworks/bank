use anyhow::Result;
use clap::Subcommand;
use oath::cli::GlobalArgs;

use crate::client::command::object::{self, ObjectAction};
use crate::client::command::pin::{self, PinAction};
use crate::client::command::push::{self, Push};
use crate::client::command::r#use::{self, Use};
use crate::client::command::watch_store::{self, WatchStore};

#[derive(Debug, Subcommand)]
pub enum NixCommand {
    /// Push closures to a binary cache.
    Push(Push),
    /// Watch the Nix store for new paths and upload them to a binary cache.
    WatchStore(WatchStore),
    /// Configure Nix to use a binary cache.
    Use(Use),
    /// Manage Nix store-path pins on a Bank cache.
    Pin {
        #[command(subcommand)]
        action: PinAction,
    },
    /// Browse, inspect, delete, and prune Nix binary cache objects.
    Object {
        #[command(subcommand)]
        action: ObjectAction,
    },
}

pub async fn run(global: &GlobalArgs, command: NixCommand) -> Result<()> {
    match command {
        NixCommand::Push(args) => push::run_args(global, args).await,
        NixCommand::WatchStore(args) => watch_store::run_args(global, args).await,
        NixCommand::Use(args) => r#use::run_args(global, args).await,
        NixCommand::Pin { action } => pin::run_action(global, action).await,
        NixCommand::Object { action } => object::run_action(global, action).await,
    }
}
