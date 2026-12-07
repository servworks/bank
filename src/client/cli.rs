//! Client CLI subcommand dispatcher.

use anyhow::Result;
use clap::{Parser, Subcommand};
use enum_as_inner::EnumAsInner;

use crate::client::command::cache::{self, Cache};
use crate::client::command::get_closure::{self, GetClosure};
use crate::client::command::login::{self, Login};
use crate::client::command::push::{self, Push};
use crate::client::command::r#use::{self, Use};
use crate::client::command::watch_store::{self, WatchStore};

#[derive(Debug, Parser)]
#[clap(version)]
#[clap(propagate_version = true)]
pub struct Opts {
    #[clap(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, EnumAsInner)]
pub enum Command {
    Login(Login),
    Use(Use),
    Push(Push),
    Cache(Cache),
    WatchStore(WatchStore),

    #[clap(hide = true)]
    GetClosure(GetClosure),
}

pub async fn dispatch(opts: Opts) -> Result<()> {
    match opts.command {
        Command::Login(_) => login::run(opts).await,
        Command::Use(_) => r#use::run(opts).await,
        Command::Push(_) => push::run(opts).await,
        Command::Cache(_) => cache::run(opts).await,
        Command::WatchStore(_) => watch_store::run(opts).await,
        Command::GetClosure(_) => get_closure::run(opts).await,
    }
}
