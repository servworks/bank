//! Client CLI subcommand dispatcher.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use enum_as_inner::EnumAsInner;

use crate::client::cache::ServerName;
use crate::client::command::artifact::{self, ArtifactCmd};
use crate::client::command::cache::{self, Cache};
use crate::client::command::get_closure::{self, GetClosure};
use crate::client::command::login::{self, Login};
use crate::client::command::pin::{self, PinCmd};
use crate::client::command::push::{self, Push};
use crate::client::command::release::{self, ReleaseCmd};
use crate::client::command::server::{self, ServerCmd};
use crate::client::command::ssh_key::{self, SshKeyCmd};
use crate::client::command::r#use::{self, Use};
use crate::client::command::watch_store::{self, WatchStore};
use crate::client::command::whoami::{self, Whoami};

#[derive(Debug, Parser)]
#[clap(version)]
#[clap(propagate_version = true)]
pub struct Opts {
    #[clap(short = 'f', long, global = true)]
    pub config: Option<PathBuf>,

    #[clap(long, global = true)]
    pub server: Option<ServerName>,

    #[clap(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand, EnumAsInner)]
pub enum Command {
    Login(Login),
    Use(Use),
    Server(ServerCmd),
    Whoami(Whoami),
    SshKey(SshKeyCmd),
    Push(Push),
    Cache(Cache),
    Artifact(ArtifactCmd),
    Release(ReleaseCmd),
    Pin(PinCmd),
    WatchStore(WatchStore),

    #[clap(hide = true)]
    GetClosure(GetClosure),
}

pub async fn dispatch(opts: Opts) -> Result<()> {
    match opts.command {
        Command::Login(_) => login::run(opts).await,
        Command::Use(_) => r#use::run(opts).await,
        Command::Server(_) => server::run(opts).await,
        Command::Whoami(_) => whoami::run(opts).await,
        Command::SshKey(_) => ssh_key::run(opts).await,
        Command::Push(_) => push::run(opts).await,
        Command::Cache(_) => cache::run(opts).await,
        Command::Artifact(_) => artifact::run(opts).await,
        Command::Release(_) => release::run(opts).await,
        Command::Pin(_) => pin::run(opts).await,
        Command::WatchStore(_) => watch_store::run(opts).await,
        Command::GetClosure(_) => get_closure::run(opts).await,
    }
}
