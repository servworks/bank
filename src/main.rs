use std::env;
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

use attic::client;
use attic::client::command::{
    cache::Cache, get_closure::GetClosure, login::Login, push::Push, r#use::Use,
    watch_store::WatchStore,
};
use attic::server::admin::{self, AdminCommand};
use attic::server::serve::{self, ServeArgs};

#[derive(Debug, Parser)]
#[clap(version, about = "Nix binary cache server and CLI")]
#[clap(propagate_version = true)]
struct Opts {
    /// Path to the server config file (for `serve` and `admin`).
    #[clap(short = 'f', long, global = true)]
    config: Option<PathBuf>,

    #[clap(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the Attic binary cache server.
    Serve(ServeArgs),
    /// Server administration utilities.
    Admin {
        #[clap(subcommand)]
        command: AdminCommand,
    },
    Login(Login),
    Use(Use),
    Push(Push),
    Cache(Cache),
    WatchStore(WatchStore),
    #[clap(hide = true)]
    GetClosure(GetClosure),
}

#[tokio::main]
async fn main() -> Result<()> {
    if let Some("gen-completions") = env::args().nth(1).as_deref() {
        return gen_completions(env::args().nth(2));
    }

    let opts = Opts::parse();
    match opts.command {
        Command::Serve(serve_args) => serve::run(opts.config, serve_args).await,
        Command::Admin { command } => admin::run(opts.config, command).await,
        Command::Login(cmd) => {
            client::init_logging()?;
            client::run_command(client::cli::Command::Login(cmd)).await
        }
        Command::Use(cmd) => {
            client::init_logging()?;
            client::run_command(client::cli::Command::Use(cmd)).await
        }
        Command::Push(cmd) => {
            client::init_logging()?;
            client::run_command(client::cli::Command::Push(cmd)).await
        }
        Command::Cache(cmd) => {
            client::init_logging()?;
            client::run_command(client::cli::Command::Cache(cmd)).await
        }
        Command::WatchStore(cmd) => {
            client::init_logging()?;
            client::run_command(client::cli::Command::WatchStore(cmd)).await
        }
        Command::GetClosure(cmd) => {
            client::init_logging()?;
            client::run_command(client::cli::Command::GetClosure(cmd)).await
        }
    }
}

fn gen_completions(shell: Option<String>) -> Result<()> {
    let shell: Shell = shell
        .ok_or_else(|| anyhow!("Must specify a shell."))?
        .parse()
        .map_err(|e: String| anyhow!("{e}"))?;
    clap_complete::generate(shell, &mut Opts::command(), "attic", &mut std::io::stdout());
    Ok(())
}
