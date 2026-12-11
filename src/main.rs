use std::env;
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

use bank::client;
use bank::client::cache::ServerName;
use bank::client::command::{
    artifact::ArtifactCmd, cache::Cache, get_closure::GetClosure, login::Login, pin::PinCmd,
    push::Push, release::ReleaseCmd, server::ServerCmd, ssh_key::SshKeyCmd, r#use::Use,
    watch_store::WatchStore, whoami::Whoami,
};
use bank::server::admin::{self, AdminCommand};
use bank::server::serve::{self, ServeArgs};

#[derive(Debug, Parser)]
#[clap(
    version,
    about = "Universal Nix binary cache and artifact store server and CLI"
)]
#[clap(propagate_version = true)]
struct Opts {
    /// Path to config file (server config for `serve`/`admin`, client config for client commands).
    #[clap(short = 'f', long, global = true)]
    config: Option<PathBuf>,

    /// Server name override for client commands.
    #[clap(long, global = true)]
    server: Option<ServerName>,

    #[clap(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the Bank binary cache server.
    Serve(ServeArgs),
    /// Server administration utilities.
    Admin {
        #[clap(subcommand)]
        command: AdminCommand,
    },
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

#[tokio::main]
async fn main() -> Result<()> {
    oath::tls::install_pq_crypto_provider();

    if let Some("gen-completions") = env::args().nth(1).as_deref() {
        return gen_completions(env::args().nth(2));
    }

    let opts = Opts::parse();
    match opts.command {
        Command::Serve(serve_args) => serve::run(opts.config, serve_args).await,
        Command::Admin { command } => admin::run(opts.config, command).await,
        Command::Login(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::Login(cmd)).await
        }
        Command::Use(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::Use(cmd)).await
        }
        Command::Server(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::Server(cmd)).await
        }
        Command::Whoami(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::Whoami(cmd)).await
        }
        Command::SshKey(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::SshKey(cmd)).await
        }
        Command::Push(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::Push(cmd)).await
        }
        Command::Cache(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::Cache(cmd)).await
        }
        Command::Artifact(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                client::cli::Command::Artifact(cmd),
            )
            .await
        }
        Command::Release(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::Release(cmd)).await
        }
        Command::Pin(cmd) => {
            client::init_logging()?;
            client::run_command(opts.config, opts.server, client::cli::Command::Pin(cmd)).await
        }
        Command::WatchStore(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                client::cli::Command::WatchStore(cmd),
            )
            .await
        }
        Command::GetClosure(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                client::cli::Command::GetClosure(cmd),
            )
            .await
        }
    }
}

fn gen_completions(shell: Option<String>) -> Result<()> {
    let shell: Shell = shell
        .ok_or_else(|| anyhow!("Must specify a shell."))?
        .parse()
        .map_err(|e: String| anyhow!("{e}"))?;
    clap_complete::generate(shell, &mut Opts::command(), "bank", &mut std::io::stdout());
    Ok(())
}
