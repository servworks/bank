use std::env;
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

use bank::client;
use bank::client::cache::ServerName;
use bank::client::command::{
    api::ApiCmd, artifact::ArtifactCmd, cache::Cache, gc::GcCmd, get_closure::GetClosure,
    lfs::LfsCmd, login::Login, object::ObjectCmd, oci::OciCmd, pin::PinCmd, push::Push,
    release::ReleaseCmd, server::ServerCmd, ssh_key::SshKeyCmd, stats::StatsCmd, token::TokenCmd,
    r#use::Use, watch_store::WatchStore, whoami::Whoami,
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

    /// Emit machine-readable JSON output where supported.
    #[clap(long, global = true)]
    json: bool,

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
    Object(ObjectCmd),
    Artifact(ArtifactCmd),
    Release(ReleaseCmd),
    Oci(OciCmd),
    Lfs(LfsCmd),
    Token(TokenCmd),
    Gc(GcCmd),
    Stats(StatsCmd),
    Pin(PinCmd),
    Api(ApiCmd),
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
    let json = opts.json;
    match opts.command {
        Command::Serve(serve_args) => serve::run(opts.config, serve_args).await,
        Command::Admin { command } => admin::run(opts.config, json, command).await,
        Command::Login(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Login(cmd),
            )
            .await
        }
        Command::Use(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Use(cmd),
            )
            .await
        }
        Command::Server(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Server(cmd),
            )
            .await
        }
        Command::Whoami(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Whoami(cmd),
            )
            .await
        }
        Command::SshKey(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::SshKey(cmd),
            )
            .await
        }
        Command::Push(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Push(cmd),
            )
            .await
        }
        Command::Cache(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Cache(cmd),
            )
            .await
        }
        Command::Object(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Object(cmd),
            )
            .await
        }
        Command::Artifact(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Artifact(cmd),
            )
            .await
        }
        Command::Release(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Release(cmd),
            )
            .await
        }
        Command::Oci(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Oci(cmd),
            )
            .await
        }
        Command::Lfs(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Lfs(cmd),
            )
            .await
        }
        Command::Token(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Token(cmd),
            )
            .await
        }
        Command::Gc(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Gc(cmd),
            )
            .await
        }
        Command::Stats(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Stats(cmd),
            )
            .await
        }
        Command::Pin(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Pin(cmd),
            )
            .await
        }
        Command::Api(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::Api(cmd),
            )
            .await
        }
        Command::WatchStore(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
                client::cli::Command::WatchStore(cmd),
            )
            .await
        }
        Command::GetClosure(cmd) => {
            client::init_logging()?;
            client::run_command(
                opts.config,
                opts.server,
                json,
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
