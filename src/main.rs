use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};
use clap_complete::Shell;
use oath::cli::{AuthLoginArgs, AuthLogoutArgs, GlobalArgs, print_completions};

use bank::client;
use bank::client::cli::bank_exit_code;
use bank::client::command::{
    artifact::{self, ArtifactAction},
    auth::{self, AuthCommand},
    cache::{self, CacheCommand},
    get_closure::{self, GetClosure},
    nix::{self, NixCommand},
    push::{self, Push},
    registry::{self, RegistryCommand},
    release::{self, ReleaseAction},
    system::{self, SystemCommand},
    r#use::{self, Use},
};
use bank::server::admin::{self, AdminCommand};
use bank::server::serve::{self, ServeArgs};

#[derive(Debug, Parser)]
#[command(
    name = "bank",
    version,
    about = "Universal Nix binary cache and artifact store server and CLI",
    propagate_version = true
)]
struct Cli {
    #[command(flatten)]
    global: GlobalArgs,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the Bank binary cache server.
    Serve(ServeArgs),
    /// Server administration utilities.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Authentication, profiles, tokens, and SSH keys.
    Auth {
        #[command(subcommand)]
        command: AuthCommand,
    },
    /// Manage caches and upstream binary caches.
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Nix store operations (push, watch-store, use, pins, objects).
    Nix {
        #[command(subcommand)]
        command: NixCommand,
    },
    /// Manage generic files and CI artifacts.
    Artifact {
        #[command(subcommand)]
        command: ArtifactAction,
    },
    /// Manage Git / Veco release assets and channel refs.
    Release {
        #[command(subcommand)]
        command: ReleaseAction,
    },
    /// Manage OCI images and Git LFS repositories.
    Registry {
        #[command(subcommand)]
        command: RegistryCommand,
    },
    /// System operations, garbage collection, stats, health, schema, and completions.
    System {
        #[command(subcommand)]
        command: SystemCommand,
    },

    #[command(hide = true)]
    Login(AuthLoginArgs),
    #[command(hide = true)]
    Logout(AuthLogoutArgs),
    #[command(hide = true)]
    Whoami,
    #[command(name = "gen-completions", hide = true)]
    GenCompletions { shell: Shell },
    #[command(hide = true)]
    Push(Push),
    #[command(hide = true)]
    Use(Use),
    #[command(hide = true)]
    GetClosure(GetClosure),
}

async fn run(cli: Cli) -> Result<()> {
    if let Command::GenCompletions { shell }
    | Command::System {
        command: SystemCommand::Completions { shell },
    } = cli.command
    {
        print_completions::<Cli>("bank", shell);
        return Ok(());
    }

    let g = &cli.global;
    match cli.command {
        Command::Serve(serve_args) => serve::run(g.config.clone(), serve_args).await,
        Command::Admin { command } => admin::run(g, command).await,
        Command::Auth { command } => {
            client::init_logging()?;
            auth::run(g, command).await
        }
        Command::Cache { command } => {
            client::init_logging()?;
            cache::run_command(g, command).await
        }
        Command::Nix { command } => {
            client::init_logging()?;
            nix::run(g, command).await
        }
        Command::Artifact { command } => {
            client::init_logging()?;
            artifact::run_action(g, command).await
        }
        Command::Release { command } => {
            client::init_logging()?;
            release::run_action(g, command).await
        }
        Command::Registry { command } => {
            client::init_logging()?;
            registry::run(g, command).await
        }
        Command::System { command } => {
            client::init_logging()?;
            system::run(g, command).await
        }
        Command::Login(args) => {
            client::init_logging()?;
            auth::run_login(g, &args).await
        }
        Command::Logout(args) => {
            client::init_logging()?;
            auth::run_logout(g, &args).await
        }
        Command::Whoami => {
            client::init_logging()?;
            auth::run_whoami(g).await
        }
        Command::Push(args) => {
            client::init_logging()?;
            push::run_args(g, args).await
        }
        Command::Use(args) => {
            client::init_logging()?;
            r#use::run_args(g, args).await
        }
        Command::GetClosure(args) => {
            client::init_logging()?;
            get_closure::run_args(g, args).await
        }
        Command::GenCompletions { .. } => unreachable!(),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    oath::tls::install_pq_crypto_provider();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = bank_exit_code(&err);
            eprintln!("error: {err:#}");
            ExitCode::from(code as u8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid_and_within_9_slot_budget() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();

        let visible: Vec<&str> = cmd
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| s.get_name())
            .collect();
        assert!(
            visible.len() <= 9,
            "bank visible top-level slots = {} ({visible:?})",
            visible.len()
        );
        assert_eq!(
            visible,
            vec![
                "serve", "admin", "auth", "cache", "nix", "artifact", "release", "registry",
                "system"
            ]
        );
    }

    #[test]
    fn hidden_compat_and_nixos_invocations_parse() {
        let cases: &[&[&str]] = &[
            &[
                "bank",
                "serve",
                "-f",
                "/etc/bank.toml",
                "--mode",
                "monolithic",
            ],
            &[
                "bank",
                "serve",
                "-f",
                "/etc/bank.toml",
                "--mode",
                "garbage-collector-once",
            ],
            &[
                "bank",
                "admin",
                "-f",
                "/etc/bank.toml",
                "make-token",
                "--sub",
                "halo-ui",
                "--validity",
                "3650d",
                "--admin",
                "--pull",
                "*",
                "--push",
                "*",
                "--delete",
                "*",
                "--create-cache",
                "*",
                "--configure-cache",
                "*",
                "--configure-cache-retention",
                "*",
                "--destroy-cache",
                "*",
            ],
            &["bank", "login", "prod", "https://bank.example.com"],
            &["bank", "logout", "--sso"],
            &["bank", "whoami", "--json"],
            &["bank", "gen-completions", "bash"],
            &["bank", "push", "public", "/nix/store/aaa-test"],
            &["bank", "use", "public"],
            &["bank", "get-closure", "/nix/store/aaa-test"],
            &[
                "bank", "auth", "ssh-key", "add", "laptop", "-", "--cache", "public", "--read",
                "--write",
            ],
            &["bank", "auth", "ssh-key", "ls", "--subject", "all"],
            &["bank", "cache", "rm", "dev", "--hard", "--no-confirm"],
            &["bank", "cache", "upstream", "show", "public", "1"],
            &[
                "bank",
                "cache",
                "upstream",
                "prewarm-status",
                "public",
                "1",
                "job-1",
            ],
            &["bank", "nix", "pin", "show", "public", "main"],
            &[
                "bank",
                "nix",
                "object",
                "rm-batch",
                "public",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ],
            &[
                "bank", "release", "ref", "show", "public", "acme/app", "latest",
            ],
            &[
                "bank",
                "registry",
                "oci",
                "referrers",
                "public",
                "acme/app",
                "sha256:abc",
            ],
            &["bank", "system", "health", "--json"],
        ];

        for argv in cases {
            Cli::try_parse_from(*argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
        }
    }

    #[test]
    fn cache_upstream_add_and_edit_do_not_hijack_global_url() {
        use bank::client::command::cache::{CacheCommand, UpstreamAction};

        let add_cli = Cli::try_parse_from([
            "bank",
            "cache",
            "upstream",
            "add",
            "public",
            "https://third-party.example",
        ])
        .unwrap();
        assert!(add_cli.global.url.is_none());
        match add_cli.command {
            Command::Cache {
                command: CacheCommand::Upstream(u),
            } => match u.action {
                UpstreamAction::Add { upstream_url, .. } => {
                    assert_eq!(upstream_url, "https://third-party.example");
                }
                other => panic!("unexpected upstream action: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }

        let edit_cli = Cli::try_parse_from([
            "bank",
            "cache",
            "upstream",
            "edit",
            "public",
            "1",
            "--upstream-url",
            "https://third-party.example",
        ])
        .unwrap();
        assert!(edit_cli.global.url.is_none());
        match edit_cli.command {
            Command::Cache {
                command: CacheCommand::Upstream(u),
            } => match u.action {
                UpstreamAction::Edit { upstream_url, .. } => {
                    assert_eq!(upstream_url.as_deref(), Some("https://third-party.example"));
                }
                other => panic!("unexpected upstream action: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }

        let both_cli = Cli::try_parse_from([
            "bank",
            "--url",
            "https://bank.example",
            "cache",
            "upstream",
            "edit",
            "public",
            "1",
            "--upstream-url",
            "https://third-party.example",
        ])
        .unwrap();
        assert_eq!(both_cli.global.url.as_deref(), Some("https://bank.example"));
        match both_cli.command {
            Command::Cache {
                command: CacheCommand::Upstream(u),
            } => match u.action {
                UpstreamAction::Edit { upstream_url, .. } => {
                    assert_eq!(upstream_url.as_deref(), Some("https://third-party.example"));
                }
                other => panic!("unexpected upstream action: {other:?}"),
            },
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
