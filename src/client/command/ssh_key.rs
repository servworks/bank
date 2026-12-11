use std::io::{self, Read};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use crate::client::api::ApiClient;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Manage registered user SSH keys for `bank login --ssh`.
#[derive(Debug, Parser)]
pub struct SshKeyCmd {
    #[clap(subcommand)]
    pub action: SshKeyAction,
}

#[derive(Debug, Subcommand)]
pub enum SshKeyAction {
    /// Register an OpenSSH public key (`-` reads from stdin).
    Add {
        name: String,
        pubkey_path: String,
        #[clap(long)]
        json: bool,
    },
    /// List registered SSH keys.
    List {
        #[clap(long)]
        json: bool,
    },
    /// Revoke a registered SSH key by ID.
    Revoke {
        id: String,
        #[clap(long)]
        json: bool,
    },
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_ssh_key().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let (_, server) = config.resolve_server(opts.server.as_ref())?;
    let api = ApiClient::from_server_config(server)?;

    match &sub.action {
        SshKeyAction::Add {
            name,
            pubkey_path,
            json,
        } => {
            let public_key = if pubkey_path == "-" {
                let mut buf = String::new();
                io::stdin().read_to_string(&mut buf)?;
                buf.trim().to_string()
            } else {
                tokio::fs::read_to_string(pubkey_path)
                    .await
                    .with_context(|| format!("Failed to read {pubkey_path}"))?
                    .trim()
                    .to_string()
            };
            if public_key.is_empty() {
                bail!("SSH public key is empty");
            }
            let created = api.add_ssh_key(name, &public_key).await?;
            if *json {
                println!("{}", serde_json::to_string(&created)?);
            } else {
                println!(
                    "{}\t{}\t{}\t{}",
                    created.id, created.name, created.subject, created.fingerprint
                );
            }
        }
        SshKeyAction::List { json } => {
            let keys = api.list_ssh_keys().await?;
            if *json {
                println!("{}", serde_json::to_string(&keys)?);
            } else {
                for k in keys {
                    println!(
                        "{}\t{}\t{}\t{}\tadmin={}",
                        k.id, k.name, k.subject, k.fingerprint, k.admin
                    );
                }
            }
        }
        SshKeyAction::Revoke { id, json } => {
            api.revoke_ssh_key(id).await?;
            if *json {
                println!("{}", serde_json::json!({ "deleted": true, "id": id }));
            } else {
                println!("revoked {id}");
            }
        }
    }

    Ok(())
}
