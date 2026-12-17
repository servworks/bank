use std::io::{self, Read};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use crate::client::api::ApiClient;
use crate::client::cli::Opts;
use crate::client::command::token::parse_cache_perm_specs;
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
        /// Grant admin privileges to tokens issued from this SSH key (requires admin).
        #[clap(long)]
        admin: bool,
        /// Scoped cache permissions in `PATTERN:PERMS` form (e.g. `public:r,w`).
        #[clap(long = "caches", value_name = "CACHE:PERMS")]
        caches: Vec<String>,
    },
    /// List registered SSH keys.
    List,
    /// Revoke a registered SSH key by ID.
    Revoke { id: String },
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_ssh_key().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let (_, server) = config.resolve_server(opts.server.as_ref())?;
    let api = ApiClient::from_server_config(server)?;
    let as_json = opts.json;

    match &sub.action {
        SshKeyAction::Add {
            name,
            pubkey_path,
            admin,
            caches,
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
            let parsed_caches = if caches.is_empty() {
                None
            } else {
                Some(parse_cache_perm_specs(caches)?)
            };
            let admin_opt = if *admin { Some(true) } else { None };
            let created = api
                .add_ssh_key_with_options(name, &public_key, admin_opt, parsed_caches)
                .await?;
            if as_json {
                println!("{}", serde_json::to_string(&created)?);
            } else {
                println!(
                    "{}\t{}\t{}\t{}",
                    created.id, created.name, created.subject, created.fingerprint
                );
            }
        }
        SshKeyAction::List => {
            let keys = api.list_ssh_keys().await?;
            if as_json {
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
        SshKeyAction::Revoke { id } => {
            api.revoke_ssh_key(id).await?;
            if as_json {
                println!("{}", serde_json::json!({ "deleted": true, "id": id }));
            } else {
                println!("revoked {id}");
            }
        }
    }

    Ok(())
}
