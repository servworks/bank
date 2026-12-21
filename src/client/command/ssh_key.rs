use std::io::{self, Read};

use anyhow::{Context, Result, bail};
use clap::Subcommand;
use indexmap::IndexMap;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};

use crate::client::command::token::parse_cache_perm_specs;
use crate::client::config::api_client_for_global;
use crate::server::core::cache::CacheNamePattern;
use crate::server::token::pq::ServworksBankCachePerm;

#[derive(Debug, Subcommand)]
pub enum SshKeyAction {
    /// Register an OpenSSH public key (`-` reads from stdin).
    #[clap(alias = "create")]
    Add {
        name: String,
        pubkey_path: String,
        /// Grant admin privileges to tokens issued from this SSH key (requires admin).
        #[clap(long)]
        admin: bool,
        /// Target cache pattern(s) scoped by `--read`/`--write`/`--delete`.
        #[clap(long = "cache", value_name = "PATTERN")]
        cache: Vec<String>,
        /// Grant read/pull permission on `--cache` patterns (defaults to `*`).
        #[clap(long)]
        read: bool,
        /// Grant write/push permission on `--cache` patterns (defaults to `*`).
        #[clap(long)]
        write: bool,
        /// Grant delete permission on `--cache` patterns (defaults to `*`).
        #[clap(long)]
        delete: bool,
        /// Scoped cache permissions in `PATTERN:PERMS` form (e.g. `public:r,w`).
        #[clap(long = "caches", value_name = "CACHE:PERMS")]
        caches: Vec<String>,
        /// Raw JSON claims object for scoped SSH key permissions.
        #[clap(long = "claims-json", value_name = "JSON")]
        claims_json: Option<String>,
        /// Optional SSH key TTL in seconds.
        #[clap(long)]
        ttl_seconds: Option<u64>,
    },
    /// List registered SSH keys.
    #[clap(alias = "list")]
    Ls {
        /// Filter by subject (`<username>` or `all`; admin-only for other subjects).
        #[clap(long)]
        subject: Option<String>,
    },
    /// Remove a registered SSH key by ID.
    #[clap(alias = "delete", alias = "remove", alias = "revoke")]
    Rm { id: String },
}

pub async fn run_action(global: &GlobalArgs, action: SshKeyAction) -> Result<()> {
    let (_, api) = api_client_for_global(global).await?;

    match action {
        SshKeyAction::Add {
            name,
            pubkey_path,
            admin,
            cache,
            read,
            write,
            delete,
            caches,
            claims_json,
            ttl_seconds,
        } => {
            let public_key = if pubkey_path == "-" {
                let mut buf = String::new();
                io::stdin().read_to_string(&mut buf)?;
                buf.trim().to_string()
            } else {
                tokio::fs::read_to_string(&pubkey_path)
                    .await
                    .with_context(|| format!("Failed to read {pubkey_path}"))?
                    .trim()
                    .to_string()
            };
            if public_key.is_empty() {
                bail!("SSH public key is empty");
            }

            let mut combined: IndexMap<CacheNamePattern, ServworksBankCachePerm> =
                if caches.is_empty() {
                    IndexMap::new()
                } else {
                    parse_cache_perm_specs(&caches)?
                };

            let has_flag_scope = !cache.is_empty() || read || write || delete;
            if has_flag_scope {
                let targets: Vec<String> = if cache.is_empty() {
                    vec!["*".to_owned()]
                } else {
                    cache
                };
                let eff_read = read || (!write && !delete);
                for pat_raw in targets {
                    let pat = CacheNamePattern::new(pat_raw.trim().to_owned())
                        .map_err(|e| anyhow::anyhow!("invalid cache pattern {pat_raw:?}: {e}"))?;
                    let entry = combined.entry(pat).or_default();
                    entry.read |= eff_read;
                    entry.write |= write;
                    entry.delete |= delete;
                }
            }

            let parsed_caches = if combined.is_empty() {
                None
            } else {
                Some(combined)
            };

            let parsed_claims = match claims_json {
                Some(raw) => {
                    let val: Value = serde_json::from_str(&raw)
                        .with_context(|| format!("invalid JSON for --claims-json: {raw:?}"))?;
                    Some(val)
                }
                None => None,
            };

            let admin_opt = if admin { Some(true) } else { None };
            let created = api
                .add_ssh_key_with_options(
                    &name,
                    &public_key,
                    admin_opt,
                    parsed_caches,
                    parsed_claims,
                    ttl_seconds,
                )
                .await?;
            emit_output(global, &created, |fmt| {
                let mut rows = vec![
                    ("ID", created.id.clone()),
                    ("Name", created.name.clone()),
                    ("Subject", created.subject.clone()),
                    ("Admin", created.admin.to_string()),
                    ("Fingerprint", created.fingerprint.clone()),
                ];
                if let Some(ref exp) = created.expires_at {
                    rows.push(("Expires", exp.clone()));
                }
                print_kv(&rows, fmt);
            })
        }
        SshKeyAction::Ls { subject } => {
            let keys = api.list_ssh_keys(subject.as_deref()).await?;
            emit_output(global, &keys, |fmt| {
                let mut t =
                    Table::new(&["ID", "NAME", "SUBJECT", "ADMIN", "EXPIRES", "FINGERPRINT"]);
                for k in &keys {
                    t.row([
                        k.id.as_str(),
                        k.name.as_str(),
                        k.subject.as_str(),
                        if k.admin { "true" } else { "false" },
                        k.expires_at.as_deref().unwrap_or("-"),
                        k.fingerprint.as_str(),
                    ]);
                }
                t.print(fmt);
            })
        }
        SshKeyAction::Rm { id } => {
            api.revoke_ssh_key(&id).await?;
            let out = json!({ "deleted": true, "id": id });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Removed SSH key", id.clone())], fmt);
            })
        }
    }
}
