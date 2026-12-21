use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use humantime::Duration;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use oath::token::{pubkey_path_for, write_secret_file};
use sea_orm::ActiveValue::Set;
use sea_orm::{Database, DatabaseConnection, EntityTrait, QueryOrder};
use serde::Serialize;
use serde_json::json;
use tempfile::NamedTempFile;

use crate::server::access::Token;
use crate::server::api::v1::auth::serialize_token_permissions;
use crate::server::config::Config;
use crate::server::core::cache::CacheNamePattern;
use crate::server::database::entity::token::{self, Entity as TokenEntity};
use crate::server::token::pq::{self, TokenAlg};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum KeyAlgArg {
    Hs512,
    Mldsa65,
}

impl From<KeyAlgArg> for TokenAlg {
    fn from(arg: KeyAlgArg) -> Self {
        match arg {
            KeyAlgArg::Hs512 => TokenAlg::Hs512,
            KeyAlgArg::Mldsa65 => TokenAlg::MlDsa65,
        }
    }
}

#[derive(Debug, Parser)]
pub struct TokenCmd {
    #[clap(subcommand)]
    pub action: TokenAction,
}

#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// Generate HS512 or ML-DSA-65 key material.
    Keygen {
        #[clap(long, value_enum, default_value = "hs512")]
        alg: KeyAlgArg,
        #[clap(long)]
        out: Option<PathBuf>,
    },
    /// Create a signed PQ JWS token and record its `jti` in the database ledger.
    Create(Box<TokenCreateArgs>),
    /// List recorded and revoked tokens from the database ledger.
    #[clap(alias = "list")]
    Ls,
    /// Revoke a token by `jti` (inserts a tombstone even for externally minted `jti`s).
    #[clap(alias = "rm", alias = "delete")]
    Revoke { jti: String },
}

#[derive(Debug, Parser)]
pub struct TokenCreateArgs {
    /// Signing algorithm override (`hs512` or `mldsa65`).
    #[clap(long, value_enum)]
    pub alg: Option<KeyAlgArg>,

    /// Subject (`sub`) of the token.
    #[clap(long)]
    pub sub: String,

    /// Human-friendly token label stored in the ledger.
    #[clap(long)]
    pub name: Option<String>,

    /// Token validity period (e.g., "30d", "1y", "12h").
    #[clap(long, alias = "ttl", default_value = "30d")]
    pub validity: Duration,

    /// Grant full administrative privileges (`admin: true`).
    #[clap(long)]
    pub admin: bool,

    /// Print the unsigned claims JSON without signing.
    #[clap(long)]
    pub dump_claims: bool,

    /// Cache pattern granted read/pull permission.
    #[clap(long = "read", alias = "pull", value_name = "PATTERN")]
    pub pull_patterns: Vec<CacheNamePattern>,

    /// Cache pattern granted write/push permission.
    #[clap(long = "write", alias = "push", value_name = "PATTERN")]
    pub push_patterns: Vec<CacheNamePattern>,

    /// Cache pattern granted object delete permission.
    #[clap(long = "delete", value_name = "PATTERN")]
    pub delete_patterns: Vec<CacheNamePattern>,

    /// Cache pattern granted create-cache permission.
    #[clap(long = "create-cache", value_name = "PATTERN")]
    pub create_cache_patterns: Vec<CacheNamePattern>,

    /// Cache pattern granted configure-cache permission.
    #[clap(long = "configure-cache", value_name = "PATTERN")]
    pub configure_cache_patterns: Vec<CacheNamePattern>,

    /// Cache pattern granted configure-cache-retention permission.
    #[clap(long = "configure-cache-retention", value_name = "PATTERN")]
    pub configure_cache_retention_patterns: Vec<CacheNamePattern>,

    /// Cache pattern granted destroy-cache permission.
    #[clap(long = "destroy-cache", value_name = "PATTERN")]
    pub destroy_cache_patterns: Vec<CacheNamePattern>,
}

#[derive(Serialize)]
struct TokenListItem {
    jti: String,
    name: String,
    subject: String,
    expires_at: Option<String>,
    revoked: bool,
    created_at: String,
}

#[derive(Serialize)]
struct TokenCreateOutput {
    token: String,
    jti: String,
    alg: String,
    sub: String,
    expires_at: i64,
}

#[derive(Serialize)]
struct TokenRevokeOutput {
    jti: String,
    revoked: bool,
}

fn write_atomic_file(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(mode))?;
    tmp.write_all(content)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| anyhow!("failed to persist {}: {}", path.display(), e.error))?;
    Ok(())
}

/// Runs `bank admin token keygen` without requiring a server config file.
pub fn run_keygen(global: &GlobalArgs, alg: KeyAlgArg, out: Option<PathBuf>) -> Result<()> {
    match alg {
        KeyAlgArg::Hs512 => {
            let secret = pq::keygen_hs512();
            if let Some(path) = out {
                write_secret_file(&path, &secret)?;
                let val = json!({
                    "alg": pq::ALG_HS512,
                    "path": path.display().to_string(),
                });
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Alg", pq::ALG_HS512.to_owned()),
                            ("Secret", path.display().to_string()),
                        ],
                        fmt,
                    );
                })?;
            } else if global.is_json() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "alg": pq::ALG_HS512,
                        "secret": secret,
                    }))?
                );
            } else {
                println!("{secret}");
            }
        }
        KeyAlgArg::Mldsa65 => {
            let (seed, pubkey) = pq::keygen_mldsa65();
            if let Some(path) = out {
                let pub_path = pubkey_path_for(&path);
                write_secret_file(&path, &seed)?;
                write_atomic_file(&pub_path, format!("{pubkey}\n").as_bytes(), 0o644)?;
                let val = json!({
                    "alg": pq::ALG_MLDSA65,
                    "secret_path": path.display().to_string(),
                    "pubkey_path": pub_path.display().to_string(),
                });
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Alg", pq::ALG_MLDSA65.to_owned()),
                            ("Secret", path.display().to_string()),
                            ("Public key", pub_path.display().to_string()),
                        ],
                        fmt,
                    );
                })?;
            } else {
                let val = json!({
                    "alg": pq::ALG_MLDSA65,
                    "secret": seed,
                    "pubkey": pubkey,
                });
                emit_output(global, &val, |fmt| {
                    print_kv(
                        &[
                            ("Alg", pq::ALG_MLDSA65.to_owned()),
                            ("Secret", seed.clone()),
                            ("Public key", pubkey.clone()),
                        ],
                        fmt,
                    );
                })?;
            }
        }
    }
    Ok(())
}

macro_rules! grant_permissions {
    ($token:ident, $list:expr, $perm:ident) => {
        for pattern in $list {
            let perm = $token.get_or_insert_permission_mut(pattern.to_owned());
            perm.$perm = true;
        }
    };
}

pub fn build_token_from_args(args: &TokenCreateArgs) -> Result<Token> {
    let duration = ChronoDuration::from_std(args.validity.into())?;
    let exp = Utc::now()
        .checked_add_signed(duration)
        .ok_or_else(|| anyhow!("Expiry timestamp overflowed"))?;

    let mut token = Token::new(args.sub.to_owned(), &exp);
    token.set_admin(args.admin);

    grant_permissions!(token, &args.pull_patterns, pull);
    grant_permissions!(token, &args.push_patterns, push);
    grant_permissions!(token, &args.delete_patterns, delete);
    grant_permissions!(token, &args.create_cache_patterns, create_cache);
    grant_permissions!(token, &args.configure_cache_patterns, configure_cache);
    grant_permissions!(
        token,
        &args.configure_cache_retention_patterns,
        configure_cache_retention
    );
    grant_permissions!(token, &args.destroy_cache_patterns, destroy_cache);

    Ok(token)
}

#[allow(clippy::too_many_arguments)]
pub async fn record_token_in_db(
    db: &DatabaseConnection,
    jti: String,
    name: String,
    subject: String,
    expires_at: Option<DateTime<Utc>>,
    permissions_json: Option<String>,
    alg: Option<String>,
    created_by: Option<String>,
) -> Result<()> {
    TokenEntity::insert(token::ActiveModel {
        jti: Set(jti),
        name: Set(name),
        subject: Set(subject),
        expires_at: Set(expires_at),
        revoked: Set(false),
        created_at: Set(Utc::now()),
        permissions_json: Set(permissions_json),
        alg: Set(alg),
        created_by: Set(created_by),
        parent_jti: Set(None),
        last_used_at: Set(None),
    })
    .exec(db)
    .await?;
    Ok(())
}

pub async fn revoke_token_in_db(db: &DatabaseConnection, jti: &str) -> Result<()> {
    if let Some(existing) = TokenEntity::find_by_id(jti.to_string()).one(db).await? {
        TokenEntity::update(token::ActiveModel {
            jti: Set(existing.jti),
            revoked: Set(true),
            ..Default::default()
        })
        .exec(db)
        .await?;
    } else {
        TokenEntity::insert(token::ActiveModel {
            jti: Set(jti.to_string()),
            name: Set("revoked-external".to_string()),
            subject: Set("external".to_string()),
            expires_at: Set(None),
            revoked: Set(true),
            created_at: Set(Utc::now()),
            permissions_json: Set(None),
            alg: Set(None),
            created_by: Set(None),
            parent_jti: Set(None),
            last_used_at: Set(None),
        })
        .exec(db)
        .await?;
    }
    Ok(())
}

pub async fn run(config: Config, action: TokenAction, global: &GlobalArgs) -> Result<()> {
    match action {
        TokenAction::Keygen { alg, out } => run_keygen(global, alg, out),
        TokenAction::Create(args) => {
            let token = build_token_from_args(&args)?;
            if args.dump_claims {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&token.to_servworks_claims(
                        config.resolved_auth.issuer.as_deref(),
                        config.resolved_auth.audiences.as_ref(),
                    ))?
                );
                return Ok(());
            }

            let resolved = &config.resolved_auth;
            let (encoded, alg) = resolved.keys.sign(
                &token,
                args.alg.map(Into::into),
                resolved.issuer.as_deref(),
                resolved.audiences.as_ref(),
            )?;

            let jti = token
                .jti()
                .ok_or_else(|| anyhow!("generated token is missing jti claim"))?
                .to_string();
            let expires_at = DateTime::from_timestamp(token.expires_at_unix(), 0);
            let label = args.name.unwrap_or_else(|| args.sub.clone());
            let permissions_json = serialize_token_permissions(token.is_admin(), token.caches());

            let db = Database::connect(&config.database.url)
                .await
                .context("failed to connect to database")?;
            record_token_in_db(
                &db,
                jti.clone(),
                label,
                args.sub.clone(),
                expires_at,
                Some(permissions_json),
                Some(alg.to_string()),
                Some("admin-cli".to_string()),
            )
            .await?;

            if global.is_json() {
                let out = TokenCreateOutput {
                    token: encoded,
                    jti,
                    alg: alg.to_string(),
                    sub: args.sub,
                    expires_at: token.expires_at_unix(),
                };
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("{encoded}");
            }
            Ok(())
        }
        TokenAction::Ls => {
            let db = Database::connect(&config.database.url).await?;
            let rows = TokenEntity::find()
                .order_by_desc(token::Column::CreatedAt)
                .all(&db)
                .await?;

            let items: Vec<TokenListItem> = rows
                .into_iter()
                .map(|r| TokenListItem {
                    jti: r.jti,
                    name: r.name,
                    subject: r.subject,
                    expires_at: r.expires_at.map(|t| t.to_rfc3339()),
                    revoked: r.revoked,
                    created_at: r.created_at.to_rfc3339(),
                })
                .collect();

            emit_output(global, &items, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "NAME", "STATUS", "EXPIRES"]);
                for item in &items {
                    let status = if item.revoked { "revoked" } else { "active" };
                    t.row([
                        item.jti.as_str(),
                        item.subject.as_str(),
                        item.name.as_str(),
                        status,
                        item.expires_at.as_deref().unwrap_or("-"),
                    ]);
                }
                t.print(fmt);
            })
        }
        TokenAction::Revoke { jti } => {
            let db = Database::connect(&config.database.url).await?;
            revoke_token_in_db(&db, &jti).await?;
            let out = TokenRevokeOutput {
                jti: jti.clone(),
                revoked: true,
            };
            emit_output(global, &out, |fmt| {
                print_kv(&[("Revoked", jti)], fmt);
            })
        }
    }
}
