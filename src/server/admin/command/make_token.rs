use anyhow::{Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use clap::Parser;
use humantime::Duration;
use oath::cli::GlobalArgs;
use sea_orm::Database;
use serde_json::json;

use crate::server::access::Token;
use crate::server::admin::command::token::{KeyAlgArg, record_token_in_db};
use crate::server::api::v1::auth::serialize_token_permissions;
use crate::server::config::Config;
use crate::server::core::cache::CacheNamePattern;

/// Generate a new token (legacy alias for `bank admin token create`).
#[derive(Debug, Parser)]
pub struct MakeToken {
    /// Signing algorithm override (`hs512` or `mldsa65`).
    #[clap(long, value_enum)]
    alg: Option<KeyAlgArg>,

    /// The subject of the JWT token.
    #[clap(long)]
    sub: String,

    /// The validity period of the JWT token.
    #[clap(long)]
    validity: Duration,

    /// Grant full administrative privileges (`admin: true`).
    #[clap(long)]
    admin: bool,

    /// Dump the claims without signing and encoding it.
    #[clap(long)]
    dump_claims: bool,

    /// A cache that the token may pull from.
    #[clap(long = "pull", alias = "read", value_name = "PATTERN")]
    pull_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may push to.
    #[clap(long = "push", alias = "write", value_name = "PATTERN")]
    push_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may delete store paths from.
    #[clap(long = "delete", value_name = "PATTERN")]
    delete_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may create.
    #[clap(long = "create-cache", value_name = "PATTERN")]
    create_cache_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may configure.
    #[clap(long = "configure-cache", value_name = "PATTERN")]
    configure_cache_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may configure retention/quota for.
    #[clap(long = "configure-cache-retention", value_name = "PATTERN")]
    configure_cache_retention_patterns: Vec<CacheNamePattern>,

    /// A cache that the token may destroy.
    #[clap(long = "destroy-cache", value_name = "PATTERN")]
    destroy_cache_patterns: Vec<CacheNamePattern>,
}

macro_rules! grant_permissions {
    ($token:ident, $list:expr, $perm:ident) => {
        for pattern in $list {
            let perm = $token.get_or_insert_permission_mut(pattern.to_owned());
            perm.$perm = true;
        }
    };
}

pub async fn run(config: Config, sub: MakeToken, global: &GlobalArgs) -> Result<()> {
    let duration = ChronoDuration::from_std(sub.validity.into())?;
    let exp = Utc::now()
        .checked_add_signed(duration)
        .ok_or_else(|| anyhow::anyhow!("Expiry timestamp overflowed"))?;

    let mut token = Token::new(sub.sub.to_owned(), &exp);
    token.set_admin(sub.admin);

    grant_permissions!(token, &sub.pull_patterns, pull);
    grant_permissions!(token, &sub.push_patterns, push);
    grant_permissions!(token, &sub.delete_patterns, delete);
    grant_permissions!(token, &sub.create_cache_patterns, create_cache);
    grant_permissions!(token, &sub.configure_cache_patterns, configure_cache);
    grant_permissions!(
        token,
        &sub.configure_cache_retention_patterns,
        configure_cache_retention
    );
    grant_permissions!(token, &sub.destroy_cache_patterns, destroy_cache);

    let resolved = &config.resolved_auth;

    if sub.dump_claims {
        println!(
            "{}",
            serde_json::to_string(
                &token
                    .to_servworks_claims(resolved.issuer.as_deref(), resolved.audiences.as_ref(),)
            )?
        );
    } else {
        let (encoded_token, alg) = resolved.keys.sign(
            &token,
            sub.alg.map(Into::into),
            resolved.issuer.as_deref(),
            resolved.audiences.as_ref(),
        )?;

        let db = Database::connect(&config.database.url)
            .await
            .context("failed to connect to database")?;
        if let Some(jti) = token.jti() {
            let expires_at = DateTime::from_timestamp(token.expires_at_unix(), 0);
            let permissions_json = serialize_token_permissions(token.is_admin(), token.caches());
            record_token_in_db(
                &db,
                jti.to_string(),
                sub.sub.clone(),
                sub.sub.clone(),
                expires_at,
                Some(permissions_json),
                Some(alg.to_string()),
                Some("admin-cli".to_string()),
            )
            .await
            .context("failed to record token in database")?;
        }

        if global.is_json() {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "token": encoded_token,
                    "jti": token.jti(),
                    "alg": alg,
                    "sub": sub.sub,
                    "expires_at": token.expires_at_unix(),
                }))?
            );
        } else {
            println!("{encoded_token}");
        }
    }

    Ok(())
}
