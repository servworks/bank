use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use indexmap::IndexMap;
use serde_json::json;

use crate::client::api::ApiClient;
use crate::client::cli::Opts;
use crate::client::config::Config;
use crate::server::core::cache::CacheNamePattern;
use crate::server::token::pq::ServworksBankCachePerm;

/// Manage Bank API tokens via `/api/v1/tokens` (admin).
#[derive(Debug, Parser)]
pub struct TokenCmd {
    #[clap(subcommand)]
    command: TokenAction,
}

#[derive(Debug, Subcommand)]
enum TokenAction {
    /// List recorded tokens.
    Ls {
        #[clap(long)]
        subject: Option<String>,
        #[clap(long)]
        revoked: Option<bool>,
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
    /// Show metadata for a token by JTI.
    Show { jti: String },
    /// Mint a new scoped token.
    Create {
        /// Subject (`sub` claim) for the token.
        subject: String,
        #[clap(long)]
        name: Option<String>,
        #[clap(long)]
        validity: Option<String>,
        #[clap(long)]
        ttl_secs: Option<u64>,
        #[clap(long)]
        alg: Option<String>,
        #[clap(long)]
        admin: bool,
        /// Per-cache permission spec in `PATTERN:PERMS` form (e.g. `prod*:r,w,d` or `main:admin`).
        #[clap(long = "caches", value_name = "CACHE:PERMS")]
        caches: Vec<String>,
    },
    /// Rotate an existing token by JTI (revokes old JTI, mints replacement).
    Rotate {
        jti: String,
        #[clap(long)]
        validity: Option<String>,
        #[clap(long)]
        ttl_secs: Option<u64>,
    },
    /// Revoke a token by JTI.
    Revoke { jti: String },
}

/// Parses `CACHE_PATTERN:perm1,perm2,...` specs into `ServworksBankCachePerm` entries.
pub fn parse_cache_perm_specs(
    specs: &[String],
) -> Result<IndexMap<CacheNamePattern, ServworksBankCachePerm>> {
    let mut map = IndexMap::new();
    for spec in specs {
        let Some((pat_raw, perms_raw)) = spec.split_once(':') else {
            bail!("invalid --caches spec {spec:?}: expected <pattern>:<perms>");
        };
        let pat = CacheNamePattern::new(pat_raw.trim().to_owned())
            .map_err(|e| anyhow::anyhow!("invalid cache pattern {pat_raw:?}: {e}"))?;
        let mut perm = ServworksBankCachePerm::default();
        for tok in perms_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match tok.to_ascii_lowercase().as_str() {
                "r" | "read" | "pull" => perm.read = true,
                "w" | "write" | "push" => perm.write = true,
                "d" | "del" | "delete" => perm.delete = true,
                "cc" | "create" | "create-cache" | "create_cache" => perm.create_cache = true,
                "cr" | "configure" | "configure-cache" | "configure_cache" => {
                    perm.configure_cache = true
                }
                "cq" | "configure-cache-retention" | "configure_cache_retention" => {
                    perm.configure_cache_retention = true
                }
                "cd" | "destroy" | "destroy-cache" | "destroy_cache" => perm.destroy_cache = true,
                "admin" | "all" | "*" => {
                    perm.admin = true;
                    perm.read = true;
                    perm.write = true;
                    perm.delete = true;
                    perm.create_cache = true;
                    perm.configure_cache = true;
                    perm.configure_cache_retention = true;
                    perm.destroy_cache = true;
                }
                other => bail!("unknown cache permission {other:?} in {spec:?}"),
            }
        }
        map.insert(pat, perm);
    }
    Ok(map)
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_token().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let (_, server) = config.resolve_server(opts.server.as_ref())?;
    let api = ApiClient::from_server_config(server)?;
    let as_json = opts.json;

    match &sub.command {
        TokenAction::Ls {
            subject,
            revoked,
            limit,
            offset,
        } => {
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = subject {
                query.push(("subject", v.clone()));
            }
            if let Some(v) = revoked {
                query.push(("revoked", v.to_string()));
            }
            if let Some(v) = limit {
                query.push(("limit", v.to_string()));
            }
            if let Some(v) = offset {
                query.push(("offset", v.to_string()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api
                .get_json_segments_query(&["api", "v1", "tokens"], &pairs)
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(items) = data["items"].as_array() {
                for item in items {
                    println!(
                        "{}\t{}\t{}\trevoked={}\texpires={}",
                        item["jti"].as_str().unwrap_or("-"),
                        item["subject"].as_str().unwrap_or("-"),
                        item["name"].as_str().unwrap_or("-"),
                        item["revoked"].as_bool().unwrap_or(false),
                        item["expires_at"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        TokenAction::Show { jti } => {
            let data = api.get_json_segments(&["api", "v1", "tokens", jti]).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("jti={}", data["jti"].as_str().unwrap_or("-"));
                println!("subject={}", data["subject"].as_str().unwrap_or("-"));
                println!("name={}", data["name"].as_str().unwrap_or("-"));
                println!("alg={}", data["alg"].as_str().unwrap_or("-"));
                println!("revoked={}", data["revoked"].as_bool().unwrap_or(false));
                println!("expires_at={}", data["expires_at"].as_str().unwrap_or("-"));
            }
        }
        TokenAction::Create {
            subject,
            name,
            validity,
            ttl_secs,
            alg,
            admin,
            caches,
        } => {
            let parsed_caches = parse_cache_perm_specs(caches)?;
            let mut body = json!({
                "sub": subject,
                "admin": admin,
                "caches": parsed_caches,
            });
            if let Some(v) = name {
                body["name"] = json!(v);
            }
            if let Some(v) = validity {
                body["validity"] = json!(v);
            }
            if let Some(v) = ttl_secs {
                body["ttl_secs"] = json!(v);
            }
            if let Some(v) = alg {
                body["alg"] = json!(v);
            }
            let data = api
                .post_json_segments(&["api", "v1", "tokens"], &body)
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("{}", data["token"].as_str().unwrap_or(""));
            }
        }
        TokenAction::Rotate {
            jti,
            validity,
            ttl_secs,
        } => {
            let mut body = json!({});
            if let Some(v) = validity {
                body["validity"] = json!(v);
            }
            if let Some(v) = ttl_secs {
                body["ttl_secs"] = json!(v);
            }
            let data = api
                .post_json_segments(&["api", "v1", "tokens", jti, "rotate"], &body)
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("{}", data["token"].as_str().unwrap_or(""));
            }
        }
        TokenAction::Revoke { jti } => {
            let data = api
                .delete_segments_query(&["api", "v1", "tokens", jti], &[])
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("revoked {jti}");
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cache_perm_specs_handles_aliases() {
        let specs = vec!["prod*:r,w,d".to_owned(), "admin-cache:admin".to_owned()];
        let parsed = parse_cache_perm_specs(&specs).unwrap();
        let prod = &parsed[&CacheNamePattern::new("prod*".to_owned()).unwrap()];
        assert!(prod.read && prod.write && prod.delete && !prod.admin);
        let adm = &parsed[&CacheNamePattern::new("admin-cache".to_owned()).unwrap()];
        assert!(adm.admin && adm.read && adm.write && adm.delete);
    }
}
