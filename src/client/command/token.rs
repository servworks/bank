use anyhow::{Result, bail};
use clap::Subcommand;
use indexmap::IndexMap;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;

use crate::client::config::api_client_for_global;
use crate::server::core::cache::CacheNamePattern;
use crate::server::token::pq::ServworksBankCachePerm;

#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// List recorded tokens.
    #[clap(alias = "list")]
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
    #[clap(alias = "get", alias = "info")]
    Show { jti: String },
    /// Mint a new scoped token.
    #[clap(alias = "add", alias = "new")]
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
    #[clap(alias = "rm", alias = "delete", alias = "remove")]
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

pub async fn run_action(global: &GlobalArgs, action: TokenAction) -> Result<()> {
    let (_, api) = api_client_for_global(global).await?;

    match action {
        TokenAction::Ls {
            subject,
            revoked,
            limit,
            offset,
        } => {
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = subject {
                query.push(("subject", v));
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
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["JTI", "SUBJECT", "NAME", "STATUS", "EXPIRES"]);
                if let Some(items) = data["items"].as_array() {
                    for item in items {
                        let status = if item["revoked"].as_bool().unwrap_or(false) {
                            "revoked"
                        } else {
                            "active"
                        };
                        t.row([
                            item["jti"].as_str().unwrap_or("-"),
                            item["subject"].as_str().unwrap_or("-"),
                            item["name"].as_str().unwrap_or("-"),
                            status,
                            item["expires_at"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        TokenAction::Show { jti } => {
            let data = api
                .get_json_segments(&["api", "v1", "tokens", &jti])
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(
                    &[
                        ("JTI", data["jti"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Subject",
                            data["subject"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Name", data["name"].as_str().unwrap_or("-").to_owned()),
                        ("Alg", data["alg"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Revoked",
                            data["revoked"].as_bool().unwrap_or(false).to_string(),
                        ),
                        (
                            "Expires",
                            data["expires_at"].as_str().unwrap_or("-").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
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
            let parsed_caches = parse_cache_perm_specs(&caches)?;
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
            emit_output(global, &data, |_| {
                println!("{}", data["token"].as_str().unwrap_or(""));
            })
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
                .post_json_segments(&["api", "v1", "tokens", &jti, "rotate"], &body)
                .await?;
            emit_output(global, &data, |_| {
                println!("{}", data["token"].as_str().unwrap_or(""));
            })
        }
        TokenAction::Revoke { jti } => {
            let data = api
                .delete_segments_query(&["api", "v1", "tokens", &jti], &[])
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(&[("Revoked", jti.clone())], fmt);
            })
        }
    }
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
