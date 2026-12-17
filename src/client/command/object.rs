use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::json;

use crate::client::api::ApiClient;
use crate::client::cache::CacheRef;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Browse, inspect, delete, and prune Nix binary cache objects.
#[derive(Debug, Parser)]
pub struct ObjectCmd {
    #[clap(subcommand)]
    command: ObjectAction,
}

#[derive(Debug, Subcommand)]
enum ObjectAction {
    /// List and search Nix store path objects in a cache.
    Ls {
        cache: CacheRef,
        #[clap(long)]
        q: Option<String>,
        #[clap(long)]
        system: Option<String>,
        #[clap(long)]
        deriver: Option<String>,
        #[clap(long)]
        pinned: Option<bool>,
        #[clap(long)]
        created_by: Option<String>,
        #[clap(long)]
        sort: Option<String>,
        #[clap(long)]
        order: Option<String>,
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
    /// Inspect a Nix store path object (closure size, references, referrers, pins).
    Show {
        cache: CacheRef,
        store_path_hash: String,
    },
    /// List the NAR file tree for a Nix store path object (`.ls`).
    LsFiles {
        cache: CacheRef,
        store_path_hash: String,
    },
    /// Delete a Nix store path object from a cache.
    Rm {
        cache: CacheRef,
        store_path_hash: String,
        #[clap(long)]
        force: bool,
    },
    /// Prune unpinned Nix objects from a cache (pin-aware closure preservation).
    Prune {
        cache: CacheRef,
        #[clap(long)]
        dry_run: bool,
        #[clap(long)]
        older_than: Option<String>,
    },
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_object().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let server_override = opts.server.as_ref();
    let as_json = opts.json;

    match &sub.command {
        ObjectAction::Ls {
            cache,
            q,
            system,
            deriver,
            pinned,
            created_by,
            sort,
            order,
            limit,
            offset,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = q {
                query.push(("q", v.clone()));
            }
            if let Some(v) = system {
                query.push(("system", v.clone()));
            }
            if let Some(v) = deriver {
                query.push(("deriver", v.clone()));
            }
            if let Some(v) = pinned {
                query.push(("pinned", v.to_string()));
            }
            if let Some(v) = created_by {
                query.push(("created_by", v.clone()));
            }
            if let Some(v) = sort {
                query.push(("sort", v.clone()));
            }
            if let Some(v) = order {
                query.push(("order", v.clone()));
            }
            if let Some(v) = limit {
                query.push(("limit", v.to_string()));
            }
            if let Some(v) = offset {
                query.push(("offset", v.to_string()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api
                .get_json_segments_query(
                    &["api", "v1", "caches", cache_name.as_str(), "objects"],
                    &pairs,
                )
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(items) = data["items"].as_array() {
                for item in items {
                    println!(
                        "{}\t{}\t{}\t{}",
                        item["store_path_hash"].as_str().unwrap_or("-"),
                        item["nar_size"].as_i64().unwrap_or(0),
                        item["system"].as_str().unwrap_or("-"),
                        item["store_path"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        ObjectAction::Show {
            cache,
            store_path_hash,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let data = api
                .get_json_segments(&[
                    "api",
                    "v1",
                    "caches",
                    cache_name.as_str(),
                    "objects",
                    store_path_hash,
                ])
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("store_path={}", data["store_path"].as_str().unwrap_or("-"));
                println!("nar_hash={}", data["nar_hash"].as_str().unwrap_or("-"));
                println!("nar_size={}", data["nar_size"].as_i64().unwrap_or(0));
                println!(
                    "closure_size={}",
                    data["closure_size"].as_i64().unwrap_or(0)
                );
                println!("downloads={}", data["download_count"].as_i64().unwrap_or(0));
            }
        }
        ObjectAction::LsFiles {
            cache,
            store_path_hash,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let ls_name = format!("{store_path_hash}.ls");
            let data = api
                .get_json_segments(&[cache_name.as_str(), &ls_name])
                .await?;
            println!("{}", serde_json::to_string_pretty(&data)?);
        }
        ObjectAction::Rm {
            cache,
            store_path_hash,
            force,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let query: Vec<(&str, &str)> = if *force {
                vec![("force", "true")]
            } else {
                vec![]
            };
            let data = api
                .delete_segments_query(
                    &[
                        "api",
                        "v1",
                        "caches",
                        cache_name.as_str(),
                        "objects",
                        store_path_hash,
                    ],
                    &query,
                )
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("deleted {store_path_hash}");
            }
        }
        ObjectAction::Prune {
            cache,
            dry_run,
            older_than,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut body = json!({ "dry_run": dry_run });
            if let Some(ot) = older_than {
                body["older_than"] = json!(ot);
            }
            let data = api
                .post_json_segments(
                    &["api", "v1", "caches", cache_name.as_str(), "prune"],
                    &body,
                )
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!(
                    "prune dry_run={} candidates={} deleted={} protected={}",
                    data["dry_run"].as_bool().unwrap_or(*dry_run),
                    data["candidate_count"].as_u64().unwrap_or(0),
                    data["deleted_count"].as_u64().unwrap_or(0),
                    data["protected_count"].as_u64().unwrap_or(0),
                );
            }
        }
    }

    Ok(())
}
