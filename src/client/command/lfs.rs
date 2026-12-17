use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::client::api::ApiClient;
use crate::client::cache::CacheRef;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Browse and manage Git LFS repositories and objects in Bank.
#[derive(Debug, Parser)]
pub struct LfsCmd {
    #[clap(subcommand)]
    command: LfsAction,
}

#[derive(Debug, Subcommand)]
enum LfsAction {
    /// List Git LFS repositories in a cache.
    Repos {
        cache: CacheRef,
        #[clap(long)]
        q: Option<String>,
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
    /// List Git LFS objects in a repository.
    Ls {
        cache: CacheRef,
        repo: String,
        #[clap(long)]
        q: Option<String>,
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
    /// Delete a Git LFS object by OID (requires delete permission).
    Rm {
        cache: CacheRef,
        repo: String,
        oid: String,
    },
}

fn repo_segments(repo: &str) -> Vec<&str> {
    repo.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_lfs().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let server_override = opts.server.as_ref();
    let as_json = opts.json;

    match &sub.command {
        LfsAction::Repos {
            cache,
            q,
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
            if let Some(v) = limit {
                query.push(("limit", v.to_string()));
            }
            if let Some(v) = offset {
                query.push(("offset", v.to_string()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api
                .get_json_segments_query(
                    &["api", "v1", "caches", cache_name.as_str(), "lfs", "repos"],
                    &pairs,
                )
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(items) = data["items"].as_array() {
                for item in items {
                    println!(
                        "{}\tobjects={}\tbytes={}\tdownloads={}",
                        item["repository"].as_str().unwrap_or("-"),
                        item["object_count"].as_i64().unwrap_or(0),
                        item["total_size_bytes"].as_i64().unwrap_or(0),
                        item["total_downloads"].as_i64().unwrap_or(0),
                    );
                }
            }
        }
        LfsAction::Ls {
            cache,
            repo,
            q,
            limit,
            offset,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "lfs", "repos"];
            segs.extend(repo_segments(repo));
            segs.push("objects");
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = q {
                query.push(("q", v.clone()));
            }
            if let Some(v) = limit {
                query.push(("limit", v.to_string()));
            }
            if let Some(v) = offset {
                query.push(("offset", v.to_string()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api.get_json_segments_query(&segs, &pairs).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(items) = data["items"].as_array() {
                for item in items {
                    println!(
                        "{}\t{}\tdownloads={}",
                        item["oid"].as_str().unwrap_or("-"),
                        item["size"].as_i64().unwrap_or(0),
                        item["download_count"].as_i64().unwrap_or(0),
                    );
                }
            }
        }
        LfsAction::Rm { cache, repo, oid } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "lfs", "repos"];
            segs.extend(repo_segments(repo));
            segs.push("objects");
            segs.push(oid);
            api.delete_segments(&segs).await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({ "deleted": true, "repo": repo, "oid": oid })
                );
            } else {
                println!("deleted {repo}@{oid}");
            }
        }
    }

    Ok(())
}
