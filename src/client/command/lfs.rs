use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;

use crate::client::cache::CacheRef;
use crate::client::config::api_client_for_cache;

#[derive(Debug, Subcommand)]
pub enum LfsAction {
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
    #[clap(alias = "list")]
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
    #[clap(alias = "delete", alias = "remove")]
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

pub async fn run_action(global: &GlobalArgs, action: LfsAction) -> Result<()> {
    match action {
        LfsAction::Repos {
            cache,
            q,
            limit,
            offset,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = q {
                query.push(("q", v));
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
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["REPOSITORY", "OBJECTS", "BYTES", "DOWNLOADS"]);
                if let Some(items) = data["items"].as_array() {
                    for item in items {
                        t.row([
                            item["repository"].as_str().unwrap_or("-"),
                            &item["object_count"].as_i64().unwrap_or(0).to_string(),
                            &item["total_size_bytes"].as_i64().unwrap_or(0).to_string(),
                            &item["total_downloads"].as_i64().unwrap_or(0).to_string(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        LfsAction::Ls {
            cache,
            repo,
            q,
            limit,
            offset,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "lfs", "repos"];
            segs.extend(repo_segments(&repo));
            segs.push("objects");
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = q {
                query.push(("q", v));
            }
            if let Some(v) = limit {
                query.push(("limit", v.to_string()));
            }
            if let Some(v) = offset {
                query.push(("offset", v.to_string()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api.get_json_segments_query(&segs, &pairs).await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["OID", "SIZE", "DOWNLOADS"]);
                if let Some(items) = data["items"].as_array() {
                    for item in items {
                        t.row([
                            item["oid"].as_str().unwrap_or("-"),
                            &item["size"].as_i64().unwrap_or(0).to_string(),
                            &item["download_count"].as_i64().unwrap_or(0).to_string(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        LfsAction::Rm { cache, repo, oid } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "lfs", "repos"];
            segs.extend(repo_segments(&repo));
            segs.push("objects");
            segs.push(&oid);
            api.delete_segments(&segs).await?;
            let out = json!({ "deleted": true, "repo": repo, "oid": oid });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Deleted", format!("{repo}@{oid}"))], fmt);
            })
        }
    }
}
