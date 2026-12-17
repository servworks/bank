use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::client::api::ApiClient;
use crate::client::cache::CacheRef;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Browse and manage OCI Distribution v1.1 repositories, manifests, and attestations.
#[derive(Debug, Parser)]
pub struct OciCmd {
    #[clap(subcommand)]
    command: OciAction,
}

#[derive(Debug, Subcommand)]
enum OciAction {
    /// List visible OCI repositories across caches (`/v2/_catalog`).
    Catalog {
        #[clap(long)]
        n: Option<usize>,
        #[clap(long)]
        last: Option<String>,
    },
    /// List OCI repositories in a cache.
    Repos {
        cache: CacheRef,
        #[clap(long)]
        q: Option<String>,
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
    /// List OCI tags for a repository.
    Tags {
        cache: CacheRef,
        repo: String,
        #[clap(long)]
        n: Option<usize>,
        #[clap(long)]
        last: Option<String>,
    },
    /// List OCI manifests in a repository.
    Manifests {
        cache: CacheRef,
        repo: String,
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
    /// Inspect an OCI manifest or multi-arch image index by tag or digest.
    Inspect {
        cache: CacheRef,
        repo: String,
        reference: String,
    },
    /// Inspect and verify attached ML-DSA-65 DSSE provenance attestations for a digest.
    Attestations {
        cache: CacheRef,
        repo: String,
        digest: String,
        #[clap(long)]
        pubkey: Option<String>,
    },
    /// Delete an OCI tag or manifest by reference.
    Rm {
        cache: CacheRef,
        repo: String,
        reference: String,
    },
}

fn repo_segments(repo: &str) -> Vec<&str> {
    repo.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_oci().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let server_override = opts.server.as_ref();
    let as_json = opts.json;

    match &sub.command {
        OciAction::Catalog { n, last } => {
            let (_, server) = config.resolve_server(server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = n {
                query.push(("n", v.to_string()));
            }
            if let Some(v) = last {
                query.push(("last", v.clone()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api
                .get_json_segments_query(&["v2", "_catalog"], &pairs)
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(arr) = data["repositories"].as_array() {
                for r in arr {
                    if let Some(s) = r.as_str() {
                        println!("{s}");
                    }
                }
            }
        }
        OciAction::Repos {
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
                    &["api", "v1", "caches", cache_name.as_str(), "oci", "repos"],
                    &pairs,
                )
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(items) = data["items"].as_array() {
                for item in items {
                    println!(
                        "{}\ttags={}\tmanifests={}\tbytes={}",
                        item["repository"].as_str().unwrap_or("-"),
                        item["tag_count"].as_i64().unwrap_or(0),
                        item["manifest_count"].as_i64().unwrap_or(0),
                        item["total_size_bytes"].as_i64().unwrap_or(0),
                    );
                }
            }
        }
        OciAction::Tags {
            cache,
            repo,
            n,
            last,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs: Vec<&str> = vec!["v2", cache_name.as_str()];
            segs.extend(repo_segments(repo));
            segs.extend(["tags", "list"]);
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = n {
                query.push(("n", v.to_string()));
            }
            if let Some(v) = last {
                query.push(("last", v.clone()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api.get_json_segments_query(&segs, &pairs).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(tags) = data["tags"].as_array() {
                for t in tags {
                    if let Some(s) = t.as_str() {
                        println!("{s}");
                    }
                }
            }
        }
        OciAction::Manifests {
            cache,
            repo,
            limit,
            offset,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "oci", "repos"];
            segs.extend(repo_segments(repo));
            segs.push("manifests");
            let mut query: Vec<(&str, String)> = Vec::new();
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
                        "{}\t{}\tsize={}\treferrers={}",
                        item["digest"].as_str().unwrap_or("-"),
                        item["media_type"].as_str().unwrap_or("-"),
                        item["size"].as_i64().unwrap_or(0),
                        item["referrer_count"].as_i64().unwrap_or(0),
                    );
                }
            }
        }
        OciAction::Inspect {
            cache,
            repo,
            reference,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "oci", "repos"];
            segs.extend(repo_segments(repo));
            segs.push("manifests");
            segs.push(reference);
            let data = api.get_json_segments(&segs).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("digest={}", data["digest"].as_str().unwrap_or("-"));
                println!("media_type={}", data["media_type"].as_str().unwrap_or("-"));
                println!("size={}", data["size"].as_i64().unwrap_or(0));
                println!(
                    "layers={}",
                    data["layers"].as_array().map(|a| a.len()).unwrap_or(0)
                );
                println!(
                    "platforms={}",
                    data["platforms"].as_array().map(|a| a.len()).unwrap_or(0)
                );
                println!(
                    "referrers={}",
                    data["referrers"].as_array().map(|a| a.len()).unwrap_or(0)
                );
            }
        }
        OciAction::Attestations {
            cache,
            repo,
            digest,
            pubkey,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "oci", "repos"];
            segs.extend(repo_segments(repo));
            segs.push("attestations");
            segs.push(digest);
            let query: Vec<(&str, &str)> = match pubkey.as_deref() {
                Some(pk) => vec![("pubkey", pk)],
                None => vec![],
            };
            let data = api.get_json_segments_query(&segs, &query).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(list) = data["attestations"].as_array() {
                for att in list {
                    println!(
                        "{}\tverified={}\tstatus={}\t{}",
                        att["referrer_digest"].as_str().unwrap_or("-"),
                        att["verified"].as_bool().unwrap_or(false),
                        att["verification_status"].as_str().unwrap_or("-"),
                        att["verification_detail"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        OciAction::Rm {
            cache,
            repo,
            reference,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs: Vec<&str> = vec!["v2", cache_name.as_str()];
            segs.extend(repo_segments(repo));
            segs.push("manifests");
            segs.push(reference);
            api.delete_segments(&segs).await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({ "deleted": true, "repo": repo, "reference": reference })
                );
            } else {
                println!("deleted {repo}:{reference}");
            }
        }
    }

    Ok(())
}
