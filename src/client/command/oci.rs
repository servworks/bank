use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;

use crate::client::cache::CacheRef;
use crate::client::config::{api_client_for_cache, api_client_for_global};

#[derive(Debug, Subcommand)]
pub enum OciAction {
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
    #[clap(alias = "inspect", alias = "get", alias = "info")]
    Show {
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
    /// List OCI v1.1 referrer manifests attached to a digest.
    Referrers {
        cache: CacheRef,
        repo: String,
        digest: String,
        #[clap(long)]
        artifact_type: Option<String>,
    },
    /// Delete an OCI tag or manifest by reference.
    #[clap(alias = "delete", alias = "remove")]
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

pub async fn run_action(global: &GlobalArgs, action: OciAction) -> Result<()> {
    match action {
        OciAction::Catalog { n, last } => {
            let (_, api) = api_client_for_global(global).await?;
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = n {
                query.push(("n", v.to_string()));
            }
            if let Some(v) = last {
                query.push(("last", v));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api
                .get_json_segments_query(&["v2", "_catalog"], &pairs)
                .await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["REPOSITORY"]);
                if let Some(arr) = data["repositories"].as_array() {
                    for r in arr {
                        if let Some(s) = r.as_str() {
                            t.row([s]);
                        }
                    }
                }
                t.print(fmt);
            })
        }
        OciAction::Repos {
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
                    &["api", "v1", "caches", cache_name.as_str(), "oci", "repos"],
                    &pairs,
                )
                .await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["REPOSITORY", "TAGS", "MANIFESTS", "BYTES"]);
                if let Some(items) = data["items"].as_array() {
                    for item in items {
                        t.row([
                            item["repository"].as_str().unwrap_or("-"),
                            &item["tag_count"].as_i64().unwrap_or(0).to_string(),
                            &item["manifest_count"].as_i64().unwrap_or(0).to_string(),
                            &item["total_size_bytes"].as_i64().unwrap_or(0).to_string(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        OciAction::Tags {
            cache,
            repo,
            n,
            last,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> = vec!["v2", cache_name.as_str()];
            segs.extend(repo_segments(&repo));
            segs.extend(["tags", "list"]);
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = n {
                query.push(("n", v.to_string()));
            }
            if let Some(v) = last {
                query.push(("last", v));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api.get_json_segments_query(&segs, &pairs).await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["TAG"]);
                if let Some(tags) = data["tags"].as_array() {
                    for tag in tags {
                        if let Some(s) = tag.as_str() {
                            t.row([s]);
                        }
                    }
                }
                t.print(fmt);
            })
        }
        OciAction::Manifests {
            cache,
            repo,
            limit,
            offset,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "oci", "repos"];
            segs.extend(repo_segments(&repo));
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
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["DIGEST", "MEDIA TYPE", "SIZE", "REFERRERS"]);
                if let Some(items) = data["items"].as_array() {
                    for item in items {
                        t.row([
                            item["digest"].as_str().unwrap_or("-"),
                            item["media_type"].as_str().unwrap_or("-"),
                            &item["size"].as_i64().unwrap_or(0).to_string(),
                            &item["referrer_count"].as_i64().unwrap_or(0).to_string(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        OciAction::Show {
            cache,
            repo,
            reference,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "oci", "repos"];
            segs.extend(repo_segments(&repo));
            segs.push("manifests");
            segs.push(&reference);
            let data = api.get_json_segments(&segs).await?;
            emit_output(global, &data, |fmt| {
                print_kv(
                    &[
                        ("Digest", data["digest"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Media type",
                            data["media_type"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Size", data["size"].as_i64().unwrap_or(0).to_string()),
                        (
                            "Layers",
                            data["layers"]
                                .as_array()
                                .map(|a| a.len())
                                .unwrap_or(0)
                                .to_string(),
                        ),
                        (
                            "Platforms",
                            data["platforms"]
                                .as_array()
                                .map(|a| a.len())
                                .unwrap_or(0)
                                .to_string(),
                        ),
                        (
                            "Referrers",
                            data["referrers"]
                                .as_array()
                                .map(|a| a.len())
                                .unwrap_or(0)
                                .to_string(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        OciAction::Attestations {
            cache,
            repo,
            digest,
            pubkey,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> =
                vec!["api", "v1", "caches", cache_name.as_str(), "oci", "repos"];
            segs.extend(repo_segments(&repo));
            segs.push("attestations");
            segs.push(&digest);
            let query: Vec<(&str, &str)> = match pubkey.as_deref() {
                Some(pk) => vec![("pubkey", pk)],
                None => vec![],
            };
            let data = api.get_json_segments_query(&segs, &query).await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["REFERRER", "VERIFIED", "STATUS", "DETAIL"]);
                if let Some(list) = data["attestations"].as_array() {
                    for att in list {
                        t.row([
                            att["referrer_digest"].as_str().unwrap_or("-"),
                            if att["verified"].as_bool().unwrap_or(false) {
                                "true"
                            } else {
                                "false"
                            },
                            att["verification_status"].as_str().unwrap_or("-"),
                            att["verification_detail"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        OciAction::Referrers {
            cache,
            repo,
            digest,
            artifact_type,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> = vec!["v2", cache_name.as_str()];
            segs.extend(repo_segments(&repo));
            segs.push("referrers");
            segs.push(&digest);
            let query: Vec<(&str, &str)> = match artifact_type.as_deref() {
                Some(at) => vec![("artifactType", at)],
                None => vec![],
            };
            let data = api.get_json_segments_query(&segs, &query).await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["DIGEST", "ARTIFACT TYPE", "MEDIA TYPE", "SIZE"]);
                if let Some(list) = data["manifests"].as_array() {
                    for m in list {
                        t.row([
                            m["digest"].as_str().unwrap_or("-"),
                            m["artifactType"].as_str().unwrap_or("-"),
                            m["mediaType"].as_str().unwrap_or("-"),
                            &m["size"].as_i64().unwrap_or(0).to_string(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        OciAction::Rm {
            cache,
            repo,
            reference,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> = vec!["v2", cache_name.as_str()];
            segs.extend(repo_segments(&repo));
            segs.push("manifests");
            segs.push(&reference);
            api.delete_segments(&segs).await?;
            let out = json!({ "deleted": true, "repo": repo, "reference": reference });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Deleted", format!("{repo}:{reference}"))], fmt);
            })
        }
    }
}
