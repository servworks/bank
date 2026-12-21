use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};

use crate::client::cache::CacheRef;
use crate::client::config::api_client_for_cache;

#[derive(Debug, Subcommand)]
pub enum ObjectAction {
    /// List and search Nix store path objects in a cache.
    #[clap(alias = "list")]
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
    #[clap(alias = "get", alias = "info")]
    Show {
        cache: CacheRef,
        store_path_hash: String,
    },
    /// List the NAR file tree for a Nix store path object (`.ls`).
    #[clap(alias = "ls-files")]
    Files {
        cache: CacheRef,
        store_path_hash: String,
    },
    /// Delete a Nix store path object from a cache.
    #[clap(alias = "delete", alias = "remove")]
    Rm {
        cache: CacheRef,
        store_path_hash: String,
        #[clap(long)]
        force: bool,
    },
    /// Batch delete multiple Nix store path objects from a cache.
    RmBatch {
        cache: CacheRef,
        #[clap(long)]
        force: bool,
        #[clap(required = true)]
        store_path_hashes: Vec<String>,
    },
    /// Prune unpinned Nix objects from a cache (pin-aware closure preservation).
    Prune {
        cache: CacheRef,
        #[clap(long)]
        dry_run: bool,
        #[clap(long)]
        min_age_hours: Option<i64>,
        #[clap(long)]
        older_than: Option<String>,
    },
}

fn collect_nar_files(prefix: &str, node: &Value, rows: &mut Vec<(String, String, String, String)>) {
    let kind = node["type"].as_str().unwrap_or("unknown");
    match kind {
        "regular" => {
            let size = node["size"].as_u64().unwrap_or(0).to_string();
            let exec = if node["executable"].as_bool().unwrap_or(false) {
                "x".to_owned()
            } else {
                "-".to_owned()
            };
            let path = if prefix.is_empty() {
                ".".to_owned()
            } else {
                prefix.to_owned()
            };
            rows.push(("file".to_owned(), size, exec, path));
        }
        "symlink" => {
            let target = node["target"].as_str().unwrap_or("-");
            let path = if prefix.is_empty() {
                format!(". -> {target}")
            } else {
                format!("{prefix} -> {target}")
            };
            rows.push(("symlink".to_owned(), "0".to_owned(), "-".to_owned(), path));
        }
        "directory" => {
            if !prefix.is_empty() {
                rows.push((
                    "dir".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                    prefix.to_owned(),
                ));
            }
            if let Some(entries) = node["entries"].as_object() {
                let mut names: Vec<&String> = entries.keys().collect();
                names.sort();
                for name in names {
                    let child_path = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}/{name}")
                    };
                    collect_nar_files(&child_path, &entries[name], rows);
                }
            }
        }
        _ => {}
    }
}

pub async fn run_action(global: &GlobalArgs, action: ObjectAction) -> Result<()> {
    match action {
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
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = q {
                query.push(("q", v));
            }
            if let Some(v) = system {
                query.push(("system", v));
            }
            if let Some(v) = deriver {
                query.push(("deriver", v));
            }
            if let Some(v) = pinned {
                query.push(("pinned", v.to_string()));
            }
            if let Some(v) = created_by {
                query.push(("created_by", v));
            }
            if let Some(v) = sort {
                query.push(("sort", v));
            }
            if let Some(v) = order {
                query.push(("order", v));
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
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["HASH", "NAR BYTES", "SYSTEM", "PINNED", "STORE PATH"]);
                if let Some(items) = data["items"].as_array() {
                    for item in items {
                        t.row([
                            item["store_path_hash"].as_str().unwrap_or("-"),
                            &item["nar_size"].as_i64().unwrap_or(0).to_string(),
                            item["system"].as_str().unwrap_or("-"),
                            if item["pinned"].as_bool().unwrap_or(false) {
                                "true"
                            } else {
                                "false"
                            },
                            item["store_path"].as_str().unwrap_or("-"),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ObjectAction::Show {
            cache,
            store_path_hash,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let data = api
                .get_json_segments(&[
                    "api",
                    "v1",
                    "caches",
                    cache_name.as_str(),
                    "objects",
                    &store_path_hash,
                ])
                .await?;
            emit_output(global, &data, |fmt| {
                let closure_bytes = data["closure_size_bytes"]
                    .as_i64()
                    .or_else(|| data["closure_size"].as_i64())
                    .unwrap_or(0);
                print_kv(
                    &[
                        (
                            "Store path",
                            data["store_path"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "NAR hash",
                            data["nar_hash"].as_str().unwrap_or("-").to_owned(),
                        ),
                        (
                            "NAR size",
                            data["nar_size"].as_i64().unwrap_or(0).to_string(),
                        ),
                        (
                            "Closure count",
                            data["closure_count"].as_u64().unwrap_or(0).to_string(),
                        ),
                        ("Closure size", closure_bytes.to_string()),
                        (
                            "Downloads",
                            data["download_count"].as_i64().unwrap_or(0).to_string(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        ObjectAction::Files {
            cache,
            store_path_hash,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let ls_name = format!("{store_path_hash}.ls");
            let data = api
                .get_json_segments(&[cache_name.as_str(), &ls_name])
                .await?;
            emit_output(global, &data, |fmt| {
                let mut rows = Vec::new();
                if let Some(root) = data.get("root") {
                    collect_nar_files("", root, &mut rows);
                }
                let mut t = Table::new(&["TYPE", "SIZE", "EXEC", "PATH"]);
                for (kind, size, exec, path) in &rows {
                    t.row([kind.as_str(), size.as_str(), exec.as_str(), path.as_str()]);
                }
                t.print(fmt);
            })
        }
        ObjectAction::Rm {
            cache,
            store_path_hash,
            force,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let query: Vec<(&str, &str)> = if force {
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
                        &store_path_hash,
                    ],
                    &query,
                )
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(&[("Deleted", store_path_hash.clone())], fmt);
            })
        }
        ObjectAction::RmBatch {
            cache,
            force,
            store_path_hashes,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let body = json!({
                "store_path_hashes": store_path_hashes,
                "force": force,
            });
            let data = api
                .post_json_segments(
                    &[
                        "api",
                        "v1",
                        "caches",
                        cache_name.as_str(),
                        "objects",
                        "delete-batch",
                    ],
                    &body,
                )
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(
                    &[
                        (
                            "Deleted",
                            data["deleted_count"].as_u64().unwrap_or(0).to_string(),
                        ),
                        (
                            "Skipped pinned",
                            data["skipped_pinned"]
                                .as_array()
                                .map(|a| a.len())
                                .unwrap_or(0)
                                .to_string(),
                        ),
                        (
                            "Not found",
                            data["not_found"]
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
        ObjectAction::Prune {
            cache,
            dry_run,
            min_age_hours,
            older_than,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut body = json!({ "dry_run": dry_run });
            if let Some(h) = min_age_hours {
                body["min_age_hours"] = json!(h);
            }
            if let Some(ot) = older_than {
                body["older_than"] = json!(ot);
            }
            let data = api
                .post_json_segments(
                    &["api", "v1", "caches", cache_name.as_str(), "prune"],
                    &body,
                )
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(
                    &[
                        (
                            "Dry run",
                            data["dry_run"].as_bool().unwrap_or(dry_run).to_string(),
                        ),
                        (
                            "Pruned",
                            data["pruned_count"].as_u64().unwrap_or(0).to_string(),
                        ),
                        (
                            "Bytes reclaimed",
                            data["bytes_reclaimed"].as_i64().unwrap_or(0).to_string(),
                        ),
                        (
                            "Pinned kept",
                            data["pinned_kept_count"].as_u64().unwrap_or(0).to_string(),
                        ),
                    ],
                    fmt,
                );
            })
        }
    }
}
