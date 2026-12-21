use anyhow::Result;
use clap::Subcommand;
use clap_complete::Shell;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;

use crate::client::config::api_client_for_global;

#[derive(Debug, Subcommand)]
pub enum SystemCommand {
    /// Trigger server garbage collection or inspect historical GC runs (admin).
    Gc {
        #[command(subcommand)]
        action: SystemGcAction,
    },
    /// Show global storage, deduplication, and download statistics (admin).
    Stats,
    /// Check server liveness and readiness (`/healthz` and `/readyz`).
    Health,
    /// Print the OpenAPI 3.1 schema JSON from `/api/v1/schema`.
    Schema,
    /// Generate shell completions.
    Completions { shell: Shell },
}

#[derive(Debug, Subcommand)]
pub enum SystemGcAction {
    /// Trigger or preview server garbage collection.
    Run {
        /// Preview garbage collection without deleting objects, blobs, or chunks.
        #[clap(long)]
        dry_run: bool,
        /// Scope garbage collection to a single cache name.
        #[clap(long)]
        cache: Option<String>,
    },
    /// List historical GC runs.
    Runs {
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
}

pub async fn run(global: &GlobalArgs, command: SystemCommand) -> Result<()> {
    let (_, api) = api_client_for_global(global).await?;

    match command {
        SystemCommand::Gc { action } => match action {
            SystemGcAction::Run { dry_run, cache } => {
                let mut body = json!({ "dry_run": dry_run });
                if let Some(c) = cache {
                    body["cache"] = json!(c);
                }
                let data = api.post_json_segments(&["api", "v1", "gc"], &body).await?;
                emit_output(global, &data, |fmt| {
                    print_kv(
                        &[
                            ("Status", data["status"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Dry run",
                                data["dry_run"].as_bool().unwrap_or(dry_run).to_string(),
                            ),
                            (
                                "Objects deleted",
                                data["objects_deleted"].as_u64().unwrap_or(0).to_string(),
                            ),
                            (
                                "Blobs deleted",
                                data["blobs_deleted"].as_u64().unwrap_or(0).to_string(),
                            ),
                            (
                                "Chunks deleted",
                                data["chunks_deleted"].as_u64().unwrap_or(0).to_string(),
                            ),
                            (
                                "Bytes reclaimed",
                                data["bytes_reclaimed"].as_i64().unwrap_or(0).to_string(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            SystemGcAction::Runs { limit, offset } => {
                let mut query: Vec<(&str, String)> = Vec::new();
                if let Some(v) = limit {
                    query.push(("limit", v.to_string()));
                }
                if let Some(v) = offset {
                    query.push(("offset", v.to_string()));
                }
                let pairs: Vec<(&str, &str)> =
                    query.iter().map(|(k, v)| (*k, v.as_str())).collect();
                let data = api
                    .get_json_segments_query(&["api", "v1", "gc", "runs"], &pairs)
                    .await?;
                emit_output(global, &data, |fmt| {
                    let mut t = Table::new(&[
                        "ID", "STATUS", "DRY RUN", "OBJECTS", "BLOBS", "CHUNKS", "BYTES",
                    ]);
                    if let Some(items) = data["items"].as_array() {
                        for item in items {
                            let id_s = item["id"].as_i64().unwrap_or(0).to_string();
                            let objs_s = item["objects_deleted"].as_i64().unwrap_or(0).to_string();
                            let blobs_s = item["blobs_deleted"].as_i64().unwrap_or(0).to_string();
                            let chunks_s = item["chunks_deleted"].as_i64().unwrap_or(0).to_string();
                            let bytes_s = item["bytes_reclaimed"].as_i64().unwrap_or(0).to_string();
                            t.row([
                                id_s.as_str(),
                                item["status"].as_str().unwrap_or("-"),
                                if item["dry_run"].as_bool().unwrap_or(false) {
                                    "true"
                                } else {
                                    "false"
                                },
                                objs_s.as_str(),
                                blobs_s.as_str(),
                                chunks_s.as_str(),
                                bytes_s.as_str(),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
        },
        SystemCommand::Stats => {
            let data = api.get_json_segments(&["api", "v1", "stats"]).await?;
            emit_output(global, &data, |fmt| {
                print_kv(
                    &[
                        (
                            "Caches",
                            data["cache_count"].as_i64().unwrap_or(0).to_string(),
                        ),
                        (
                            "Logical bytes",
                            data["logical_bytes"].as_i64().unwrap_or(0).to_string(),
                        ),
                        (
                            "Unique chunk bytes",
                            data["unique_chunk_bytes"].as_i64().unwrap_or(0).to_string(),
                        ),
                        (
                            "Dedup ratio",
                            format!("{:.2}", data["dedup_ratio"].as_f64().unwrap_or(1.0)),
                        ),
                    ],
                    fmt,
                );
            })
        }
        SystemCommand::Health => {
            let health = api.get_json_segments(&["healthz"]).await?;
            let ready = api
                .get_json_segments(&["readyz"])
                .await
                .unwrap_or_else(|_| json!({ "status": "degraded" }));
            let out = json!({ "healthz": health, "readyz": ready });
            emit_output(global, &out, |fmt| {
                print_kv(
                    &[
                        (
                            "Health",
                            health["status"].as_str().unwrap_or("ok").to_owned(),
                        ),
                        (
                            "Ready",
                            ready["status"].as_str().unwrap_or("unknown").to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        SystemCommand::Schema => {
            let schema = api.get_schema().await?;
            println!("{}", serde_json::to_string_pretty(&schema)?);
            Ok(())
        }
        SystemCommand::Completions { .. } => unreachable!(),
    }
}
