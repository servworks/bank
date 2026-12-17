use anyhow::Result;
use clap::{Parser, Subcommand};
use serde_json::json;

use crate::client::api::ApiClient;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Trigger server garbage collection or view historical GC runs (admin).
#[derive(Debug, Parser)]
pub struct GcCmd {
    /// Preview garbage collection without deleting objects, blobs, or chunks.
    #[clap(long)]
    pub dry_run: bool,

    /// Scope garbage collection to a single cache name.
    #[clap(long)]
    pub cache: Option<String>,

    #[clap(subcommand)]
    pub command: Option<GcAction>,
}

#[derive(Debug, Subcommand)]
pub enum GcAction {
    /// List historical GC runs.
    Runs {
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_gc().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let (_, server) = config.resolve_server(opts.server.as_ref())?;
    let api = ApiClient::from_server_config(server)?;
    let as_json = opts.json;

    match &sub.command {
        Some(GcAction::Runs { limit, offset }) => {
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = limit {
                query.push(("limit", v.to_string()));
            }
            if let Some(v) = offset {
                query.push(("offset", v.to_string()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api
                .get_json_segments_query(&["api", "v1", "gc", "runs"], &pairs)
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(items) = data["items"].as_array() {
                for item in items {
                    println!(
                        "#{}\t{}\tdry_run={}\tobjects={}\tblobs={}\tchunks={}\tbytes={}",
                        item["id"].as_i64().unwrap_or(0),
                        item["status"].as_str().unwrap_or("-"),
                        item["dry_run"].as_bool().unwrap_or(false),
                        item["objects_deleted"].as_i64().unwrap_or(0),
                        item["blobs_deleted"].as_i64().unwrap_or(0),
                        item["chunks_deleted"].as_i64().unwrap_or(0),
                        item["bytes_reclaimed"].as_i64().unwrap_or(0),
                    );
                }
            }
        }
        None => {
            let mut body = json!({ "dry_run": sub.dry_run });
            if let Some(c) = &sub.cache {
                body["cache"] = json!(c);
            }
            let data = api.post_json_segments(&["api", "v1", "gc"], &body).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!(
                    "gc status={} dry_run={} objects={} blobs={} chunks={} bytes_reclaimed={}",
                    data["status"].as_str().unwrap_or("-"),
                    data["dry_run"].as_bool().unwrap_or(sub.dry_run),
                    data["objects_deleted"].as_u64().unwrap_or(0),
                    data["blobs_deleted"].as_u64().unwrap_or(0),
                    data["chunks_deleted"].as_u64().unwrap_or(0),
                    data["bytes_reclaimed"].as_i64().unwrap_or(0),
                );
            }
        }
    }

    Ok(())
}
