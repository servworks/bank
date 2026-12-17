use anyhow::Result;
use clap::Parser;

use crate::client::api::ApiClient;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Show global storage, deduplication, and download statistics (admin).
#[derive(Debug, Parser)]
pub struct StatsCmd {}

pub async fn run(opts: Opts) -> Result<()> {
    let config = Config::load_from(opts.config.as_deref())?;
    let (_, server) = config.resolve_server(opts.server.as_ref())?;
    let api = ApiClient::from_server_config(server)?;
    let data = api.get_json_segments(&["api", "v1", "stats"]).await?;

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        println!(
            "caches={}\tlogical_bytes={}\tunique_chunk_bytes={}\tdedup_ratio={:.2}",
            data["cache_count"].as_i64().unwrap_or(0),
            data["logical_bytes"].as_i64().unwrap_or(0),
            data["unique_chunk_bytes"].as_i64().unwrap_or(0),
            data["dedup_ratio"].as_f64().unwrap_or(1.0),
        );
    }
    Ok(())
}
