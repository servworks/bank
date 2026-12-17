use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::client::api::ApiClient;
use crate::client::cache::CacheRef;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Manage Nix store-path pins on a Bank cache.
#[derive(Debug, Parser)]
pub struct PinCmd {
    #[clap(subcommand)]
    command: PinAction,
}

#[derive(Debug, Subcommand)]
enum PinAction {
    /// List all pins in a cache.
    List {
        cache: CacheRef,
        /// Use normalized `/api/v1/caches/{cache}/pins` with resolved object sizes and broken-pin status.
        #[clap(long)]
        detailed: bool,
    },
    /// Set or update a pin pointing to a `/nix/store/...` path.
    Set {
        cache: CacheRef,
        name: String,
        store_path: String,
        /// Allow pinning a store path not yet uploaded to the cache.
        #[clap(long)]
        allow_missing: bool,
    },
    /// Delete a pin (requires delete permission).
    Rm { cache: CacheRef, name: String },
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_pin().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let server_override = opts.server.as_ref();
    let as_json = opts.json;

    match &sub.command {
        PinAction::List { cache, detailed } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            if *detailed {
                let data = api
                    .get_json_segments(&["api", "v1", "caches", cache_name.as_str(), "pins"])
                    .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&data)?);
                } else if let Some(items) = data["items"].as_array() {
                    for item in items {
                        let broken = if item["broken"].as_bool().unwrap_or(false) {
                            "\t[broken]"
                        } else {
                            ""
                        };
                        println!(
                            "{}\t{}{broken}",
                            item["name"].as_str().unwrap_or("-"),
                            item["store_path"].as_str().unwrap_or("-"),
                        );
                    }
                }
            } else {
                let data = api
                    .get_json_segments(&[cache_name.as_str(), "-", "pins"])
                    .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&data)?);
                } else if let Some(map) = data.as_object() {
                    for (name, rec) in map {
                        println!("{name}\t{}", rec["storePath"].as_str().unwrap_or("-"));
                    }
                }
            }
        }
        PinAction::Set {
            cache,
            name,
            store_path,
            allow_missing,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let rec = api
                .set_pin(&cache_name, name, store_path, *allow_missing)
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("pinned {name} -> {store_path}");
            }
        }
        PinAction::Rm { cache, name } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            api.delete_segments(&[cache_name.as_str(), "-", "pins", name])
                .await?;
            if as_json {
                println!("{}", serde_json::json!({ "deleted": true, "name": name }));
            } else {
                println!("removed pin {name}");
            }
        }
    }
    Ok(())
}
