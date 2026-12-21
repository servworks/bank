use anyhow::Result;
use clap::Subcommand;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::json;

use crate::client::cache::CacheRef;
use crate::client::config::api_client_for_cache;

#[derive(Debug, Subcommand)]
pub enum PinAction {
    /// List all pins in a cache.
    #[clap(alias = "list")]
    Ls {
        cache: CacheRef,
        /// Use normalized `/api/v1/caches/{cache}/pins` with resolved object sizes and broken-pin status.
        #[clap(long)]
        detailed: bool,
    },
    /// Show details of a single pin.
    #[clap(alias = "get", alias = "info")]
    Show { cache: CacheRef, name: String },
    /// Set or update a pin pointing to a `/nix/store/...` path.
    #[clap(alias = "create", alias = "edit")]
    Set {
        cache: CacheRef,
        name: String,
        store_path: String,
        /// Allow pinning a store path not yet uploaded to the cache.
        #[clap(long)]
        allow_missing: bool,
    },
    /// Delete a pin (requires delete permission).
    #[clap(alias = "delete", alias = "remove")]
    Rm { cache: CacheRef, name: String },
}

pub async fn run_action(global: &GlobalArgs, action: PinAction) -> Result<()> {
    match action {
        PinAction::Ls { cache, detailed } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            if detailed {
                let data = api
                    .get_json_segments(&["api", "v1", "caches", cache_name.as_str(), "pins"])
                    .await?;
                emit_output(global, &data, |fmt| {
                    let mut t = Table::new(&["NAME", "STORE PATH", "STATUS", "UPDATED AT"]);
                    if let Some(items) = data["items"].as_array() {
                        for item in items {
                            let status = if item["broken"].as_bool().unwrap_or(false) {
                                "broken"
                            } else {
                                "ok"
                            };
                            t.row([
                                item["name"].as_str().unwrap_or("-"),
                                item["store_path"].as_str().unwrap_or("-"),
                                status,
                                item["updated_at"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            } else {
                let data = api
                    .get_json_segments(&[cache_name.as_str(), "-", "pins"])
                    .await?;
                emit_output(global, &data, |fmt| {
                    let mut t = Table::new(&["NAME", "STORE PATH", "UPDATED AT"]);
                    if let Some(map) = data.as_object() {
                        for (name, rec) in map {
                            t.row([
                                name.as_str(),
                                rec["storePath"].as_str().unwrap_or("-"),
                                rec["updatedAt"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
        }
        PinAction::Show { cache, name } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let data = api
                .get_json_segments(&[cache_name.as_str(), "-", "pins", &name])
                .await?;
            emit_output(global, &data, |fmt| {
                let mut rows = vec![
                    ("Name", name.clone()),
                    (
                        "Store path",
                        data["storePath"].as_str().unwrap_or("-").to_owned(),
                    ),
                    (
                        "Updated at",
                        data["updatedAt"].as_str().unwrap_or("-").to_owned(),
                    ),
                ];
                if let Some(by) = data["updatedBy"].as_str() {
                    rows.push(("Updated by", by.to_owned()));
                }
                print_kv(&rows, fmt);
            })
        }
        PinAction::Set {
            cache,
            name,
            store_path,
            allow_missing,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let rec = api
                .set_pin(&cache_name, &name, &store_path, allow_missing)
                .await?;
            emit_output(global, &rec, |fmt| {
                print_kv(&[("Pinned", format!("{name} -> {store_path}"))], fmt);
            })
        }
        PinAction::Rm { cache, name } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            api.delete_segments(&[cache_name.as_str(), "-", "pins", &name])
                .await?;
            let out = json!({ "deleted": true, "name": name });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Removed pin", name.clone())], fmt);
            })
        }
    }
}
