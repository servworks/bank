use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand};
use dialoguer::Input;
use humantime::Duration;
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use serde_json::{Value, json};

use crate::client::cache::CacheRef;
use crate::client::config::{api_client_for_cache, api_client_for_global};
use crate::server::core::api::v1::cache_config::{
    CacheConfig, CreateCacheRequest, KeypairConfig, RetentionPeriodConfig,
};

/// Manage caches on a Bank server.
#[derive(Debug, Parser)]
pub struct Cache {
    #[clap(subcommand)]
    pub command: CacheCommand,
}

#[derive(Debug, Subcommand)]
pub enum CacheCommand {
    /// List visible caches with SQL-aggregated counts and storage stats.
    #[clap(alias = "list")]
    Ls(ListCaches),
    /// Show the current configuration of a cache.
    #[clap(alias = "info", alias = "get")]
    Show(Info),
    /// Create a cache.
    #[clap(alias = "add", alias = "new")]
    Create(Create),
    /// Edit configuration of a cache.
    #[clap(alias = "configure", alias = "set", alias = "update")]
    Edit(Configure),
    /// Destroy a cache (soft-delete by default; pass `--hard` for immediate deletion).
    #[clap(alias = "destroy", alias = "delete", alias = "remove")]
    Rm(Destroy),
    /// Restore a soft-deleted cache before GC purges it.
    Restore(RestoreCache),
    /// Show detailed storage, deduplication, download, and upstream stats for a cache.
    Stats(CacheStats),
    /// Manage upstream pull-through binary caches and pre-warming.
    Upstream(UpstreamCmd),
}

#[derive(Debug, Clone, Parser)]
pub struct ListCaches {
    /// Include soft-deleted caches (admin only).
    #[clap(long)]
    pub include_deleted: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct CacheStats {
    pub cache: CacheRef,
}

#[derive(Debug, Clone, Parser)]
pub struct RestoreCache {
    pub cache: CacheRef,
}

#[derive(Debug, Clone, Parser)]
pub struct UpstreamCmd {
    #[clap(subcommand)]
    pub action: UpstreamAction,
}

#[derive(Debug, Clone, Subcommand)]
pub enum UpstreamAction {
    /// List configured upstream binary caches.
    #[clap(alias = "list")]
    Ls { cache: CacheRef },
    /// Show details of a configured upstream binary cache.
    #[clap(alias = "get", alias = "info")]
    Show { cache: CacheRef, id: i64 },
    /// Add an upstream Nix binary cache.
    #[clap(alias = "create")]
    Add {
        cache: CacheRef,
        #[clap(value_name = "URL")]
        upstream_url: String,
        #[clap(long = "public-key", value_name = "NAME:BASE64")]
        public_keys: Vec<String>,
        #[clap(long, default_value = "40")]
        priority: i32,
        #[clap(long)]
        disabled: bool,
        #[clap(long)]
        no_pull_through: bool,
        #[clap(long, default_value = "pull_through")]
        mirror_mode: String,
    },
    /// Edit an existing upstream binary cache.
    #[clap(alias = "set", alias = "update")]
    Edit {
        cache: CacheRef,
        id: i64,
        #[clap(long = "upstream-url", value_name = "URL")]
        upstream_url: Option<String>,
        #[clap(long = "public-key", value_name = "NAME:BASE64")]
        public_keys: Option<Vec<String>>,
        #[clap(long)]
        priority: Option<i32>,
        #[clap(long)]
        enable: bool,
        #[clap(long)]
        disable: bool,
        #[clap(long)]
        pull_through: Option<bool>,
        #[clap(long)]
        mirror_mode: Option<String>,
    },
    /// Delete an upstream binary cache.
    #[clap(alias = "delete", alias = "remove")]
    Rm { cache: CacheRef, id: i64 },
    /// Pre-warm store paths (or closures) from an upstream binary cache.
    Prewarm {
        cache: CacheRef,
        id: i64,
        #[clap(long)]
        closure: bool,
        #[clap(required = true)]
        store_paths: Vec<String>,
    },
    /// Show status of an upstream pre-warm job.
    PrewarmStatus {
        cache: CacheRef,
        id: i64,
        job_id: String,
    },
}

#[derive(Debug, Clone, Parser)]
pub struct Create {
    /// Name of the cache to create (`servername:cachename` or `cachename`).
    pub cache: CacheRef,
    /// Make the cache public.
    #[clap(long)]
    pub public: bool,
    /// The Nix store path this binary cache uses.
    #[clap(long, hide = true, default_value = "/nix/store")]
    pub store_dir: String,
    /// The priority of the binary cache.
    #[clap(long, default_value = "41")]
    pub priority: i32,
    /// Signing key name of an upstream cache.
    #[clap(
        name = "NAME",
        long = "upstream-cache-key-name",
        default_value = "cache.nixos.org-1"
    )]
    pub upstream_cache_key_names: Vec<String>,
    /// Set the retention period of the cache.
    #[clap(long, value_name = "PERIOD")]
    pub retention_period: Option<Duration>,
    /// Set the storage quota of the cache in bytes (e.g., 1073741824, 10GiB, 500MB).
    #[clap(long, value_name = "BYTES")]
    pub quota: Option<String>,
}

#[derive(Debug, Clone, Parser)]
pub struct Configure {
    /// Name of the cache to configure.
    pub cache: CacheRef,
    /// Regenerate the signing keypair.
    #[clap(long)]
    pub regenerate_keypair: bool,
    /// Make the cache public.
    #[clap(long)]
    pub public: bool,
    /// Make the cache private.
    #[clap(long)]
    pub private: bool,
    /// The Nix store path this binary cache uses.
    #[clap(long, hide = true)]
    pub store_dir: Option<String>,
    /// The priority of the binary cache.
    #[clap(long)]
    pub priority: Option<i32>,
    /// Signing key name of an upstream cache.
    #[clap(value_name = "NAME", long = "upstream-cache-key-name")]
    pub upstream_cache_key_names: Option<Vec<String>>,
    /// Set the retention period of the cache.
    #[clap(long, value_name = "PERIOD")]
    pub retention_period: Option<Duration>,
    /// Reset the retention period of the cache to global default.
    #[clap(long)]
    pub reset_retention_period: bool,
    /// Set the storage quota of the cache in bytes (e.g., 1073741824, 10GiB, 500MB).
    #[clap(long, value_name = "BYTES")]
    pub quota: Option<String>,
    /// Clear the storage quota of the cache.
    #[clap(long)]
    pub reset_quota: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct Destroy {
    /// Name of the cache to destroy.
    pub cache: CacheRef,
    /// Don't ask for interactive confirmation.
    #[clap(long)]
    pub no_confirm: bool,
    /// Permanently delete the cache immediately instead of soft-deleting.
    #[clap(long)]
    pub hard: bool,
}

#[derive(Debug, Clone, Parser)]
pub struct Info {
    /// Name of the cache to query.
    pub cache: CacheRef,
}

pub async fn run_command(global: &GlobalArgs, cmd: CacheCommand) -> Result<()> {
    match cmd {
        CacheCommand::Create(sub) => create_cache(global, sub).await,
        CacheCommand::Edit(sub) => configure_cache(global, sub).await,
        CacheCommand::Rm(sub) => destroy_cache(global, sub).await,
        CacheCommand::Show(sub) => show_cache_config(global, sub).await,
        CacheCommand::Ls(sub) => list_caches(global, sub).await,
        CacheCommand::Stats(sub) => show_cache_stats(global, sub).await,
        CacheCommand::Restore(sub) => restore_cache(global, sub).await,
        CacheCommand::Upstream(sub) => run_upstream(global, sub).await,
    }
}

fn parse_byte_size(raw: &str) -> Result<i64> {
    let s = raw.trim();
    if let Ok(v) = s.parse::<i64>() {
        if v < 0 {
            return Err(anyhow!("byte size must be non-negative: {raw:?}"));
        }
        return Ok(v);
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| anyhow!("invalid byte size: {raw:?}"))?;
    let num: i64 = s[..split_idx]
        .parse()
        .map_err(|_| anyhow!("invalid byte size: {raw:?}"))?;
    let unit = s[split_idx..].trim().to_ascii_lowercase();
    let mult: i64 = match unit.as_str() {
        "b" => 1,
        "k" | "kb" => 1_000,
        "ki" | "kib" => 1024,
        "m" | "mb" => 1_000_000,
        "mi" | "mib" => 1024 * 1024,
        "g" | "gb" => 1_000_000_000,
        "gi" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" => 1_000_000_000_000,
        "ti" | "tib" => 1024i64 * 1024 * 1024 * 1024,
        _ => return Err(anyhow!("unknown byte size unit {unit:?} in {raw:?}")),
    };
    num.checked_mul(mult)
        .ok_or_else(|| anyhow!("byte size overflow: {raw:?}"))
}

async fn create_cache(global: &GlobalArgs, sub: Create) -> Result<()> {
    let (server_name, _, api, cache) = api_client_for_cache(global, &sub.cache).await?;

    let quota_bytes = sub.quota.as_deref().map(parse_byte_size).transpose()?;
    let retention_period = sub
        .retention_period
        .map(|p| RetentionPeriodConfig::Period(p.as_secs() as u32));

    let request = CreateCacheRequest {
        keypair: KeypairConfig::Generate,
        is_public: sub.public,
        priority: sub.priority,
        store_dir: sub.store_dir,
        upstream_cache_key_names: sub.upstream_cache_key_names,
        retention_period,
        quota_bytes,
    };

    api.create_cache(&cache, request).await?;
    let out = json!({
        "created": true,
        "cache": cache.as_str(),
        "server": server_name.as_str(),
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("Created", cache.as_str().to_owned()),
                ("Server", server_name.as_str().to_owned()),
            ],
            fmt,
        );
    })
}

fn build_configure_patch(sub: &Configure) -> Result<CacheConfig> {
    let mut patch = CacheConfig::blank();

    if sub.public && sub.private {
        return Err(anyhow!(
            "`--public` and `--private` cannot be set at the same time."
        ));
    }

    if sub.retention_period.is_some() && sub.reset_retention_period {
        return Err(anyhow!(
            "`--retention-period` and `--reset-retention-period` cannot be set at the same time."
        ));
    }

    if sub.quota.is_some() && sub.reset_quota {
        return Err(anyhow!(
            "`--quota` and `--reset-quota` cannot be set at the same time."
        ));
    }

    if sub.public {
        patch.is_public = Some(true);
    } else if sub.private {
        patch.is_public = Some(false);
    }

    if let Some(period) = sub.retention_period {
        patch.retention_period = Some(RetentionPeriodConfig::Period(period.as_secs() as u32));
    } else if sub.reset_retention_period {
        patch.retention_period = Some(RetentionPeriodConfig::Global);
    }

    if let Some(raw_quota) = &sub.quota {
        patch.quota_bytes = Some(Some(parse_byte_size(raw_quota)?));
    } else if sub.reset_quota {
        patch.quota_bytes = Some(None);
    }

    if sub.regenerate_keypair {
        patch.keypair = Some(KeypairConfig::Generate);
    }

    patch.store_dir = sub.store_dir.clone();
    patch.priority = sub.priority;
    patch.upstream_cache_key_names = sub.upstream_cache_key_names.clone();

    Ok(patch)
}

async fn configure_cache(global: &GlobalArgs, sub: Configure) -> Result<()> {
    let (server_name, _, api, cache) = api_client_for_cache(global, &sub.cache).await?;
    let patch = build_configure_patch(&sub)?;
    api.configure_cache(&cache, &patch).await?;

    let out = json!({
        "configured": true,
        "cache": cache.as_str(),
        "server": server_name.as_str(),
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("Updated", cache.as_str().to_owned()),
                ("Server", server_name.as_str().to_owned()),
            ],
            fmt,
        );
    })
}

async fn destroy_cache(global: &GlobalArgs, sub: Destroy) -> Result<()> {
    let (server_name, _, api, cache) = api_client_for_cache(global, &sub.cache).await?;

    if !sub.no_confirm {
        let answer: String = Input::new()
            .with_prompt(format!(
                "Type the cache name to confirm destroying \"{}\" on \"{}\"",
                cache.as_str(),
                server_name.as_str()
            ))
            .allow_empty(true)
            .interact()?;

        if answer != cache.as_str() {
            return Err(anyhow!("Incorrect answer. Aborting..."));
        }
    }

    api.destroy_cache(&cache, sub.hard).await?;

    let out = json!({
        "destroyed": true,
        "hard": sub.hard,
        "cache": cache.as_str(),
        "server": server_name.as_str(),
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("Destroyed", cache.as_str().to_owned()),
                ("Hard", sub.hard.to_string()),
                ("Server", server_name.as_str().to_owned()),
            ],
            fmt,
        );
    })
}

async fn show_cache_config(global: &GlobalArgs, sub: Info) -> Result<()> {
    let (_, _, api, cache) = api_client_for_cache(global, &sub.cache).await?;
    let cache_config = api.get_cache_config(&cache).await?;

    emit_output(global, &cache_config, |fmt| {
        let mut rows = Vec::new();
        if let Some(is_public) = cache_config.is_public {
            rows.push(("Public", is_public.to_string()));
        }
        if let Some(ref public_key) = cache_config.public_key {
            rows.push(("Public Key", public_key.clone()));
        }
        if let Some(ref sub_ep) = cache_config.substituter_endpoint {
            rows.push(("Substituter", sub_ep.clone()));
        }
        if let Some(ref api_ep) = cache_config.api_endpoint {
            rows.push(("API Endpoint", api_ep.clone()));
        }
        if let Some(ref store_dir) = cache_config.store_dir {
            rows.push(("Store Dir", store_dir.clone()));
        }
        if let Some(priority) = cache_config.priority {
            rows.push(("Priority", priority.to_string()));
        }
        if let Some(ref keys) = cache_config.upstream_cache_key_names {
            rows.push(("Upstream Keys", keys.join(", ")));
        }
        if let Some(ref rp) = cache_config.retention_period {
            let label = match rp {
                RetentionPeriodConfig::Period(p) => format!("{p}s"),
                RetentionPeriodConfig::Global => "global".to_owned(),
            };
            rows.push(("Retention", label));
        }
        if let Some(quota_opt) = cache_config.quota_bytes {
            let label = match quota_opt {
                Some(b) => format!("{b} bytes"),
                None => "unlimited".to_owned(),
            };
            rows.push(("Quota", label));
        }
        print_kv(&rows, fmt);
    })
}

async fn list_caches(global: &GlobalArgs, sub: ListCaches) -> Result<()> {
    let (_, api) = api_client_for_global(global).await?;
    let query: Vec<(&str, &str)> = if sub.include_deleted {
        vec![("include_deleted", "true")]
    } else {
        vec![]
    };
    let data = api
        .get_json_segments_query(&["api", "v1", "caches"], &query)
        .await?;
    emit_output(global, &data, |fmt| {
        let mut t = Table::new(&["NAME", "PUBLIC", "OBJECTS", "ARTIFACTS", "BYTES"]);
        if let Some(caches) = data["caches"].as_array() {
            for c in caches {
                t.row([
                    c["name"].as_str().unwrap_or("-"),
                    if c["is_public"].as_bool().unwrap_or(false) {
                        "true"
                    } else {
                        "false"
                    },
                    &c["object_count"].as_i64().unwrap_or(0).to_string(),
                    &c["artifact_count"].as_i64().unwrap_or(0).to_string(),
                    &c["logical_bytes"].as_i64().unwrap_or(0).to_string(),
                ]);
            }
        }
        t.print(fmt);
    })
}

async fn show_cache_stats(global: &GlobalArgs, sub: CacheStats) -> Result<()> {
    let (_, _, api, cache) = api_client_for_cache(global, &sub.cache).await?;
    let data = api
        .get_json_segments(&["api", "v1", "caches", cache.as_str(), "stats"])
        .await?;
    emit_output(global, &data, |fmt| {
        print_kv(
            &[
                (
                    "Cache",
                    data["cache"].as_str().unwrap_or(cache.as_str()).to_owned(),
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
                (
                    "Downloads",
                    data["downloads"]["total"].as_i64().unwrap_or(0).to_string(),
                ),
            ],
            fmt,
        );
    })
}

async fn restore_cache(global: &GlobalArgs, sub: RestoreCache) -> Result<()> {
    let (_, _, api, cache) = api_client_for_cache(global, &sub.cache).await?;
    let data = api
        .post_json_segments(
            &["api", "v1", "caches", cache.as_str(), "restore"],
            &json!({}),
        )
        .await?;
    emit_output(global, &data, |fmt| {
        print_kv(&[("Restored", cache.as_str().to_owned())], fmt);
    })
}

async fn run_upstream(global: &GlobalArgs, sub: UpstreamCmd) -> Result<()> {
    match sub.action {
        UpstreamAction::Ls { cache } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let data = api
                .get_json_segments(&["api", "v1", "caches", cache_name.as_str(), "upstreams"])
                .await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&[
                    "ID",
                    "URL",
                    "PRIORITY",
                    "ENABLED",
                    "PULL-THROUGH",
                    "HITS",
                    "MISSES",
                    "ERRORS",
                ]);
                if let Some(items) = data["items"].as_array() {
                    for u in items {
                        let id_s = u["id"].as_i64().unwrap_or(0).to_string();
                        let prio_s = u["priority"].as_i64().unwrap_or(0).to_string();
                        let hits_s = u["hits"].as_i64().unwrap_or(0).to_string();
                        let misses_s = u["misses"].as_i64().unwrap_or(0).to_string();
                        let errors_s = u["errors"].as_i64().unwrap_or(0).to_string();
                        t.row([
                            id_s.as_str(),
                            u["url"].as_str().unwrap_or("-"),
                            prio_s.as_str(),
                            if u["enabled"].as_bool().unwrap_or(false) {
                                "true"
                            } else {
                                "false"
                            },
                            if u["pull_through"].as_bool().unwrap_or(false) {
                                "true"
                            } else {
                                "false"
                            },
                            hits_s.as_str(),
                            misses_s.as_str(),
                            errors_s.as_str(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        UpstreamAction::Show { cache, id } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let id_str = id.to_string();
            let data = api
                .get_json_segments(&[
                    "api",
                    "v1",
                    "caches",
                    cache_name.as_str(),
                    "upstreams",
                    &id_str,
                ])
                .await?;
            emit_output(global, &data, |fmt| {
                let pks = data["public_keys"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                print_kv(
                    &[
                        ("ID", data["id"].as_i64().unwrap_or(id).to_string()),
                        ("URL", data["url"].as_str().unwrap_or("-").to_owned()),
                        (
                            "Priority",
                            data["priority"].as_i64().unwrap_or(0).to_string(),
                        ),
                        (
                            "Enabled",
                            data["enabled"].as_bool().unwrap_or(false).to_string(),
                        ),
                        (
                            "Pull-through",
                            data["pull_through"].as_bool().unwrap_or(false).to_string(),
                        ),
                        (
                            "Mirror mode",
                            data["mirror_mode"].as_str().unwrap_or("-").to_owned(),
                        ),
                        ("Public keys", if pks.is_empty() { "-".into() } else { pks }),
                        ("Hits", data["hits"].as_i64().unwrap_or(0).to_string()),
                        ("Misses", data["misses"].as_i64().unwrap_or(0).to_string()),
                        ("Errors", data["errors"].as_i64().unwrap_or(0).to_string()),
                    ],
                    fmt,
                );
            })
        }
        UpstreamAction::Add {
            cache,
            upstream_url,
            public_keys,
            priority,
            disabled,
            no_pull_through,
            mirror_mode,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let body = json!({
                "url": upstream_url,
                "public_keys": public_keys,
                "priority": priority,
                "enabled": !disabled,
                "pull_through": !no_pull_through,
                "mirror_mode": mirror_mode,
            });
            let data = api
                .post_json_segments(
                    &["api", "v1", "caches", cache_name.as_str(), "upstreams"],
                    &body,
                )
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(
                    &[
                        ("ID", data["id"].as_i64().unwrap_or(0).to_string()),
                        (
                            "URL",
                            data["url"].as_str().unwrap_or(&upstream_url).to_owned(),
                        ),
                    ],
                    fmt,
                );
            })
        }
        UpstreamAction::Edit {
            cache,
            id,
            upstream_url,
            public_keys,
            priority,
            enable,
            disable,
            pull_through,
            mirror_mode,
        } => {
            if enable && disable {
                return Err(anyhow!("`--enable` and `--disable` cannot both be set"));
            }
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut body = serde_json::Map::new();
            if let Some(v) = upstream_url {
                body.insert("url".to_owned(), json!(v));
            }
            if let Some(v) = public_keys {
                body.insert("public_keys".to_owned(), json!(v));
            }
            if let Some(v) = priority {
                body.insert("priority".to_owned(), json!(v));
            }
            if enable {
                body.insert("enabled".to_owned(), json!(true));
            } else if disable {
                body.insert("enabled".to_owned(), json!(false));
            }
            if let Some(v) = pull_through {
                body.insert("pull_through".to_owned(), json!(v));
            }
            if let Some(v) = mirror_mode {
                body.insert("mirror_mode".to_owned(), json!(v));
            }
            let id_str = id.to_string();
            let data = api
                .patch_json_segments(
                    &[
                        "api",
                        "v1",
                        "caches",
                        cache_name.as_str(),
                        "upstreams",
                        &id_str,
                    ],
                    &Value::Object(body),
                )
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(&[("Updated upstream", id_str.clone())], fmt);
            })
        }
        UpstreamAction::Rm { cache, id } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let id_str = id.to_string();
            api.delete_segments(&[
                "api",
                "v1",
                "caches",
                cache_name.as_str(),
                "upstreams",
                &id_str,
            ])
            .await?;
            let out = json!({ "deleted": true, "id": id });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Removed upstream", id_str.clone())], fmt);
            })
        }
        UpstreamAction::Prewarm {
            cache,
            id,
            closure,
            store_paths,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let id_str = id.to_string();
            let body = json!({
                "store_paths": store_paths,
                "include_closure": closure,
            });
            let data = api
                .post_json_segments(
                    &[
                        "api",
                        "v1",
                        "caches",
                        cache_name.as_str(),
                        "upstreams",
                        &id_str,
                        "prewarm",
                    ],
                    &body,
                )
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(
                    &[
                        ("Job ID", data["job_id"].as_str().unwrap_or("-").to_owned()),
                        ("Status", data["status"].as_str().unwrap_or("-").to_owned()),
                        ("Fetched", data["fetched"].as_u64().unwrap_or(0).to_string()),
                        (
                            "Already cached",
                            data["already_cached"].as_u64().unwrap_or(0).to_string(),
                        ),
                        ("Failed", data["failed"].as_u64().unwrap_or(0).to_string()),
                    ],
                    fmt,
                );
            })
        }
        UpstreamAction::PrewarmStatus { cache, id, job_id } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let id_str = id.to_string();
            let data = api
                .get_json_segments(&[
                    "api",
                    "v1",
                    "caches",
                    cache_name.as_str(),
                    "upstreams",
                    &id_str,
                    "prewarm",
                    &job_id,
                ])
                .await?;
            emit_output(global, &data, |fmt| {
                print_kv(
                    &[
                        (
                            "Job ID",
                            data["job_id"].as_str().unwrap_or(&job_id).to_owned(),
                        ),
                        ("Status", data["status"].as_str().unwrap_or("-").to_owned()),
                        ("Fetched", data["fetched"].as_u64().unwrap_or(0).to_string()),
                        (
                            "Already cached",
                            data["already_cached"].as_u64().unwrap_or(0).to_string(),
                        ),
                        ("Failed", data["failed"].as_u64().unwrap_or(0).to_string()),
                    ],
                    fmt,
                );
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configure_patch_preserves_retention_unless_reset_flag_set() {
        let cfg = Configure::try_parse_from(["configure", "mycache", "--public"]).unwrap();
        let patch = build_configure_patch(&cfg).unwrap();
        assert_eq!(patch.is_public, Some(true));
        assert!(patch.retention_period.is_none());
        assert!(patch.quota_bytes.is_none());

        let reset = Configure::try_parse_from([
            "configure",
            "mycache",
            "--reset-retention-period",
            "--quota",
            "10GiB",
        ])
        .unwrap();
        let patch2 = build_configure_patch(&reset).unwrap();
        assert!(matches!(
            patch2.retention_period,
            Some(RetentionPeriodConfig::Global)
        ));
        assert_eq!(patch2.quota_bytes, Some(Some(10 * 1024 * 1024 * 1024)));

        let reset_q = Configure::try_parse_from(["configure", "mycache", "--reset-quota"]).unwrap();
        let patch3 = build_configure_patch(&reset_q).unwrap();
        assert_eq!(patch3.quota_bytes, Some(None));
    }
}
