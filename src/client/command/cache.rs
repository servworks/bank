use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand};
use dialoguer::Input;
use humantime::Duration;
use serde_json::json;

use crate::client::api::ApiClient;
use crate::client::cache::CacheRef;
use crate::client::cli::Opts;
use crate::client::config::Config;
use crate::server::core::api::v1::cache_config::{
    CacheConfig, CreateCacheRequest, KeypairConfig, RetentionPeriodConfig,
};

/// Manage caches on a Bank server.
#[derive(Debug, Parser)]
pub struct Cache {
    #[clap(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Create(Create),
    Configure(Configure),
    Destroy(Destroy),
    Info(Info),
    /// List visible caches with SQL-aggregated counts and storage stats.
    List(ListCaches),
    /// Show detailed storage, deduplication, download, and upstream stats for a cache.
    Stats(CacheStats),
    /// Restore a soft-deleted cache before GC purges it.
    Restore(RestoreCache),
    /// Manage upstream pull-through binary caches and pre-warming.
    Upstream(UpstreamCmd),
}

#[derive(Debug, Clone, Parser)]
struct ListCaches {
    /// Include soft-deleted caches (admin only).
    #[clap(long)]
    include_deleted: bool,
}

#[derive(Debug, Clone, Parser)]
struct CacheStats {
    cache: CacheRef,
}

#[derive(Debug, Clone, Parser)]
struct RestoreCache {
    cache: CacheRef,
}

#[derive(Debug, Clone, Parser)]
struct UpstreamCmd {
    #[clap(subcommand)]
    action: UpstreamAction,
}

#[derive(Debug, Clone, Subcommand)]
enum UpstreamAction {
    /// List configured upstream binary caches.
    List { cache: CacheRef },
    /// Add an upstream Nix binary cache.
    Add {
        cache: CacheRef,
        url: String,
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
    Edit {
        cache: CacheRef,
        id: i64,
        #[clap(long)]
        url: Option<String>,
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
}

/// Create a cache.
///
/// You need the `create_cache` permission on the cache that
/// you are creating.
#[derive(Debug, Clone, Parser)]
struct Create {
    /// Name of the cache to create.
    ///
    /// This can be either `servername:cachename` or `cachename`
    /// when using the default server.
    cache: CacheRef,

    /// Make the cache public.
    ///
    /// Public caches can be pulled from by anyone without
    /// a token. Only those with the `push` permission can push.
    ///
    /// By default, caches are private.
    #[clap(long)]
    public: bool,

    /// The Nix store path this binary cache uses.
    ///
    /// You probably don't want to change this. Changing
    /// this can make your cache unusable.
    #[clap(long, hide = true, default_value = "/nix/store")]
    store_dir: String,

    /// The priority of the binary cache.
    ///
    /// A lower number denotes a higher priority.
    /// <https://cache.nixos.org> has a priority of 40.
    #[clap(long, default_value = "41")]
    priority: i32,

    /// The signing key name of an upstream cache.
    ///
    /// When pushing to the cache, paths signed with this key
    /// will be skipped by default. Specify this flag multiple
    /// times to add multiple key names.
    #[clap(
        name = "NAME",
        long = "upstream-cache-key-name",
        default_value = "cache.nixos.org-1"
    )]
    upstream_cache_key_names: Vec<String>,

    /// Set the retention period of the cache.
    #[clap(long, value_name = "PERIOD")]
    retention_period: Option<Duration>,

    /// Set the storage quota of the cache in bytes (e.g., 1073741824, 10GiB, 500MB).
    #[clap(long, value_name = "BYTES")]
    quota: Option<String>,
}

/// Configure a cache.
///
/// You need the `configure_cache` permission on the cache that
/// you are configuring.
#[derive(Debug, Clone, Parser)]
struct Configure {
    /// Name of the cache to configure.
    cache: CacheRef,

    /// Regenerate the signing keypair.
    ///
    /// The server-side signing key will be regenerated and
    /// all users will need to configure the new signing key
    /// in `nix.conf`.
    #[clap(long)]
    regenerate_keypair: bool,

    /// Make the cache public.
    ///
    /// Use `--private` to make it private.
    #[clap(long)]
    public: bool,

    /// Make the cache private.
    ///
    /// Use `--public` to make it public.
    #[clap(long)]
    private: bool,

    /// The Nix store path this binary cache uses.
    ///
    /// You probably don't want to change this. Changing
    /// this can make your cache unusable.
    #[clap(long, hide = true)]
    store_dir: Option<String>,

    /// The priority of the binary cache.
    ///
    /// A lower number denotes a higher priority.
    /// <https://cache.nixos.org> has a priority of 40.
    #[clap(long)]
    priority: Option<i32>,

    /// The signing key name of an upstream cache.
    ///
    /// When pushing to the cache, paths signed with this key
    /// will be skipped by default. Specify this flag multiple
    /// times to add multiple key names.
    #[clap(value_name = "NAME", long = "upstream-cache-key-name")]
    upstream_cache_key_names: Option<Vec<String>>,

    /// Set the retention period of the cache.
    ///
    /// You can use expressions like "2 years", "3 months"
    /// and "1y".
    #[clap(long, value_name = "PERIOD")]
    retention_period: Option<Duration>,

    /// Reset the retention period of the cache to global default.
    #[clap(long)]
    reset_retention_period: bool,

    /// Set the storage quota of the cache in bytes (e.g., 1073741824, 10GiB, 500MB).
    #[clap(long, value_name = "BYTES")]
    quota: Option<String>,

    /// Clear the storage quota of the cache.
    #[clap(long)]
    reset_quota: bool,
}

/// Destroy a cache.
///
/// Destroying a cache causes it to become unavailable but the
/// underlying data may not be deleted immediately. Depending
/// on the server configuration, you may or may not be able to
/// create the cache of the same name.
///
/// You need the `destroy_cache` permission on the cache that
/// you are destroying.
#[derive(Debug, Clone, Parser)]
struct Destroy {
    /// Name of the cache to destroy.
    cache: CacheRef,

    /// Don't ask for interactive confirmation.
    #[clap(long)]
    no_confirm: bool,
}

/// Show the current configuration of a cache.
#[derive(Debug, Clone, Parser)]
struct Info {
    /// Name of the cache to query.
    cache: CacheRef,
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_cache().unwrap();
    let config_path = opts.config.clone();
    let server_override = opts.server.clone();
    let as_json = opts.json;
    match &sub.command {
        Command::Create(sub) => {
            create_cache(
                sub.to_owned(),
                config_path.as_deref(),
                server_override.as_ref(),
                as_json,
            )
            .await
        }
        Command::Configure(sub) => {
            configure_cache(
                sub.to_owned(),
                config_path.as_deref(),
                server_override.as_ref(),
                as_json,
            )
            .await
        }
        Command::Destroy(sub) => {
            destroy_cache(
                sub.to_owned(),
                config_path.as_deref(),
                server_override.as_ref(),
                as_json,
            )
            .await
        }
        Command::Info(sub) => {
            show_cache_config(
                sub.to_owned(),
                config_path.as_deref(),
                server_override.as_ref(),
                as_json,
            )
            .await
        }
        Command::List(sub) => {
            list_caches(
                sub.to_owned(),
                config_path.as_deref(),
                server_override.as_ref(),
                as_json,
            )
            .await
        }
        Command::Stats(sub) => {
            show_cache_stats(
                sub.to_owned(),
                config_path.as_deref(),
                server_override.as_ref(),
                as_json,
            )
            .await
        }
        Command::Restore(sub) => {
            restore_cache(
                sub.to_owned(),
                config_path.as_deref(),
                server_override.as_ref(),
                as_json,
            )
            .await
        }
        Command::Upstream(sub) => {
            run_upstream(
                sub.to_owned(),
                config_path.as_deref(),
                server_override.as_ref(),
                as_json,
            )
            .await
        }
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

async fn create_cache(
    sub: Create,
    config_path: Option<&std::path::Path>,
    server_override: Option<&crate::client::cache::ServerName>,
    as_json: bool,
) -> Result<()> {
    let config = Config::load_from(config_path)?;

    let (server_name, server, cache) =
        config.resolve_cache_with_overrides(&sub.cache, server_override)?;
    let api = ApiClient::from_server_config(server)?;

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
    if as_json {
        println!(
            "{}",
            json!({ "created": true, "cache": cache.as_str(), "server": server_name.as_str() })
        );
    } else {
        eprintln!(
            "✨ Created cache \"{}\" on \"{}\"",
            cache.as_str(),
            server_name.as_str()
        );
    }

    Ok(())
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

async fn configure_cache(
    sub: Configure,
    config_path: Option<&std::path::Path>,
    server_override: Option<&crate::client::cache::ServerName>,
    as_json: bool,
) -> Result<()> {
    let config = Config::load_from(config_path)?;

    let (server_name, server, cache) =
        config.resolve_cache_with_overrides(&sub.cache, server_override)?;
    let patch = build_configure_patch(&sub)?;

    let api = ApiClient::from_server_config(server)?;
    api.configure_cache(&cache, &patch).await?;

    if as_json {
        println!(
            "{}",
            json!({ "configured": true, "cache": cache.as_str(), "server": server_name.as_str() })
        );
    } else {
        eprintln!(
            "✅ Configured \"{}\" on \"{}\"",
            cache.as_str(),
            server_name.as_str()
        );
    }

    Ok(())
}

async fn destroy_cache(
    sub: Destroy,
    config_path: Option<&std::path::Path>,
    server_override: Option<&crate::client::cache::ServerName>,
    as_json: bool,
) -> Result<()> {
    let config = Config::load_from(config_path)?;

    let (server_name, server, cache) =
        config.resolve_cache_with_overrides(&sub.cache, server_override)?;

    if !sub.no_confirm {
        eprintln!("When you destory a cache:");
        eprintln!();
        eprintln!("1. Everyone will lose access.");
        eprintln!("2. The underlying data won't be deleted immediately.");
        eprintln!("3. You may not be able to create a cache of the same name.");
        eprintln!();

        let answer: String = Input::new()
            .with_prompt(format!(
                "⚠️ Type the cache name to confirm destroying \"{}\" on \"{}\"",
                cache.as_str(),
                server_name.as_str()
            ))
            .allow_empty(true)
            .interact()?;

        if answer != cache.as_str() {
            return Err(anyhow!("Incorrect answer. Aborting..."));
        }
    }

    let api = ApiClient::from_server_config(server)?;
    api.destroy_cache(&cache).await?;

    if as_json {
        println!(
            "{}",
            json!({ "destroyed": true, "cache": cache.as_str(), "server": server_name.as_str() })
        );
    } else {
        eprintln!("🗑️ The cache was destroyed.");
    }

    Ok(())
}

async fn show_cache_config(
    sub: Info,
    config_path: Option<&std::path::Path>,
    server_override: Option<&crate::client::cache::ServerName>,
    as_json: bool,
) -> Result<()> {
    let config = Config::load_from(config_path)?;

    let (_, server, cache) = config.resolve_cache_with_overrides(&sub.cache, server_override)?;
    let api = ApiClient::from_server_config(server)?;
    let cache_config = api.get_cache_config(&cache).await?;

    if as_json {
        println!("{}", serde_json::to_string_pretty(&cache_config)?);
        return Ok(());
    }

    if let Some(is_public) = cache_config.is_public {
        eprintln!("               Public: {}", is_public);
    }

    if let Some(public_key) = cache_config.public_key {
        eprintln!("           Public Key: {}", public_key);
    }

    if let Some(substituter_endpoint) = cache_config.substituter_endpoint {
        eprintln!("Binary Cache Endpoint: {}", substituter_endpoint);
    }

    if let Some(api_endpoint) = cache_config.api_endpoint {
        eprintln!("         API Endpoint: {}", api_endpoint);
    }

    if let Some(store_dir) = cache_config.store_dir {
        eprintln!("      Store Directory: {}", store_dir);
    }

    if let Some(priority) = cache_config.priority {
        eprintln!("             Priority: {}", priority);
    }

    if let Some(upstream_cache_key_names) = cache_config.upstream_cache_key_names {
        eprintln!("  Upstream Cache Keys: {:?}", upstream_cache_key_names);
    }

    if let Some(retention_period) = cache_config.retention_period {
        match retention_period {
            RetentionPeriodConfig::Period(period) => {
                eprintln!("     Retention Period: {:?}", period);
            }
            RetentionPeriodConfig::Global => {
                eprintln!("     Retention Period: Global Default");
            }
        }
    }

    if let Some(quota_opt) = cache_config.quota_bytes {
        match quota_opt {
            Some(bytes) => eprintln!("                Quota: {} bytes", bytes),
            None => eprintln!("                Quota: Unlimited"),
        }
    }

    Ok(())
}

async fn list_caches(
    sub: ListCaches,
    config_path: Option<&std::path::Path>,
    server_override: Option<&crate::client::cache::ServerName>,
    as_json: bool,
) -> Result<()> {
    let config = Config::load_from(config_path)?;
    let (_, server) = config.resolve_server(server_override)?;
    let api = ApiClient::from_server_config(server)?;
    let query: Vec<(&str, &str)> = if sub.include_deleted {
        vec![("include_deleted", "true")]
    } else {
        vec![]
    };
    let data = api
        .get_json_segments_query(&["api", "v1", "caches"], &query)
        .await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else if let Some(caches) = data["caches"].as_array() {
        for c in caches {
            println!(
                "{}\tpublic={}\tobjects={}\tartifacts={}\tlogical_bytes={}",
                c["name"].as_str().unwrap_or("-"),
                c["is_public"].as_bool().unwrap_or(false),
                c["object_count"].as_i64().unwrap_or(0),
                c["artifact_count"].as_i64().unwrap_or(0),
                c["logical_bytes"].as_i64().unwrap_or(0),
            );
        }
    }
    Ok(())
}

async fn show_cache_stats(
    sub: CacheStats,
    config_path: Option<&std::path::Path>,
    server_override: Option<&crate::client::cache::ServerName>,
    as_json: bool,
) -> Result<()> {
    let config = Config::load_from(config_path)?;
    let (_, server, cache) = config.resolve_cache_with_overrides(&sub.cache, server_override)?;
    let api = ApiClient::from_server_config(server)?;
    let data = api
        .get_json_segments(&["api", "v1", "caches", cache.as_str(), "stats"])
        .await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        println!(
            "cache={}\tlogical_bytes={}\tunique_chunk_bytes={}\tdedup_ratio={:.2}\tdownloads={}",
            data["cache"].as_str().unwrap_or(cache.as_str()),
            data["logical_bytes"].as_i64().unwrap_or(0),
            data["unique_chunk_bytes"].as_i64().unwrap_or(0),
            data["dedup_ratio"].as_f64().unwrap_or(1.0),
            data["downloads"]["total"].as_i64().unwrap_or(0),
        );
    }
    Ok(())
}

async fn restore_cache(
    sub: RestoreCache,
    config_path: Option<&std::path::Path>,
    server_override: Option<&crate::client::cache::ServerName>,
    as_json: bool,
) -> Result<()> {
    let config = Config::load_from(config_path)?;
    let (_, server, cache) = config.resolve_cache_with_overrides(&sub.cache, server_override)?;
    let api = ApiClient::from_server_config(server)?;
    let data = api
        .post_json_segments(
            &["api", "v1", "caches", cache.as_str(), "restore"],
            &json!({}),
        )
        .await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        println!("restored cache {}", cache.as_str());
    }
    Ok(())
}

async fn run_upstream(
    sub: UpstreamCmd,
    config_path: Option<&std::path::Path>,
    server_override: Option<&crate::client::cache::ServerName>,
    as_json: bool,
) -> Result<()> {
    let config = Config::load_from(config_path)?;
    match sub.action {
        UpstreamAction::List { cache } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(&cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let data = api
                .get_json_segments(&["api", "v1", "caches", cache_name.as_str(), "upstreams"])
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(items) = data["items"].as_array() {
                for u in items {
                    println!(
                        "#{}\t{}\tpriority={}\tenabled={}\tpull_through={}\thits={}\tmisses={}\terrors={}",
                        u["id"].as_i64().unwrap_or(0),
                        u["url"].as_str().unwrap_or("-"),
                        u["priority"].as_i64().unwrap_or(0),
                        u["enabled"].as_bool().unwrap_or(false),
                        u["pull_through"].as_bool().unwrap_or(false),
                        u["hits"].as_i64().unwrap_or(0),
                        u["misses"].as_i64().unwrap_or(0),
                        u["errors"].as_i64().unwrap_or(0),
                    );
                }
            }
        }
        UpstreamAction::Add {
            cache,
            url,
            public_keys,
            priority,
            disabled,
            no_pull_through,
            mirror_mode,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(&cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let body = json!({
                "url": url,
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
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!(
                    "added upstream #{} {}",
                    data["id"].as_i64().unwrap_or(0),
                    data["url"].as_str().unwrap_or(&url),
                );
            }
        }
        UpstreamAction::Edit {
            cache,
            id,
            url,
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
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(&cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut body = serde_json::Map::new();
            if let Some(v) = url {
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
                    &serde_json::Value::Object(body),
                )
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!("updated upstream #{id}");
            }
        }
        UpstreamAction::Rm { cache, id } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(&cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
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
            if as_json {
                println!("{}", json!({ "deleted": true, "id": id }));
            } else {
                println!("deleted upstream #{id}");
            }
        }
        UpstreamAction::Prewarm {
            cache,
            id,
            closure,
            store_paths,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(&cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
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
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                println!(
                    "prewarm job={} status={} fetched={} already_cached={} failed={}",
                    data["job_id"].as_str().unwrap_or("-"),
                    data["status"].as_str().unwrap_or("-"),
                    data["fetched"].as_u64().unwrap_or(0),
                    data["already_cached"].as_u64().unwrap_or(0),
                    data["failed"].as_u64().unwrap_or(0),
                );
            }
        }
    }
    Ok(())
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
