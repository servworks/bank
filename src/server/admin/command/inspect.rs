use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use chrono::{Duration, Utc};
use clap::{Parser, Subcommand};
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, ConnectionTrait, Database, DatabaseConnection, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, Statement,
};
use serde::Serialize;

use crate::server::blobs::{
    StagedChunk, claim_and_delete_upload_session, release_staged_chunk_holders,
};
use crate::server::config::Config;
use crate::server::core::cache::CacheName;
use crate::server::core::signing::NixKeypair;
use crate::server::database::entity::{
    Json as DbJson,
    cache::{self, Entity as Cache},
    nar::Entity as Nar,
    object::{self, Entity as Object},
    pin::{self, Entity as Pin},
    upload_session::{self, Entity as UploadSession},
};

#[derive(Debug, Parser)]
pub struct CacheCmd {
    #[clap(subcommand)]
    pub action: CacheAction,
}

#[derive(Debug, Subcommand)]
pub enum CacheAction {
    /// List active caches with public keys, object counts, and total NAR sizes.
    #[clap(alias = "list")]
    Ls,
    /// Create a new binary cache with a generated signing keypair.
    Create {
        name: String,
        #[clap(long, default_value_t = false, action = clap::ArgAction::Set)]
        public: bool,
        #[clap(long, default_value = "/nix/store")]
        store_dir: String,
        #[clap(long, default_value_t = 41)]
        priority: i32,
        #[clap(long = "upstream-cache-key-name")]
        upstream_cache_key_names: Vec<String>,
    },
    /// Update configuration fields on an existing cache.
    #[clap(alias = "configure", alias = "set", alias = "update")]
    Edit {
        name: String,
        #[clap(long)]
        public: Option<bool>,
        #[clap(long)]
        store_dir: Option<String>,
        #[clap(long)]
        priority: Option<i32>,
        #[clap(long = "upstream-cache-key-name")]
        upstream_cache_key_names: Option<Vec<String>>,
        #[clap(long)]
        retention_period: Option<i32>,
        #[clap(long, default_value_t = false)]
        global_retention: bool,
        #[clap(long, default_value_t = false)]
        regenerate_keypair: bool,
    },
    /// Delete an existing cache (soft-delete when configured, unless --hard is set).
    #[clap(alias = "destroy", alias = "delete", alias = "remove")]
    Rm {
        name: String,
        #[clap(long, default_value_t = false)]
        hard: bool,
    },
}

#[derive(Debug, Parser)]
pub struct ObjectCmd {
    #[clap(subcommand)]
    pub action: ObjectAction,
}

#[derive(Debug, Subcommand)]
pub enum ObjectAction {
    /// List store paths in a cache with NAR sizes and references.
    #[clap(alias = "list")]
    Ls {
        cache: String,
        #[clap(long)]
        search: Option<String>,
    },
    /// Delete one store path from a cache.
    #[clap(alias = "delete", alias = "remove")]
    Rm { cache: String, store_path: String },
    /// Prune unpinned objects older than min-age-hours while preserving pinned closures.
    Prune {
        cache: String,
        /// Optional legacy pins JSON file; defaults to reading Bank's database `pin` table.
        #[clap(long)]
        pins_file: Option<PathBuf>,
        #[clap(long, default_value_t = 24)]
        min_age_hours: i64,
        #[clap(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Parser)]
pub struct StatsCmd {}

#[derive(Serialize)]
struct CacheInfo {
    name: String,
    public_key: String,
    is_public: bool,
    priority: i32,
    store_dir: String,
    path_count: usize,
    total_size_bytes: i64,
    newest_push: Option<String>,
}

#[derive(Serialize)]
struct DestroyCacheInfo {
    name: String,
    deleted: bool,
    soft_deleted: bool,
}

#[derive(Serialize)]
struct ObjectInfo {
    store_path: String,
    store_path_hash: String,
    nar_size_bytes: i64,
    system: Option<String>,
    created_at: String,
    references: Vec<String>,
}

#[derive(Serialize)]
struct StatsInfo {
    stored_bytes: i64,
    valid_chunks: usize,
    deleted_chunks: usize,
    nar_count: usize,
    nar_size_bytes: i64,
    blob_count: usize,
    blob_size_bytes: i64,
    artifact_count: usize,
    pin_count: usize,
    lfs_object_count: usize,
    oci_manifest_count: usize,
}

#[derive(Serialize)]
struct DeleteInfo {
    cache: String,
    store_path: String,
    deleted: u64,
}

#[derive(Serialize)]
struct PruneInfo {
    cache: String,
    kept: usize,
    deleted: usize,
    dry_run: bool,
    deleted_paths: Vec<String>,
}

async fn connect(config: &Config) -> Result<DatabaseConnection> {
    Ok(Database::connect(&config.database.url).await?)
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn drv_name(path: &str) -> Option<&str> {
    let base = base_name(path);
    base.split_once('-').map(|(_, rest)| rest)
}

async fn cache_object_aggregates(
    db: &DatabaseConnection,
    cache_id: Option<i64>,
) -> Result<HashMap<i64, (usize, i64, Option<String>)>> {
    let backend = db.get_database_backend();
    let stmt = if let Some(cid) = cache_id {
        Statement::from_sql_and_values(
            backend,
            "SELECT o.cache_id, COUNT(o.id) AS path_count, \
             COALESCE(CAST(SUM(n.nar_size) AS BIGINT), 0) AS total_size_bytes, \
             MAX(o.created_at) AS newest_push \
             FROM object o LEFT JOIN nar n ON o.nar_id = n.id \
             WHERE o.cache_id = $1 GROUP BY o.cache_id",
            [cid.into()],
        )
    } else {
        Statement::from_string(
            backend,
            "SELECT o.cache_id, COUNT(o.id) AS path_count, \
             COALESCE(CAST(SUM(n.nar_size) AS BIGINT), 0) AS total_size_bytes, \
             MAX(o.created_at) AS newest_push \
             FROM object o LEFT JOIN nar n ON o.nar_id = n.id \
             INNER JOIN cache c ON c.id = o.cache_id \
             WHERE c.deleted_at IS NULL GROUP BY o.cache_id"
                .to_owned(),
        )
    };
    let rows = db.query_all_raw(stmt).await?;
    let mut map = HashMap::new();
    for r in rows {
        let cid: i64 = r.try_get("", "cache_id")?;
        let count: i64 = r.try_get("", "path_count").unwrap_or(0);
        let size: i64 = r.try_get("", "total_size_bytes").unwrap_or(0);
        let newest: Option<String> = r
            .try_get::<Option<chrono::DateTime<Utc>>>("", "newest_push")
            .ok()
            .flatten()
            .map(|t| t.to_rfc3339())
            .or_else(|| {
                r.try_get::<Option<String>>("", "newest_push")
                    .ok()
                    .flatten()
            });
        map.insert(cid, (count.max(0) as usize, size, newest));
    }
    Ok(map)
}

async fn list_caches_db(db: &DatabaseConnection) -> Result<Vec<CacheInfo>> {
    let caches = Cache::find()
        .filter(cache::Column::DeletedAt.is_null())
        .order_by_asc(cache::Column::Name)
        .all(db)
        .await?;
    let stats = cache_object_aggregates(db, None).await?;

    Ok(caches
        .into_iter()
        .map(|c| {
            let public_key = c
                .keypair()
                .map(|kp| kp.export_public_key())
                .unwrap_or_default();
            let (path_count, total_size_bytes, newest_push) =
                stats.get(&c.id).cloned().unwrap_or((0, 0, None));
            CacheInfo {
                name: c.name,
                public_key,
                is_public: c.is_public,
                priority: c.priority,
                store_dir: c.store_dir,
                path_count,
                total_size_bytes,
                newest_push,
            }
        })
        .collect())
}

struct ConfigureCacheParams {
    public: Option<bool>,
    store_dir: Option<String>,
    priority: Option<i32>,
    upstream_cache_key_names: Option<Vec<String>>,
    retention_period: Option<i32>,
    global_retention: bool,
    regenerate_keypair: bool,
}

async fn create_cache_db(
    db: &DatabaseConnection,
    name: &str,
    is_public: bool,
    store_dir: String,
    priority: i32,
    upstream_cache_key_names: Vec<String>,
) -> Result<CacheInfo> {
    let cache_name = CacheName::new(name.to_owned()).map_err(|e| anyhow!("{e}"))?;
    let keypair = NixKeypair::generate(cache_name.as_str()).map_err(|e| anyhow!("{e}"))?;
    let public_key = keypair.export_public_key();
    let upstreams = if upstream_cache_key_names.is_empty() {
        vec!["cache.nixos.org-1".to_owned()]
    } else {
        upstream_cache_key_names
    };

    let num_inserted = Cache::insert(cache::ActiveModel {
        name: Set(cache_name.to_string()),
        keypair: Set(keypair.export_keypair()),
        is_public: Set(is_public),
        store_dir: Set(store_dir.clone()),
        priority: Set(priority),
        upstream_cache_key_names: Set(DbJson(upstreams)),
        created_at: Set(Utc::now()),
        ..Default::default()
    })
    .on_conflict(
        OnConflict::column(cache::Column::Name)
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(db)
    .await?;

    if num_inserted == 0 {
        bail!("cache already exists: {name}");
    }

    Ok(CacheInfo {
        name: cache_name.to_string(),
        public_key,
        is_public,
        priority,
        store_dir,
        path_count: 0,
        total_size_bytes: 0,
        newest_push: None,
    })
}

async fn configure_cache_db(
    db: &DatabaseConnection,
    name: &str,
    params: ConfigureCacheParams,
) -> Result<CacheInfo> {
    let existing = Cache::find()
        .filter(cache::Column::Name.eq(name))
        .filter(cache::Column::DeletedAt.is_null())
        .one(db)
        .await?
        .ok_or_else(|| anyhow!("no such cache: {name}"))?;

    let mut update = cache::ActiveModel {
        id: Set(existing.id),
        ..Default::default()
    };
    let mut modified = false;

    if params.regenerate_keypair {
        let kp = NixKeypair::generate(name).map_err(|e| anyhow!("{e}"))?;
        update.keypair = Set(kp.export_keypair());
        modified = true;
    }
    if let Some(is_public) = params.public {
        update.is_public = Set(is_public);
        modified = true;
    }
    if let Some(store_dir) = params.store_dir {
        update.store_dir = Set(store_dir);
        modified = true;
    }
    if let Some(priority) = params.priority {
        update.priority = Set(priority);
        modified = true;
    }
    if let Some(upstreams) = params.upstream_cache_key_names {
        update.upstream_cache_key_names = Set(DbJson(upstreams));
        modified = true;
    }
    if params.global_retention {
        update.retention_period = Set(None);
        modified = true;
    } else if let Some(period) = params.retention_period {
        update.retention_period = Set(Some(period));
        modified = true;
    }

    if !modified {
        bail!("no modifiable fields were set");
    }

    let updated = Cache::update(update).exec(db).await?;
    let public_key = updated
        .keypair()
        .map(|kp| kp.export_public_key())
        .unwrap_or_default();
    let agg = cache_object_aggregates(db, Some(updated.id)).await?;
    let (path_count, total_size_bytes, newest_push) =
        agg.get(&updated.id).cloned().unwrap_or((0, 0, None));

    Ok(CacheInfo {
        name: updated.name,
        public_key,
        is_public: updated.is_public,
        priority: updated.priority,
        store_dir: updated.store_dir,
        path_count,
        total_size_bytes,
        newest_push,
    })
}

async fn destroy_cache_db(
    db: &DatabaseConnection,
    name: &str,
    soft_delete: bool,
) -> Result<DestroyCacheInfo> {
    let existing = Cache::find()
        .filter(cache::Column::Name.eq(name))
        .filter(cache::Column::DeletedAt.is_null())
        .one(db)
        .await?
        .ok_or_else(|| anyhow!("no such cache: {name}"))?;

    let sessions = UploadSession::find()
        .filter(upload_session::Column::CacheId.eq(existing.id))
        .all(db)
        .await?;
    for session in sessions {
        if claim_and_delete_upload_session(db, &session)
            .await
            .map_err(|e| anyhow!("{e}"))?
            && let Ok(staged) = serde_json::from_str::<Vec<StagedChunk>>(&session.chunks_json)
        {
            release_staged_chunk_holders(db, &staged).await;
        }
    }

    let rows_affected = if soft_delete {
        Cache::update_many()
            .col_expr(cache::Column::DeletedAt, Expr::value(Some(Utc::now())))
            .filter(cache::Column::Id.eq(existing.id))
            .filter(cache::Column::DeletedAt.is_null())
            .exec(db)
            .await?
            .rows_affected
    } else {
        Cache::delete_many()
            .filter(cache::Column::Id.eq(existing.id))
            .filter(cache::Column::DeletedAt.is_null())
            .exec(db)
            .await?
            .rows_affected
    };

    if rows_affected == 0 {
        bail!("no such cache: {name}");
    }

    Ok(DestroyCacheInfo {
        name: name.to_owned(),
        deleted: true,
        soft_deleted: soft_delete,
    })
}

pub async fn run_cache(config: Config, cmd: CacheCmd, global: &GlobalArgs) -> Result<()> {
    let db = connect(&config).await?;
    match cmd.action {
        CacheAction::Ls => {
            let out = list_caches_db(&db).await?;
            emit_output(global, &out, |fmt| {
                let mut t = Table::new(&["NAME", "VISIBILITY", "PATHS", "BYTES"]);
                for c in &out {
                    t.row([
                        c.name.as_str(),
                        if c.is_public { "public" } else { "private" },
                        &c.path_count.to_string(),
                        &c.total_size_bytes.to_string(),
                    ]);
                }
                t.print(fmt);
            })?;
        }
        CacheAction::Create {
            name,
            public,
            store_dir,
            priority,
            upstream_cache_key_names,
        } => {
            let info = create_cache_db(
                &db,
                &name,
                public,
                store_dir,
                priority,
                upstream_cache_key_names,
            )
            .await?;
            emit_output(global, &info, |fmt| {
                print_kv(
                    &[
                        ("Cache", info.name.clone()),
                        (
                            "Visibility",
                            if info.is_public { "public" } else { "private" }.to_owned(),
                        ),
                        ("Public key", info.public_key.clone()),
                    ],
                    fmt,
                );
            })?;
        }
        CacheAction::Edit {
            name,
            public,
            store_dir,
            priority,
            upstream_cache_key_names,
            retention_period,
            global_retention,
            regenerate_keypair,
        } => {
            let info = configure_cache_db(
                &db,
                &name,
                ConfigureCacheParams {
                    public,
                    store_dir,
                    priority,
                    upstream_cache_key_names,
                    retention_period,
                    global_retention,
                    regenerate_keypair,
                },
            )
            .await?;
            emit_output(global, &info, |fmt| {
                print_kv(
                    &[
                        ("Cache", info.name.clone()),
                        (
                            "Visibility",
                            if info.is_public { "public" } else { "private" }.to_owned(),
                        ),
                        ("Priority", info.priority.to_string()),
                    ],
                    fmt,
                );
            })?;
        }
        CacheAction::Rm { name, hard } => {
            let soft = config.soft_delete_caches && !hard;
            let info = destroy_cache_db(&db, &name, soft).await?;
            emit_output(global, &info, |fmt| {
                print_kv(
                    &[
                        ("Deleted", info.name.clone()),
                        (
                            "Mode",
                            if info.soft_deleted { "soft" } else { "hard" }.to_owned(),
                        ),
                    ],
                    fmt,
                );
            })?;
        }
    }
    Ok(())
}

async fn list_objects_db(
    db: &DatabaseConnection,
    cache_name: &str,
    search: Option<&str>,
) -> Result<Vec<ObjectInfo>> {
    let c = Cache::find()
        .filter(cache::Column::Name.eq(cache_name))
        .filter(cache::Column::DeletedAt.is_null())
        .one(db)
        .await?
        .ok_or_else(|| anyhow!("no such cache: {cache_name}"))?;

    let rows = Object::find()
        .filter(object::Column::CacheId.eq(c.id))
        .find_also_related(Nar)
        .order_by_desc(object::Column::CreatedAt)
        .all(db)
        .await?;

    let needle = search.map(str::to_lowercase);
    Ok(rows
        .into_iter()
        .filter(|(obj, _)| {
            needle
                .as_deref()
                .map(|q| obj.store_path.to_lowercase().contains(q))
                .unwrap_or(true)
        })
        .map(|(obj, nar)| ObjectInfo {
            store_path: obj.store_path,
            store_path_hash: obj.store_path_hash,
            nar_size_bytes: nar.map(|n| n.nar_size).unwrap_or(0),
            system: obj.system,
            created_at: obj.created_at.to_rfc3339(),
            references: obj.references.0,
        })
        .collect())
}

async fn delete_object_db(
    db: &DatabaseConnection,
    cache_name: &str,
    store_path: &str,
) -> Result<DeleteInfo> {
    let c = Cache::find()
        .filter(cache::Column::Name.eq(cache_name))
        .filter(cache::Column::DeletedAt.is_null())
        .one(db)
        .await?
        .ok_or_else(|| anyhow!("no such cache: {cache_name}"))?;

    let res = Object::delete_many()
        .filter(object::Column::CacheId.eq(c.id))
        .filter(object::Column::StorePath.eq(store_path))
        .exec(db)
        .await?;

    Ok(DeleteInfo {
        cache: cache_name.to_owned(),
        store_path: store_path.to_owned(),
        deleted: res.rows_affected,
    })
}

async fn prune_objects_db(
    db: &DatabaseConnection,
    cache_name: &str,
    pinned_paths: &HashSet<String>,
    min_age_hours: i64,
    dry_run: bool,
) -> Result<PruneInfo> {
    if pinned_paths.is_empty() {
        bail!("pins file is empty; refusing to prune");
    }

    let c = Cache::find()
        .filter(cache::Column::Name.eq(cache_name))
        .filter(cache::Column::DeletedAt.is_null())
        .one(db)
        .await?
        .ok_or_else(|| anyhow!("no such cache: {cache_name}"))?;

    let objects = Object::find()
        .filter(object::Column::CacheId.eq(c.id))
        .all(db)
        .await?;

    let by_base: HashMap<String, &object::Model> = objects
        .iter()
        .map(|o| (base_name(&o.store_path).to_owned(), o))
        .collect();

    let mut kept_bases: HashSet<String> = HashSet::new();
    let mut stack: Vec<String> = objects
        .iter()
        .filter(|o| pinned_paths.contains(&o.store_path))
        .map(|o| base_name(&o.store_path).to_owned())
        .collect();

    if stack.is_empty() {
        return Ok(PruneInfo {
            cache: cache_name.to_owned(),
            kept: 0,
            deleted: 0,
            dry_run,
            deleted_paths: Vec::new(),
        });
    }

    while let Some(base) = stack.pop() {
        if !kept_bases.insert(base.clone()) {
            continue;
        }
        if let Some(obj) = by_base.get(&base) {
            for r in &obj.references.0 {
                let rb = base_name(r).to_owned();
                if !kept_bases.contains(&rb) {
                    stack.push(rb);
                }
            }
        }
    }

    let kept_prefixes: Vec<String> = kept_bases
        .iter()
        .filter_map(|b| drv_name(b).map(|n| format!("{n}-")))
        .collect();
    for obj in &objects {
        if let Some(name) = drv_name(&obj.store_path)
            && kept_prefixes.iter().any(|p| name.starts_with(p))
        {
            kept_bases.insert(base_name(&obj.store_path).to_owned());
        }
    }

    let cutoff = Utc::now() - Duration::hours(min_age_hours.max(0));
    let doomed: Vec<&object::Model> = objects
        .iter()
        .filter(|o| !kept_bases.contains(base_name(&o.store_path)) && o.created_at < cutoff)
        .collect();

    let deleted_paths: Vec<String> = doomed.iter().map(|o| o.store_path.clone()).collect();
    if !dry_run && !doomed.is_empty() {
        let ids: Vec<i64> = doomed.iter().map(|o| o.id).collect();
        for batch in ids.chunks(500) {
            Object::delete_many()
                .filter(object::Column::Id.is_in(batch.iter().copied()))
                .exec(db)
                .await?;
        }
    }

    Ok(PruneInfo {
        cache: cache_name.to_owned(),
        kept: kept_bases.len(),
        deleted: deleted_paths.len(),
        dry_run,
        deleted_paths,
    })
}

pub async fn run_object(config: Config, cmd: ObjectCmd, global: &GlobalArgs) -> Result<()> {
    let db = connect(&config).await?;
    match cmd.action {
        ObjectAction::Ls {
            cache: cache_name,
            search,
        } => {
            let out = list_objects_db(&db, &cache_name, search.as_deref()).await?;
            emit_output(global, &out, |fmt| {
                let mut t = Table::new(&["STORE PATH", "NAR BYTES", "CREATED AT"]);
                for o in &out {
                    t.row([
                        o.store_path.as_str(),
                        &o.nar_size_bytes.to_string(),
                        o.created_at.as_str(),
                    ]);
                }
                t.print(fmt);
            })?;
        }
        ObjectAction::Rm {
            cache: cache_name,
            store_path,
        } => {
            let info = delete_object_db(&db, &cache_name, &store_path).await?;
            emit_output(global, &info, |fmt| {
                print_kv(
                    &[
                        ("Cache", info.cache.clone()),
                        ("Store path", info.store_path.clone()),
                        ("Deleted", info.deleted.to_string()),
                    ],
                    fmt,
                );
            })?;
        }
        ObjectAction::Prune {
            cache: cache_name,
            pins_file,
            min_age_hours,
            dry_run,
        } => {
            let pinned_paths: HashSet<String> = if let Some(path) = pins_file {
                let raw = std::fs::read_to_string(&path)?;
                let parsed: serde_json::Value = serde_json::from_str(&raw)?;
                let pin_map = parsed
                    .as_object()
                    .ok_or_else(|| anyhow!("pins file must be a JSON object"))?;
                pin_map
                    .values()
                    .filter_map(|v| {
                        v.get("storePath")
                            .or_else(|| v.get("store_path"))
                            .and_then(|s| s.as_str())
                            .map(str::to_owned)
                    })
                    .collect()
            } else {
                let c = Cache::find()
                    .filter(cache::Column::Name.eq(&cache_name))
                    .filter(cache::Column::DeletedAt.is_null())
                    .one(&db)
                    .await?
                    .ok_or_else(|| anyhow!("no such cache: {cache_name}"))?;
                Pin::find()
                    .filter(pin::Column::CacheId.eq(c.id))
                    .all(&db)
                    .await?
                    .into_iter()
                    .map(|p| p.store_path)
                    .collect()
            };
            let info =
                prune_objects_db(&db, &cache_name, &pinned_paths, min_age_hours, dry_run).await?;
            emit_output(global, &info, |fmt| {
                print_kv(
                    &[
                        ("Cache", info.cache.clone()),
                        ("Dry run", info.dry_run.to_string()),
                        ("Kept", info.kept.to_string()),
                        ("Deleted", info.deleted.to_string()),
                    ],
                    fmt,
                );
            })?;
        }
    }
    Ok(())
}

async fn stats_db(db: &DatabaseConnection) -> Result<StatsInfo> {
    let backend = db.get_database_backend();

    let chunk_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT \
             COALESCE(CAST(SUM(CASE WHEN state = 'V' THEN COALESCE(file_size, 0) ELSE 0 END) AS BIGINT), 0) AS stored_bytes, \
             COALESCE(CAST(SUM(CASE WHEN state = 'V' THEN 1 ELSE 0 END) AS BIGINT), 0) AS valid_chunks, \
             COALESCE(CAST(SUM(CASE WHEN state = 'D' THEN 1 ELSE 0 END) AS BIGINT), 0) AS deleted_chunks \
             FROM chunk"
                .to_owned(),
        ))
        .await?;
    let stored_bytes = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "stored_bytes").ok())
        .unwrap_or(0);
    let valid_chunks = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "valid_chunks").ok())
        .unwrap_or(0)
        .max(0) as usize;
    let deleted_chunks = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "deleted_chunks").ok())
        .unwrap_or(0)
        .max(0) as usize;

    let nar_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT COUNT(*) AS nar_count, \
             COALESCE(CAST(SUM(nar_size) AS BIGINT), 0) AS nar_size_bytes FROM nar"
                .to_owned(),
        ))
        .await?;
    let nar_count = nar_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "nar_count").ok())
        .unwrap_or(0)
        .max(0) as usize;
    let nar_size_bytes = nar_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "nar_size_bytes").ok())
        .unwrap_or(0);

    let blob_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT COUNT(*) AS blob_count, \
             COALESCE(CAST(SUM(size) AS BIGINT), 0) AS blob_size_bytes FROM blob"
                .to_owned(),
        ))
        .await?;
    let blob_count = blob_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "blob_count").ok())
        .unwrap_or(0)
        .max(0) as usize;
    let blob_size_bytes = blob_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "blob_size_bytes").ok())
        .unwrap_or(0);

    let active_caches = sea_orm::sea_query::Query::select()
        .from(Cache)
        .expr(Expr::col(cache::Column::Id))
        .and_where(cache::Column::DeletedAt.is_null())
        .to_owned();
    let artifact_count = crate::server::database::entity::artifact::Entity::find()
        .filter(
            crate::server::database::entity::artifact::Column::CacheId
                .in_subquery(active_caches.clone()),
        )
        .count(db)
        .await? as usize;
    let pin_count = Pin::find()
        .filter(pin::Column::CacheId.in_subquery(active_caches.clone()))
        .count(db)
        .await? as usize;
    let lfs_object_count = crate::server::database::entity::lfs_object::Entity::find()
        .filter(
            crate::server::database::entity::lfs_object::Column::CacheId
                .in_subquery(active_caches.clone()),
        )
        .count(db)
        .await? as usize;
    let oci_manifest_count = crate::server::database::entity::oci_manifest::Entity::find()
        .filter(
            crate::server::database::entity::oci_manifest::Column::CacheId
                .in_subquery(active_caches),
        )
        .count(db)
        .await? as usize;

    Ok(StatsInfo {
        stored_bytes,
        valid_chunks,
        deleted_chunks,
        nar_count,
        nar_size_bytes,
        blob_count,
        blob_size_bytes,
        artifact_count,
        pin_count,
        lfs_object_count,
        oci_manifest_count,
    })
}

pub async fn run_stats(config: Config, _cmd: StatsCmd, global: &GlobalArgs) -> Result<()> {
    let db = connect(&config).await?;
    let info = stats_db(&db).await?;
    emit_output(global, &info, |fmt| {
        print_kv(
            &[
                ("Stored bytes", info.stored_bytes.to_string()),
                ("Valid chunks", info.valid_chunks.to_string()),
                ("Deleted chunks", info.deleted_chunks.to_string()),
                ("NARs", info.nar_count.to_string()),
                ("NAR bytes", info.nar_size_bytes.to_string()),
                ("Blobs", info.blob_count.to_string()),
                ("Blob bytes", info.blob_size_bytes.to_string()),
                ("Artifacts", info.artifact_count.to_string()),
                ("Pins", info.pin_count.to_string()),
                ("LFS objects", info.lfs_object_count.to_string()),
                ("OCI manifests", info.oci_manifest_count.to_string()),
            ],
            fmt,
        );
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::core::signing::NixKeypair;
    use crate::server::database::migration::Migrator;
    use sea_orm::ConnectionTrait;
    use sea_orm_migration::MigratorTrait;

    #[tokio::test]
    async fn inspect_cache_object_prune_and_stats_roundtrip() -> Result<()> {
        let db = Database::connect("sqlite::memory:").await?;
        Migrator::up(&db, None).await?;

        let kp = NixKeypair::generate("test-cache")?;
        let kp_str = kp.export_keypair();
        let old_ts = (Utc::now() - Duration::hours(48)).to_rfc3339();
        let fresh_ts = Utc::now().to_rfc3339();

        db.execute_unprepared(&format!(
            "INSERT INTO cache (id, name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at) \
             VALUES (1, 'bresilla', '{kp_str}', 1, '/nix/store', 40, '[]', '{old_ts}');"
        ))
        .await?;

        for (id, hash, size) in [
            (1, "sha256:aa", 1000),
            (2, "sha256:bb", 2000),
            (3, "sha256:cc", 3000),
            (4, "sha256:dd", 4000),
            (5, "sha256:ee", 5000),
        ] {
            db.execute_unprepared(&format!(
                "INSERT INTO nar (id, state, nar_hash, nar_size, compression, num_chunks, holders_count, created_at) \
                 VALUES ({id}, 'V', '{hash}', {size}, 'zstd', 1, 0, '{old_ts}');"
            ))
            .await?;
        }

        let root = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app-1.0";
        let dep = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-lib-1.0";
        let sibling = "/nix/store/cccccccccccccccccccccccccccccccc-lib-1.0-dev";
        let old_orphan = "/nix/store/dddddddddddddddddddddddddddddddd-old-0.1";
        let fresh_orphan = "/nix/store/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-fresh-0.2";

        db.execute_unprepared(&format!(
            "INSERT INTO object (id, cache_id, nar_id, store_path_hash, store_path, \"references\", system, sigs, created_at) VALUES \
             (1, 1, 1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '{root}', '[\"{dep}\"]', 'x86_64-linux', '[]', '{old_ts}'), \
             (2, 1, 2, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '{dep}', '[]', 'x86_64-linux', '[]', '{old_ts}'), \
             (3, 1, 3, 'cccccccccccccccccccccccccccccccc', '{sibling}', '[]', 'x86_64-linux', '[]', '{old_ts}'), \
             (4, 1, 4, 'dddddddddddddddddddddddddddddddd', '{old_orphan}', '[]', 'x86_64-linux', '[]', '{old_ts}'), \
             (5, 1, 5, 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', '{fresh_orphan}', '[]', 'x86_64-linux', '[]', '{fresh_ts}');"
        ))
        .await?;

        db.execute_unprepared(&format!(
            "INSERT INTO chunk (id, state, chunk_hash, chunk_size, file_hash, file_size, compression, remote_file, remote_file_id, holders_count, created_at) VALUES \
             (1, 'V', 'sha256:01', 4000, 'sha256:11', 2500, 'zstd', '{{\"Local\":{{\"name\":\"a\"}}}}', 'a', 0, '{old_ts}'), \
             (2, 'D', 'sha256:02', 1000, 'sha256:12', 500, 'zstd', '{{\"Local\":{{\"name\":\"b\"}}}}', 'b', 0, '{old_ts}');"
        ))
        .await?;

        let caches = list_caches_db(&db).await?;
        assert_eq!(caches.len(), 1);
        assert_eq!(caches[0].name, "bresilla");
        assert_eq!(caches[0].public_key, kp.export_public_key());
        assert_eq!(caches[0].path_count, 5);
        assert_eq!(caches[0].total_size_bytes, 15000);

        let all_objs = list_objects_db(&db, "bresilla", None).await?;
        assert_eq!(all_objs.len(), 5);
        let filtered = list_objects_db(&db, "bresilla", Some("lib-1.0")).await?;
        assert_eq!(filtered.len(), 2);

        let pins = HashSet::from([root.to_owned()]);
        let dry = prune_objects_db(&db, "bresilla", &pins, 24, true).await?;
        assert_eq!(dry.kept, 3);
        assert_eq!(dry.deleted, 1);
        assert_eq!(dry.deleted_paths, vec![old_orphan]);
        assert_eq!(list_objects_db(&db, "bresilla", None).await?.len(), 5);

        let pruned = prune_objects_db(&db, "bresilla", &pins, 24, false).await?;
        assert_eq!(pruned.deleted, 1);
        assert_eq!(list_objects_db(&db, "bresilla", None).await?.len(), 4);

        let del = delete_object_db(&db, "bresilla", fresh_orphan).await?;
        assert_eq!(del.deleted, 1);
        assert_eq!(list_objects_db(&db, "bresilla", None).await?.len(), 3);

        let stats = stats_db(&db).await?;
        assert_eq!(stats.stored_bytes, 2500);
        assert_eq!(stats.valid_chunks, 1);
        assert_eq!(stats.deleted_chunks, 1);
        assert_eq!(stats.nar_count, 5);
        assert_eq!(stats.nar_size_bytes, 15000);

        Ok(())
    }

    #[tokio::test]
    async fn create_configure_and_destroy_cache_roundtrip() -> Result<()> {
        let db = Database::connect("sqlite::memory:").await?;
        Migrator::up(&db, None).await?;

        let created = create_cache_db(
            &db,
            "staging",
            true,
            "/nix/store".to_owned(),
            41,
            vec!["cache.nixos.org-1".to_owned()],
        )
        .await?;
        assert_eq!(created.name, "staging");
        assert!(created.is_public);
        assert!(created.public_key.starts_with("staging:"));

        assert!(
            create_cache_db(&db, "staging", false, "/nix/store".to_owned(), 41, vec![])
                .await
                .is_err()
        );
        assert!(
            create_cache_db(&db, "_bad", false, "/nix/store".to_owned(), 41, vec![])
                .await
                .is_err()
        );

        let updated = configure_cache_db(
            &db,
            "staging",
            ConfigureCacheParams {
                public: Some(false),
                store_dir: None,
                priority: Some(50),
                upstream_cache_key_names: None,
                retention_period: None,
                global_retention: false,
                regenerate_keypair: false,
            },
        )
        .await?;
        assert!(!updated.is_public);
        assert_eq!(updated.priority, 50);

        let soft = destroy_cache_db(&db, "staging", true).await?;
        assert!(soft.deleted && soft.soft_deleted);
        assert!(list_caches_db(&db).await?.is_empty());

        let hard_cache =
            create_cache_db(&db, "ephemeral", false, "/nix/store".to_owned(), 41, vec![]).await?;
        assert_eq!(hard_cache.name, "ephemeral");

        let eph_row = Cache::find()
            .filter(cache::Column::Name.eq("ephemeral"))
            .one(&db)
            .await?
            .unwrap();
        let now = Utc::now().to_rfc3339();
        let exp = (Utc::now() + Duration::hours(1)).to_rfc3339();
        db.execute_unprepared(&format!(
            "INSERT INTO chunk (id, state, chunk_hash, chunk_size, file_hash, file_size, compression, remote_file, remote_file_id, holders_count, created_at) \
             VALUES (99, 'V', 'sha256:99', 10, 'sha256:99', 10, 'none', '{{\"Local\":{{\"name\":\"u\"}}}}', 'u', 1, '{now}');"
        ))
        .await?;
        db.execute_unprepared(&format!(
            "INSERT INTO upload_session (id, cache_id, created_by, compression, bytes_received, chunks_json, expires_at, created_at) \
             VALUES ('sess-1', {}, 'admin', 'none', 10, '[{{\"chunk_id\":99,\"offset\":0,\"length\":10}}]', '{exp}', '{now}');",
            eph_row.id
        ))
        .await?;

        let hard = destroy_cache_db(&db, "ephemeral", false).await?;
        assert!(hard.deleted && !hard.soft_deleted);
        assert!(destroy_cache_db(&db, "ephemeral", false).await.is_err());

        let chunk_after = crate::server::database::entity::chunk::Entity::find_by_id(99)
            .one(&db)
            .await?
            .unwrap();
        assert_eq!(chunk_after.holders_count, 0);

        Ok(())
    }

    #[test]
    fn clap_parses_cache_admin_subcommands() {
        let cases: &[&[&str]] = &[
            &["cache", "list", "--json"],
            &["cache", "create", "dev", "--public=true", "--json"],
            &[
                "cache",
                "create",
                "priv",
                "--public=false",
                "--priority",
                "41",
                "--json",
            ],
            &["cache", "configure", "dev", "--public=false", "--json"],
            &[
                "cache",
                "configure",
                "dev",
                "--public=true",
                "--priority",
                "42",
                "--json",
            ],
            &["cache", "destroy", "dev", "--json"],
            &["cache", "destroy", "dev", "--hard", "--json"],
        ];
        #[derive(Parser)]
        struct TestRoot {
            #[clap(long, global = true)]
            json: bool,
            #[clap(flatten)]
            cache: CacheCmd,
        }
        for argv in cases {
            let parsed = TestRoot::try_parse_from(*argv)
                .unwrap_or_else(|e| panic!("failed on {argv:?}: {e}"));
            let _ = (parsed.json, parsed.cache);
        }
    }
}
