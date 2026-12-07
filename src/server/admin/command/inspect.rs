use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, Duration, Utc};
use clap::{Parser, Subcommand};
use sea_orm::{ColumnTrait, Database, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder};
use serde::Serialize;

use crate::server::config::Config;
use crate::server::database::entity::{
    cache::{self, Entity as Cache},
    chunk::{ChunkState, Entity as Chunk},
    nar::Entity as Nar,
    object::{self, Entity as Object},
};

#[derive(Debug, Parser)]
pub struct CacheCmd {
    #[clap(subcommand)]
    pub action: CacheAction,
}

#[derive(Debug, Subcommand)]
pub enum CacheAction {
    /// List active caches with public keys, object counts, and total NAR sizes.
    List {
        #[clap(long)]
        json: bool,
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
    List {
        cache: String,
        #[clap(long)]
        search: Option<String>,
        #[clap(long)]
        json: bool,
    },
    /// Delete one store path from a cache.
    Delete {
        cache: String,
        store_path: String,
        #[clap(long)]
        json: bool,
    },
    /// Prune unpinned objects older than min-age-hours while preserving pinned closures.
    Prune {
        cache: String,
        #[clap(long)]
        pins_file: PathBuf,
        #[clap(long, default_value_t = 24)]
        min_age_hours: i64,
        #[clap(long)]
        dry_run: bool,
        #[clap(long)]
        json: bool,
    },
}

#[derive(Debug, Parser)]
pub struct StatsCmd {
    #[clap(long)]
    pub json: bool,
}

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

async fn list_caches_db(db: &DatabaseConnection) -> Result<Vec<CacheInfo>> {
    let caches = Cache::find()
        .filter(cache::Column::DeletedAt.is_null())
        .order_by_asc(cache::Column::Name)
        .all(db)
        .await?;
    let objects = Object::find().find_also_related(Nar).all(db).await?;

    let mut stats: HashMap<i64, (usize, i64, Option<DateTime<Utc>>)> = HashMap::new();
    for (obj, nar) in objects {
        let entry = stats.entry(obj.cache_id).or_insert((0, 0, None));
        entry.0 += 1;
        entry.1 += nar.map(|n| n.nar_size).unwrap_or(0);
        if entry.2.map(|prev| obj.created_at > prev).unwrap_or(true) {
            entry.2 = Some(obj.created_at);
        }
    }

    Ok(caches
        .into_iter()
        .map(|c| {
            let public_key = c
                .keypair()
                .map(|kp| kp.export_public_key())
                .unwrap_or_default();
            let (path_count, total_size_bytes, newest) =
                stats.get(&c.id).copied().unwrap_or((0, 0, None));
            CacheInfo {
                name: c.name,
                public_key,
                is_public: c.is_public,
                priority: c.priority,
                store_dir: c.store_dir,
                path_count,
                total_size_bytes,
                newest_push: newest.map(|t| t.to_rfc3339()),
            }
        })
        .collect())
}

pub async fn run_cache(config: Config, cmd: CacheCmd) -> Result<()> {
    let db = connect(&config).await?;
    match cmd.action {
        CacheAction::List { json } => {
            let out = list_caches_db(&db).await?;
            if json {
                println!("{}", serde_json::to_string(&out)?);
            } else {
                for c in out {
                    println!(
                        "{}\t{}\t{} paths\t{} bytes",
                        c.name,
                        if c.is_public { "public" } else { "private" },
                        c.path_count,
                        c.total_size_bytes
                    );
                }
            }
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
        Object::delete_many()
            .filter(object::Column::Id.is_in(ids))
            .exec(db)
            .await?;
    }

    Ok(PruneInfo {
        cache: cache_name.to_owned(),
        kept: kept_bases.len(),
        deleted: deleted_paths.len(),
        dry_run,
        deleted_paths,
    })
}

pub async fn run_object(config: Config, cmd: ObjectCmd) -> Result<()> {
    let db = connect(&config).await?;
    match cmd.action {
        ObjectAction::List {
            cache: cache_name,
            search,
            json,
        } => {
            let out = list_objects_db(&db, &cache_name, search.as_deref()).await?;
            if json {
                println!("{}", serde_json::to_string(&out)?);
            } else {
                for o in out {
                    println!("{}\t{}\t{}", o.store_path, o.nar_size_bytes, o.created_at);
                }
            }
        }
        ObjectAction::Delete {
            cache: cache_name,
            store_path,
            json,
        } => {
            let info = delete_object_db(&db, &cache_name, &store_path).await?;
            if json {
                println!("{}", serde_json::to_string(&info)?);
            } else {
                println!("deleted {} object(s)", info.deleted);
            }
        }
        ObjectAction::Prune {
            cache: cache_name,
            pins_file,
            min_age_hours,
            dry_run,
            json,
        } => {
            let raw = std::fs::read_to_string(&pins_file)?;
            let parsed: serde_json::Value = serde_json::from_str(&raw)?;
            let pin_map = parsed
                .as_object()
                .ok_or_else(|| anyhow!("pins file must be a JSON object"))?;
            let pinned_paths: HashSet<String> = pin_map
                .values()
                .filter_map(|v| {
                    v.get("storePath")
                        .and_then(|s| s.as_str())
                        .map(str::to_owned)
                })
                .collect();
            let info =
                prune_objects_db(&db, &cache_name, &pinned_paths, min_age_hours, dry_run).await?;
            if json {
                println!("{}", serde_json::to_string(&info)?);
            } else if info.kept == 0 && info.deleted == 0 {
                println!("no pins match cache {}; skipping prune", info.cache);
            } else {
                println!(
                    "pruned {} object(s) from {} (kept {})",
                    info.deleted, info.cache, info.kept
                );
            }
        }
    }
    Ok(())
}

async fn stats_db(db: &DatabaseConnection) -> Result<StatsInfo> {
    let chunks = Chunk::find().all(db).await?;
    let mut stored_bytes = 0i64;
    let mut valid_chunks = 0usize;
    let mut deleted_chunks = 0usize;

    for ch in chunks {
        if ch.state == ChunkState::Valid {
            valid_chunks += 1;
            stored_bytes += ch.file_size.unwrap_or(0);
        } else if ch.state == ChunkState::Deleted {
            deleted_chunks += 1;
        }
    }

    let nars = Nar::find().all(db).await?;
    let nar_count = nars.len();
    let nar_size_bytes: i64 = nars.iter().map(|n| n.nar_size).sum();

    Ok(StatsInfo {
        stored_bytes,
        valid_chunks,
        deleted_chunks,
        nar_count,
        nar_size_bytes,
    })
}

pub async fn run_stats(config: Config, cmd: StatsCmd) -> Result<()> {
    let db = connect(&config).await?;
    let info = stats_db(&db).await?;
    if cmd.json {
        println!("{}", serde_json::to_string(&info)?);
    } else {
        println!(
            "stored={} bytes valid_chunks={} deleted_chunks={} nars={}",
            info.stored_bytes, info.valid_chunks, info.deleted_chunks, info.nar_count
        );
    }
    Ok(())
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
}
