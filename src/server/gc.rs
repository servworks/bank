//! Garbage collection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use chrono::{Duration as ChronoDuration, Utc};
use futures::future::join_all;
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::query::{QueryOrder, QuerySelect};
use sea_orm::sea_query::{LockBehavior, LockType, Query};
use sea_orm::{ConnectionTrait, ExprTrait, FromQueryResult, Statement};
use serde::Serialize;
use tokio::sync::Semaphore;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tracing::instrument;

use super::{State, StateInner};
use crate::server::blobs::{
    StagedChunk, claim_and_delete_upload_session, release_staged_chunk_holders,
};
use crate::server::config::Config;
use crate::server::database::entity::artifact::{self, Entity as Artifact};
use crate::server::database::entity::blob::{self, BlobState, Entity as Blob};
use crate::server::database::entity::blob_chunkref::{self, Entity as BlobChunkRef};
use crate::server::database::entity::cache::{self, Entity as Cache};
use crate::server::database::entity::chunk::{self, ChunkState, Entity as Chunk};
use crate::server::database::entity::chunkref::{self, Entity as ChunkRef};
use crate::server::database::entity::gc_run::{self, Entity as GcRun};
use crate::server::database::entity::lfs_object::{self, Entity as LfsObject};
use crate::server::database::entity::nar::{self, Entity as Nar, NarState};
use crate::server::database::entity::object::{self, Entity as Object};
use crate::server::database::entity::oci_manifest::{self, Entity as OciManifest};
use crate::server::database::entity::oci_manifest_blob::{self, Entity as OciManifestBlob};
use crate::server::database::entity::pin::{self, Entity as Pin};
use crate::server::database::entity::upload_session::{self, Entity as UploadSession};
use crate::server::storage::StorageBackend;

const OBJECT_DELETE_BATCH_SIZE: usize = 500;

fn store_base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

#[derive(Debug, Clone, Serialize)]
pub struct GcRunReport {
    pub id: i64,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub dry_run: bool,
    pub cache_name: Option<String>,
    pub expired_artifacts_deleted: i64,
    pub objects_deleted: i64,
    pub nars_deleted: i64,
    pub blobs_deleted: i64,
    pub chunks_deleted: i64,
    pub bytes_reclaimed: i64,
    pub status: String,
    pub error: Option<String>,
}

#[derive(Debug, FromQueryResult)]
struct ObjectIdAndStorePath {
    id: i64,
    store_path: String,
}

#[derive(Debug, FromQueryResult)]
struct CacheIdAndRetentionPeriod {
    id: i64,
    name: String,
    retention_period: i32,
}

/// Runs garbage collection periodically until shutdown is requested.
pub async fn run_garbage_collection(config: Config, shutdown: CancellationToken) {
    let interval = config.garbage_collection.interval;

    if interval == Duration::ZERO {
        return;
    }

    while !shutdown.is_cancelled() {
        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("Garbage collector received shutdown signal");
                break;
            }
            result = run_garbage_collection_once(config.clone()) => {
                if let Err(e) = result {
                    tracing::warn!("Garbage collection failed: {}", e);
                }
            }
        }

        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("Garbage collector received shutdown signal");
                break;
            }
            _ = time::sleep(interval) => {}
        }
    }
}

/// Runs garbage collection once.
#[instrument(skip_all)]
pub async fn run_garbage_collection_once(config: Config) -> Result<()> {
    tracing::info!("Running garbage collection...");
    let state = StateInner::new(config).await;
    let _ = run_gc_with_options(&state, false, None).await?;
    Ok(())
}

/// Runs garbage collection against an existing initialized `State`.
pub async fn run_garbage_collection_with_state(state: &State) -> Result<()> {
    let _ = run_gc_with_options(state, false, None).await?;
    Ok(())
}

/// Runs or previews a full GC pass and records the outcome in `gc_run`.
pub async fn run_gc_with_options(
    state: &State,
    dry_run: bool,
    cache_scope: Option<&str>,
) -> Result<GcRunReport> {
    let db = state.database().await?;
    let started_at = Utc::now();

    let scope_cache_id = if let Some(name) = cache_scope {
        let row = Cache::find()
            .filter(cache::Column::Name.eq(name))
            .filter(cache::Column::DeletedAt.is_null())
            .one(db)
            .await?
            .ok_or_else(|| anyhow!("no such cache: {name}"))?;
        Some(row.id)
    } else {
        None
    };

    let inserted = GcRun::insert(gc_run::ActiveModel {
        started_at: Set(started_at),
        finished_at: Set(None),
        dry_run: Set(dry_run),
        cache_name: Set(cache_scope.map(str::to_owned)),
        objects_deleted: Set(0),
        blobs_deleted: Set(0),
        chunks_deleted: Set(0),
        bytes_reclaimed: Set(0),
        status: Set("running".to_owned()),
        error: Set(None),
        ..Default::default()
    })
    .exec(db)
    .await?;
    let run_id = inserted.last_insert_id;

    let res = if dry_run {
        preview_gc(state, scope_cache_id).await
    } else {
        execute_gc(state, scope_cache_id).await
    };

    let finished_at = Utc::now();
    match res {
        Ok(counts) => {
            let _ = GcRun::update(gc_run::ActiveModel {
                id: Set(run_id),
                finished_at: Set(Some(finished_at)),
                objects_deleted: Set(counts.objects_deleted),
                blobs_deleted: Set(counts.blobs_deleted),
                chunks_deleted: Set(counts.chunks_deleted),
                bytes_reclaimed: Set(counts.bytes_reclaimed),
                status: Set("ok".to_owned()),
                error: Set(None),
                ..Default::default()
            })
            .exec(db)
            .await;

            Ok(GcRunReport {
                id: run_id,
                started_at: started_at.to_rfc3339(),
                finished_at: Some(finished_at.to_rfc3339()),
                dry_run,
                cache_name: cache_scope.map(str::to_owned),
                expired_artifacts_deleted: counts.expired_artifacts_deleted,
                objects_deleted: counts.objects_deleted,
                nars_deleted: counts.nars_deleted,
                blobs_deleted: counts.blobs_deleted,
                chunks_deleted: counts.chunks_deleted,
                bytes_reclaimed: counts.bytes_reclaimed,
                status: "ok".to_owned(),
                error: None,
            })
        }
        Err(err) => {
            let err_msg = err.to_string();
            let _ = GcRun::update(gc_run::ActiveModel {
                id: Set(run_id),
                finished_at: Set(Some(finished_at)),
                status: Set("error".to_owned()),
                error: Set(Some(err_msg)),
                ..Default::default()
            })
            .exec(db)
            .await;
            Err(err)
        }
    }
}

#[derive(Default)]
struct GcCounts {
    expired_artifacts_deleted: i64,
    objects_deleted: i64,
    nars_deleted: i64,
    blobs_deleted: i64,
    chunks_deleted: i64,
    bytes_reclaimed: i64,
}

async fn execute_gc(state: &State, scope_cache_id: Option<i64>) -> Result<GcCounts> {
    run_reap_expired_uploads(state, scope_cache_id).await?;
    let (objects_deleted, expired_artifacts_deleted) =
        run_time_based_garbage_collection(state, scope_cache_id).await?;
    let nars_deleted = run_reap_orphan_nars(state).await?;
    let blobs_deleted = run_reap_orphan_blobs(state).await?;
    let (chunks_deleted, bytes_reclaimed) = run_reap_orphan_chunks(state).await?;

    Ok(GcCounts {
        expired_artifacts_deleted: expired_artifacts_deleted as i64,
        objects_deleted: objects_deleted as i64,
        nars_deleted: nars_deleted as i64,
        blobs_deleted: blobs_deleted as i64,
        chunks_deleted: chunks_deleted as i64,
        bytes_reclaimed,
    })
}

async fn compute_protected_bases(
    db: &DatabaseConnection,
    cache_id: i64,
) -> Result<HashSet<String>> {
    let pins = Pin::find()
        .filter(pin::Column::CacheId.eq(cache_id))
        .all(db)
        .await?;
    if pins.is_empty() {
        return Ok(HashSet::new());
    }

    let all_objects = Object::find()
        .filter(object::Column::CacheId.eq(cache_id))
        .all(db)
        .await?;
    let by_base: HashMap<String, Vec<String>> = all_objects
        .into_iter()
        .map(|o| (store_base(&o.store_path).to_owned(), o.references.0))
        .collect();
    let mut visited = HashSet::new();
    let mut queue: VecDeque<String> = pins
        .into_iter()
        .map(|p| store_base(&p.store_path).to_owned())
        .collect();
    while let Some(base) = queue.pop_front() {
        if !visited.insert(base.clone()) {
            continue;
        }
        if let Some(refs) = by_base.get(&base) {
            for r in refs {
                let rb = store_base(r);
                if !visited.contains(rb) {
                    queue.push_back(rb.to_owned());
                }
            }
        }
    }
    Ok(visited)
}

async fn preview_gc(state: &State, scope_cache_id: Option<i64>) -> Result<GcCounts> {
    let db = state.database().await?;
    let now = Utc::now();

    let default_retention_period = state.config.garbage_collection.default_retention_period;
    let retention_period =
        cache::Column::RetentionPeriod.if_null(default_retention_period.as_secs() as i32);

    let mut cache_q = Cache::find()
        .select_only()
        .column(cache::Column::Id)
        .column(cache::Column::Name)
        .column_as(retention_period.clone(), "retention_period")
        .filter(cache::Column::DeletedAt.is_null())
        .filter(retention_period.ne(0));
    if let Some(cid) = scope_cache_id {
        cache_q = cache_q.filter(cache::Column::Id.eq(cid));
    }
    let caches = cache_q
        .into_model::<CacheIdAndRetentionPeriod>()
        .all(db)
        .await?;

    let mut expired_art_q = Artifact::find()
        .filter(artifact::Column::ExpiresAt.is_not_null())
        .filter(artifact::Column::ExpiresAt.lte(now));
    if let Some(cid) = scope_cache_id {
        expired_art_q = expired_art_q.filter(artifact::Column::CacheId.eq(cid));
    }
    let mut expired_artifacts_deleted = expired_art_q.count(db).await? as i64;

    let mut objects_deleted = 0i64;
    for cache in caches {
        let period = ChronoDuration::seconds(cache.retention_period.into());
        let cutoff = now.checked_sub_signed(period).ok_or_else(|| {
            anyhow!(
                "Somehow subtracting retention period for cache {} underflowed",
                cache.name
            )
        })?;

        let protected_bases = compute_protected_bases(db, cache.id).await?;
        if protected_bases.is_empty() {
            let cnt = Object::find()
                .filter(object::Column::CacheId.eq(cache.id))
                .filter(object::Column::CreatedAt.lt(cutoff))
                .filter(
                    object::Column::LastAccessedAt
                        .is_null()
                        .or(object::Column::LastAccessedAt.lt(cutoff)),
                )
                .count(db)
                .await?;
            objects_deleted += cnt as i64;
        } else {
            let candidates = Object::find()
                .select_only()
                .column(object::Column::Id)
                .column(object::Column::StorePath)
                .filter(object::Column::CacheId.eq(cache.id))
                .filter(object::Column::CreatedAt.lt(cutoff))
                .filter(
                    object::Column::LastAccessedAt
                        .is_null()
                        .or(object::Column::LastAccessedAt.lt(cutoff)),
                )
                .into_model::<ObjectIdAndStorePath>()
                .all(db)
                .await?;
            let count = candidates
                .into_iter()
                .filter(|obj| !protected_bases.contains(store_base(&obj.store_path)))
                .count();
            objects_deleted += count as i64;
        }

        let retention_art = Artifact::find()
            .filter(artifact::Column::CacheId.eq(cache.id))
            .filter(artifact::Column::Immutable.eq(false))
            .filter(artifact::Column::ExpiresAt.is_null())
            .filter(artifact::Column::CreatedAt.lt(cutoff))
            .filter(
                artifact::Column::LastAccessedAt
                    .is_null()
                    .or(artifact::Column::LastAccessedAt.lt(cutoff)),
            )
            .count(db)
            .await?;
        expired_artifacts_deleted += retention_art as i64;
    }

    let backend = db.get_database_backend();
    let nars_deleted = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT COUNT(*) AS cnt FROM nar n \
             LEFT JOIN object o ON o.nar_id = n.id \
             WHERE o.id IS NULL AND n.state = 'V' AND n.holders_count = 0"
                .to_owned(),
        ))
        .await?
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);

    let grace = ChronoDuration::from_std(state.config.artifacts.upload_session_ttl)
        .unwrap_or_else(|_| ChronoDuration::hours(24));
    let blob_cutoff = Utc::now() - grace;

    let in_artifact = Query::select()
        .from(Artifact)
        .expr(Expr::val(1))
        .and_where(Expr::col((Artifact, artifact::Column::BlobId)).equals((Blob, blob::Column::Id)))
        .to_owned();
    let in_lfs = Query::select()
        .from(LfsObject)
        .expr(Expr::val(1))
        .and_where(
            Expr::col((LfsObject, lfs_object::Column::BlobId)).equals((Blob, blob::Column::Id)),
        )
        .to_owned();
    let in_manifest = Query::select()
        .from(OciManifest)
        .expr(Expr::val(1))
        .and_where(
            Expr::col((OciManifest, oci_manifest::Column::BlobId)).equals((Blob, blob::Column::Id)),
        )
        .to_owned();
    let in_manifest_blob = Query::select()
        .from(OciManifestBlob)
        .expr(Expr::val(1))
        .and_where(
            Expr::col((OciManifestBlob, oci_manifest_blob::Column::BlobId))
                .equals((Blob, blob::Column::Id)),
        )
        .to_owned();
    let blobs_deleted = Blob::find()
        .filter(blob::Column::State.eq(BlobState::Valid))
        .filter(blob::Column::HoldersCount.eq(0))
        .filter(blob::Column::CreatedAt.lt(blob_cutoff))
        .filter(Expr::exists(in_artifact).not())
        .filter(Expr::exists(in_lfs).not())
        .filter(Expr::exists(in_manifest).not())
        .filter(Expr::exists(in_manifest_blob).not())
        .count(db)
        .await? as i64;

    let chunk_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT COUNT(*) AS cnt, COALESCE(CAST(SUM(COALESCE(c.file_size, c.chunk_size)) AS BIGINT), 0) AS bytes \
             FROM chunk c \
             LEFT JOIN chunkref cr ON cr.chunk_id = c.id \
             LEFT JOIN blob_chunkref bcr ON bcr.chunk_id = c.id \
             WHERE cr.id IS NULL AND bcr.id IS NULL \
               AND ((c.state = 'V' AND c.holders_count = 0) OR c.state = 'D')"
                .to_owned(),
        ))
        .await?;
    let chunks_deleted = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let bytes_reclaimed = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "bytes").ok())
        .unwrap_or(0);

    Ok(GcCounts {
        expired_artifacts_deleted,
        objects_deleted,
        nars_deleted,
        blobs_deleted,
        chunks_deleted,
        bytes_reclaimed,
    })
}

async fn run_reap_expired_uploads(state: &State, scope_cache_id: Option<i64>) -> Result<()> {
    let db = state.database().await?;
    let now = Utc::now();
    let mut q = UploadSession::find().filter(upload_session::Column::ExpiresAt.lt(now));
    if let Some(cid) = scope_cache_id {
        q = q.filter(upload_session::Column::CacheId.eq(cid));
    }
    let expired = q.all(db).await?;
    for session in expired {
        if !claim_and_delete_upload_session(db, &session).await? {
            continue;
        }
        if let Ok(chunks) = serde_json::from_str::<Vec<StagedChunk>>(&session.chunks_json) {
            release_staged_chunk_holders(db, &chunks).await;
        }
    }
    Ok(())
}

#[instrument(skip_all)]
async fn run_time_based_garbage_collection(
    state: &State,
    scope_cache_id: Option<i64>,
) -> Result<(u64, u64)> {
    let db = state.database().await?;
    let now = Utc::now();

    let default_retention_period = state.config.garbage_collection.default_retention_period;
    let retention_period =
        cache::Column::RetentionPeriod.if_null(default_retention_period.as_secs() as i32);

    let mut cache_q = Cache::find()
        .select_only()
        .column(cache::Column::Id)
        .column(cache::Column::Name)
        .column_as(retention_period.clone(), "retention_period")
        .filter(cache::Column::DeletedAt.is_null())
        .filter(retention_period.ne(0));
    if let Some(cid) = scope_cache_id {
        cache_q = cache_q.filter(cache::Column::Id.eq(cid));
    }
    let caches = cache_q
        .into_model::<CacheIdAndRetentionPeriod>()
        .all(db)
        .await?;

    tracing::info!(
        "Found {} caches subject to time-based garbage collection",
        caches.len()
    );

    let mut expired_art_del = Artifact::delete_many()
        .filter(artifact::Column::ExpiresAt.is_not_null())
        .filter(artifact::Column::ExpiresAt.lte(now));
    if let Some(cid) = scope_cache_id {
        expired_art_del = expired_art_del.filter(artifact::Column::CacheId.eq(cid));
    }
    let mut artifacts_deleted = expired_art_del.exec(db).await?.rows_affected;
    if artifacts_deleted > 0 {
        tracing::info!("Deleted {} expired artifacts", artifacts_deleted);
    }

    let mut objects_deleted = 0;

    for cache in caches {
        let period = ChronoDuration::seconds(cache.retention_period.into());
        let cutoff = now.checked_sub_signed(period).ok_or_else(|| {
            anyhow!(
                "Somehow subtracting retention period for cache {} underflowed",
                cache.name
            )
        })?;

        let protected_bases = compute_protected_bases(db, cache.id).await?;

        let deleted_for_cache: u64 = if protected_bases.is_empty() {
            Object::delete_many()
                .filter(object::Column::CacheId.eq(cache.id))
                .filter(object::Column::CreatedAt.lt(cutoff))
                .filter(
                    object::Column::LastAccessedAt
                        .is_null()
                        .or(object::Column::LastAccessedAt.lt(cutoff)),
                )
                .exec(db)
                .await?
                .rows_affected
        } else {
            let candidates = Object::find()
                .select_only()
                .column(object::Column::Id)
                .column(object::Column::StorePath)
                .filter(object::Column::CacheId.eq(cache.id))
                .filter(object::Column::CreatedAt.lt(cutoff))
                .filter(
                    object::Column::LastAccessedAt
                        .is_null()
                        .or(object::Column::LastAccessedAt.lt(cutoff)),
                )
                .into_model::<ObjectIdAndStorePath>()
                .all(db)
                .await?;
            let ids_to_delete: Vec<i64> = candidates
                .into_iter()
                .filter(|obj| !protected_bases.contains(store_base(&obj.store_path)))
                .map(|obj| obj.id)
                .collect();
            let mut total_deleted = 0u64;
            for batch in ids_to_delete.chunks(OBJECT_DELETE_BATCH_SIZE) {
                let res = Object::delete_many()
                    .filter(object::Column::Id.is_in(batch.iter().copied()))
                    .exec(db)
                    .await?;
                total_deleted += res.rows_affected;
            }
            total_deleted
        };

        let art_res = Artifact::delete_many()
            .filter(artifact::Column::CacheId.eq(cache.id))
            .filter(artifact::Column::Immutable.eq(false))
            .filter(artifact::Column::ExpiresAt.is_null())
            .filter(artifact::Column::CreatedAt.lt(cutoff))
            .filter(
                artifact::Column::LastAccessedAt
                    .is_null()
                    .or(artifact::Column::LastAccessedAt.lt(cutoff)),
            )
            .exec(db)
            .await?;
        artifacts_deleted += art_res.rows_affected;

        tracing::info!(
            "Deleted {} objects from {} (ID {})",
            deleted_for_cache,
            cache.name,
            cache.id
        );
        objects_deleted += deleted_for_cache;
    }

    tracing::info!("Deleted {} objects in total", objects_deleted);

    Ok((objects_deleted, artifacts_deleted))
}

#[instrument(skip_all)]
async fn run_reap_orphan_nars(state: &State) -> Result<u64> {
    let db = state.database().await?;

    let orphan_nar_ids = Query::select()
        .from(Nar)
        .expr(nar::Column::Id.into_expr())
        .left_join(
            Object,
            object::Column::NarId
                .into_expr()
                .eq(nar::Column::Id.into_expr()),
        )
        .and_where(object::Column::Id.is_null())
        .and_where(nar::Column::State.eq(NarState::Valid))
        .and_where(nar::Column::HoldersCount.eq(0))
        .lock_with_tables_behavior(LockType::Update, [Nar], LockBehavior::SkipLocked)
        .to_owned();

    let deletion = Nar::delete_many()
        .filter(nar::Column::Id.in_subquery(orphan_nar_ids))
        .exec(db)
        .await?;

    tracing::info!("Deleted {} orphan NARs", deletion.rows_affected);

    Ok(deletion.rows_affected)
}

#[instrument(skip_all)]
async fn run_reap_orphan_blobs(state: &State) -> Result<u64> {
    let db = state.database().await?;
    let grace = ChronoDuration::from_std(state.config.artifacts.upload_session_ttl)
        .unwrap_or_else(|_| ChronoDuration::hours(24));
    let cutoff = Utc::now() - grace;

    let in_artifact = Query::select()
        .from(Artifact)
        .expr(Expr::val(1))
        .and_where(Expr::col((Artifact, artifact::Column::BlobId)).equals((Blob, blob::Column::Id)))
        .to_owned();
    let in_lfs = Query::select()
        .from(LfsObject)
        .expr(Expr::val(1))
        .and_where(
            Expr::col((LfsObject, lfs_object::Column::BlobId)).equals((Blob, blob::Column::Id)),
        )
        .to_owned();
    let in_manifest = Query::select()
        .from(OciManifest)
        .expr(Expr::val(1))
        .and_where(
            Expr::col((OciManifest, oci_manifest::Column::BlobId)).equals((Blob, blob::Column::Id)),
        )
        .to_owned();
    let in_manifest_blob = Query::select()
        .from(OciManifestBlob)
        .expr(Expr::val(1))
        .and_where(
            Expr::col((OciManifestBlob, oci_manifest_blob::Column::BlobId))
                .equals((Blob, blob::Column::Id)),
        )
        .to_owned();

    let orphan_blob_ids = Query::select()
        .from(Blob)
        .expr(blob::Column::Id.into_expr())
        .and_where(blob::Column::State.eq(BlobState::Valid))
        .and_where(blob::Column::HoldersCount.eq(0))
        .and_where(blob::Column::CreatedAt.lt(cutoff))
        .and_where(Expr::exists(in_artifact).not())
        .and_where(Expr::exists(in_lfs).not())
        .and_where(Expr::exists(in_manifest).not())
        .and_where(Expr::exists(in_manifest_blob).not())
        .lock_with_tables_behavior(LockType::Update, [Blob], LockBehavior::SkipLocked)
        .to_owned();

    let deletion = Blob::delete_many()
        .filter(blob::Column::Id.in_subquery(orphan_blob_ids))
        .exec(db)
        .await?;
    tracing::info!("Deleted {} orphan blobs", deletion.rows_affected);
    Ok(deletion.rows_affected)
}

#[instrument(skip_all)]
async fn run_reap_orphan_chunks(state: &State) -> Result<(u64, i64)> {
    let db = state.database().await?;
    let storage = state.storage().await?;

    let database_backend = db.get_database_backend();
    let orphan_chunk_limit = match database_backend {
        sea_orm::DatabaseBackend::MySql => 1000,
        sea_orm::DatabaseBackend::Postgres => 5000,
        sea_orm::DatabaseBackend::Sqlite => 500,
        _ => {
            return Err(anyhow!(
                "Unsupported database backend: {database_backend:?}"
            ));
        }
    };

    let orphan_chunk_ids = Query::select()
        .from(Chunk)
        .expr(chunk::Column::Id.into_expr())
        .left_join(
            ChunkRef,
            chunkref::Column::ChunkId
                .into_expr()
                .eq(chunk::Column::Id.into_expr()),
        )
        .left_join(
            BlobChunkRef,
            blob_chunkref::Column::ChunkId
                .into_expr()
                .eq(chunk::Column::Id.into_expr()),
        )
        .and_where(chunkref::Column::Id.is_null())
        .and_where(blob_chunkref::Column::Id.is_null())
        .and_where(chunk::Column::State.eq(ChunkState::Valid))
        .and_where(chunk::Column::HoldersCount.eq(0))
        .lock_with_tables_behavior(LockType::Update, [Chunk], LockBehavior::SkipLocked)
        .to_owned();

    let transition_statement = {
        let change_state = Query::update()
            .table(Chunk)
            .value(chunk::Column::State, ChunkState::Deleted)
            .and_where(chunk::Column::Id.in_subquery(orphan_chunk_ids))
            .to_owned();
        db.get_database_backend().build(&change_state)
    };
    db.execute_raw(transition_statement).await?;

    let delete_limit = Arc::new(Semaphore::new(20));
    let mut cursor_id: i64 = 0;
    let mut total_deleted: u64 = 0;
    let mut total_bytes: i64 = 0;

    loop {
        let orphan_chunks: Vec<chunk::Model> = Chunk::find()
            .filter(chunk::Column::State.eq(ChunkState::Deleted))
            .filter(chunk::Column::Id.gt(cursor_id))
            .order_by_asc(chunk::Column::Id)
            .limit(orphan_chunk_limit)
            .all(db)
            .await?;

        if orphan_chunks.is_empty() {
            break;
        }

        cursor_id = orphan_chunks.last().map(|c| c.id).unwrap_or(cursor_id);

        let futures: Vec<_> = orphan_chunks
            .into_iter()
            .map(|chunk| {
                let delete_limit = delete_limit.clone();
                let bytes = chunk.file_size.unwrap_or(chunk.chunk_size);
                async move {
                    let permit = delete_limit.acquire().await?;
                    storage.delete_file_db(&chunk.remote_file.0).await?;
                    drop(permit);
                    Result::<_, anyhow::Error>::Ok((chunk.id, bytes))
                }
            })
            .collect();

        let mut deleted_ids = Vec::new();
        for res in join_all(futures).await {
            match res {
                Ok((id, bytes)) => {
                    deleted_ids.push(id);
                    total_bytes = total_bytes.saturating_add(bytes);
                }
                Err(e) => {
                    tracing::warn!("Deletion failed: {}", e);
                }
            }
        }

        if !deleted_ids.is_empty() {
            let deletion = Chunk::delete_many()
                .filter(chunk::Column::Id.is_in(deleted_ids))
                .exec(db)
                .await?;
            total_deleted += deletion.rows_affected;
        }
    }

    tracing::info!(
        "Deleted {} orphan chunks ({} bytes reclaimed)",
        total_deleted,
        total_bytes
    );

    Ok((total_deleted, total_bytes))
}
