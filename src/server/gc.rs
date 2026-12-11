//! Garbage collection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use chrono::{Duration as ChronoDuration, Utc};
use futures::future::join_all;
use sea_orm::entity::prelude::*;
use sea_orm::query::QuerySelect;
use sea_orm::sea_query::{LockBehavior, LockType, Query};
use sea_orm::{ConnectionTrait, ExprTrait, FromQueryResult};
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
        // disabled
        return;
    }

    while !shutdown.is_cancelled() {
        tokio::select! {
            _ = shutdown.cancelled() => {
                tracing::info!("Garbage collector received shutdown signal");
                break;
            }
            result = run_garbage_collection_once(config.clone()) => {
                // We don't stop even if it errors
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
    run_reap_expired_uploads(&state).await?;
    run_time_based_garbage_collection(&state).await?;
    run_reap_orphan_nars(&state).await?;
    run_reap_orphan_blobs(&state).await?;
    run_reap_orphan_chunks(&state).await?;

    Ok(())
}

/// Runs garbage collection against an existing initialized `State`.
pub async fn run_garbage_collection_with_state(state: &State) -> Result<()> {
    run_reap_expired_uploads(state).await?;
    run_time_based_garbage_collection(state).await?;
    run_reap_orphan_nars(state).await?;
    run_reap_orphan_blobs(state).await?;
    run_reap_orphan_chunks(state).await?;
    Ok(())
}

async fn run_reap_expired_uploads(state: &State) -> Result<()> {
    let db = state.database().await?;
    let now = Utc::now();
    let expired = UploadSession::find()
        .filter(upload_session::Column::ExpiresAt.lt(now))
        .all(db)
        .await?;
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
async fn run_time_based_garbage_collection(state: &State) -> Result<()> {
    let db = state.database().await?;
    let now = Utc::now();

    let default_retention_period = state.config.garbage_collection.default_retention_period;
    let retention_period =
        cache::Column::RetentionPeriod.if_null(default_retention_period.as_secs() as i32);

    // Find caches with retention periods set
    let caches = Cache::find()
        .select_only()
        .column(cache::Column::Id)
        .column(cache::Column::Name)
        .column_as(retention_period.clone(), "retention_period")
        .filter(retention_period.ne(0))
        .into_model::<CacheIdAndRetentionPeriod>()
        .all(db)
        .await?;

    tracing::info!(
        "Found {} caches subject to time-based garbage collection",
        caches.len()
    );

    // Delete artifacts with explicit expires_at <= now across all caches.
    let expired_artifacts = Artifact::delete_many()
        .filter(artifact::Column::ExpiresAt.is_not_null())
        .filter(artifact::Column::ExpiresAt.lte(now))
        .exec(db)
        .await?;
    if expired_artifacts.rows_affected > 0 {
        tracing::info!(
            "Deleted {} expired artifacts",
            expired_artifacts.rows_affected
        );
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

        // Protect transitive closures of all pinned Nix store paths in this cache.
        let pins = Pin::find()
            .filter(pin::Column::CacheId.eq(cache.id))
            .all(db)
            .await?;

        let protected_bases: HashSet<String> = if pins.is_empty() {
            HashSet::new()
        } else {
            let all_objects = Object::find()
                .filter(object::Column::CacheId.eq(cache.id))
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
            visited
        };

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

        // Non-immutable artifacts without explicit expires_at follow cache retention.
        let _ = Artifact::delete_many()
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

        tracing::info!(
            "Deleted {} objects from {} (ID {})",
            deleted_for_cache,
            cache.name,
            cache.id
        );
        objects_deleted += deleted_for_cache;
    }

    tracing::info!("Deleted {} objects in total", objects_deleted);

    Ok(())
}

#[instrument(skip_all)]
async fn run_reap_orphan_nars(state: &State) -> Result<()> {
    let db = state.database().await?;

    // find all orphan NARs...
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

    // ... and simply delete them
    let deletion = Nar::delete_many()
        .filter(nar::Column::Id.in_subquery(orphan_nar_ids))
        .exec(db)
        .await?;

    tracing::info!("Deleted {} orphan NARs", deletion.rows_affected,);

    Ok(())
}

#[instrument(skip_all)]
async fn run_reap_orphan_blobs(state: &State) -> Result<()> {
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
    Ok(())
}

#[instrument(skip_all)]
async fn run_reap_orphan_chunks(state: &State) -> Result<()> {
    let db = state.database().await?;
    let storage = state.storage().await?;

    let database_backend = db.get_database_backend();
    let orphan_chunk_limit = match database_backend {
        // Arbitrarily chosen sensible value since there's no good default to choose from for MySQL
        sea_orm::DatabaseBackend::MySql => 1000,
        // Panic limit set by sqlx for postgresql: https://github.com/launchbadge/sqlx/issues/671#issuecomment-687043510
        sea_orm::DatabaseBackend::Postgres => u64::from(u16::MAX),
        // Default statement limit imposed by sqlite: https://www.sqlite.org/limits.html#max_variable_number
        sea_orm::DatabaseBackend::Sqlite => 500,
        _ => {
            return Err(anyhow!(
                "Unsupported database backend: {database_backend:?}"
            ));
        }
    };

    // Chunks are orphaned only when unreferenced by BOTH Nix chunkref AND generic blob_chunkref.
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

    // ... and transition their state to Deleted
    //
    // Deleted chunks are essentially invisible from our normal queries
    let transition_statement = {
        let change_state = Query::update()
            .table(Chunk)
            .value(chunk::Column::State, ChunkState::Deleted)
            .and_where(chunk::Column::Id.in_subquery(orphan_chunk_ids))
            .to_owned();
        db.get_database_backend().build(&change_state)
    };

    db.execute_raw(transition_statement).await?;

    let orphan_chunks: Vec<chunk::Model> = Chunk::find()
        .filter(chunk::Column::State.eq(ChunkState::Deleted))
        .limit(orphan_chunk_limit)
        .all(db)
        .await?;

    if orphan_chunks.is_empty() {
        return Ok(());
    }

    // Delete the chunks from remote storage
    let delete_limit = Arc::new(Semaphore::new(20)); // TODO: Make this configurable
    let futures: Vec<_> = orphan_chunks
        .into_iter()
        .map(|chunk| {
            let delete_limit = delete_limit.clone();
            async move {
                let permit = delete_limit.acquire().await?;
                storage.delete_file_db(&chunk.remote_file.0).await?;
                drop(permit);
                Result::<_, anyhow::Error>::Ok(chunk.id)
            }
        })
        .collect();

    // Deletions can result in spurious failures, tolerate them
    //
    // Chunks that failed to be deleted from the remote storage will
    // just be stuck in Deleted state.
    //
    // TODO: Maybe have an interactive command to retry deletions?
    let deleted_chunk_ids: Vec<_> = join_all(futures)
        .await
        .into_iter()
        .filter(|r| {
            if let Err(e) = r {
                tracing::warn!("Deletion failed: {}", e);
            }

            r.is_ok()
        })
        .map(|r| r.unwrap())
        .collect();

    // Finally, delete them from the database
    let deletion = Chunk::delete_many()
        .filter(chunk::Column::Id.is_in(deleted_chunk_ids))
        .exec(db)
        .await?;

    tracing::info!("Deleted {} orphan chunks", deletion.rows_affected);

    Ok(())
}
