pub mod entity;
pub mod migration;

use std::future::Future;
use std::ops::Deref;

use anyhow::anyhow;
use chrono::Utc;
use sea_orm::entity::Iterable as EnumIterable;
use sea_orm::entity::prelude::*;
use sea_orm::query::{JoinType, QueryOrder, QuerySelect, QueryTrait};
use sea_orm::sea_query::{Expr, LockBehavior, LockType, Query, Value};
use sea_orm::{ConnectionTrait, DatabaseConnection, ExprTrait, FromQueryResult, Statement};
use tokio::task;

use crate::server::core::cache::CacheName;
use crate::server::core::hash::Hash;
use crate::server::core::nix_store::StorePathHash;
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::narinfo::Compression;
use entity::blob::{self, BlobModel, BlobState, Entity as Blob};
use entity::cache::{self, CacheModel, Entity as Cache};
use entity::cache_blob::{self, Entity as CacheBlob};
use entity::chunk::{self, ChunkModel, ChunkState, Entity as Chunk};
use entity::chunkref;
use entity::nar::{self, Entity as Nar, NarModel, NarState};
use entity::object::{self, Entity as Object, ObjectModel};

// quintuple join time
const SELECT_OBJECT: &str = "O_";
const SELECT_CACHE: &str = "C_";
const SELECT_NAR: &str = "N_";
const SELECT_CHUNK: &str = "CH_";
const SELECT_CHUNKREF: &str = "CHR_";

pub trait BankDatabase: Send + Sync {
    /// Retrieves an object in a binary cache by its store path hash, returning all its
    /// chunks.
    fn find_object_and_chunks_by_store_path_hash(
        &self,
        cache: &CacheName,
        store_path_hash: &StorePathHash,
        include_chunks: bool,
    ) -> impl Future<
        Output = ServerResult<(ObjectModel, CacheModel, NarModel, Vec<Option<ChunkModel>>)>,
    > + Send;

    /// Retrieves a binary cache.
    fn find_cache(
        &self,
        cache: &CacheName,
    ) -> impl Future<Output = ServerResult<CacheModel>> + Send;

    /// Retrieves and locks a valid NAR matching a NAR Hash.
    fn find_and_lock_nar(
        &self,
        nar_hash: &Hash,
    ) -> impl Future<Output = ServerResult<Option<NarGuard>>> + Send;

    /// Retrieves and locks a valid chunk matching a chunk Hash.
    fn find_and_lock_chunk(
        &self,
        chunk_hash: &Hash,
        compression: Compression,
    ) -> impl Future<Output = ServerResult<Option<ChunkGuard>>> + Send;

    /// Retrieves and locks a valid generic blob matching SHA-256 and optional compression.
    fn find_and_lock_blob(
        &self,
        sha256: &str,
        compression: Option<&str>,
    ) -> impl Future<Output = ServerResult<Option<BlobGuard>>> + Send;

    /// Retrieves and locks a valid generic blob authorized in `cache_id`.
    fn find_and_lock_cache_blob(
        &self,
        cache_id: i64,
        sha256: &str,
        compression: Option<&str>,
    ) -> impl Future<Output = ServerResult<Option<BlobGuard>>> + Send;

    /// Bumps the last accessed timestamp of an object.
    fn bump_object_last_accessed(
        &self,
        object_id: i64,
    ) -> impl Future<Output = ServerResult<()>> + Send;
}

pub struct NarGuard {
    database: DatabaseConnection,
    nar: NarModel,
}

pub struct ChunkGuard {
    database: DatabaseConnection,
    chunk: ChunkModel,
}

pub struct BlobGuard {
    database: DatabaseConnection,
    blob: BlobModel,
}

fn prefix_column<E: EntityTrait, S: QuerySelect>(mut select: S, prefix: &str) -> S {
    for col in <E::Column as EnumIterable>::iter() {
        let alias = format!("{}{}", prefix, Iden::to_string(&col));
        select = select.column_as(col, alias);
    }
    select
}

pub fn build_cache_object_nar_query(include_chunks: bool) -> Select<Object> {
    /*
        Build something like:

        -- chunkrefs must exist but chunks may not exist

        select * from object
        inner join cache
             on object.cache_id = cache.id
        inner join nar
             on object.nar_id = nar.id
        inner join chunkref
            on chunkref.nar_id = nar.id
        left join chunk
            on chunkref.chunk_id = chunk.id
        where
            object.store_path_hash = 'fiwsv60kgwrfvib2nf9dkq9q8bk1h7qh' and
            nar.state = 'V' and
            cache.name = 'zhaofeng' and
            cache.deleted_at is null

        Returns (CacheModel, ObjectModel, NarModel, Vec<Option<ChunkModel>>)
        where the number of elements in the Vec must be equal to `nar.num_chunks`.

        If any element in the chunk `Vec` is `None`, it means the chunk is missing
        for some reason (e.g., corrupted) and the full NAR cannot be reconstructed.
        In such cases, .narinfo/.nar requests will return HTTP 503.

        It's a quintuple join and the query plans look reasonable on SQLite
        and Postgres. For each .narinfo/.nar request, we only submit a single query.
    */
    let mut query = Object::find()
        .select_only()
        .join(JoinType::InnerJoin, object::Relation::Cache.def())
        .join(JoinType::InnerJoin, object::Relation::Nar.def());

    query = prefix_column::<object::Entity, _>(query, SELECT_OBJECT);
    query = prefix_column::<cache::Entity, _>(query, SELECT_CACHE);
    query = prefix_column::<nar::Entity, _>(query, SELECT_NAR);

    if include_chunks {
        query = query
            .join(JoinType::InnerJoin, nar::Relation::ChunkRef.def())
            .join(JoinType::LeftJoin, chunkref::Relation::Chunk.def())
            .order_by_asc(chunkref::Column::Seq);

        query = prefix_column::<chunk::Entity, _>(query, SELECT_CHUNK);
        query = prefix_column::<chunkref::Entity, _>(query, SELECT_CHUNKREF);
    };

    query
}

impl BankDatabase for DatabaseConnection {
    async fn find_object_and_chunks_by_store_path_hash(
        &self,
        cache: &CacheName,
        store_path_hash: &StorePathHash,
        include_chunks: bool,
    ) -> ServerResult<(ObjectModel, CacheModel, NarModel, Vec<Option<ChunkModel>>)> {
        let mut query = build_cache_object_nar_query(include_chunks)
            .filter(cache::Column::Name.eq(cache.as_str()))
            .filter(cache::Column::DeletedAt.is_null())
            .filter(object::Column::StorePathHash.eq(store_path_hash.as_str()))
            .filter(nar::Column::State.eq(NarState::Valid));

        if include_chunks {
            query = query.filter(
                chunk::Column::State
                    .eq(ChunkState::Valid)
                    .or(chunk::Column::State.is_null()),
            );
        }

        let stmt = query.build(self.get_database_backend());
        let results = self
            .query_all_raw(stmt)
            .await
            .map_err(ServerError::database_error)?;

        if results.is_empty() {
            return Err(ErrorKind::NoSuchObject.into());
        }

        let mut it = results.iter();
        let first = it.next().unwrap();

        let object = object::Model::from_query_result(first, SELECT_OBJECT)
            .map_err(ServerError::database_error)?;
        let cache = cache::Model::from_query_result(first, SELECT_CACHE)
            .map_err(ServerError::database_error)?;
        let nar = nar::Model::from_query_result(first, SELECT_NAR)
            .map_err(ServerError::database_error)?;

        let mut chunks = Vec::new();
        if include_chunks {
            if results.len() != nar.num_chunks as usize {
                // Something went terribly wrong. This means there are a wrong number of `chunkref` rows.
                return Err(ErrorKind::DatabaseError(anyhow!(
                    "Database returned the wrong number of chunks: Expected {}, got {}",
                    nar.num_chunks,
                    results.len()
                ))
                .into());
            }

            chunks.push({
                let chunk_id: Option<i64> = first
                    .try_get(SELECT_CHUNK, chunk::Column::Id.as_str())
                    .map_err(ServerError::database_error)?;

                if chunk_id.is_some() {
                    Some(
                        chunk::Model::from_query_result(first, SELECT_CHUNK)
                            .map_err(ServerError::database_error)?,
                    )
                } else {
                    None
                }
            });

            for chunk in it {
                chunks.push({
                    let chunk_id: Option<i64> = chunk
                        .try_get(SELECT_CHUNK, chunk::Column::Id.as_str())
                        .map_err(ServerError::database_error)?;

                    if chunk_id.is_some() {
                        Some(
                            chunk::Model::from_query_result(chunk, SELECT_CHUNK)
                                .map_err(ServerError::database_error)?,
                        )
                    } else {
                        None
                    }
                });
            }
        }

        Ok((object, cache, nar, chunks))
    }

    async fn find_cache(&self, cache: &CacheName) -> ServerResult<CacheModel> {
        Cache::find()
            .filter(cache::Column::Name.eq(cache.as_str()))
            .filter(cache::Column::DeletedAt.is_null())
            .one(self)
            .await
            .map_err(ServerError::database_error)?
            .ok_or_else(|| ErrorKind::NoSuchCache.into())
    }

    async fn find_and_lock_nar(&self, nar_hash: &Hash) -> ServerResult<Option<NarGuard>> {
        let one = Value::Unsigned(Some(1));
        let matched_ids = Query::select()
            .from(Nar)
            .and_where(nar::Column::NarHash.eq(nar_hash.to_typed_base16()))
            .and_where(nar::Column::State.eq(NarState::Valid))
            .expr(Expr::col(nar::Column::Id))
            .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
            .limit(1)
            .to_owned();
        let incr_holders = Query::update()
            .table(Nar)
            .values([(
                nar::Column::HoldersCount,
                Expr::col(nar::Column::HoldersCount).add(one),
            )])
            .and_where(nar::Column::Id.in_subquery(matched_ids))
            .returning_all()
            .to_owned();
        let stmt = self.get_database_backend().build(&incr_holders);

        let guard = nar::Model::find_by_statement(stmt)
            .one(self)
            .await
            .map_err(ServerError::database_error)?
            .map(|nar| NarGuard {
                database: self.clone(),
                nar,
            });

        Ok(guard)
    }

    // FIXME: Repetition
    async fn find_and_lock_chunk(
        &self,
        chunk_hash: &Hash,
        compression: Compression,
    ) -> ServerResult<Option<ChunkGuard>> {
        let one = Value::Unsigned(Some(1));
        let matched_ids = Query::select()
            .from(Chunk)
            .and_where(chunk::Column::ChunkHash.eq(chunk_hash.to_typed_base16()))
            .and_where(chunk::Column::State.eq(ChunkState::Valid))
            .and_where(chunk::Column::Compression.eq(compression.as_str()))
            .expr(Expr::col(chunk::Column::Id))
            .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
            .limit(1)
            .to_owned();
        let incr_holders = Query::update()
            .table(Chunk)
            .values([(
                chunk::Column::HoldersCount,
                Expr::col(chunk::Column::HoldersCount).add(one),
            )])
            .and_where(chunk::Column::Id.in_subquery(matched_ids))
            .returning_all()
            .to_owned();
        let stmt = self.get_database_backend().build(&incr_holders);

        let guard = chunk::Model::find_by_statement(stmt)
            .one(self)
            .await
            .map_err(ServerError::database_error)?
            .map(|chunk| ChunkGuard {
                database: self.clone(),
                chunk,
            });

        Ok(guard)
    }

    async fn find_and_lock_blob(
        &self,
        sha256: &str,
        compression: Option<&str>,
    ) -> ServerResult<Option<BlobGuard>> {
        let one = Value::Unsigned(Some(1));
        let mut matched_ids = Query::select();
        matched_ids
            .from(Blob)
            .and_where(blob::Column::Sha256.eq(sha256))
            .and_where(blob::Column::State.eq(BlobState::Valid))
            .expr(Expr::col(blob::Column::Id))
            .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
            .limit(1);
        if let Some(comp) = compression {
            matched_ids.and_where(blob::Column::Compression.eq(comp));
        }
        let incr_holders = Query::update()
            .table(Blob)
            .values([(
                blob::Column::HoldersCount,
                Expr::col(blob::Column::HoldersCount).add(one),
            )])
            .and_where(blob::Column::Id.in_subquery(matched_ids))
            .returning_all()
            .to_owned();
        let stmt = self.get_database_backend().build(&incr_holders);

        let guard = blob::Model::find_by_statement(stmt)
            .one(self)
            .await
            .map_err(ServerError::database_error)?
            .map(|blob| BlobGuard {
                database: self.clone(),
                blob,
            });

        Ok(guard)
    }

    async fn find_and_lock_cache_blob(
        &self,
        cache_id: i64,
        sha256: &str,
        compression: Option<&str>,
    ) -> ServerResult<Option<BlobGuard>> {
        let one = Value::Unsigned(Some(1));
        let in_cache = Query::select()
            .from(CacheBlob)
            .expr(Expr::col(cache_blob::Column::BlobId))
            .and_where(cache_blob::Column::CacheId.eq(cache_id))
            .to_owned();
        let mut matched_ids = Query::select();
        matched_ids
            .from(Blob)
            .and_where(blob::Column::Sha256.eq(sha256))
            .and_where(blob::Column::State.eq(BlobState::Valid))
            .and_where(blob::Column::Id.in_subquery(in_cache))
            .expr(Expr::col(blob::Column::Id))
            .lock_with_behavior(LockType::Update, LockBehavior::SkipLocked)
            .limit(1);
        if let Some(comp) = compression {
            matched_ids.and_where(blob::Column::Compression.eq(comp));
        }
        let incr_holders = Query::update()
            .table(Blob)
            .values([(
                blob::Column::HoldersCount,
                Expr::col(blob::Column::HoldersCount).add(one),
            )])
            .and_where(blob::Column::Id.in_subquery(matched_ids))
            .returning_all()
            .to_owned();
        let stmt = self.get_database_backend().build(&incr_holders);

        let guard = blob::Model::find_by_statement(stmt)
            .one(self)
            .await
            .map_err(ServerError::database_error)?
            .map(|blob| BlobGuard {
                database: self.clone(),
                blob,
            });

        Ok(guard)
    }

    async fn bump_object_last_accessed(&self, object_id: i64) -> ServerResult<()> {
        let now = Utc::now();

        let _ = Object::update_many()
            .col_expr(object::Column::LastAccessedAt, Expr::value(Some(now)))
            .col_expr(
                object::Column::DownloadCount,
                Expr::col(object::Column::DownloadCount).add(1),
            )
            .filter(object::Column::Id.eq(object_id))
            .exec(self)
            .await;

        Ok(())
    }
}

/// Returns total logical bytes currently stored in a cache (Nix NARs + attached blobs).
pub async fn cache_logical_bytes(db: &DatabaseConnection, cache_id: i64) -> ServerResult<i64> {
    let backend = db.get_database_backend();
    let nar_stmt = Statement::from_sql_and_values(
        backend,
        "SELECT COALESCE(CAST(SUM(n.nar_size) AS BIGINT), 0) AS total \
         FROM object o INNER JOIN nar n ON o.nar_id = n.id WHERE o.cache_id = $1",
        [cache_id.into()],
    );
    let nar_bytes = db
        .query_one_raw(nar_stmt)
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", "total").ok())
        .unwrap_or(0);

    let blob_stmt = Statement::from_sql_and_values(
        backend,
        "SELECT COALESCE(CAST(SUM(b.size) AS BIGINT), 0) AS total \
         FROM cache_blob cb INNER JOIN blob b ON cb.blob_id = b.id WHERE cb.cache_id = $1",
        [cache_id.into()],
    );
    let blob_bytes = db
        .query_one_raw(blob_stmt)
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", "total").ok())
        .unwrap_or(0);

    Ok(nar_bytes.saturating_add(blob_bytes))
}

/// Checks whether adding `incoming_bytes` to `cache` would exceed `cache.quota_bytes`.
pub async fn check_cache_quota(
    db: &DatabaseConnection,
    cache: &CacheModel,
    incoming_bytes: i64,
) -> ServerResult<()> {
    let Some(quota) = cache.quota_bytes else {
        return Ok(());
    };
    let current = cache_logical_bytes(db, cache.id).await?;
    let incoming = std::cmp::Ord::max(incoming_bytes, 0);
    let projected = current.saturating_add(incoming);
    if projected > quota || (incoming_bytes > 0 && current >= quota) {
        return Err(ErrorKind::QuotaExceeded(format!(
            "cache {:?} quota exceeded ({current} + {incoming} > {quota} bytes)",
            cache.name
        ))
        .into());
    }
    Ok(())
}

/// Returns whether a blob is already attached to `cache_id`.
pub async fn is_blob_attached_to_cache(
    db: &DatabaseConnection,
    cache_id: i64,
    blob_id: i64,
) -> ServerResult<bool> {
    let found = CacheBlob::find()
        .filter(cache_blob::Column::CacheId.eq(cache_id))
        .filter(cache_blob::Column::BlobId.eq(blob_id))
        .one(db)
        .await
        .map_err(ServerError::database_error)?;
    Ok(found.is_some())
}

impl Deref for NarGuard {
    type Target = NarModel;

    fn deref(&self) -> &Self::Target {
        &self.nar
    }
}

impl Drop for NarGuard {
    fn drop(&mut self) {
        let database = self.database.clone();
        let nar_id = self.nar.id;

        task::spawn(async move {
            tracing::debug!("Unlocking NAR");

            let one = Value::Unsigned(Some(1));
            let decr_holders = Query::update()
                .table(Nar)
                .values([(
                    nar::Column::HoldersCount,
                    Expr::col(nar::Column::HoldersCount).sub(one),
                )])
                .and_where(nar::Column::Id.eq(nar_id))
                .to_owned();
            let stmt = database.get_database_backend().build(&decr_holders);

            if let Err(e) = database.execute_raw(stmt).await {
                tracing::warn!("Failed to decrement holders count: {}", e);
            }
        });
    }
}

impl ChunkGuard {
    pub fn from_locked(database: DatabaseConnection, chunk: ChunkModel) -> Self {
        Self { database, chunk }
    }
}

impl Deref for ChunkGuard {
    type Target = ChunkModel;

    fn deref(&self) -> &Self::Target {
        &self.chunk
    }
}

impl Drop for ChunkGuard {
    fn drop(&mut self) {
        let database = self.database.clone();
        let chunk_id = self.chunk.id;

        task::spawn(async move {
            tracing::debug!("Unlocking chunk");

            let one = Value::Unsigned(Some(1));
            let decr_holders = Query::update()
                .table(Chunk)
                .values([(
                    chunk::Column::HoldersCount,
                    Expr::col(chunk::Column::HoldersCount).sub(one),
                )])
                .and_where(chunk::Column::Id.eq(chunk_id))
                .to_owned();
            let stmt = database.get_database_backend().build(&decr_holders);

            if let Err(e) = database.execute_raw(stmt).await {
                tracing::warn!("Failed to decrement holders count: {}", e);
            }
        });
    }
}

impl BlobGuard {
    pub fn from_locked(database: DatabaseConnection, blob: BlobModel) -> Self {
        Self { database, blob }
    }
}

impl Deref for BlobGuard {
    type Target = BlobModel;

    fn deref(&self) -> &Self::Target {
        &self.blob
    }
}

impl Drop for BlobGuard {
    fn drop(&mut self) {
        let database = self.database.clone();
        let blob_id = self.blob.id;

        task::spawn(async move {
            let one = Value::Unsigned(Some(1));
            let decr_holders = Query::update()
                .table(Blob)
                .values([(
                    blob::Column::HoldersCount,
                    Expr::col(blob::Column::HoldersCount).sub(one),
                )])
                .and_where(blob::Column::Id.eq(blob_id))
                .to_owned();
            let stmt = database.get_database_backend().build(&decr_holders);

            if let Err(e) = database.execute_raw(stmt).await {
                tracing::warn!("Failed to decrement blob holders count: {}", e);
            }
        });
    }
}
