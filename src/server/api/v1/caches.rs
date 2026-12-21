//! Cache discovery, restore, and SQL-aggregated storage statistics endpoints.

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Extension, Path, Query},
    routing::{delete, get, post},
};
use chrono::Utc;
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, Statement};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::server::core::cache::CacheName;
use crate::server::database::entity::cache::{self, Entity as Cache};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/api/v1/caches", get(list_caches))
        .route(
            "/api/v1/caches/{cache}",
            delete(crate::server::api::v1::cache_config::destroy_cache),
        )
        .route("/api/v1/caches/{cache}/restore", post(restore_cache))
        .route("/api/v1/caches/{cache}/stats", get(cache_stats))
        .route("/api/v1/stats", get(global_stats))
}

fn require_admin(req_state: &RequestState) -> ServerResult<()> {
    if req_state.auth.is_admin() {
        return Ok(());
    }
    if req_state.auth.token().is_some() {
        return Err(crate::server::access::Error::PermissionDenied.into());
    }
    Err(ErrorKind::Unauthorized.into())
}

#[derive(Debug, Default, Deserialize)]
struct ListCachesQuery {
    #[serde(default)]
    include_deleted: Option<bool>,
}

#[derive(Debug, Serialize)]
struct CacheListItem {
    name: String,
    public_key: String,
    is_public: bool,
    store_dir: String,
    priority: i32,
    retention_period: Option<i32>,
    quota_bytes: Option<i64>,
    object_count: i64,
    artifact_count: i64,
    oci_repo_count: i64,
    lfs_count: i64,
    pin_count: i64,
    logical_bytes: i64,
    deduplicated_bytes: i64,
    created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted_at: Option<String>,
}

async fn query_group_i64_pair(
    db: &sea_orm::DatabaseConnection,
    sql: &str,
    values: Vec<sea_orm::Value>,
    c1: &str,
    c2: &str,
) -> ServerResult<HashMap<i64, (i64, i64)>> {
    let stmt = Statement::from_sql_and_values(db.get_database_backend(), sql, values);
    let rows = db
        .query_all_raw(stmt)
        .await
        .map_err(ServerError::database_error)?;
    let mut map = HashMap::new();
    for r in rows {
        let cid: i64 = r.try_get("", "cache_id").unwrap_or(0);
        let v1: i64 = r.try_get("", c1).unwrap_or(0);
        let v2: i64 = r.try_get("", c2).unwrap_or(0);
        map.insert(cid, (v1, v2));
    }
    Ok(map)
}

async fn query_group_i64(
    db: &sea_orm::DatabaseConnection,
    sql: &str,
    values: Vec<sea_orm::Value>,
    col: &str,
) -> ServerResult<HashMap<i64, i64>> {
    let stmt = Statement::from_sql_and_values(db.get_database_backend(), sql, values);
    let rows = db
        .query_all_raw(stmt)
        .await
        .map_err(ServerError::database_error)?;
    let mut map = HashMap::new();
    for r in rows {
        let cid: i64 = r.try_get("", "cache_id").unwrap_or(0);
        let v: i64 = r.try_get("", col).unwrap_or(0);
        map.insert(cid, v);
    }
    Ok(map)
}

async fn list_caches(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Query(query): Query<ListCachesQuery>,
) -> ServerResult<Json<Value>> {
    let include_deleted = query.include_deleted.unwrap_or(false);
    if include_deleted {
        require_admin(&req_state)?;
    }

    let db = state.database().await?;
    let mut q = Cache::find().order_by_asc(cache::Column::Name);
    if !include_deleted {
        q = q.filter(cache::Column::DeletedAt.is_null());
    }
    let all_caches = q.all(db).await.map_err(ServerError::database_error)?;

    let visible: Vec<cache::Model> = all_caches
        .into_iter()
        .filter(|c| {
            if c.deleted_at.is_some() {
                return req_state.auth.is_admin();
            }
            if c.is_public {
                return true;
            }
            CacheName::new(c.name.clone())
                .map(|cn| {
                    req_state
                        .auth
                        .get_permission_for_cache(&cn, false)
                        .can_discover()
                })
                .unwrap_or(false)
        })
        .collect();

    let now = Utc::now();
    let obj_stats = query_group_i64_pair(
        db,
        "SELECT o.cache_id, COUNT(o.id) AS cnt, COALESCE(CAST(SUM(n.nar_size) AS BIGINT), 0) AS bytes \
         FROM object o INNER JOIN nar n ON o.nar_id = n.id GROUP BY o.cache_id",
        vec![],
        "cnt",
        "bytes",
    )
    .await?;

    let art_counts = query_group_i64(
        db,
        "SELECT cache_id, COUNT(id) AS cnt FROM artifact \
         WHERE expires_at IS NULL OR expires_at > $1 GROUP BY cache_id",
        vec![now.into()],
        "cnt",
    )
    .await?;

    let oci_counts = query_group_i64(
        db,
        "SELECT cache_id, COUNT(DISTINCT repository) AS cnt FROM oci_manifest GROUP BY cache_id",
        vec![],
        "cnt",
    )
    .await?;

    let lfs_counts = query_group_i64(
        db,
        "SELECT cache_id, COUNT(id) AS cnt FROM lfs_object GROUP BY cache_id",
        vec![],
        "cnt",
    )
    .await?;

    let pin_counts = query_group_i64(
        db,
        "SELECT cache_id, COUNT(id) AS cnt FROM pin GROUP BY cache_id",
        vec![],
        "cnt",
    )
    .await?;

    let blob_logical = query_group_i64(
        db,
        "SELECT cb.cache_id, COALESCE(CAST(SUM(b.size) AS BIGINT), 0) AS bytes \
         FROM cache_blob cb INNER JOIN blob b ON cb.blob_id = b.id GROUP BY cb.cache_id",
        vec![],
        "bytes",
    )
    .await?;

    let chunk_dedup = query_group_i64(
        db,
        "SELECT cache_id, COALESCE(CAST(SUM(sz) AS BIGINT), 0) AS bytes FROM ( \
           SELECT DISTINCT o.cache_id, c.id AS chunk_id, COALESCE(c.file_size, c.chunk_size) AS sz \
           FROM object o \
           INNER JOIN chunkref cr ON cr.nar_id = o.nar_id \
           INNER JOIN chunk c ON c.id = cr.chunk_id AND c.state = 'V' \
           UNION \
           SELECT DISTINCT cb.cache_id, c.id AS chunk_id, COALESCE(c.file_size, c.chunk_size) AS sz \
           FROM cache_blob cb \
           INNER JOIN blob_chunkref bcr ON bcr.blob_id = cb.blob_id \
           INNER JOIN chunk c ON c.id = bcr.chunk_id AND c.state = 'V' \
         ) t GROUP BY cache_id",
        vec![],
        "bytes",
    )
    .await?;

    let items: Vec<CacheListItem> = visible
        .into_iter()
        .map(|c| {
            let public_key = c
                .keypair()
                .map(|kp| kp.export_public_key())
                .unwrap_or_default();
            let (object_count, nar_bytes) = obj_stats.get(&c.id).copied().unwrap_or((0, 0));
            let blob_bytes = blob_logical.get(&c.id).copied().unwrap_or(0);
            CacheListItem {
                name: c.name,
                public_key,
                is_public: c.is_public,
                store_dir: c.store_dir,
                priority: c.priority,
                retention_period: c.retention_period,
                quota_bytes: c.quota_bytes,
                object_count,
                artifact_count: art_counts.get(&c.id).copied().unwrap_or(0),
                oci_repo_count: oci_counts.get(&c.id).copied().unwrap_or(0),
                lfs_count: lfs_counts.get(&c.id).copied().unwrap_or(0),
                pin_count: pin_counts.get(&c.id).copied().unwrap_or(0),
                logical_bytes: nar_bytes.saturating_add(blob_bytes),
                deduplicated_bytes: chunk_dedup.get(&c.id).copied().unwrap_or(0),
                created_at: c.created_at.to_rfc3339(),
                deleted_at: c.deleted_at.map(|t| t.to_rfc3339()),
            }
        })
        .collect();

    Ok(Json(json!({ "caches": items })))
}

async fn restore_cache(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<Json<Value>> {
    let perm = req_state.auth.get_permission_for_cache(&cache_name, false);
    if !req_state.auth.is_admin() && !perm.configure_cache {
        if req_state.auth.token().is_some() {
            return Err(crate::server::access::Error::PermissionDenied.into());
        }
        return Err(ErrorKind::Unauthorized.into());
    }

    let db = state.database().await?;
    let row = Cache::find()
        .filter(cache::Column::Name.eq(cache_name.as_str()))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchCache)?;

    if row.deleted_at.is_none() {
        return Err(ErrorKind::Conflict(format!("cache {:?} is not deleted", row.name)).into());
    }

    let updated = Cache::update_many()
        .col_expr(
            cache::Column::DeletedAt,
            Expr::value(Option::<chrono::DateTime<Utc>>::None),
        )
        .filter(cache::Column::Id.eq(row.id))
        .filter(cache::Column::DeletedAt.is_not_null())
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;
    if updated.rows_affected == 0 {
        return Err(
            ErrorKind::Conflict(format!("cache {:?} was concurrently restored", row.name)).into(),
        );
    }

    Ok(Json(json!({
        "name": row.name,
        "restored": true,
        "is_public": row.is_public,
        "priority": row.priority,
        "retention_period": row.retention_period,
        "quota_bytes": row.quota_bytes,
    })))
}

async fn single_i64(
    db: &sea_orm::DatabaseConnection,
    sql: &str,
    values: Vec<sea_orm::Value>,
    col: &str,
) -> ServerResult<i64> {
    let stmt = Statement::from_sql_and_values(db.get_database_backend(), sql, values);
    Ok(db
        .query_one_raw(stmt)
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", col).ok())
        .unwrap_or(0))
}

async fn cache_stats(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let backend = db.get_database_backend();
    let cid = cache.id;
    let now = Utc::now();

    let nar_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(o.id) AS cnt, \
             COALESCE(CAST(SUM(n.nar_size) AS BIGINT), 0) AS bytes, \
             COALESCE(CAST(SUM(o.download_count) AS BIGINT), 0) AS downloads \
             FROM object o INNER JOIN nar n ON o.nar_id = n.id WHERE o.cache_id = $1",
            [cid.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let object_count = nar_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let nar_logical_bytes = nar_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "bytes").ok())
        .unwrap_or(0);
    let object_downloads = nar_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "downloads").ok())
        .unwrap_or(0);

    let blob_logical_bytes = single_i64(
        db,
        "SELECT COALESCE(CAST(SUM(b.size) AS BIGINT), 0) AS bytes \
         FROM cache_blob cb INNER JOIN blob b ON cb.blob_id = b.id WHERE cb.cache_id = $1",
        vec![cid.into()],
        "bytes",
    )
    .await?;

    let art_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(id) AS cnt, COALESCE(CAST(SUM(download_count) AS BIGINT), 0) AS downloads \
             FROM artifact WHERE cache_id = $1 AND (expires_at IS NULL OR expires_at > $2)",
            [cid.into(), now.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let artifact_count = art_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let artifact_downloads = art_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "downloads").ok())
        .unwrap_or(0);

    let oci_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(DISTINCT repository) AS repos, COUNT(id) AS manifests, \
             COALESCE(CAST(SUM(download_count) AS BIGINT), 0) AS downloads \
             FROM oci_manifest WHERE cache_id = $1",
            [cid.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let oci_repo_count = oci_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "repos").ok())
        .unwrap_or(0);
    let oci_manifest_count = oci_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "manifests").ok())
        .unwrap_or(0);
    let oci_downloads = oci_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "downloads").ok())
        .unwrap_or(0);

    let lfs_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(id) AS cnt, COALESCE(CAST(SUM(download_count) AS BIGINT), 0) AS downloads \
             FROM lfs_object WHERE cache_id = $1",
            [cid.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let lfs_count = lfs_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let lfs_downloads = lfs_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "downloads").ok())
        .unwrap_or(0);

    let pin_count = single_i64(
        db,
        "SELECT COUNT(id) AS cnt FROM pin WHERE cache_id = $1",
        vec![cid.into()],
        "cnt",
    )
    .await?;

    let chunk_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(*) AS cnt, COALESCE(CAST(SUM(sz) AS BIGINT), 0) AS bytes FROM ( \
               SELECT DISTINCT c.id, COALESCE(c.file_size, c.chunk_size) AS sz \
               FROM object o \
               INNER JOIN chunkref cr ON cr.nar_id = o.nar_id \
               INNER JOIN chunk c ON c.id = cr.chunk_id AND c.state = 'V' \
               WHERE o.cache_id = $1 \
               UNION \
               SELECT DISTINCT c.id, COALESCE(c.file_size, c.chunk_size) AS sz \
               FROM cache_blob cb \
               INNER JOIN blob_chunkref bcr ON bcr.blob_id = cb.blob_id \
               INNER JOIN chunk c ON c.id = bcr.chunk_id AND c.state = 'V' \
               WHERE cb.cache_id = $2 \
             ) t",
            [cid.into(), cid.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let unique_chunks = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let unique_chunk_bytes = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "bytes").ok())
        .unwrap_or(0);

    let shared_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "WITH cache_chunks AS ( \
               SELECT DISTINCT o.cache_id, c.id AS chunk_id, COALESCE(c.file_size, c.chunk_size) AS sz \
               FROM object o \
               INNER JOIN cache ca ON ca.id = o.cache_id AND ca.deleted_at IS NULL \
               INNER JOIN chunkref cr ON cr.nar_id = o.nar_id \
               INNER JOIN chunk c ON c.id = cr.chunk_id AND c.state = 'V' \
               UNION \
               SELECT DISTINCT cb.cache_id, c.id AS chunk_id, COALESCE(c.file_size, c.chunk_size) AS sz \
               FROM cache_blob cb \
               INNER JOIN cache ca ON ca.id = cb.cache_id AND ca.deleted_at IS NULL \
               INNER JOIN blob_chunkref bcr ON bcr.blob_id = cb.blob_id \
               INNER JOIN chunk c ON c.id = bcr.chunk_id AND c.state = 'V' \
             ) \
             SELECT COUNT(*) AS cnt, COALESCE(CAST(SUM(sz) AS BIGINT), 0) AS bytes FROM ( \
               SELECT chunk_id, MAX(sz) AS sz FROM cache_chunks \
               WHERE chunk_id IN (SELECT chunk_id FROM cache_chunks WHERE cache_id = $1) \
               GROUP BY chunk_id HAVING COUNT(DISTINCT cache_id) > 1 \
             ) s",
            [cid.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let cross_cache_shared_chunks = shared_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let cross_cache_shared_bytes = shared_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "bytes").ok())
        .unwrap_or(0);

    let top_objects: Vec<Value> = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT o.store_path, o.store_path_hash, n.nar_size, o.download_count \
             FROM object o INNER JOIN nar n ON o.nar_id = n.id \
             WHERE o.cache_id = $1 ORDER BY n.nar_size DESC LIMIT 10",
            [cid.into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|r| {
            json!({
                "store_path": r.try_get::<String>("", "store_path").unwrap_or_default(),
                "store_path_hash": r.try_get::<String>("", "store_path_hash").unwrap_or_default(),
                "nar_size": r.try_get::<i64>("", "nar_size").unwrap_or(0),
                "download_count": r.try_get::<i64>("", "download_count").unwrap_or(0),
            })
        })
        .collect();

    let top_artifacts: Vec<Value> = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT a.path, a.kind, b.size, a.download_count \
             FROM artifact a INNER JOIN blob b ON a.blob_id = b.id \
             WHERE a.cache_id = $1 AND (a.expires_at IS NULL OR a.expires_at > $2) \
             ORDER BY b.size DESC LIMIT 10",
            [cid.into(), now.into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|r| {
            json!({
                "path": r.try_get::<String>("", "path").unwrap_or_default(),
                "kind": r.try_get::<String>("", "kind").unwrap_or_default(),
                "size": r.try_get::<i64>("", "size").unwrap_or(0),
                "download_count": r.try_get::<i64>("", "download_count").unwrap_or(0),
            })
        })
        .collect();

    let top_oci_repos: Vec<Value> = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT m.repository, COUNT(DISTINCT m.id) AS manifest_count, \
             COALESCE(CAST(SUM(b.size) AS BIGINT), 0) AS bytes, \
             COALESCE(CAST(SUM(m.download_count) AS BIGINT), 0) AS downloads \
             FROM oci_manifest m \
             LEFT JOIN blob b ON b.id = m.blob_id \
             WHERE m.cache_id = $1 \
             GROUP BY m.repository ORDER BY bytes DESC LIMIT 10",
            [cid.into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|r| {
            json!({
                "repository": r.try_get::<String>("", "repository").unwrap_or_default(),
                "manifest_count": r.try_get::<i64>("", "manifest_count").unwrap_or(0),
                "bytes": r.try_get::<i64>("", "bytes").unwrap_or(0),
                "downloads": r.try_get::<i64>("", "downloads").unwrap_or(0),
            })
        })
        .collect();

    let logical_bytes = nar_logical_bytes.saturating_add(blob_logical_bytes);
    let dedup_ratio = if unique_chunk_bytes > 0 {
        logical_bytes as f64 / unique_chunk_bytes as f64
    } else {
        1.0
    };
    let total_downloads = object_downloads
        .saturating_add(artifact_downloads)
        .saturating_add(oci_downloads)
        .saturating_add(lfs_downloads);

    let upstream_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(id) AS cnt, \
             COALESCE(CAST(SUM(hits) AS BIGINT), 0) AS hits, \
             COALESCE(CAST(SUM(misses) AS BIGINT), 0) AS misses, \
             COALESCE(CAST(SUM(errors) AS BIGINT), 0) AS errors \
             FROM cache_upstream WHERE cache_id = $1",
            [cid.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let upstream_count = upstream_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let upstream_hits = upstream_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "hits").ok())
        .unwrap_or(0);
    let upstream_misses = upstream_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "misses").ok())
        .unwrap_or(0);
    let upstream_errors = upstream_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "errors").ok())
        .unwrap_or(0);

    Ok(Json(json!({
        "cache": cache.name,
        "quota_bytes": cache.quota_bytes,
        "logical_bytes": logical_bytes,
        "nar_logical_bytes": nar_logical_bytes,
        "blob_logical_bytes": blob_logical_bytes,
        "unique_chunks": unique_chunks,
        "unique_chunk_bytes": unique_chunk_bytes,
        "dedup_ratio": dedup_ratio,
        "cross_cache_shared_chunks": cross_cache_shared_chunks,
        "cross_cache_shared_bytes": cross_cache_shared_bytes,
        "counts": {
            "objects": object_count,
            "artifacts": artifact_count,
            "oci_repos": oci_repo_count,
            "oci_manifests": oci_manifest_count,
            "lfs_objects": lfs_count,
            "pins": pin_count,
            "upstreams": upstream_count,
        },
        "downloads": {
            "objects": object_downloads,
            "artifacts": artifact_downloads,
            "oci_manifests": oci_downloads,
            "lfs_objects": lfs_downloads,
            "total": total_downloads,
        },
        "upstreams": {
            "count": upstream_count,
            "hits": upstream_hits,
            "misses": upstream_misses,
            "errors": upstream_errors,
        },
        "top_objects": top_objects,
        "top_artifacts": top_artifacts,
        "top_oci_repos": top_oci_repos,
    })))
}

async fn global_stats(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
) -> ServerResult<Json<Value>> {
    require_admin(&req_state)?;
    let db = state.database().await?;
    let backend = db.get_database_backend();
    let now = Utc::now();

    let cache_count = single_i64(
        db,
        "SELECT COUNT(id) AS cnt FROM cache WHERE deleted_at IS NULL",
        vec![],
        "cnt",
    )
    .await?;

    let nar_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT COUNT(o.id) AS cnt, \
             COALESCE(CAST(SUM(n.nar_size) AS BIGINT), 0) AS bytes, \
             COALESCE(CAST(SUM(o.download_count) AS BIGINT), 0) AS downloads \
             FROM object o \
             INNER JOIN cache c ON c.id = o.cache_id AND c.deleted_at IS NULL \
             INNER JOIN nar n ON o.nar_id = n.id"
                .to_owned(),
        ))
        .await
        .map_err(ServerError::database_error)?;
    let object_count = nar_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let nar_logical_bytes = nar_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "bytes").ok())
        .unwrap_or(0);
    let object_downloads = nar_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "downloads").ok())
        .unwrap_or(0);

    let blob_logical_bytes = single_i64(
        db,
        "SELECT COALESCE(CAST(SUM(b.size) AS BIGINT), 0) AS bytes \
         FROM cache_blob cb \
         INNER JOIN cache c ON c.id = cb.cache_id AND c.deleted_at IS NULL \
         INNER JOIN blob b ON cb.blob_id = b.id",
        vec![],
        "bytes",
    )
    .await?;

    let chunk_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT \
             COALESCE(CAST(SUM(CASE WHEN state = 'V' THEN COALESCE(file_size, chunk_size) ELSE 0 END) AS BIGINT), 0) AS unique_chunk_bytes, \
             COALESCE(CAST(SUM(CASE WHEN state = 'V' THEN 1 ELSE 0 END) AS BIGINT), 0) AS valid_chunks, \
             COALESCE(CAST(SUM(CASE WHEN state = 'D' THEN 1 ELSE 0 END) AS BIGINT), 0) AS deleted_chunks \
             FROM chunk"
                .to_owned(),
        ))
        .await
        .map_err(ServerError::database_error)?;
    let unique_chunk_bytes = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "unique_chunk_bytes").ok())
        .unwrap_or(0);
    let valid_chunks = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "valid_chunks").ok())
        .unwrap_or(0);
    let deleted_chunks = chunk_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "deleted_chunks").ok())
        .unwrap_or(0);

    let shared_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "WITH cache_chunks AS ( \
               SELECT DISTINCT o.cache_id, c.id AS chunk_id, COALESCE(c.file_size, c.chunk_size) AS sz \
               FROM object o \
               INNER JOIN cache ca ON ca.id = o.cache_id AND ca.deleted_at IS NULL \
               INNER JOIN chunkref cr ON cr.nar_id = o.nar_id \
               INNER JOIN chunk c ON c.id = cr.chunk_id AND c.state = 'V' \
               UNION \
               SELECT DISTINCT cb.cache_id, c.id AS chunk_id, COALESCE(c.file_size, c.chunk_size) AS sz \
               FROM cache_blob cb \
               INNER JOIN cache ca ON ca.id = cb.cache_id AND ca.deleted_at IS NULL \
               INNER JOIN blob_chunkref bcr ON bcr.blob_id = cb.blob_id \
               INNER JOIN chunk c ON c.id = bcr.chunk_id AND c.state = 'V' \
             ) \
             SELECT COUNT(*) AS cnt, COALESCE(CAST(SUM(sz) AS BIGINT), 0) AS bytes FROM ( \
               SELECT chunk_id, MAX(sz) AS sz FROM cache_chunks \
               GROUP BY chunk_id HAVING COUNT(DISTINCT cache_id) > 1 \
             ) s"
                .to_owned(),
        ))
        .await
        .map_err(ServerError::database_error)?;
    let cross_cache_shared_chunks = shared_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let cross_cache_shared_bytes = shared_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "bytes").ok())
        .unwrap_or(0);

    let art_row = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(a.id) AS cnt, COALESCE(CAST(SUM(a.download_count) AS BIGINT), 0) AS downloads \
             FROM artifact a INNER JOIN cache c ON c.id = a.cache_id AND c.deleted_at IS NULL \
             WHERE a.expires_at IS NULL OR a.expires_at > $1",
            [now.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let artifact_count = art_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let artifact_downloads = art_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "downloads").ok())
        .unwrap_or(0);

    let oci_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT COUNT(DISTINCT m.cache_id || '/' || m.repository) AS repos, \
             COUNT(m.id) AS manifests, \
             COALESCE(CAST(SUM(m.download_count) AS BIGINT), 0) AS downloads \
             FROM oci_manifest m INNER JOIN cache c ON c.id = m.cache_id AND c.deleted_at IS NULL"
                .to_owned(),
        ))
        .await
        .map_err(ServerError::database_error)?;
    let oci_repo_count = oci_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "repos").ok())
        .unwrap_or(0);
    let oci_manifest_count = oci_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "manifests").ok())
        .unwrap_or(0);
    let oci_downloads = oci_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "downloads").ok())
        .unwrap_or(0);

    let lfs_row = db
        .query_one_raw(Statement::from_string(
            backend,
            "SELECT COUNT(l.id) AS cnt, COALESCE(CAST(SUM(l.download_count) AS BIGINT), 0) AS downloads \
             FROM lfs_object l INNER JOIN cache c ON c.id = l.cache_id AND c.deleted_at IS NULL"
                .to_owned(),
        ))
        .await
        .map_err(ServerError::database_error)?;
    let lfs_count = lfs_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);
    let lfs_downloads = lfs_row
        .as_ref()
        .and_then(|r| r.try_get::<i64>("", "downloads").ok())
        .unwrap_or(0);

    let pin_count = single_i64(
        db,
        "SELECT COUNT(p.id) AS cnt FROM pin p \
         INNER JOIN cache c ON c.id = p.cache_id AND c.deleted_at IS NULL",
        vec![],
        "cnt",
    )
    .await?;

    let top_objects: Vec<Value> = db
        .query_all_raw(Statement::from_string(
            backend,
            "SELECT c.name AS cache, o.store_path, o.store_path_hash, n.nar_size, o.download_count \
             FROM object o \
             INNER JOIN cache c ON c.id = o.cache_id AND c.deleted_at IS NULL \
             INNER JOIN nar n ON o.nar_id = n.id \
             ORDER BY n.nar_size DESC LIMIT 10"
                .to_owned(),
        ))
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|r| {
            json!({
                "cache": r.try_get::<String>("", "cache").unwrap_or_default(),
                "store_path": r.try_get::<String>("", "store_path").unwrap_or_default(),
                "store_path_hash": r.try_get::<String>("", "store_path_hash").unwrap_or_default(),
                "nar_size": r.try_get::<i64>("", "nar_size").unwrap_or(0),
                "download_count": r.try_get::<i64>("", "download_count").unwrap_or(0),
            })
        })
        .collect();

    let top_artifacts: Vec<Value> = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT c.name AS cache, a.path, a.kind, b.size, a.download_count \
             FROM artifact a \
             INNER JOIN cache c ON c.id = a.cache_id AND c.deleted_at IS NULL \
             INNER JOIN blob b ON a.blob_id = b.id \
             WHERE a.expires_at IS NULL OR a.expires_at > $1 \
             ORDER BY b.size DESC LIMIT 10",
            [now.into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|r| {
            json!({
                "cache": r.try_get::<String>("", "cache").unwrap_or_default(),
                "path": r.try_get::<String>("", "path").unwrap_or_default(),
                "kind": r.try_get::<String>("", "kind").unwrap_or_default(),
                "size": r.try_get::<i64>("", "size").unwrap_or(0),
                "download_count": r.try_get::<i64>("", "download_count").unwrap_or(0),
            })
        })
        .collect();

    let top_oci_repos: Vec<Value> = db
        .query_all_raw(Statement::from_string(
            backend,
            "SELECT c.name AS cache, m.repository, COUNT(DISTINCT m.id) AS manifest_count, \
             COALESCE(CAST(SUM(b.size) AS BIGINT), 0) AS bytes, \
             COALESCE(CAST(SUM(m.download_count) AS BIGINT), 0) AS downloads \
             FROM oci_manifest m \
             INNER JOIN cache c ON c.id = m.cache_id AND c.deleted_at IS NULL \
             LEFT JOIN blob b ON b.id = m.blob_id \
             GROUP BY c.name, m.repository ORDER BY bytes DESC LIMIT 10"
                .to_owned(),
        ))
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|r| {
            json!({
                "cache": r.try_get::<String>("", "cache").unwrap_or_default(),
                "repository": r.try_get::<String>("", "repository").unwrap_or_default(),
                "manifest_count": r.try_get::<i64>("", "manifest_count").unwrap_or(0),
                "bytes": r.try_get::<i64>("", "bytes").unwrap_or(0),
                "downloads": r.try_get::<i64>("", "downloads").unwrap_or(0),
            })
        })
        .collect();

    let logical_bytes = nar_logical_bytes.saturating_add(blob_logical_bytes);
    let dedup_ratio = if unique_chunk_bytes > 0 {
        logical_bytes as f64 / unique_chunk_bytes as f64
    } else {
        1.0
    };
    let total_downloads = object_downloads
        .saturating_add(artifact_downloads)
        .saturating_add(oci_downloads)
        .saturating_add(lfs_downloads);

    Ok(Json(json!({
        "cache_count": cache_count,
        "logical_bytes": logical_bytes,
        "nar_logical_bytes": nar_logical_bytes,
        "blob_logical_bytes": blob_logical_bytes,
        "unique_chunk_bytes": unique_chunk_bytes,
        "valid_chunks": valid_chunks,
        "deleted_chunks": deleted_chunks,
        "dedup_ratio": dedup_ratio,
        "cross_cache_shared_chunks": cross_cache_shared_chunks,
        "cross_cache_shared_bytes": cross_cache_shared_bytes,
        "counts": {
            "objects": object_count,
            "artifacts": artifact_count,
            "oci_repos": oci_repo_count,
            "oci_manifests": oci_manifest_count,
            "lfs_objects": lfs_count,
            "pins": pin_count,
        },
        "downloads": {
            "objects": object_downloads,
            "artifacts": artifact_downloads,
            "oci_manifests": oci_downloads,
            "lfs_objects": lfs_downloads,
            "total": total_downloads,
        },
        "top_objects": top_objects,
        "top_artifacts": top_artifacts,
        "top_oci_repos": top_oci_repos,
    })))
}
