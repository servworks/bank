//! Git LFS repository and object browse/lifecycle endpoints (`/api/v1/caches/{cache}/lfs/*`).

use anyhow::anyhow;
use axum::{
    Json, Router,
    extract::{Extension, Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{DateTime, Utc};
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, LikeExpr};
use sea_orm::{ConnectionTrait, ExprTrait as _, QueryOrder, QuerySelect, Statement};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::blobs::{validate_hex64, validate_segment};
use crate::server::core::cache::CacheName;
use crate::server::database::entity::artifact::{self, Entity as Artifact};
use crate::server::database::entity::cache_blob::{self, Entity as CacheBlob};
use crate::server::database::entity::lfs_object::{self, Entity as LfsObject};
use crate::server::database::entity::oci_manifest::{self, Entity as OciManifest};
use crate::server::database::entity::oci_manifest_blob::{self, Entity as OciManifestBlob};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/api/v1/caches/{cache}/lfs/repos", get(list_lfs_repos))
        .route(
            "/api/v1/caches/{cache}/lfs/repos/{*rest}",
            get(dispatch_lfs_repo_get).delete(dispatch_lfs_repo_delete),
        )
}

fn validate_lfs_repo_path(raw: &str) -> ServerResult<String> {
    if raw.is_empty() || raw.len() > 256 || raw.starts_with('/') || raw.ends_with('/') {
        return Err(ErrorKind::RequestError(anyhow!("invalid LFS repository path {raw:?}")).into());
    }
    let segments: Vec<&str> = raw.split('/').collect();
    if segments.len() < 2 {
        return Err(ErrorKind::RequestError(anyhow!(
            "LFS repository path must contain at least owner/repo: {raw:?}"
        ))
        .into());
    }
    for seg in &segments {
        validate_segment(seg, "repo segment")?;
    }
    Ok(segments.join("/"))
}

fn escape_like_contains(needle: &str) -> String {
    let mut out = String::with_capacity(needle.len() + 2);
    out.push('%');
    for ch in needle.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out.push('%');
    out
}

#[derive(Debug, Default, Deserialize)]
struct ListQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    offset: Option<u64>,
}

async fn list_lfs_repos(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Query(query): Query<ListQuery>,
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
    let limit = std::cmp::Ord::min(query.limit.unwrap_or(50), 500);
    let offset = query.offset.unwrap_or(0);
    let q_filter = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(escape_like_contains);

    let total: i64 = if let Some(ref pat) = q_filter {
        db.query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(DISTINCT repo) AS cnt FROM lfs_object \
             WHERE cache_id = $1 AND repo LIKE $2 ESCAPE '\\'",
            [cache.id.into(), pat.clone().into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0)
    } else {
        db.query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(DISTINCT repo) AS cnt FROM lfs_object WHERE cache_id = $1",
            [cache.id.into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0)
    };

    let rows = if let Some(ref pat) = q_filter {
        db.query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT repo, COUNT(id) AS object_count, \
             COALESCE(CAST(SUM(size) AS BIGINT), 0) AS total_size_bytes, \
             COALESCE(CAST(SUM(download_count) AS BIGINT), 0) AS total_downloads, \
             MAX(created_at) AS last_pushed_at \
             FROM lfs_object WHERE cache_id = $1 AND repo LIKE $2 ESCAPE '\\' \
             GROUP BY repo ORDER BY last_pushed_at DESC, repo ASC LIMIT $3 OFFSET $4",
            [
                cache.id.into(),
                pat.clone().into(),
                (limit as i64).into(),
                (offset as i64).into(),
            ],
        ))
        .await
        .map_err(ServerError::database_error)?
    } else {
        db.query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT repo, COUNT(id) AS object_count, \
             COALESCE(CAST(SUM(size) AS BIGINT), 0) AS total_size_bytes, \
             COALESCE(CAST(SUM(download_count) AS BIGINT), 0) AS total_downloads, \
             MAX(created_at) AS last_pushed_at \
             FROM lfs_object WHERE cache_id = $1 \
             GROUP BY repo ORDER BY last_pushed_at DESC, repo ASC LIMIT $2 OFFSET $3",
            [
                cache.id.into(),
                (limit as i64).into(),
                (offset as i64).into(),
            ],
        ))
        .await
        .map_err(ServerError::database_error)?
    };

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let last_pushed_at: Option<DateTime<Utc>> =
                r.try_get::<DateTime<Utc>>("", "last_pushed_at").ok();
            json!({
                "repository": r.try_get::<String>("", "repo").unwrap_or_default(),
                "object_count": r.try_get::<i64>("", "object_count").unwrap_or(0),
                "total_size_bytes": r.try_get::<i64>("", "total_size_bytes").unwrap_or(0),
                "total_downloads": r.try_get::<i64>("", "total_downloads").unwrap_or(0),
                "last_pushed_at": last_pushed_at.map(|t| t.to_rfc3339()),
            })
        })
        .collect();

    Ok(Json(json!({
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

async fn dispatch_lfs_repo_get(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
    Query(query): Query<ListQuery>,
) -> ServerResult<Json<Value>> {
    let rest = raw_rest.trim_start_matches('/');
    let Some(repo_raw) = rest.strip_suffix("/objects") else {
        return Err(ErrorKind::NotFound.into());
    };
    let repo_slug = validate_lfs_repo_path(repo_raw)?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let mut q = LfsObject::find()
        .filter(lfs_object::Column::CacheId.eq(cache.id))
        .filter(lfs_object::Column::Repo.eq(&repo_slug));

    if let Some(needle) = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let pat = escape_like_contains(needle);
        q = q.filter(Expr::col(lfs_object::Column::Oid).like(LikeExpr::new(pat).escape('\\')));
    }

    let total = q
        .clone()
        .count(db)
        .await
        .map_err(ServerError::database_error)?;
    let limit = std::cmp::Ord::min(query.limit.unwrap_or(100), 1000);
    let offset = query.offset.unwrap_or(0);

    let rows = q
        .order_by_desc(lfs_object::Column::CreatedAt)
        .order_by_asc(lfs_object::Column::Oid)
        .limit(limit)
        .offset(offset)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "oid": r.oid,
                "size": r.size,
                "created_by": r.created_by,
                "created_at": r.created_at.to_rfc3339(),
                "download_count": r.download_count,
            })
        })
        .collect();

    Ok(Json(json!({
        "repository": repo_slug,
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

async fn dispatch_lfs_repo_delete(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
) -> ServerResult<Response> {
    let rest = raw_rest.trim_start_matches('/');
    let Some((repo_raw, oid_raw)) = rest.rsplit_once("/objects/") else {
        return Err(ErrorKind::NotFound.into());
    };
    if oid_raw.contains('/') {
        return Err(ErrorKind::NotFound.into());
    }
    let repo_slug = validate_lfs_repo_path(repo_raw)?;
    let oid = validate_hex64(oid_raw, "oid")?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let rec = LfsObject::find()
        .filter(lfs_object::Column::CacheId.eq(cache.id))
        .filter(lfs_object::Column::Repo.eq(&repo_slug))
        .filter(lfs_object::Column::Oid.eq(&oid))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let blob_id = rec.blob_id;
    LfsObject::delete_by_id(rec.id)
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;

    detach_cache_blob_if_unreferenced(db, cache.id, blob_id).await?;

    Ok(StatusCode::NO_CONTENT.into_response())
}

pub(crate) async fn detach_cache_blob_if_unreferenced(
    db: &DatabaseConnection,
    cache_id: i64,
    blob_id: i64,
) -> ServerResult<()> {
    let in_art = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache_id))
        .filter(artifact::Column::BlobId.eq(blob_id))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    if in_art {
        return Ok(());
    }

    let in_lfs = LfsObject::find()
        .filter(lfs_object::Column::CacheId.eq(cache_id))
        .filter(lfs_object::Column::BlobId.eq(blob_id))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    if in_lfs {
        return Ok(());
    }

    let in_manifest = OciManifest::find()
        .filter(oci_manifest::Column::CacheId.eq(cache_id))
        .filter(oci_manifest::Column::BlobId.eq(blob_id))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    if in_manifest {
        return Ok(());
    }

    let in_manifest_blob = {
        let subq = sea_orm::sea_query::Query::select()
            .from(OciManifest)
            .expr(Expr::col(oci_manifest::Column::Id))
            .and_where(oci_manifest::Column::CacheId.eq(cache_id))
            .to_owned();
        OciManifestBlob::find()
            .filter(oci_manifest_blob::Column::BlobId.eq(blob_id))
            .filter(oci_manifest_blob::Column::ManifestId.in_subquery(subq))
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .is_some()
    };
    if in_manifest_blob {
        return Ok(());
    }

    CacheBlob::delete_many()
        .filter(cache_blob::Column::CacheId.eq(cache_id))
        .filter(cache_blob::Column::BlobId.eq(blob_id))
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;
    Ok(())
}
