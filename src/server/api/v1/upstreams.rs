//! Upstream Nix binary cache CRUD and pre-warm endpoints (`/api/v1/caches/{cache}/upstreams`).

use anyhow::anyhow;
use axum::{
    Json, Router,
    extract::{Extension, Path},
    http::StatusCode,
    routing::{get, post},
};
use chrono::Utc;
use sea_orm::ActiveValue::Set;
use sea_orm::QueryOrder;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::Expr;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::core::cache::CacheName;
use crate::server::database::entity::cache_upstream::{self, Entity as CacheUpstream};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::upstream::{parse_public_keys_json, run_prewarm};
use crate::server::{RequestState, State};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route(
            "/api/v1/caches/{cache}/upstreams",
            get(list_upstreams).post(create_upstream),
        )
        .route(
            "/api/v1/caches/{cache}/upstreams/{id}",
            get(get_upstream)
                .patch(update_upstream)
                .delete(delete_upstream),
        )
        .route(
            "/api/v1/caches/{cache}/upstreams/{id}/prewarm",
            post(prewarm_upstream),
        )
        .route(
            "/api/v1/caches/{cache}/upstreams/{id}/prewarm/{job_id}",
            get(get_prewarm_job),
        )
}

fn validate_upstream_url(raw: &str) -> ServerResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
        return Err(ErrorKind::RequestError(anyhow!("invalid upstream URL {raw:?}")).into());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| ErrorKind::RequestError(anyhow!("invalid upstream URL {raw:?}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ErrorKind::RequestError(anyhow!(
            "upstream URL scheme must be http or https: {raw:?}"
        ))
        .into());
    }
    Ok(trimmed.to_owned())
}

fn validate_mirror_mode(raw: &str) -> ServerResult<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "pull_through" | "mirror" | "prewarm_only" => Ok(norm),
        other => Err(ErrorKind::RequestError(anyhow!(
            "invalid mirror_mode {other:?} (expected pull_through, mirror, or prewarm_only)"
        ))
        .into()),
    }
}

fn serialize_upstream(row: &cache_upstream::Model) -> Value {
    let public_keys: Vec<String> = serde_json::from_str(&row.public_keys_json).unwrap_or_default();
    json!({
        "id": row.id,
        "cache_id": row.cache_id,
        "url": row.url,
        "public_keys": public_keys,
        "priority": row.priority,
        "enabled": row.enabled,
        "pull_through": row.pull_through,
        "mirror_mode": row.mirror_mode,
        "hits": row.hits,
        "misses": row.misses,
        "errors": row.errors,
        "last_sync_at": row.last_sync_at.map(|t| t.to_rfc3339()),
        "last_error": row.last_error,
        "created_at": row.created_at.to_rfc3339(),
    })
}

async fn list_upstreams(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let is_admin = req_state.auth.is_admin();
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            if !is_admin && !permission.pull && !permission.configure_cache {
                permission.require_pull()?;
            }
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let rows = CacheUpstream::find()
        .filter(cache_upstream::Column::CacheId.eq(cache.id))
        .order_by_asc(cache_upstream::Column::Priority)
        .order_by_asc(cache_upstream::Column::Id)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let items: Vec<Value> = rows.iter().map(serialize_upstream).collect();
    Ok(Json(json!({
        "cache": cache.name,
        "items": items,
        "total": items.len(),
    })))
}

async fn get_upstream(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, id)): Path<(CacheName, i64)>,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let is_admin = req_state.auth.is_admin();
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            if !is_admin && !permission.pull && !permission.configure_cache {
                permission.require_pull()?;
            }
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let row = CacheUpstream::find_by_id(id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|u| u.cache_id == cache.id)
        .ok_or(ErrorKind::NoSuchArtifact)?;

    Ok(Json(serialize_upstream(&row)))
}

#[derive(Debug, Deserialize)]
struct CreateUpstreamRequest {
    url: String,
    #[serde(default)]
    public_keys: Vec<String>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    pull_through: Option<bool>,
    #[serde(default)]
    mirror_mode: Option<String>,
}

async fn create_upstream(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Json(payload): Json<CreateUpstreamRequest>,
) -> ServerResult<(StatusCode, Json<Value>)> {
    let db = state.database().await?;
    let is_admin = req_state.auth.is_admin();
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            if !is_admin {
                permission.require_configure_cache()?;
            }
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let url = validate_upstream_url(&payload.url)?;
    let public_keys_json =
        serde_json::to_string(&payload.public_keys).map_err(ServerError::request_error)?;
    let _ = parse_public_keys_json(&public_keys_json)?;
    let mirror_mode = match payload.mirror_mode.as_deref() {
        Some(m) => validate_mirror_mode(m)?,
        None => "pull_through".to_owned(),
    };

    let inserted = CacheUpstream::insert(cache_upstream::ActiveModel {
        cache_id: Set(cache.id),
        url: Set(url),
        public_keys_json: Set(public_keys_json),
        priority: Set(payload.priority.unwrap_or(40)),
        enabled: Set(payload.enabled.unwrap_or(true)),
        pull_through: Set(payload.pull_through.unwrap_or(true)),
        mirror_mode: Set(mirror_mode),
        hits: Set(0),
        misses: Set(0),
        errors: Set(0),
        last_sync_at: Set(None),
        last_error: Set(None),
        created_at: Set(Utc::now()),
        ..Default::default()
    })
    .exec(db)
    .await
    .map_err(ServerError::database_error)?;

    let row = CacheUpstream::find_by_id(inserted.last_insert_id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or_else(|| ErrorKind::DatabaseError(anyhow!("inserted upstream missing")))?;

    Ok((StatusCode::CREATED, Json(serialize_upstream(&row))))
}

#[derive(Debug, Default, Deserialize)]
struct UpdateUpstreamRequest {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    public_keys: Option<Vec<String>>,
    #[serde(default)]
    priority: Option<i32>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    pull_through: Option<bool>,
    #[serde(default)]
    mirror_mode: Option<String>,
}

async fn update_upstream(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, id)): Path<(CacheName, i64)>,
    Json(payload): Json<UpdateUpstreamRequest>,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let is_admin = req_state.auth.is_admin();
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            if !is_admin {
                permission.require_configure_cache()?;
            }
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let row = CacheUpstream::find_by_id(id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|u| u.cache_id == cache.id)
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let new_url = match payload.url {
        Some(u) => validate_upstream_url(&u)?,
        None => row.url.clone(),
    };
    let new_pks = match payload.public_keys {
        Some(keys) => {
            let s = serde_json::to_string(&keys).map_err(ServerError::request_error)?;
            let _ = parse_public_keys_json(&s)?;
            s
        }
        None => row.public_keys_json.clone(),
    };
    let new_priority = payload.priority.unwrap_or(row.priority);
    let new_enabled = payload.enabled.unwrap_or(row.enabled);
    let new_pull_through = payload.pull_through.unwrap_or(row.pull_through);
    let new_mirror_mode = match payload.mirror_mode {
        Some(m) => validate_mirror_mode(&m)?,
        None => row.mirror_mode.clone(),
    };

    CacheUpstream::update_many()
        .col_expr(cache_upstream::Column::Url, Expr::value(new_url))
        .col_expr(cache_upstream::Column::PublicKeysJson, Expr::value(new_pks))
        .col_expr(cache_upstream::Column::Priority, Expr::value(new_priority))
        .col_expr(cache_upstream::Column::Enabled, Expr::value(new_enabled))
        .col_expr(
            cache_upstream::Column::PullThrough,
            Expr::value(new_pull_through),
        )
        .col_expr(
            cache_upstream::Column::MirrorMode,
            Expr::value(new_mirror_mode),
        )
        .filter(cache_upstream::Column::Id.eq(row.id))
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;

    let updated = CacheUpstream::find_by_id(row.id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    Ok(Json(serialize_upstream(&updated)))
}

async fn delete_upstream(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, id)): Path<(CacheName, i64)>,
) -> ServerResult<StatusCode> {
    let db = state.database().await?;
    let is_admin = req_state.auth.is_admin();
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            if !is_admin {
                permission.require_configure_cache()?;
            }
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let res = CacheUpstream::delete_many()
        .filter(cache_upstream::Column::Id.eq(id))
        .filter(cache_upstream::Column::CacheId.eq(cache.id))
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;
    if res.rows_affected == 0 {
        return Err(ErrorKind::NoSuchArtifact.into());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct PrewarmRequest {
    store_paths: Vec<String>,
    #[serde(default)]
    include_closure: bool,
}

async fn prewarm_upstream(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, id)): Path<(CacheName, i64)>,
    Json(payload): Json<PrewarmRequest>,
) -> ServerResult<Json<Value>> {
    if payload.store_paths.is_empty() {
        return Err(ErrorKind::RequestError(anyhow!("store_paths must not be empty")).into());
    }
    if payload.store_paths.len() > 1000 {
        return Err(
            ErrorKind::RequestError(anyhow!("store_paths exceeds maximum of 1000 items")).into(),
        );
    }

    let db = state.database().await?;
    let is_admin = req_state.auth.is_admin();
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            if !is_admin && !permission.push && !permission.configure_cache {
                permission.require_push()?;
            }
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let upstream = CacheUpstream::find_by_id(id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|u| u.cache_id == cache.id)
        .ok_or(ErrorKind::NoSuchArtifact)?;

    if !upstream.enabled {
        return Err(ErrorKind::Conflict(format!("upstream {id} is disabled")).into());
    }

    let report = run_prewarm(
        &state,
        &cache,
        &upstream,
        payload.store_paths,
        payload.include_closure,
    )
    .await?;

    Ok(Json(
        serde_json::to_value(report).map_err(ServerError::request_error)?,
    ))
}

async fn get_prewarm_job(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, id, job_id)): Path<(CacheName, i64, String)>,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let is_admin = req_state.auth.is_admin();
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            if !is_admin && !permission.pull && !permission.configure_cache {
                permission.require_pull()?;
            }
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let job = state
        .prewarm_jobs
        .get(&job_id)
        .filter(|j| j.cache == cache.name && j.upstream_id == id)
        .ok_or(ErrorKind::NoSuchArtifact)?;

    Ok(Json(
        serde_json::to_value(job).map_err(ServerError::request_error)?,
    ))
}
