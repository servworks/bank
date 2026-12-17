//! Native Nix store-path pin endpoints (`/{cache}/-/pins/{name}` and `/-/pins/{name}`).

use std::collections::BTreeMap;

use anyhow::anyhow;
use axum::Router;
use axum::extract::{Extension, Json, Path, Query};
use axum::http::StatusCode;
use axum::routing::get;
use chrono::Utc;
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::OnConflict;
use serde::{Deserialize, Serialize};

use crate::server::blobs::validate_segment;
use crate::server::core::cache::CacheName;
use crate::server::database::entity::object::{self, Entity as Object};
use crate::server::database::entity::pin::{self, Entity as Pin};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

pub fn get_router() -> Router {
    Router::new()
        .route("/-/pins", get(list_default_pins))
        .route(
            "/-/pins/{name}",
            get(get_default_pin)
                .put(put_default_pin)
                .delete(delete_default_pin),
        )
        .route("/{cache}/-/pins", get(list_cache_pins))
        .route(
            "/{cache}/-/pins/{name}",
            get(get_cache_pin)
                .put(put_cache_pin)
                .delete(delete_cache_pin),
        )
}

#[derive(Debug, Deserialize, Default)]
struct PinQuery {
    #[serde(default)]
    cache: Option<CacheName>,
    #[serde(default)]
    allow_missing: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PinRecord {
    #[serde(rename = "storePath")]
    pub store_path: String,
    #[serde(rename = "updatedAt")]
    pub updated_at: String,
    #[serde(rename = "updatedBy", skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

fn default_pin_cache(state: &State, query: &PinQuery) -> ServerResult<CacheName> {
    if let Some(c) = &query.cache {
        return Ok(c.clone());
    }
    let name = state
        .config
        .artifacts
        .default_pin_cache
        .as_deref()
        .unwrap_or("packages");
    CacheName::new(name.to_owned())
        .map_err(|e| ErrorKind::RequestError(anyhow!("invalid default-pin-cache: {e}")).into())
}

const MAX_STORE_PATH_LEN: usize = 512;

fn is_nixbase32(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'a'..=b'd'
            | b'f'..=b'n'
            | b'p'..=b's'
            | b'v'..=b'z'
    )
}

fn is_valid_store_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.' | b'_' | b'?' | b'=')
        })
}

fn parse_store_path(body: &str) -> ServerResult<String> {
    let trimmed = body.trim();
    let candidate = if trimmed.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| ErrorKind::RequestError(anyhow!("invalid pin JSON: {e}")))?;
        v.get("storePath")
            .or_else(|| v.get("store_path"))
            .and_then(|s| s.as_str())
            .ok_or_else(|| ErrorKind::RequestError(anyhow!("missing storePath field")))?
            .trim()
            .to_owned()
    } else {
        trimmed.to_owned()
    };

    if candidate.len() > MAX_STORE_PATH_LEN
        || candidate.chars().any(char::is_control)
        || candidate.contains("..")
    {
        return Err(ErrorKind::RequestError(anyhow!(
            "pin target must be a valid /nix/store/ path: {candidate:?}"
        ))
        .into());
    }
    let Some(base_name) = candidate.strip_prefix("/nix/store/") else {
        return Err(ErrorKind::RequestError(anyhow!(
            "pin target must be a valid /nix/store/ path: {candidate:?}"
        ))
        .into());
    };
    let valid_base = base_name.split_once('-').is_some_and(|(hash, name)| {
        hash.len() == 32 && hash.bytes().all(is_nixbase32) && is_valid_store_name(name)
    });
    if !valid_base {
        return Err(ErrorKind::RequestError(anyhow!(
            "pin target must match /nix/store/<32-char-nixbase32>-<name>: {candidate:?}"
        ))
        .into());
    }
    Ok(candidate)
}

async fn list_default_pins(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Query(query): Query<PinQuery>,
) -> ServerResult<Json<BTreeMap<String, PinRecord>>> {
    let cache_name = default_pin_cache(&state, &query)?;
    list_cache_pins(Extension(state), Extension(req_state), Path(cache_name)).await
}

async fn list_cache_pins(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<Json<BTreeMap<String, PinRecord>>> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let rows = Pin::find()
        .filter(pin::Column::CacheId.eq(cache.id))
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut out = BTreeMap::new();
    for r in rows {
        out.insert(
            r.name,
            PinRecord {
                store_path: r.store_path,
                updated_at: r.updated_at.to_rfc3339(),
                updated_by: r.updated_by,
            },
        );
    }
    Ok(Json(out))
}

async fn get_default_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(name): Path<String>,
    Query(query): Query<PinQuery>,
) -> ServerResult<Json<PinRecord>> {
    let cache_name = default_pin_cache(&state, &query)?;
    get_cache_pin(
        Extension(state),
        Extension(req_state),
        Path((cache_name, name)),
    )
    .await
}

async fn get_cache_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, name)): Path<(CacheName, String)>,
) -> ServerResult<Json<PinRecord>> {
    validate_segment(&name, "pin name")?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let row = Pin::find()
        .filter(pin::Column::CacheId.eq(cache.id))
        .filter(pin::Column::Name.eq(&name))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    Ok(Json(PinRecord {
        store_path: row.store_path,
        updated_at: row.updated_at.to_rfc3339(),
        updated_by: row.updated_by,
    }))
}

async fn put_default_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(name): Path<String>,
    Query(query): Query<PinQuery>,
    body: String,
) -> ServerResult<Json<PinRecord>> {
    let cache_name = default_pin_cache(&state, &query)?;
    put_cache_pin(
        Extension(state),
        Extension(req_state),
        Path((cache_name, name)),
        Query(query),
        body,
    )
    .await
}

async fn put_cache_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, name)): Path<(CacheName, String)>,
    Query(query): Query<PinQuery>,
    body: String,
) -> ServerResult<Json<PinRecord>> {
    validate_segment(&name, "pin name")?;
    let store_path = parse_store_path(&body)?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    if !query.allow_missing.unwrap_or(false) {
        let exists = Object::find()
            .filter(object::Column::CacheId.eq(cache.id))
            .filter(object::Column::StorePath.eq(&store_path))
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .is_some();
        if !exists {
            return Err(ErrorKind::NoSuchObject.into());
        }
    }

    let now = Utc::now();
    let updated_by = req_state.auth.username().map(str::to_owned);

    Pin::insert(pin::ActiveModel {
        cache_id: Set(cache.id),
        name: Set(name),
        store_path: Set(store_path.clone()),
        updated_by: Set(updated_by.clone()),
        updated_at: Set(now),
        ..Default::default()
    })
    .on_conflict(
        OnConflict::columns([pin::Column::CacheId, pin::Column::Name])
            .update_columns([
                pin::Column::StorePath,
                pin::Column::UpdatedBy,
                pin::Column::UpdatedAt,
            ])
            .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(ServerError::database_error)?;

    Ok(Json(PinRecord {
        store_path,
        updated_at: now.to_rfc3339(),
        updated_by,
    }))
}

async fn delete_default_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(name): Path<String>,
    Query(query): Query<PinQuery>,
) -> ServerResult<StatusCode> {
    let cache_name = default_pin_cache(&state, &query)?;
    delete_cache_pin(
        Extension(state),
        Extension(req_state),
        Path((cache_name, name)),
    )
    .await
}

async fn delete_cache_pin(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, name)): Path<(CacheName, String)>,
) -> ServerResult<StatusCode> {
    validate_segment(&name, "pin name")?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let res = Pin::delete_many()
        .filter(pin::Column::CacheId.eq(cache.id))
        .filter(pin::Column::Name.eq(&name))
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;
    if res.rows_affected == 0 {
        return Err(ErrorKind::NoSuchArtifact.into());
    }
    Ok(StatusCode::NO_CONTENT)
}
