//! Git LFS Batch API v1 backed by Bank's deduplicated uncompressed blob store.

use std::collections::BTreeMap;

use anyhow::anyhow;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Json, Path};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{post, put};
use chrono::Utc;
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::OnConflict;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::server::blobs::{
    IngestOptions, MAX_BATCH_ITEMS, attach_blob_to_cache, ingest_body, percent_encode_path_segment,
    serve_blob, validate_hex64, validate_segment,
};
use crate::server::config::CompressionType;
use crate::server::core::cache::CacheName;
use crate::server::database::BankDatabase;
use crate::server::database::entity::blob::{self, BlobState, Entity as Blob};
use crate::server::database::entity::lfs_object::{self, Entity as LfsObject};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

const LFS_MIME: &str = "application/vnd.git-lfs+json";

pub fn get_router() -> Router {
    Router::new()
        .route(
            "/{cache}/lfs/{owner}/{repo}/objects/batch",
            post(batch_objects),
        )
        .route(
            "/{cache}/lfs/{owner}/{repo}/objects/{oid}",
            put(put_lfs_object).get(get_lfs_object).head(get_lfs_object),
        )
        .route(
            "/{cache}/lfs/{owner}/{repo}/verify",
            post(verify_lfs_object),
        )
}

#[derive(Debug, Deserialize)]
struct BatchRequest {
    operation: String,
    #[serde(default)]
    transfers: Vec<String>,
    objects: Vec<BatchObjectIn>,
}

#[derive(Debug, Deserialize)]
struct BatchObjectIn {
    oid: String,
    size: i64,
}

#[derive(Debug, Serialize)]
struct BatchResponse {
    transfer: &'static str,
    objects: Vec<BatchObjectOut>,
}

#[derive(Debug, Serialize)]
struct BatchObjectOut {
    oid: String,
    size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    authenticated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actions: Option<BTreeMap<&'static str, BatchAction>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<BatchError>,
}

#[derive(Debug, Serialize)]
struct BatchAction {
    href: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    header: BTreeMap<String, String>,
    expires_in: u64,
}

#[derive(Debug, Serialize)]
struct BatchError {
    code: u16,
    message: String,
}

fn lfs_json_response<T: Serialize>(status: StatusCode, value: &T) -> Response {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, body).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(LFS_MIME));
    resp
}

fn forward_auth_headers(req_headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if let Some(auth) = req_headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        map.insert("Authorization".to_owned(), auth.to_owned());
    }
    map
}

async fn batch_objects(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, owner, repo)): Path<(CacheName, String, String)>,
    headers: HeaderMap,
    Json(payload): Json<BatchRequest>,
) -> ServerResult<Response> {
    if !state.config.artifacts.enable_lfs {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    if payload.objects.len() > MAX_BATCH_ITEMS {
        return Err(ErrorKind::RequestError(anyhow!(
            "LFS batch exceeds maximum of {MAX_BATCH_ITEMS} objects"
        ))
        .into());
    }
    validate_segment(&owner, "owner")?;
    validate_segment(&repo, "repo")?;

    if !payload.transfers.is_empty() && !payload.transfers.iter().any(|t| t == "basic") {
        return Err(
            ErrorKind::RequestError(anyhow!("only basic LFS transfer is supported")).into(),
        );
    }

    let is_upload = match payload.operation.as_str() {
        "upload" => true,
        "download" => false,
        other => {
            return Err(
                ErrorKind::RequestError(anyhow!("unsupported LFS operation {other:?}")).into(),
            );
        }
    };

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            if is_upload {
                permission.require_push()?;
            } else {
                permission.require_pull()?;
            }
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let repo_slug = format!("{owner}/{repo}");
    let enc_cache = percent_encode_path_segment(&cache.name);
    let enc_owner = percent_encode_path_segment(&owner);
    let enc_repo = percent_encode_path_segment(&repo);
    let base = req_state.api_endpoint().unwrap_or_else(|_| "/".to_owned());
    let base = base.trim_end_matches('/');
    let auth_headers = if cache.is_public && !is_upload {
        BTreeMap::new()
    } else {
        forward_auth_headers(&headers)
    };
    let mut out_objects = Vec::with_capacity(payload.objects.len());

    for obj in payload.objects {
        let oid = match validate_hex64(&obj.oid, "oid") {
            Ok(v) => v,
            Err(_) => {
                out_objects.push(BatchObjectOut {
                    oid: obj.oid,
                    size: obj.size,
                    authenticated: None,
                    actions: None,
                    error: Some(BatchError {
                        code: 422,
                        message: "invalid sha256 oid".to_owned(),
                    }),
                });
                continue;
            }
        };
        if obj.size < 0 || obj.size as u64 > state.config.artifacts.max_blob_size {
            out_objects.push(BatchObjectOut {
                oid,
                size: obj.size,
                authenticated: None,
                actions: None,
                error: Some(BatchError {
                    code: 422,
                    message: "object size out of bounds".to_owned(),
                }),
            });
            continue;
        }

        if is_upload {
            // Zero-byte cache-scoped dedup when uncompressed blob is already authorized in this cache.
            if let Some(blob_guard) = db
                .find_and_lock_cache_blob(cache.id, &oid, Some("none"))
                .await?
                && blob_guard.size == obj.size
            {
                ensure_lfs_link(
                    db,
                    cache.id,
                    &repo_slug,
                    &oid,
                    blob_guard.id,
                    obj.size,
                    req_state.auth.username(),
                )
                .await?;
                out_objects.push(BatchObjectOut {
                    oid,
                    size: obj.size,
                    authenticated: Some(true),
                    actions: None,
                    error: None,
                });
                continue;
            }

            let mut actions = BTreeMap::new();
            actions.insert(
                "upload",
                BatchAction {
                    href: format!("{base}/{enc_cache}/lfs/{enc_owner}/{enc_repo}/objects/{oid}"),
                    header: auth_headers.clone(),
                    expires_in: 3600,
                },
            );
            let mut verify_headers = auth_headers.clone();
            verify_headers.insert("Content-Type".to_owned(), LFS_MIME.to_owned());
            actions.insert(
                "verify",
                BatchAction {
                    href: format!("{base}/{enc_cache}/lfs/{enc_owner}/{enc_repo}/verify"),
                    header: verify_headers,
                    expires_in: 3600,
                },
            );
            out_objects.push(BatchObjectOut {
                oid,
                size: obj.size,
                authenticated: Some(true),
                actions: Some(actions),
                error: None,
            });
        } else {
            let found = LfsObject::find()
                .filter(lfs_object::Column::CacheId.eq(cache.id))
                .filter(lfs_object::Column::Repo.eq(&repo_slug))
                .filter(lfs_object::Column::Oid.eq(&oid))
                .one(db)
                .await
                .map_err(ServerError::database_error)?;

            if let Some(rec) = found {
                let mut actions = BTreeMap::new();
                actions.insert(
                    "download",
                    BatchAction {
                        href: format!(
                            "{base}/{enc_cache}/lfs/{enc_owner}/{enc_repo}/objects/{oid}"
                        ),
                        header: auth_headers.clone(),
                        expires_in: 3600,
                    },
                );
                out_objects.push(BatchObjectOut {
                    oid,
                    size: rec.size,
                    authenticated: Some(true),
                    actions: Some(actions),
                    error: None,
                });
            } else {
                out_objects.push(BatchObjectOut {
                    oid,
                    size: obj.size,
                    authenticated: None,
                    actions: None,
                    error: Some(BatchError {
                        code: 404,
                        message: "Object does not exist".to_owned(),
                    }),
                });
            }
        }
    }

    let mut resp = lfs_json_response(
        StatusCode::OK,
        &BatchResponse {
            transfer: "basic",
            objects: out_objects,
        },
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn ensure_lfs_link(
    db: &DatabaseConnection,
    cache_id: i64,
    repo: &str,
    oid: &str,
    blob_id: i64,
    size: i64,
    created_by: Option<&str>,
) -> ServerResult<()> {
    LfsObject::insert(lfs_object::ActiveModel {
        cache_id: Set(cache_id),
        repo: Set(repo.to_owned()),
        oid: Set(oid.to_owned()),
        blob_id: Set(blob_id),
        size: Set(size),
        created_by: Set(created_by.map(str::to_owned)),
        created_at: Set(Utc::now()),
        ..Default::default()
    })
    .on_conflict(
        OnConflict::columns([
            lfs_object::Column::CacheId,
            lfs_object::Column::Repo,
            lfs_object::Column::Oid,
        ])
        .do_nothing()
        .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(ServerError::database_error)?;
    Ok(())
}

async fn put_lfs_object(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, owner, repo, oid_raw)): Path<(CacheName, String, String, String)>,
    body: Body,
) -> ServerResult<StatusCode> {
    if !state.config.artifacts.enable_lfs {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    validate_segment(&owner, "owner")?;
    validate_segment(&repo, "repo")?;
    let oid = validate_hex64(&oid_raw, "oid")?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let (blob, _) = ingest_body(
        &state,
        body,
        IngestOptions {
            compression: Some(CompressionType::None),
            expected_sha256: Some(oid.clone()),
            ..Default::default()
        },
    )
    .await?;
    let _ = attach_blob_to_cache(db, cache.id, blob.id).await?;

    let repo_slug = format!("{owner}/{repo}");
    ensure_lfs_link(
        db,
        cache.id,
        &repo_slug,
        &oid,
        blob.id,
        blob.size,
        req_state.auth.username(),
    )
    .await?;

    Ok(StatusCode::OK)
}

async fn get_lfs_object(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, owner, repo, oid_raw)): Path<(CacheName, String, String, String)>,
    method: Method,
    headers: HeaderMap,
) -> ServerResult<Response> {
    if !state.config.artifacts.enable_lfs {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    validate_segment(&owner, "owner")?;
    validate_segment(&repo, "repo")?;
    let oid = validate_hex64(&oid_raw, "oid")?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let repo_slug = format!("{owner}/{repo}");
    let rec = LfsObject::find()
        .filter(lfs_object::Column::CacheId.eq(cache.id))
        .filter(lfs_object::Column::Repo.eq(&repo_slug))
        .filter(lfs_object::Column::Oid.eq(&oid))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let blob = Blob::find_by_id(rec.blob_id)
        .filter(blob::Column::State.eq(BlobState::Valid))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::IncompleteNar)?;

    let mut extra = Vec::new();
    if cache.is_public {
        extra.push((
            header::CACHE_CONTROL,
            "public, max-age=31536000, immutable".to_owned(),
        ));
    } else {
        extra.push((
            header::CACHE_CONTROL,
            "private, max-age=31536000, immutable".to_owned(),
        ));
        extra.push((header::VARY, "Authorization".to_owned()));
    }

    serve_blob(
        &state,
        &blob,
        &method,
        &headers,
        "application/octet-stream",
        None,
        extra,
        true,
    )
    .await
}

#[derive(Debug, Deserialize)]
struct VerifyRequest {
    oid: String,
    size: i64,
}

async fn verify_lfs_object(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, owner, repo)): Path<(CacheName, String, String)>,
    Json(payload): Json<VerifyRequest>,
) -> ServerResult<Response> {
    if !state.config.artifacts.enable_lfs {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    validate_segment(&owner, "owner")?;
    validate_segment(&repo, "repo")?;
    let oid = validate_hex64(&payload.oid, "oid")?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let repo_slug = format!("{owner}/{repo}");
    let rec = LfsObject::find()
        .filter(lfs_object::Column::CacheId.eq(cache.id))
        .filter(lfs_object::Column::Repo.eq(&repo_slug))
        .filter(lfs_object::Column::Oid.eq(&oid))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    if rec.size != payload.size {
        return Err(ErrorKind::RequestError(anyhow!(
            "LFS size mismatch: expected {}, stored {}",
            payload.size,
            rec.size
        ))
        .into());
    }

    Ok(lfs_json_response(
        StatusCode::OK,
        &json!({ "oid": rec.oid, "size": rec.size }),
    ))
}
