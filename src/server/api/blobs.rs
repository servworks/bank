//! Content-addressed blob lookup, direct upload/download, and resumable multipart uploads.

use anyhow::anyhow;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Json, Path, Query};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use axum::routing::{patch, post, put};
use chrono::{Duration as ChronoDuration, Utc};
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::Expr;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::server::api::artifacts::{UpsertArtifactParams, upsert_artifact_record};
use crate::server::blobs::{
    IngestOptions, MAX_ACTIVE_UPLOAD_SESSIONS_PER_CACHE, MAX_BATCH_ITEMS, StagedChunk,
    attach_blob_to_cache, choose_compression, claim_and_delete_upload_session,
    finalize_staged_chunks, find_cache_blob_by_blake3, find_cache_blob_by_sha256, ingest_body,
    pin_staged_chunk_holders, release_staged_chunk_holders, serve_blob, stream_stage_body_chunks,
    validate_artifact_path, validate_hex64,
};
use crate::server::config::CompressionType;
use crate::server::core::cache::CacheName;
use crate::server::core::util::Finally;
use crate::server::database::entity::upload_session::{self, Entity as UploadSession};
use crate::server::database::{check_cache_quota, is_blob_attached_to_cache};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

pub fn get_router() -> Router {
    Router::new()
        .route("/_api/v1/blobs/missing", post(get_missing_blobs))
        .route(
            "/_api/v1/blobs/{cache}/{sha256}",
            put(put_blob).get(get_blob).head(get_blob),
        )
        .route("/_api/v1/blobs/{cache}/uploads", post(create_upload))
        .route(
            "/_api/v1/blobs/{cache}/uploads/{id}",
            patch(patch_upload)
                .put(finalize_upload)
                .delete(cancel_upload),
        )
}

#[derive(Debug, Deserialize)]
struct MissingBlobsRequest {
    cache: CacheName,
    #[serde(default)]
    sha256: Vec<String>,
    #[serde(default)]
    blake3: Vec<String>,
}

#[derive(Debug, Serialize)]
struct MissingBlobsResponse {
    missing: Vec<String>,
}

async fn get_missing_blobs(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Json(payload): Json<MissingBlobsRequest>,
) -> ServerResult<Json<MissingBlobsResponse>> {
    if payload.sha256.len().saturating_add(payload.blake3.len()) > MAX_BATCH_ITEMS {
        return Err(ErrorKind::RequestError(anyhow!(
            "missing blobs query exceeds maximum of {MAX_BATCH_ITEMS} digests"
        ))
        .into());
    }

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &payload.cache, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let mut missing = Vec::new();
    for raw in &payload.sha256 {
        let hex = validate_hex64(raw, "sha256")?;
        if find_cache_blob_by_sha256(db, cache.id, &hex, None)
            .await?
            .is_none()
        {
            missing.push(hex);
        }
    }
    for raw in &payload.blake3 {
        let hex = validate_hex64(raw, "blake3")?;
        if find_cache_blob_by_blake3(db, cache.id, &hex)
            .await?
            .is_none()
        {
            missing.push(hex);
        }
    }
    Ok(Json(MissingBlobsResponse { missing }))
}

#[derive(Debug, Deserialize)]
struct PutBlobQuery {
    #[serde(default)]
    compression: Option<String>,
}

async fn put_blob(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, sha256_raw)): Path<(CacheName, String)>,
    Query(query): Query<PutBlobQuery>,
    body: Body,
) -> ServerResult<(StatusCode, Json<Value>)> {
    let sha256 = validate_hex64(&sha256_raw, "sha256")?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let compression = choose_compression(
        state.config.artifacts.default_compression,
        query.compression.as_deref().or(Some("none")),
        None,
        None,
        false,
    )?;

    let (blob, _) = ingest_body(
        &state,
        body,
        IngestOptions {
            compression: Some(compression),
            expected_sha256: Some(sha256),
            ..Default::default()
        },
    )
    .await?;
    if !is_blob_attached_to_cache(db, cache.id, blob.id).await? {
        check_cache_quota(db, &cache, blob.size).await?;
    }
    let deduplicated = attach_blob_to_cache(db, cache.id, blob.id).await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "sha256": blob.sha256,
            "blake3": blob.blake3,
            "size": blob.size,
            "compression": blob.compression,
            "deduplicated": deduplicated,
        })),
    ))
}

async fn get_blob(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, sha256_raw)): Path<(CacheName, String)>,
    method: Method,
    headers: HeaderMap,
) -> ServerResult<Response> {
    let sha256 = validate_hex64(&sha256_raw, "sha256")?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let blob = find_cache_blob_by_sha256(db, cache.id, &sha256, None)
        .await?
        .ok_or(ErrorKind::NoSuchArtifact)?;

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

#[derive(Debug, Default, Deserialize)]
struct CreateUploadQuery {
    #[serde(default)]
    compression: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: Option<i64>,
}

async fn create_upload(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Query(query): Query<CreateUploadQuery>,
) -> ServerResult<(StatusCode, Json<Value>)> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    if let Some(sz) = query.size {
        if sz < 0 {
            return Err(
                ErrorKind::RequestError(anyhow!("expected size must be non-negative")).into(),
            );
        }
        if sz as u64 > state.config.artifacts.max_blob_size {
            return Err(ErrorKind::PayloadTooLarge(format!(
                "expected size exceeds max_blob_size ({})",
                state.config.artifacts.max_blob_size
            ))
            .into());
        }
        check_cache_quota(db, &cache, sz).await?;
    }

    let expected_sha256 = query
        .sha256
        .as_deref()
        .map(|s| validate_hex64(s, "sha256"))
        .transpose()?;
    let compression = choose_compression(
        state.config.artifacts.default_compression,
        query.compression.as_deref().or(Some("none")),
        None,
        None,
        false,
    )?;
    let comp_str: crate::server::narinfo::Compression = compression.into();

    let now = Utc::now();
    let active_count = UploadSession::find()
        .filter(upload_session::Column::CacheId.eq(cache.id))
        .filter(upload_session::Column::ExpiresAt.gt(now))
        .count(db)
        .await
        .map_err(ServerError::database_error)?;
    if active_count >= MAX_ACTIVE_UPLOAD_SESSIONS_PER_CACHE {
        return Err(ErrorKind::TooManyRequests(format!(
            "cache reached maximum of {MAX_ACTIVE_UPLOAD_SESSIONS_PER_CACHE} active upload sessions"
        ))
        .into());
    }

    let id = Uuid::new_v4().to_string();
    let ttl = ChronoDuration::from_std(state.config.artifacts.upload_session_ttl)
        .unwrap_or_else(|_| ChronoDuration::hours(24));
    let created_by = req_state.auth.username().unwrap_or("anonymous").to_owned();

    UploadSession::insert(upload_session::ActiveModel {
        id: Set(id.clone()),
        cache_id: Set(cache.id),
        created_by: Set(created_by),
        compression: Set(comp_str.to_string()),
        expected_sha256: Set(expected_sha256),
        expected_size: Set(query.size),
        bytes_received: Set(0),
        chunks_json: Set("[]".to_owned()),
        expires_at: Set(now + ttl),
        created_at: Set(now),
    })
    .exec(db)
    .await
    .map_err(ServerError::database_error)?;

    let location = format!("/_api/v1/blobs/{}/uploads/{id}", cache.name);
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "upload_id": id,
            "offset": 0,
            "location": location,
        })),
    ))
}

async fn patch_upload(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, id)): Path<(CacheName, String)>,
    body: Body,
) -> ServerResult<(StatusCode, Json<Value>)> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let session = UploadSession::find_by_id(&id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|s| s.cache_id == cache.id && s.expires_at > Utc::now())
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let mut staged: Vec<StagedChunk> =
        serde_json::from_str(&session.chunks_json).unwrap_or_default();
    let comp = if session.compression == "zstd" {
        CompressionType::Zstd
    } else {
        CompressionType::None
    };

    let start_offset = session.bytes_received.max(0) as u64;
    let (new_items, added_bytes) = stream_stage_body_chunks(
        &state,
        body,
        comp,
        start_offset,
        state.config.artifacts.max_blob_size,
        staged.len(),
    )
    .await?;

    let new_total = start_offset.saturating_add(added_bytes);
    if cache.quota_bytes.is_some() {
        check_cache_quota(db, &cache, new_total as i64).await?;
    }
    if new_items.is_empty() {
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "upload_id": id,
                "offset": new_total,
            })),
        ));
    }

    let (guards, new_staged): (Vec<_>, Vec<StagedChunk>) = new_items.into_iter().unzip();
    pin_staged_chunk_holders(db, &new_staged).await?;
    drop(guards);

    staged.extend(new_staged.iter().cloned());
    let new_chunks_json = serde_json::to_string(&staged).unwrap_or_else(|_| "[]".to_owned());

    let update_res = UploadSession::update_many()
        .col_expr(
            upload_session::Column::BytesReceived,
            Expr::value(new_total as i64),
        )
        .col_expr(
            upload_session::Column::ChunksJson,
            Expr::value(new_chunks_json),
        )
        .filter(upload_session::Column::Id.eq(&session.id))
        .filter(upload_session::Column::CacheId.eq(cache.id))
        .filter(upload_session::Column::BytesReceived.eq(session.bytes_received))
        .filter(upload_session::Column::ChunksJson.eq(&session.chunks_json))
        .exec(db)
        .await;

    match update_res {
        Ok(res) if res.rows_affected == 1 => Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "upload_id": id,
                "offset": new_total,
            })),
        )),
        Ok(_) => {
            release_staged_chunk_holders(db, &new_staged).await;
            Err(ErrorKind::Conflict("upload session was concurrently modified".to_owned()).into())
        }
        Err(e) => {
            release_staged_chunk_holders(db, &new_staged).await;
            Err(ServerError::database_error(e))
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct FinalizeUploadQuery {
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    blake3: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    immutable: Option<bool>,
    #[serde(default)]
    replace: Option<bool>,
}

async fn finalize_upload(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, id)): Path<(CacheName, String)>,
    Query(query): Query<FinalizeUploadQuery>,
    body: Body,
) -> ServerResult<(StatusCode, Json<Value>)> {
    let db = state.database().await?;
    let (cache, can_delete) = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok((cache, permission.delete))
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let session = UploadSession::find_by_id(&id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|s| s.cache_id == cache.id && s.expires_at > Utc::now())
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let expected_sha256 = match query
        .sha256
        .as_deref()
        .or(session.expected_sha256.as_deref())
    {
        Some(s) => Some(validate_hex64(s, "sha256")?),
        None => None,
    };
    let expected_blake3 = query
        .blake3
        .as_deref()
        .map(|s| validate_hex64(s, "blake3"))
        .transpose()?;
    let validated_path = match &query.path {
        Some(raw) => {
            let clean = raw.trim_start_matches('/').to_owned();
            validate_artifact_path(&clean)?;
            Some(clean)
        }
        None => None,
    };

    let mut staged: Vec<StagedChunk> =
        serde_json::from_str(&session.chunks_json).unwrap_or_default();
    let orig_staged = staged.clone();

    let comp = if session.compression == "zstd" {
        CompressionType::Zstd
    } else {
        CompressionType::None
    };
    let start_offset = session.bytes_received.max(0) as u64;
    let (extra_items, _) = stream_stage_body_chunks(
        &state,
        body,
        comp,
        start_offset,
        state.config.artifacts.max_blob_size,
        staged.len(),
    )
    .await?;

    if !claim_and_delete_upload_session(db, &session).await? {
        return Err(ErrorKind::Conflict(
            "upload session was concurrently finalized, cancelled, or modified".to_owned(),
        )
        .into());
    }

    let release_guard = Finally::new({
        let db = db.clone();
        let orig = orig_staged;
        async move {
            release_staged_chunk_holders(&db, &orig).await;
        }
    });

    let mut extra_guards = Vec::with_capacity(extra_items.len());
    for (guard, item) in extra_items {
        staged.push(item);
        extra_guards.push(guard);
    }

    let expected_size = session
        .expected_size
        .map(|s| {
            u64::try_from(s).map_err(|_| ErrorKind::RequestError(anyhow!("invalid expected_size")))
        })
        .transpose()?;

    let result = finalize_staged_chunks(
        &state,
        &staged,
        &session.compression,
        expected_sha256.as_deref(),
        expected_blake3.as_deref(),
        expected_size,
    )
    .await;

    drop(extra_guards);
    drop(release_guard);

    let (blob, _) = result?;
    if !is_blob_attached_to_cache(db, cache.id, blob.id).await? {
        check_cache_quota(db, &cache, blob.size).await?;
    }
    let deduplicated = attach_blob_to_cache(db, cache.id, blob.id).await?;

    if let Some(path) = validated_path {
        let row = upsert_artifact_record(
            db,
            &cache,
            &blob,
            UpsertArtifactParams {
                kind: "file".to_owned(),
                path,
                content_type: query
                    .content_type
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
                repo: None,
                git_ref: None,
                platform: None,
                metadata_json: "{}".to_owned(),
                immutable: query.immutable.unwrap_or(false),
                allow_replace_immutable: query.replace.unwrap_or(false) && can_delete,
                expires_at: None,
                created_by: req_state.auth.username().map(str::to_owned),
            },
        )
        .await?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({
                "path": row.path,
                "sha256": blob.sha256,
                "blake3": blob.blake3,
                "size": blob.size,
                "signature": row.signature,
                "deduplicated": deduplicated,
            })),
        ));
    }

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "sha256": blob.sha256,
            "blake3": blob.blake3,
            "size": blob.size,
            "compression": blob.compression,
            "deduplicated": deduplicated,
        })),
    ))
}

async fn cancel_upload(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, id)): Path<(CacheName, String)>,
) -> ServerResult<StatusCode> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let session = UploadSession::find_by_id(&id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|s| s.cache_id == cache.id)
        .ok_or(ErrorKind::NoSuchArtifact)?;

    if !claim_and_delete_upload_session(db, &session).await? {
        return Err(ErrorKind::Conflict(
            "upload session was concurrently finalized, cancelled, or modified".to_owned(),
        )
        .into());
    }

    if let Ok(staged) = serde_json::from_str::<Vec<StagedChunk>>(&session.chunks_json) {
        release_staged_chunk_holders(db, &staged).await;
    }
    Ok(StatusCode::NO_CONTENT)
}
