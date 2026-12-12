//! Generic artifact, CI output, and Git/Veco release asset HTTP endpoints.

use std::collections::BTreeMap;

use anyhow::anyhow;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Json, Path, Query};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use chrono::{Duration as ChronoDuration, Utc};
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, LikeExpr, OnConflict};
use sea_orm::{ActiveValue::Set, QueryOrder, QuerySelect};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::server::blobs::{
    self, IngestOptions, attach_blob_to_cache, choose_compression, ingest_body,
    percent_encode_path_segment, serve_blob, sign_artifact, validate_artifact_path, validate_hex64,
    validate_segment,
};
use crate::server::core::cache::CacheName;
use crate::server::database::BankDatabase;
use crate::server::database::entity::artifact::{self, Entity as Artifact};
use crate::server::database::entity::artifact_ref::{self, Entity as ArtifactRef};
use crate::server::database::entity::blob::Entity as Blob;
use crate::server::database::entity::cache::CacheModel;
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

pub fn get_router() -> Router {
    Router::new()
        .route(
            "/{cache}/files/{*path}",
            put(put_file)
                .get(get_file)
                .head(get_file)
                .delete(delete_file),
        )
        .route("/{cache}/artifacts", get(list_artifacts))
        .route("/{cache}/artifacts/meta/{*path}", get(get_artifact_meta))
        .route(
            "/{cache}/releases/{*rest}",
            get(handle_releases_get)
                .head(handle_releases_get)
                .put(handle_releases_put)
                .delete(handle_releases_delete),
        )
        .route("/_api/v1/artifacts/{cache}/commit", post(commit_artifact))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ArtifactResponse {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub blake3: String,
    pub size: i64,
    pub content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub metadata: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub immutable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    pub created_at: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deduplicated: Option<bool>,
}

fn encode_path_segments(path: &str) -> String {
    path.split('/')
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn artifact_url(req_state: &RequestState, cache_name: &str, kind: &str, path: &str) -> String {
    let base = req_state.api_endpoint().unwrap_or_else(|_| "/".to_owned());
    let base = base.trim_end_matches('/');
    let enc_cache = percent_encode_path_segment(cache_name);
    if kind == "release"
        && let Some(rest) = path.strip_prefix("releases/")
    {
        format!("{base}/{enc_cache}/releases/{}", encode_path_segments(rest))
    } else {
        format!("{base}/{enc_cache}/files/{}", encode_path_segments(path))
    }
}

fn build_response(
    req_state: &RequestState,
    cache_name: &str,
    row: &artifact::Model,
    blob: &crate::server::database::entity::blob::Model,
    deduplicated: Option<bool>,
) -> ArtifactResponse {
    let metadata: Value = serde_json::from_str(&row.metadata_json).unwrap_or(json!({}));
    ArtifactResponse {
        path: row.path.clone(),
        kind: row.kind.clone(),
        sha256: blob.sha256.clone(),
        blake3: blob.blake3.clone(),
        size: blob.size,
        content_type: row.content_type.clone(),
        repo: row.repo.clone(),
        git_ref: row.git_ref.clone(),
        platform: row.platform.clone(),
        metadata,
        signature: row.signature.clone(),
        immutable: row.immutable,
        expires_at: row.expires_at.map(|t| t.to_rfc3339()),
        created_by: row.created_by.clone(),
        created_at: row.created_at.to_rfc3339(),
        url: artifact_url(req_state, cache_name, &row.kind, &row.path),
        deduplicated,
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_ttl(ttl: &str) -> ServerResult<chrono::DateTime<Utc>> {
    let dur = humantime::parse_duration(ttl)
        .map_err(|e| ErrorKind::RequestError(anyhow!("invalid TTL {ttl:?}: {e}")))?;
    let chrono_dur = ChronoDuration::from_std(dur)
        .map_err(|e| ErrorKind::RequestError(anyhow!("TTL out of range: {e}")))?;
    Ok(Utc::now() + chrono_dur)
}

#[derive(Debug, Default)]
pub struct UpsertArtifactParams {
    pub kind: String,
    pub path: String,
    pub content_type: String,
    pub repo: Option<String>,
    pub git_ref: Option<String>,
    pub platform: Option<String>,
    pub metadata_json: String,
    pub immutable: bool,
    pub allow_replace_immutable: bool,
    pub expires_at: Option<chrono::DateTime<Utc>>,
    pub created_by: Option<String>,
}

const MAX_METADATA_JSON_BYTES: usize = 64 * 1024;
const MAX_METADATA_FIELD_BYTES: usize = 256;
const MAX_KIND_BYTES: usize = 24;

fn validate_metadata_field(val: &str, max_len: usize, label: &str) -> ServerResult<()> {
    if val.len() > max_len || val.chars().any(char::is_control) {
        return Err(ErrorKind::RequestError(anyhow!(
            "invalid {label}: must be <= {max_len} bytes with no control characters"
        ))
        .into());
    }
    Ok(())
}

fn validate_metadata_json(raw: &str) -> ServerResult<String> {
    if raw.len() > MAX_METADATA_JSON_BYTES {
        return Err(ErrorKind::RequestError(anyhow!(
            "metadata exceeds maximum of {MAX_METADATA_JSON_BYTES} bytes"
        ))
        .into());
    }
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|e| ErrorKind::RequestError(anyhow!("invalid metadata JSON: {e}")))?;
    let serialized = parsed.to_string();
    if serialized.len() > MAX_METADATA_JSON_BYTES {
        return Err(ErrorKind::RequestError(anyhow!(
            "metadata exceeds maximum of {MAX_METADATA_JSON_BYTES} bytes"
        ))
        .into());
    }
    Ok(serialized)
}

fn escape_like_prefix(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 1);
    for ch in prefix.chars() {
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

fn validate_repo_segments(parts: &[&str]) -> ServerResult<String> {
    if parts.len() < 2 {
        return Err(ErrorKind::RequestError(anyhow!(
            "repository path must contain at least owner/repo"
        ))
        .into());
    }
    for seg in parts {
        validate_segment(seg, "repo segment")?;
        if *seg == "-" {
            return Err(
                ErrorKind::RequestError(anyhow!("repository path segment cannot be '-'")).into(),
            );
        }
    }
    let slug = parts.join("/");
    validate_metadata_field(&slug, MAX_METADATA_FIELD_BYTES, "repo")?;
    Ok(slug)
}

fn validate_release_kind_and_path(params: &UpsertArtifactParams) -> ServerResult<()> {
    if params.kind == "release" {
        if !params.immutable {
            return Err(
                ErrorKind::RequestError(anyhow!("release artifacts must be immutable")).into(),
            );
        }
        let parts: Vec<&str> = params.path.split('/').collect();
        if parts.len() < 5 || parts[0] != "releases" {
            return Err(ErrorKind::RequestError(anyhow!(
                "release artifact path must match releases/{{owner}}[/...]/{{repo}}/{{tag}}/{{filename}}"
            ))
            .into());
        }
        let n = parts.len();
        let expected_repo = validate_repo_segments(&parts[1..n - 2])?;
        let tag = parts[n - 2];
        let filename = parts[n - 1];
        validate_segment(tag, "tag")?;
        validate_segment(filename, "filename")?;
        if params.repo.as_deref() != Some(expected_repo.as_str()) {
            return Err(ErrorKind::RequestError(anyhow!(
                "release artifact repo must match path ({expected_repo})"
            ))
            .into());
        }
        if params.git_ref.as_deref() != Some(tag) {
            return Err(ErrorKind::RequestError(anyhow!(
                "release artifact ref must match path tag ({tag})"
            ))
            .into());
        }
    } else if params.path.starts_with("releases/") {
        return Err(ErrorKind::RequestError(anyhow!(
            "non-release artifacts cannot use the reserved releases/ prefix"
        ))
        .into());
    }
    Ok(())
}

/// Upserts an `artifact` row pointing to `blob` and signs it with the cache's Ed25519 keypair.
pub async fn upsert_artifact_record(
    db: &DatabaseConnection,
    cache: &CacheModel,
    blob: &crate::server::database::entity::blob::Model,
    params: UpsertArtifactParams,
) -> ServerResult<artifact::Model> {
    validate_artifact_path(&params.path)?;
    if params.kind.is_empty() {
        return Err(ErrorKind::RequestError(anyhow!("artifact kind must not be empty")).into());
    }
    validate_metadata_field(&params.kind, MAX_KIND_BYTES, "kind")?;
    validate_metadata_field(
        &params.content_type,
        MAX_METADATA_FIELD_BYTES,
        "content_type",
    )?;
    if let Some(r) = &params.repo {
        validate_metadata_field(r, MAX_METADATA_FIELD_BYTES, "repo")?;
    }
    if let Some(g) = &params.git_ref {
        validate_metadata_field(g, MAX_METADATA_FIELD_BYTES, "ref")?;
    }
    if let Some(p) = &params.platform {
        validate_metadata_field(p, MAX_METADATA_FIELD_BYTES, "platform")?;
    }
    let metadata_json = validate_metadata_json(&params.metadata_json)?;
    validate_release_kind_and_path(&params)?;

    if params.kind == "release"
        && let (Some(repo_slug), Some(tag)) = (&params.repo, &params.git_ref)
    {
        let ref_name = format!("releases/{repo_slug}/{tag}");
        let existing_ref = ArtifactRef::find()
            .filter(artifact_ref::Column::CacheId.eq(cache.id))
            .filter(artifact_ref::Column::Name.eq(&ref_name))
            .one(db)
            .await
            .map_err(ServerError::database_error)?;
        if existing_ref.is_some() {
            return Err(ErrorKind::Conflict(format!(
                "release tag {tag:?} collides with an existing channel ref for {repo_slug}"
            ))
            .into());
        }
    }

    let sig = sign_artifact(
        &cache.keypair,
        &cache.name,
        &params.path,
        &blob.sha256,
        &blob.blake3,
        blob.size,
    )?;

    for attempt in 0..2 {
        let now = Utc::now();
        let existing = Artifact::find()
            .filter(artifact::Column::CacheId.eq(cache.id))
            .filter(artifact::Column::Path.eq(&params.path))
            .one(db)
            .await
            .map_err(ServerError::database_error)?;

        if let Some(prev) = existing {
            if prev.immutable && !params.allow_replace_immutable {
                return Err(ErrorKind::Conflict(format!(
                    "artifact {:?} is immutable; delete it first or pass replace=true with delete permission",
                    params.path
                ))
                .into());
            }

            let mut update = Artifact::update_many()
                .col_expr(artifact::Column::Kind, Expr::value(params.kind.clone()))
                .col_expr(artifact::Column::BlobId, Expr::value(blob.id))
                .col_expr(
                    artifact::Column::ContentType,
                    Expr::value(params.content_type.clone()),
                )
                .col_expr(artifact::Column::Repo, Expr::value(params.repo.clone()))
                .col_expr(
                    artifact::Column::GitRef,
                    Expr::value(params.git_ref.clone()),
                )
                .col_expr(
                    artifact::Column::Platform,
                    Expr::value(params.platform.clone()),
                )
                .col_expr(
                    artifact::Column::MetadataJson,
                    Expr::value(metadata_json.clone()),
                )
                .col_expr(artifact::Column::Signature, Expr::value(Some(sig.clone())))
                .col_expr(artifact::Column::Immutable, Expr::value(params.immutable))
                .col_expr(artifact::Column::ExpiresAt, Expr::value(params.expires_at))
                .col_expr(
                    artifact::Column::CreatedBy,
                    Expr::value(params.created_by.clone()),
                )
                .col_expr(artifact::Column::CreatedAt, Expr::value(now))
                .col_expr(
                    artifact::Column::LastAccessedAt,
                    Expr::value(Option::<chrono::DateTime<Utc>>::None),
                )
                .filter(artifact::Column::Id.eq(prev.id));
            if !params.allow_replace_immutable {
                update = update.filter(artifact::Column::Immutable.eq(false));
            }
            let updated = update.exec(db).await.map_err(ServerError::database_error)?;
            if updated.rows_affected == 0 {
                return Err(ErrorKind::Conflict(format!(
                    "artifact {:?} was concurrently modified or made immutable",
                    params.path
                ))
                .into());
            }

            return Artifact::find_by_id(prev.id)
                .one(db)
                .await
                .map_err(ServerError::database_error)?
                .ok_or_else(|| {
                    ErrorKind::Conflict(format!(
                        "artifact {:?} was concurrently deleted",
                        params.path
                    ))
                    .into()
                });
        }

        let insert_res = Artifact::insert(artifact::ActiveModel {
            cache_id: Set(cache.id),
            kind: Set(params.kind.clone()),
            path: Set(params.path.clone()),
            blob_id: Set(blob.id),
            content_type: Set(params.content_type.clone()),
            repo: Set(params.repo.clone()),
            git_ref: Set(params.git_ref.clone()),
            platform: Set(params.platform.clone()),
            metadata_json: Set(metadata_json.clone()),
            signature: Set(Some(sig.clone())),
            immutable: Set(params.immutable),
            expires_at: Set(params.expires_at),
            created_by: Set(params.created_by.clone()),
            created_at: Set(now),
            last_accessed_at: Set(None),
            ..Default::default()
        })
        .exec(db)
        .await;

        match insert_res {
            Ok(inserted) => {
                return Artifact::find_by_id(inserted.last_insert_id)
                    .one(db)
                    .await
                    .map_err(ServerError::database_error)?
                    .ok_or_else(|| {
                        ErrorKind::DatabaseError(anyhow!("inserted artifact missing")).into()
                    });
            }
            Err(err) if attempt == 0 => {
                let raced = Artifact::find()
                    .filter(artifact::Column::CacheId.eq(cache.id))
                    .filter(artifact::Column::Path.eq(&params.path))
                    .one(db)
                    .await
                    .map_err(ServerError::database_error)?;
                if raced.is_some() {
                    continue;
                }
                return Err(ServerError::database_error(err));
            }
            Err(err) => return Err(ServerError::database_error(err)),
        }
    }

    Err(ErrorKind::Conflict(format!("concurrent upsert conflict for {:?}", params.path)).into())
}

#[derive(Debug, Deserialize)]
struct UploadQuery {
    #[serde(default)]
    compression: Option<String>,
    #[serde(default)]
    replace: Option<bool>,
}

async fn put_file(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_path)): Path<(CacheName, String)>,
    Query(query): Query<UploadQuery>,
    headers: HeaderMap,
    body: Body,
) -> ServerResult<(StatusCode, Json<ArtifactResponse>)> {
    let path = raw_path.trim_start_matches('/').to_owned();
    validate_artifact_path(&path)?;

    let db = state.database().await?;
    let (cache, can_delete) = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok((cache, permission.delete))
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let content_type = header_str(&headers, "content-type")
        .unwrap_or("application/octet-stream")
        .to_owned();
    let expected_sha256 = header_str(&headers, "x-bank-sha256")
        .map(|v| validate_hex64(v, "sha256"))
        .transpose()?;
    let expected_blake3 = header_str(&headers, "x-bank-blake3")
        .map(|v| validate_hex64(v, "blake3"))
        .transpose()?;
    let expected_size = header_str(&headers, "content-length")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| ErrorKind::RequestError(anyhow!("invalid Content-Length")))
        })
        .transpose()?;
    let immutable = header_str(&headers, "x-bank-immutable")
        .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
    let expires_at = header_str(&headers, "x-bank-ttl")
        .map(parse_ttl)
        .transpose()?;
    let kind = header_str(&headers, "x-bank-kind")
        .unwrap_or("file")
        .to_owned();
    let repo = header_str(&headers, "x-bank-repo").map(str::to_owned);
    let git_ref = header_str(&headers, "x-bank-ref").map(str::to_owned);
    let platform = header_str(&headers, "x-bank-platform").map(str::to_owned);
    let metadata_json = match header_str(&headers, "x-bank-metadata") {
        Some(raw) => validate_metadata_json(raw)?,
        None => "{}".to_owned(),
    };

    let filename = path.rsplit('/').next();
    let compression = choose_compression(
        state.config.artifacts.default_compression,
        query.compression.as_deref(),
        filename,
        Some(&content_type),
        false,
    )?;

    let (blob_guard, _) = ingest_body(
        &state,
        body,
        IngestOptions {
            compression: Some(compression),
            expected_sha256,
            expected_blake3,
            expected_size,
        },
    )
    .await?;
    let deduplicated = attach_blob_to_cache(db, cache.id, blob_guard.id).await?;

    let row = upsert_artifact_record(
        db,
        &cache,
        &blob_guard,
        UpsertArtifactParams {
            kind,
            path,
            content_type,
            repo,
            git_ref,
            platform,
            metadata_json,
            immutable,
            allow_replace_immutable: query.replace.unwrap_or(false) && can_delete,
            expires_at,
            created_by: req_state.auth.username().map(str::to_owned),
        },
    )
    .await?;

    let resp = build_response(
        &req_state,
        &cache.name,
        &row,
        &blob_guard,
        Some(deduplicated),
    );
    Ok((StatusCode::CREATED, Json(resp)))
}

#[derive(Debug, Deserialize)]
struct DownloadQuery {
    #[serde(default)]
    direct: Option<bool>,
}

async fn serve_artifact_by_path(
    state: &State,
    req_state: &RequestState,
    cache: &CacheModel,
    path: &str,
    method: &Method,
    headers: &HeaderMap,
    allow_redirect: bool,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let row = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache.id))
        .filter(artifact::Column::Path.eq(path))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    if let Some(exp) = row.expires_at
        && exp <= Utc::now()
    {
        return Err(ErrorKind::NoSuchArtifact.into());
    }

    let blob = Blob::find_by_id(row.blob_id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::IncompleteNar)?;

    if *method == Method::GET {
        let _ = Artifact::update(artifact::ActiveModel {
            id: Set(row.id),
            last_accessed_at: Set(Some(Utc::now())),
            ..Default::default()
        })
        .exec(db)
        .await;
    }

    let mut extra = Vec::new();
    if let Some(sig) = &row.signature {
        extra.push((HeaderName::from_static("x-bank-signature"), sig.clone()));
    }
    if let Some(p) = &row.platform {
        extra.push((HeaderName::from_static("x-bank-platform"), p.clone()));
    }
    if cache.is_public {
        extra.push((
            header::CACHE_CONTROL,
            if row.immutable {
                "public, max-age=31536000, immutable".to_owned()
            } else {
                "no-cache".to_owned()
            },
        ));
    } else {
        extra.push((
            header::CACHE_CONTROL,
            if row.immutable {
                "private, max-age=31536000, immutable".to_owned()
            } else {
                "private, no-cache".to_owned()
            },
        ));
        extra.push((header::VARY, "Authorization".to_owned()));
    }

    let _ = req_state;
    let filename = row.path.rsplit('/').next();
    serve_blob(
        state,
        &blob,
        method,
        headers,
        &row.content_type,
        filename,
        extra,
        allow_redirect,
    )
    .await
}

async fn get_file(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_path)): Path<(CacheName, String)>,
    Query(query): Query<DownloadQuery>,
    method: Method,
    headers: HeaderMap,
) -> ServerResult<Response> {
    let path = raw_path.trim_start_matches('/').to_owned();
    validate_artifact_path(&path)?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    serve_artifact_by_path(
        &state,
        &req_state,
        &cache,
        &path,
        &method,
        &headers,
        !query.direct.unwrap_or(false),
    )
    .await
}

async fn delete_file(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_path)): Path<(CacheName, String)>,
) -> ServerResult<StatusCode> {
    let path = raw_path.trim_start_matches('/').to_owned();
    validate_artifact_path(&path)?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let res = Artifact::delete_many()
        .filter(artifact::Column::CacheId.eq(cache.id))
        .filter(artifact::Column::Path.eq(&path))
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;
    if res.rows_affected == 0 {
        return Err(ErrorKind::NoSuchArtifact.into());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct ListArtifactsQuery {
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(rename = "ref", default)]
    git_ref: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    offset: Option<u64>,
}

async fn list_artifacts(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Query(query): Query<ListArtifactsQuery>,
) -> ServerResult<Json<Vec<ArtifactResponse>>> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let mut q = Artifact::find().filter(artifact::Column::CacheId.eq(cache.id));
    if let Some(prefix) = &query.prefix {
        use sea_orm::ExprTrait as _;
        let escaped = escape_like_prefix(prefix);
        q = q.filter(Expr::col(artifact::Column::Path).like(LikeExpr::new(escaped).escape('\\')));
    }
    if let Some(kind) = &query.kind {
        q = q.filter(artifact::Column::Kind.eq(kind));
    }
    if let Some(repo) = &query.repo {
        q = q.filter(artifact::Column::Repo.eq(repo));
    }
    if let Some(git_ref) = &query.git_ref {
        q = q.filter(artifact::Column::GitRef.eq(git_ref));
    }
    if let Some(platform) = &query.platform {
        q = q.filter(artifact::Column::Platform.eq(platform));
    }
    let limit = query.limit.unwrap_or(100).min(1000);
    let offset = query.offset.unwrap_or(0);
    let rows = q
        .order_by_asc(artifact::Column::Path)
        .limit(limit)
        .offset(offset)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let now = Utc::now();
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(exp) = row.expires_at
            && exp <= now
        {
            continue;
        }
        if let Some(blob) = Blob::find_by_id(row.blob_id)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
        {
            out.push(build_response(&req_state, &cache.name, &row, &blob, None));
        }
    }
    Ok(Json(out))
}

async fn get_artifact_meta(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_path)): Path<(CacheName, String)>,
) -> ServerResult<Json<ArtifactResponse>> {
    let path = raw_path.trim_start_matches('/').to_owned();
    validate_artifact_path(&path)?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let row = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache.id))
        .filter(artifact::Column::Path.eq(&path))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    if let Some(exp) = row.expires_at
        && exp <= Utc::now()
    {
        return Err(ErrorKind::NoSuchArtifact.into());
    }

    let blob = Blob::find_by_id(row.blob_id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::IncompleteNar)?;

    Ok(Json(build_response(
        &req_state,
        &cache.name,
        &row,
        &blob,
        None,
    )))
}

#[derive(Debug, Deserialize)]
struct ReleaseGetQuery {
    #[serde(default)]
    direct: Option<bool>,
    #[serde(default)]
    redirect: Option<bool>,
    #[serde(default)]
    format: Option<String>,
}

async fn handle_releases_put(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
    Query(query): Query<UploadQuery>,
    headers: HeaderMap,
    body: Body,
) -> ServerResult<Response> {
    let rest = raw_rest.trim_start_matches('/');
    if let Some((repo_raw, channel)) = rest.rsplit_once("/-/refs/") {
        if channel.contains('/') {
            return Err(ErrorKind::NotFound.into());
        }
        let repo_parts: Vec<&str> = repo_raw.split('/').collect();
        let repo_slug = validate_repo_segments(&repo_parts)?;
        let bytes = axum::body::to_bytes(body, 64 * 1024)
            .await
            .map_err(|e| ErrorKind::RequestError(anyhow!("failed reading ref payload: {e}")))?;
        let payload: RefPayload = serde_json::from_slice(&bytes)
            .map_err(|e| ErrorKind::RequestError(anyhow!("invalid ref payload JSON: {e}")))?;
        return put_release_ref(state, req_state, cache_name, repo_slug, channel, payload)
            .await
            .map(IntoResponse::into_response);
    }

    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 4 {
        return Err(ErrorKind::NotFound.into());
    }
    let n = parts.len();
    let repo_slug = validate_repo_segments(&parts[..n - 2])?;
    let tag = parts[n - 2].to_owned();
    let filename = parts[n - 1].to_owned();
    put_release_asset(
        state, req_state, cache_name, repo_slug, tag, filename, query, headers, body,
    )
    .await
    .map(IntoResponse::into_response)
}

async fn handle_releases_delete(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
) -> ServerResult<StatusCode> {
    let rest = raw_rest.trim_start_matches('/');
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 4 {
        return Err(ErrorKind::NotFound.into());
    }
    let n = parts.len();
    let repo_slug = validate_repo_segments(&parts[..n - 2])?;
    let tag = parts[n - 2].to_owned();
    let filename = parts[n - 1].to_owned();
    delete_release_asset(state, req_state, cache_name, repo_slug, tag, filename).await
}

async fn handle_releases_get(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
    Query(query): Query<ReleaseGetQuery>,
    method: Method,
    headers: HeaderMap,
) -> ServerResult<Response> {
    let rest = raw_rest.trim_start_matches('/');
    if let Some((repo_raw, channel)) = rest.rsplit_once("/-/refs/") {
        if method == Method::HEAD || channel.contains('/') {
            return Err(ErrorKind::NotFound.into());
        }
        let repo_parts: Vec<&str> = repo_raw.split('/').collect();
        let repo_slug = validate_repo_segments(&repo_parts)?;
        return get_release_ref(state, req_state, cache_name, repo_slug, channel)
            .await
            .map(IntoResponse::into_response);
    }

    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 2 {
        return Err(ErrorKind::NotFound.into());
    }
    let n = parts.len();

    if method == Method::HEAD {
        if n < 4 {
            return Err(ErrorKind::NotFound.into());
        }
        let repo_slug = validate_repo_segments(&parts[..n - 2])?;
        let tag = parts[n - 2];
        let filename = parts[n - 1];
        validate_segment(tag, "tag")?;
        validate_segment(filename, "filename")?;
        let db = state.database().await?;
        let cache = req_state
            .auth
            .auth_cache(db, &cache_name, |cache, permission| {
                permission.require_pull()?;
                Ok(cache)
            })
            .await?;
        req_state.set_public_cache(cache.is_public);
        let resolved_tag = resolve_release_tag(db, cache.id, &repo_slug, tag).await?;
        return serve_release_asset_for_cache(
            &state,
            &req_state,
            &cache,
            &repo_slug,
            tag,
            &resolved_tag,
            filename,
            &query,
            &method,
            &headers,
        )
        .await;
    }

    if n == 2 {
        let repo_slug = validate_repo_segments(&parts)?;
        let db = state.database().await?;
        let cache = req_state
            .auth
            .auth_cache(db, &cache_name, |cache, permission| {
                permission.require_pull()?;
                Ok(cache)
            })
            .await?;
        req_state.set_public_cache(cache.is_public);
        return list_repo_releases_for_cache(&state, &req_state, &cache, &repo_slug)
            .await
            .map(IntoResponse::into_response);
    }

    // Disambiguate nested multi-segment release paths after authenticating pull access.
    for seg in &parts {
        validate_segment(seg, "release path segment")?;
    }
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    // 1. Check if the path resolves to an existing release asset: {repo}/{tag}/{filename}.
    if n >= 4
        && query.format.is_none()
        && let Ok(cand_repo) = validate_repo_segments(&parts[..n - 2])
    {
        let cand_tag = parts[n - 2];
        let cand_file = parts[n - 1];
        let resolved_tag = resolve_release_tag(db, cache.id, &cand_repo, cand_tag).await?;
        let cand_path = format!("releases/{cand_repo}/{resolved_tag}/{cand_file}");
        let exists = Artifact::find()
            .filter(artifact::Column::CacheId.eq(cache.id))
            .filter(artifact::Column::Path.eq(&cand_path))
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .is_some();
        if exists {
            return serve_release_asset_for_cache(
                &state,
                &req_state,
                &cache,
                &cand_repo,
                cand_tag,
                &resolved_tag,
                cand_file,
                &query,
                &method,
                &headers,
            )
            .await;
        }
    }

    // 2. Check if the path resolves to a tag or channel listing: {repo}/{tag}.
    if let Ok(cand_repo) = validate_repo_segments(&parts[..n - 1]) {
        let cand_tag = parts[n - 1];
        let has_tag = query.format.is_some()
            || has_release_tag_or_ref(db, cache.id, &cand_repo, cand_tag).await?;
        if has_tag {
            return list_tag_releases_for_cache(
                &state,
                &req_state,
                &cache,
                &cand_repo,
                cand_tag,
                query.format.as_deref(),
            )
            .await;
        }
    }

    // 3. Check if the full path is a nested repository listing: {owner}/{folder/...}/{repo}.
    if query.format.is_none()
        && let Ok(cand_repo) = validate_repo_segments(&parts)
        && has_repo_releases_or_refs(db, cache.id, &cand_repo).await?
    {
        return list_repo_releases_for_cache(&state, &req_state, &cache, &cand_repo)
            .await
            .map(IntoResponse::into_response);
    }

    // Fallback preserves legacy 2-segment behavior when empty or missing.
    if n == 3 {
        let cand_repo = validate_repo_segments(&parts[..2])?;
        let cand_tag = parts[2];
        return list_tag_releases_for_cache(
            &state,
            &req_state,
            &cache,
            &cand_repo,
            cand_tag,
            query.format.as_deref(),
        )
        .await;
    }

    Err(ErrorKind::NoSuchArtifact.into())
}

async fn has_release_tag_or_ref(
    db: &DatabaseConnection,
    cache_id: i64,
    repo_slug: &str,
    tag_or_channel: &str,
) -> ServerResult<bool> {
    let has_artifact = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache_id))
        .filter(artifact::Column::Kind.eq("release"))
        .filter(artifact::Column::Repo.eq(repo_slug))
        .filter(artifact::Column::GitRef.eq(tag_or_channel))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    if has_artifact {
        return Ok(true);
    }
    let ref_name = format!("releases/{repo_slug}/{tag_or_channel}");
    let has_ref = ArtifactRef::find()
        .filter(artifact_ref::Column::CacheId.eq(cache_id))
        .filter(artifact_ref::Column::Name.eq(&ref_name))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    Ok(has_ref)
}

async fn has_repo_releases_or_refs(
    db: &DatabaseConnection,
    cache_id: i64,
    repo_slug: &str,
) -> ServerResult<bool> {
    let has_artifact = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache_id))
        .filter(artifact::Column::Kind.eq("release"))
        .filter(artifact::Column::Repo.eq(repo_slug))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    if has_artifact {
        return Ok(true);
    }
    let ref_prefix = format!("releases/{repo_slug}/");
    let escaped = escape_like_prefix(&ref_prefix);
    let refs = {
        use sea_orm::ExprTrait as _;
        ArtifactRef::find()
            .filter(artifact_ref::Column::CacheId.eq(cache_id))
            .filter(Expr::col(artifact_ref::Column::Name).like(LikeExpr::new(escaped).escape('\\')))
            .all(db)
            .await
            .map_err(ServerError::database_error)?
    };
    Ok(refs.into_iter().any(|r| {
        r.name
            .strip_prefix(&ref_prefix)
            .is_some_and(|ch| !ch.contains('/'))
    }))
}

async fn resolve_release_tag(
    db: &DatabaseConnection,
    cache_id: i64,
    repo_slug: &str,
    tag_or_channel: &str,
) -> ServerResult<String> {
    let existing_release = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache_id))
        .filter(artifact::Column::Kind.eq("release"))
        .filter(artifact::Column::Repo.eq(repo_slug))
        .filter(artifact::Column::GitRef.eq(tag_or_channel))
        .one(db)
        .await
        .map_err(ServerError::database_error)?;
    if existing_release.is_some() {
        return Ok(tag_or_channel.to_owned());
    }

    let ref_name = format!("releases/{repo_slug}/{tag_or_channel}");
    if let Some(r) = ArtifactRef::find()
        .filter(artifact_ref::Column::CacheId.eq(cache_id))
        .filter(artifact_ref::Column::Name.eq(&ref_name))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
    {
        return Ok(r.target);
    }
    Ok(tag_or_channel.to_owned())
}

#[derive(Debug, Serialize)]
struct ReleaseAssetResponse {
    pub tag: String,
    pub name: String,
    pub url: String,
    pub sha256: String,
    pub blake3: String,
    pub size: i64,
    pub content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    pub immutable: bool,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deduplicated: Option<bool>,
}

fn to_release_asset(resp: ArtifactResponse, tag: &str, filename: &str) -> ReleaseAssetResponse {
    ReleaseAssetResponse {
        tag: tag.to_owned(),
        name: filename.to_owned(),
        url: resp.url,
        sha256: resp.sha256,
        blake3: resp.blake3,
        size: resp.size,
        content_type: resp.content_type,
        platform: resp.platform,
        signature: resp.signature,
        immutable: resp.immutable,
        created_at: resp.created_at,
        deduplicated: resp.deduplicated,
    }
}

#[allow(clippy::too_many_arguments)]
async fn put_release_asset(
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
    tag: String,
    filename: String,
    query: UploadQuery,
    headers: HeaderMap,
    body: Body,
) -> ServerResult<(StatusCode, Json<ReleaseAssetResponse>)> {
    validate_segment(&tag, "tag")?;
    validate_segment(&filename, "filename")?;

    let db = state.database().await?;
    let (cache, can_delete) = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok((cache, permission.delete))
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let ref_name = format!("releases/{repo_slug}/{tag}");
    let existing_ref = ArtifactRef::find()
        .filter(artifact_ref::Column::CacheId.eq(cache.id))
        .filter(artifact_ref::Column::Name.eq(&ref_name))
        .one(db)
        .await
        .map_err(ServerError::database_error)?;
    if existing_ref.is_some() {
        return Err(ErrorKind::Conflict(format!(
            "release tag {tag:?} collides with an existing channel ref for {repo_slug}"
        ))
        .into());
    }

    let path = format!("releases/{repo_slug}/{tag}/{filename}");
    let content_type = header_str(&headers, "content-type")
        .unwrap_or("application/octet-stream")
        .to_owned();
    let expected_sha256 = header_str(&headers, "x-bank-sha256")
        .map(|v| validate_hex64(v, "sha256"))
        .transpose()?;
    let expected_blake3 = header_str(&headers, "x-bank-blake3")
        .map(|v| validate_hex64(v, "blake3"))
        .transpose()?;
    let expected_size = header_str(&headers, "content-length")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| ErrorKind::RequestError(anyhow!("invalid Content-Length")))
        })
        .transpose()?;
    let platform = header_str(&headers, "x-bank-platform").map(str::to_owned);
    let metadata_json = match header_str(&headers, "x-bank-metadata") {
        Some(raw) => validate_metadata_json(raw)?,
        None => "{}".to_owned(),
    };

    let compression = choose_compression(
        state.config.artifacts.default_compression,
        query.compression.as_deref(),
        Some(&filename),
        Some(&content_type),
        false,
    )?;

    let (blob_guard, _) = ingest_body(
        &state,
        body,
        IngestOptions {
            compression: Some(compression),
            expected_sha256,
            expected_blake3,
            expected_size,
        },
    )
    .await?;
    let deduplicated = attach_blob_to_cache(db, cache.id, blob_guard.id).await?;

    let row = upsert_artifact_record(
        db,
        &cache,
        &blob_guard,
        UpsertArtifactParams {
            kind: "release".to_owned(),
            path,
            content_type,
            repo: Some(repo_slug),
            git_ref: Some(tag.clone()),
            platform,
            metadata_json,
            immutable: true,
            allow_replace_immutable: query.replace.unwrap_or(false) && can_delete,
            expires_at: None,
            created_by: req_state.auth.username().map(str::to_owned),
        },
    )
    .await?;

    let base = build_response(
        &req_state,
        &cache.name,
        &row,
        &blob_guard,
        Some(deduplicated),
    );
    Ok((
        StatusCode::CREATED,
        Json(to_release_asset(base, &tag, &filename)),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn serve_release_asset_for_cache(
    state: &State,
    req_state: &RequestState,
    cache: &CacheModel,
    repo_slug: &str,
    tag: &str,
    resolved_tag: &str,
    filename: &str,
    query: &ReleaseGetQuery,
    method: &Method,
    headers: &HeaderMap,
) -> ServerResult<Response> {
    if resolved_tag != tag && query.redirect.unwrap_or(false) {
        let loc = format!(
            "/{}/releases/{}/{}/{}",
            percent_encode_path_segment(&cache.name),
            encode_path_segments(repo_slug),
            percent_encode_path_segment(resolved_tag),
            percent_encode_path_segment(filename),
        );
        let hv = HeaderValue::from_str(&loc).map_err(ServerError::request_error)?;
        let mut resp = StatusCode::TEMPORARY_REDIRECT.into_response();
        resp.headers_mut().insert(header::LOCATION, hv);
        return Ok(resp);
    }

    let path = format!("releases/{repo_slug}/{resolved_tag}/{filename}");
    serve_artifact_by_path(
        state,
        req_state,
        cache,
        &path,
        method,
        headers,
        !query.direct.unwrap_or(false),
    )
    .await
}

async fn delete_release_asset(
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
    tag: String,
    filename: String,
) -> ServerResult<StatusCode> {
    validate_segment(&tag, "tag")?;
    validate_segment(&filename, "filename")?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let ref_name = format!("releases/{repo_slug}/{tag}");
    let existing_ref = ArtifactRef::find()
        .filter(artifact_ref::Column::CacheId.eq(cache.id))
        .filter(artifact_ref::Column::Name.eq(&ref_name))
        .one(db)
        .await
        .map_err(ServerError::database_error)?;
    if existing_ref.is_some() {
        return Err(ErrorKind::Conflict(format!(
            "release tag {tag:?} collides with an existing channel ref for {repo_slug}"
        ))
        .into());
    }

    let path = format!("releases/{repo_slug}/{tag}/{filename}");
    let res = Artifact::delete_many()
        .filter(artifact::Column::CacheId.eq(cache.id))
        .filter(artifact::Column::Path.eq(&path))
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;
    if res.rows_affected == 0 {
        return Err(ErrorKind::NoSuchArtifact.into());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_repo_releases_for_cache(
    state: &State,
    req_state: &RequestState,
    cache: &CacheModel,
    repo_slug: &str,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let rows = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache.id))
        .filter(artifact::Column::Kind.eq("release"))
        .filter(artifact::Column::Repo.eq(repo_slug))
        .order_by_desc(artifact::Column::CreatedAt)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut releases: BTreeMap<String, Vec<ReleaseAssetResponse>> = BTreeMap::new();
    for row in rows {
        let Some(tag) = row.git_ref.clone() else {
            continue;
        };
        let filename = row.path.rsplit('/').next().unwrap_or(&row.path).to_owned();
        if let Some(blob) = Blob::find_by_id(row.blob_id)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
        {
            let base = build_response(req_state, &cache.name, &row, &blob, None);
            releases
                .entry(tag.clone())
                .or_default()
                .push(to_release_asset(base, &tag, &filename));
        }
    }

    let ref_prefix = format!("releases/{repo_slug}/");
    let escaped_ref_prefix = escape_like_prefix(&ref_prefix);
    let refs: BTreeMap<String, String> = {
        use sea_orm::ExprTrait as _;
        ArtifactRef::find()
            .filter(artifact_ref::Column::CacheId.eq(cache.id))
            .filter(
                Expr::col(artifact_ref::Column::Name)
                    .like(LikeExpr::new(escaped_ref_prefix).escape('\\')),
            )
            .all(db)
            .await
            .map_err(ServerError::database_error)?
    }
    .into_iter()
    .filter_map(|r| {
        r.name
            .strip_prefix(&ref_prefix)
            .filter(|ch| !ch.contains('/'))
            .map(|ch| (ch.to_owned(), r.target))
    })
    .collect();

    Ok(Json(json!({
        "repo": repo_slug,
        "refs": refs,
        "releases": releases,
    })))
}

async fn list_tag_releases_for_cache(
    state: &State,
    req_state: &RequestState,
    cache: &CacheModel,
    repo_slug: &str,
    tag: &str,
    format: Option<&str>,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let resolved_tag = resolve_release_tag(db, cache.id, repo_slug, tag).await?;
    let rows = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache.id))
        .filter(artifact::Column::Kind.eq("release"))
        .filter(artifact::Column::Repo.eq(repo_slug))
        .filter(artifact::Column::GitRef.eq(&resolved_tag))
        .order_by_asc(artifact::Column::Path)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut assets = Vec::with_capacity(rows.len());
    for row in rows {
        let filename = row.path.rsplit('/').next().unwrap_or(&row.path).to_owned();
        if let Some(blob) = Blob::find_by_id(row.blob_id)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
        {
            let base = build_response(req_state, &cache.name, &row, &blob, None);
            assets.push(to_release_asset(base, &resolved_tag, &filename));
        }
    }

    match format {
        Some("sha256sums") => {
            let mut text = String::new();
            for a in &assets {
                text.push_str(&format!("{}  {}\n", a.sha256, a.name));
            }
            Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response())
        }
        Some("blake3sums") => {
            let mut text = String::new();
            for a in &assets {
                text.push_str(&format!("{}  {}\n", a.blake3, a.name));
            }
            Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response())
        }
        _ => Ok(Json(json!({
            "repo": repo_slug,
            "tag": resolved_tag,
            "assets": assets,
        }))
        .into_response()),
    }
}

#[derive(Debug, Deserialize)]
struct RefPayload {
    target: String,
}

async fn put_release_ref(
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
    channel: &str,
    payload: RefPayload,
) -> ServerResult<Json<Value>> {
    validate_segment(channel, "channel")?;
    validate_segment(&payload.target, "target")?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let existing_release = Artifact::find()
        .filter(artifact::Column::CacheId.eq(cache.id))
        .filter(artifact::Column::Kind.eq("release"))
        .filter(artifact::Column::Repo.eq(&repo_slug))
        .filter(artifact::Column::GitRef.eq(channel))
        .one(db)
        .await
        .map_err(ServerError::database_error)?;
    if existing_release.is_some() {
        return Err(ErrorKind::Conflict(format!(
            "channel ref {channel:?} collides with an existing release tag for {repo_slug}"
        ))
        .into());
    }

    let ref_name = format!("releases/{repo_slug}/{channel}");
    let now = Utc::now();
    let updated_by = req_state.auth.username().map(str::to_owned);

    ArtifactRef::insert(artifact_ref::ActiveModel {
        cache_id: Set(cache.id),
        name: Set(ref_name),
        target: Set(payload.target.clone()),
        updated_by: Set(updated_by),
        updated_at: Set(now),
        ..Default::default()
    })
    .on_conflict(
        OnConflict::columns([artifact_ref::Column::CacheId, artifact_ref::Column::Name])
            .update_columns([
                artifact_ref::Column::Target,
                artifact_ref::Column::UpdatedBy,
                artifact_ref::Column::UpdatedAt,
            ])
            .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(ServerError::database_error)?;

    Ok(Json(json!({
        "repo": repo_slug,
        "channel": channel,
        "target": payload.target,
        "updated_at": now.to_rfc3339(),
    })))
}

async fn get_release_ref(
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
    channel: &str,
) -> ServerResult<Json<Value>> {
    validate_segment(channel, "channel")?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let ref_name = format!("releases/{repo_slug}/{channel}");
    let row = ArtifactRef::find()
        .filter(artifact_ref::Column::CacheId.eq(cache.id))
        .filter(artifact_ref::Column::Name.eq(&ref_name))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    Ok(Json(json!({
        "repo": repo_slug,
        "channel": channel,
        "target": row.target,
        "updated_at": row.updated_at.to_rfc3339(),
    })))
}

#[derive(Debug, Deserialize)]
struct CommitArtifactRequest {
    pub sha256: String,
    pub path: String,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(rename = "ref", default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub immutable: bool,
    #[serde(default)]
    pub replace: bool,
    #[serde(default)]
    pub ttl: Option<String>,
}

/// Binds an existing CAS blob to a named artifact path in 0 bytes of transfer.
async fn commit_artifact(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Json(payload): Json<CommitArtifactRequest>,
) -> ServerResult<(StatusCode, Json<ArtifactResponse>)> {
    let sha256 = blobs::validate_hex64(&payload.sha256, "sha256")?;
    let path = payload.path.trim_start_matches('/').to_owned();
    validate_artifact_path(&path)?;

    let db = state.database().await?;
    let (cache, can_delete) = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_push()?;
            Ok((cache, permission.delete))
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let blob_guard = db
        .find_and_lock_cache_blob(cache.id, &sha256, None)
        .await?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let expires_at = payload.ttl.as_deref().map(parse_ttl).transpose()?;
    let metadata_json = match payload.metadata {
        Some(v) => validate_metadata_json(&v.to_string())?,
        None => "{}".to_owned(),
    };

    let row = upsert_artifact_record(
        db,
        &cache,
        &blob_guard,
        UpsertArtifactParams {
            kind: payload.kind.unwrap_or_else(|| "file".to_owned()),
            path,
            content_type: payload
                .content_type
                .unwrap_or_else(|| "application/octet-stream".to_owned()),
            repo: payload.repo,
            git_ref: payload.git_ref,
            platform: payload.platform,
            metadata_json,
            immutable: payload.immutable,
            allow_replace_immutable: payload.replace && can_delete,
            expires_at,
            created_by: req_state.auth.username().map(str::to_owned),
        },
    )
    .await?;

    let resp = build_response(&req_state, &cache.name, &row, &blob_guard, Some(true));
    Ok((StatusCode::CREATED, Json(resp)))
}
