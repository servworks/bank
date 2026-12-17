//! OCI Distribution Spec v1.1 registry facade over Bank's shared `blob` and `upload_session` tables.

use std::collections::{BTreeMap, HashSet};

use anyhow::anyhow;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Path, Query};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use bytes::Bytes;
use chrono::{Duration as ChronoDuration, Utc};
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, OnConflict, Query as SeaQuery};
use sea_orm::{ActiveValue::Set, TransactionTrait};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::server::api::v1::lfs_browse::detach_cache_blob_if_unreferenced;
use crate::server::blobs::{
    IngestOptions, MAX_ACTIVE_UPLOAD_SESSIONS_PER_CACHE, MAX_BATCH_ITEMS, StagedChunk,
    attach_blob_to_cache, claim_and_delete_upload_session, finalize_staged_chunks,
    find_cache_blob_by_sha256, ingest_body, load_blob_chunks, parse_sha256_digest,
    percent_encode_path_segment, pin_staged_chunk_holders, release_staged_chunk_holders,
    serve_blob, stream_stage_body_chunks,
};
use crate::server::config::CompressionType;
use crate::server::core::cache::CacheName;
use crate::server::core::util::Finally;
use crate::server::database::entity::blob::{BlobModel, Entity as Blob};
use crate::server::database::entity::cache::{self, Entity as Cache};
use crate::server::database::entity::oci_manifest::{self, Entity as OciManifest};
use crate::server::database::entity::oci_manifest_blob::{self, Entity as OciManifestBlob};
use crate::server::database::entity::oci_tag::{self, Entity as OciTag};
use crate::server::database::entity::upload_session::{self, Entity as UploadSession};
use crate::server::database::{
    BankDatabase, BlobGuard, check_cache_quota, is_blob_attached_to_cache,
};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::storage::{Download, StorageBackend};
use crate::server::{RequestState, State};

const OCI_VERSION_HEADER: HeaderName = HeaderName::from_static("docker-distribution-api-version");
const OCI_DIGEST_HEADER: HeaderName = HeaderName::from_static("docker-content-digest");
const OCI_UPLOAD_UUID_HEADER: HeaderName = HeaderName::from_static("docker-upload-uuid");

pub(crate) fn oci_error_response(err: ServerError) -> Response {
    let (status, name, message) = err.into_status_and_details();
    let code = match (status, name) {
        (StatusCode::UNAUTHORIZED, _) => "UNAUTHORIZED",
        (StatusCode::FORBIDDEN, _) => "DENIED",
        (StatusCode::NOT_FOUND, "NoSuchCache") => "NAME_UNKNOWN",
        (StatusCode::NOT_FOUND, "NoSuchArtifact") => "MANIFEST_UNKNOWN",
        (StatusCode::NOT_FOUND, _) => "NAME_UNKNOWN",
        (StatusCode::RANGE_NOT_SATISFIABLE, _) => "BLOB_UPLOAD_INVALID",
        (StatusCode::PAYLOAD_TOO_LARGE, _) => "SIZE_INVALID",
        (StatusCode::INSUFFICIENT_STORAGE, _) => "DENIED",
        (StatusCode::TOO_MANY_REQUESTS, _) => "TOOMANYREQUESTS",
        (StatusCode::CONFLICT, _) => "DENIED",
        (StatusCode::BAD_REQUEST, _) => "UNSUPPORTED",
        _ => "UNKNOWN",
    };
    let body = serde_json::to_vec(&json!({
        "errors": [{
            "code": code,
            "message": message,
            "detail": Value::Null,
        }]
    }))
    .unwrap_or_else(|_| b"{\"errors\":[]}".to_vec());
    (
        status,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
        ],
        body,
    )
        .into_response()
}

pub fn get_router() -> Router {
    Router::new()
        .route("/v2", get(v2_root))
        .route("/v2/", get(v2_root))
        .route("/v2/_catalog", get(v2_catalog))
        .route("/v2/{cache}/{*rest}", any(dispatch_v2))
}

async fn v2_root(Extension(state): Extension<State>) -> Response {
    if !state.config.artifacts.enable_oci {
        return oci_error_response(ErrorKind::FeatureDisabled.into());
    }
    (
        StatusCode::OK,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
        ],
        "{}",
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct CatalogQuery {
    #[serde(default)]
    n: Option<usize>,
    #[serde(default)]
    last: Option<String>,
}

async fn v2_catalog(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Query(query): Query<CatalogQuery>,
) -> Response {
    match v2_catalog_inner(&state, &req_state, &query).await {
        Ok(resp) => resp,
        Err(err) => oci_error_response(err),
    }
}

async fn v2_catalog_inner(
    state: &State,
    req_state: &RequestState,
    query: &CatalogQuery,
) -> ServerResult<Response> {
    if !state.config.artifacts.enable_oci {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    let db = state.database().await?;
    let caches = Cache::find()
        .filter(cache::Column::DeletedAt.is_null())
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut visible_caches: Vec<cache::Model> = Vec::new();
    for c in caches {
        let allowed = c.is_public
            || req_state.auth.is_admin()
            || CacheName::new(c.name.clone())
                .map(|cn| req_state.auth.get_permission_for_cache(&cn, false).pull)
                .unwrap_or(false);
        if allowed {
            visible_caches.push(c);
        }
    }

    let mut repos: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for c in visible_caches {
        let rows = OciManifest::find()
            .filter(oci_manifest::Column::CacheId.eq(c.id))
            .all(db)
            .await
            .map_err(ServerError::database_error)?;
        for m in rows {
            let full = format!("{}/{}", c.name, m.repository);
            if seen.insert(full.clone()) {
                repos.push(full);
            }
        }
    }
    repos.sort();

    if let Some(last) = query.last.as_deref().filter(|s| !s.is_empty()) {
        repos.retain(|r| r.as_str() > last);
    }

    let mut link_hdr: Option<String> = None;
    if let Some(n) = query.n {
        if n == 0 {
            repos.clear();
        } else if repos.len() > n {
            repos.truncate(n);
            if let Some(last_item) = repos.last() {
                let encoded_last = percent_encode_path_segment(last_item);
                link_hdr = Some(format!(
                    "</v2/_catalog?last={encoded_last}&n={n}>; rel=\"next\""
                ));
            }
        }
    }

    let body = serde_json::to_vec(&json!({ "repositories": repos }))
        .map_err(ServerError::request_error)?;
    let mut resp = (
        StatusCode::OK,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
        ],
        body,
    )
        .into_response();
    if let Some(link) = link_hdr
        && let Ok(hv) = HeaderValue::from_str(&link)
    {
        resp.headers_mut().insert(header::LINK, hv);
    }
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
struct OciQuery {
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    mount: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(rename = "artifactType", default)]
    artifact_type: Option<String>,
    #[serde(default)]
    n: Option<usize>,
    #[serde(default)]
    last: Option<String>,
}

enum OciRoute<'a> {
    Blob { repo: &'a str, digest: &'a str },
    BlobUploadStart { repo: &'a str },
    BlobUploadUuid { repo: &'a str, uuid: &'a str },
    Manifest { repo: &'a str, reference: &'a str },
    TagsList { repo: &'a str },
    Referrers { repo: &'a str, digest: &'a str },
}

fn parse_oci_route(rest: &str) -> Option<OciRoute<'_>> {
    let trimmed = rest.trim_start_matches('/');
    if let Some(repo) = trimmed.strip_suffix("/blobs/uploads/") {
        return Some(OciRoute::BlobUploadStart { repo });
    }
    if let Some(repo) = trimmed.strip_suffix("/blobs/uploads") {
        return Some(OciRoute::BlobUploadStart { repo });
    }
    if let Some((repo, uuid)) = trimmed.rsplit_once("/blobs/uploads/")
        && !uuid.is_empty()
        && !uuid.contains('/')
    {
        return Some(OciRoute::BlobUploadUuid { repo, uuid });
    }
    if let Some((repo, digest)) = trimmed.rsplit_once("/blobs/")
        && !digest.is_empty()
        && !digest.contains('/')
    {
        return Some(OciRoute::Blob { repo, digest });
    }
    if let Some((repo, reference)) = trimmed.rsplit_once("/manifests/")
        && !reference.is_empty()
        && !reference.contains('/')
    {
        return Some(OciRoute::Manifest { repo, reference });
    }
    if let Some(repo) = trimmed.strip_suffix("/tags/list") {
        return Some(OciRoute::TagsList { repo });
    }
    if let Some((repo, digest)) = trimmed.rsplit_once("/referrers/")
        && !digest.is_empty()
        && !digest.contains('/')
    {
        return Some(OciRoute::Referrers { repo, digest });
    }
    None
}

pub(crate) fn validate_oci_repo(repo: &str) -> ServerResult<()> {
    if repo.is_empty() || repo.len() > 256 {
        return Err(ErrorKind::RequestError(anyhow!("invalid OCI repository name")).into());
    }
    for seg in repo.split('/') {
        if seg.is_empty()
            || seg.len() > 128
            || seg == "."
            || seg == ".."
            || !seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(
                ErrorKind::RequestError(anyhow!("invalid OCI repository segment {seg:?}")).into(),
            );
        }
    }
    Ok(())
}

pub(crate) fn validate_oci_reference(reference: &str) -> ServerResult<()> {
    if reference.contains(':') {
        let _ = parse_sha256_digest(reference)?;
        return Ok(());
    }
    if reference.is_empty()
        || reference.len() > 128
        || reference == "."
        || reference == ".."
        || !reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ErrorKind::RequestError(anyhow!("invalid OCI reference {reference:?}")).into());
    }
    Ok(())
}

fn validate_oci_uuid(uuid: &str) -> ServerResult<()> {
    if uuid.is_empty()
        || uuid.len() > 128
        || !uuid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ErrorKind::RequestError(anyhow!("invalid OCI upload UUID")).into());
    }
    Ok(())
}

fn header_val(value: &str) -> ServerResult<HeaderValue> {
    HeaderValue::from_str(value).map_err(ServerError::request_error)
}

fn is_valid_oci_manifest_media_type(ct: &str) -> bool {
    if ct.len() > 256 || ct.chars().any(char::is_control) {
        return false;
    }
    let media = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media.starts_with("application/vnd.oci.")
        || media.starts_with("application/vnd.docker.")
        || media == "application/json"
}

fn parse_oci_content_range(raw: &str) -> Option<(u64, u64)> {
    let trimmed = raw.trim();
    let spec = trimmed
        .strip_prefix("bytes ")
        .or_else(|| trimmed.strip_prefix("bytes="))
        .unwrap_or(trimmed)
        .trim();
    let (start_s, end_s) = spec.split_once('-')?;
    let start: u64 = start_s.trim().parse().ok()?;
    let end: u64 = end_s.trim().parse().ok()?;
    if end < start {
        return None;
    }
    Some((start, end))
}

async fn dispatch_v2(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((raw_cache, rest)): Path<(String, String)>,
    Query(query): Query<OciQuery>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let res = dispatch_v2_inner(
        state, req_state, raw_cache, rest, query, method, headers, body,
    )
    .await;
    match res {
        Ok(resp) => resp,
        Err(err) => oci_error_response(err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_v2_inner(
    state: State,
    req_state: RequestState,
    raw_cache: String,
    rest: String,
    query: OciQuery,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> ServerResult<Response> {
    if !state.config.artifacts.enable_oci {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    let cache_name = CacheName::new(raw_cache)?;

    let route = parse_oci_route(&rest).ok_or(ErrorKind::NotFound)?;
    match route {
        OciRoute::Blob { repo, digest } => {
            validate_oci_repo(repo)?;
            match method {
                Method::GET | Method::HEAD => {
                    handle_get_blob(&state, &req_state, &cache_name, digest, &method, &headers)
                        .await
                }
                Method::DELETE => handle_delete_blob(&state, &req_state, &cache_name, digest).await,
                _ => Err(ErrorKind::NotFound.into()),
            }
        }
        OciRoute::BlobUploadStart { repo } => {
            validate_oci_repo(repo)?;
            if method != Method::POST {
                return Err(ErrorKind::NotFound.into());
            }
            handle_start_upload(&state, &req_state, &cache_name, repo, &query, body).await
        }
        OciRoute::BlobUploadUuid { repo, uuid } => {
            validate_oci_repo(repo)?;
            validate_oci_uuid(uuid)?;
            match method {
                Method::GET => {
                    handle_get_upload_status(&state, &req_state, &cache_name, repo, uuid).await
                }
                Method::PATCH => {
                    handle_patch_upload(&state, &req_state, &cache_name, repo, uuid, &headers, body)
                        .await
                }
                Method::PUT => {
                    handle_put_upload(&state, &req_state, &cache_name, repo, uuid, &query, body)
                        .await
                }
                Method::DELETE => handle_delete_upload(&state, &req_state, &cache_name, uuid).await,
                _ => Err(ErrorKind::NotFound.into()),
            }
        }
        OciRoute::Manifest { repo, reference } => {
            validate_oci_repo(repo)?;
            validate_oci_reference(reference)?;
            match method {
                Method::PUT => {
                    handle_put_manifest(
                        &state,
                        &req_state,
                        &cache_name,
                        repo,
                        reference,
                        &headers,
                        body,
                    )
                    .await
                }
                Method::GET | Method::HEAD => {
                    handle_get_manifest(
                        &state,
                        &req_state,
                        &cache_name,
                        repo,
                        reference,
                        &method,
                        &headers,
                    )
                    .await
                }
                Method::DELETE => {
                    handle_delete_manifest(&state, &req_state, &cache_name, repo, reference).await
                }
                _ => Err(ErrorKind::NotFound.into()),
            }
        }
        OciRoute::TagsList { repo } => {
            validate_oci_repo(repo)?;
            if method != Method::GET {
                return Err(ErrorKind::NotFound.into());
            }
            handle_tags_list(&state, &req_state, &cache_name, repo, &query).await
        }
        OciRoute::Referrers { repo, digest } => {
            validate_oci_repo(repo)?;
            if method != Method::GET {
                return Err(ErrorKind::NotFound.into());
            }
            handle_referrers(&state, &req_state, &cache_name, repo, digest, &query).await
        }
    }
}

async fn handle_get_blob(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    digest: &str,
    method: &Method,
    headers: &HeaderMap,
) -> ServerResult<Response> {
    let sha256 = parse_sha256_digest(digest)?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let blob = find_cache_blob_by_sha256(db, cache.id, &sha256, Some("none"))
        .await?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let mut extra = vec![
        (OCI_VERSION_HEADER, "registry/2.0".to_owned()),
        (OCI_DIGEST_HEADER, format!("sha256:{}", blob.sha256)),
    ];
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
        state,
        &blob,
        method,
        headers,
        "application/octet-stream",
        None,
        extra,
        true,
    )
    .await
}

async fn handle_delete_blob(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    digest: &str,
) -> ServerResult<Response> {
    let sha256 = parse_sha256_digest(digest)?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let blob = find_cache_blob_by_sha256(db, cache.id, &sha256, Some("none"))
        .await?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let in_manifest = OciManifest::find()
        .filter(oci_manifest::Column::CacheId.eq(cache.id))
        .filter(oci_manifest::Column::BlobId.eq(blob.id))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    if in_manifest {
        return Err(ErrorKind::Conflict(format!(
            "OCI blob {digest} is referenced by a manifest in this cache"
        ))
        .into());
    }

    let manifest_subq = SeaQuery::select()
        .from(OciManifest)
        .expr(Expr::col(oci_manifest::Column::Id))
        .and_where(oci_manifest::Column::CacheId.eq(cache.id))
        .to_owned();
    let in_manifest_blob = OciManifestBlob::find()
        .filter(oci_manifest_blob::Column::BlobId.eq(blob.id))
        .filter(oci_manifest_blob::Column::ManifestId.in_subquery(manifest_subq))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .is_some();
    if in_manifest_blob {
        return Err(ErrorKind::Conflict(format!(
            "OCI blob {digest} is referenced by a manifest in this cache"
        ))
        .into());
    }

    detach_cache_blob_if_unreferenced(db, cache.id, blob.id).await?;

    Ok((
        StatusCode::ACCEPTED,
        [(OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0"))],
    )
        .into_response())
}

async fn handle_get_upload_status(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    uuid: &str,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let session = UploadSession::find_by_id(uuid)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|s| s.cache_id == cache.id && s.expires_at > Utc::now())
        .ok_or(ErrorKind::NoSuchArtifact)?;

    let bytes = session.bytes_received.max(0) as u64;
    let end = bytes.saturating_sub(1);
    let range_hdr = format!("0-{end}");
    let loc = format!("/v2/{}/{repo}/blobs/uploads/{uuid}", cache.name);

    Ok((
        StatusCode::NO_CONTENT,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (header::LOCATION, header_val(&loc)?),
            (OCI_UPLOAD_UUID_HEADER, header_val(uuid)?),
            (header::RANGE, header_val(&range_hdr)?),
        ],
    )
        .into_response())
}

async fn handle_start_upload(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    query: &OciQuery,
    body: Body,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    // Cross-repository blob mount (0 bytes), verifying source cache pull permission & membership.
    if let Some(mount_digest) = &query.mount
        && let Ok(sha256) = parse_sha256_digest(mount_digest)
        && let Some(from_raw) = &query.from
        && let Some((src_cache_str, src_repo)) = from_raw.trim_start_matches('/').split_once('/')
        && let Ok(src_cache_name) = CacheName::new(src_cache_str.to_owned())
        && validate_oci_repo(src_repo).is_ok()
        && let Ok(src_cache) = req_state
            .auth
            .auth_cache(db, &src_cache_name, |c, permission| {
                permission.require_pull()?;
                Ok(c)
            })
            .await
        && let Some(blob) = db
            .find_and_lock_cache_blob(src_cache.id, &sha256, Some("none"))
            .await?
    {
        if !is_blob_attached_to_cache(db, cache.id, blob.id).await? {
            check_cache_quota(db, &cache, blob.size).await?;
        }
        let _ = attach_blob_to_cache(db, cache.id, blob.id).await?;
        let loc = format!("/v2/{}/{repo}/blobs/sha256:{}", cache.name, blob.sha256);
        let digest_hdr = format!("sha256:{}", blob.sha256);
        return Ok((
            StatusCode::CREATED,
            [
                (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
                (header::LOCATION, header_val(&loc)?),
                (OCI_DIGEST_HEADER, header_val(&digest_hdr)?),
            ],
        )
            .into_response());
    }

    // Single-request monolithic upload (`POST .../blobs/uploads/?digest=sha256:...`).
    if let Some(digest) = &query.digest {
        let sha256 = parse_sha256_digest(digest)?;
        let (blob, _) = ingest_body(
            state,
            body,
            IngestOptions {
                compression: Some(CompressionType::None),
                expected_sha256: Some(sha256),
                ..Default::default()
            },
        )
        .await?;
        if !is_blob_attached_to_cache(db, cache.id, blob.id).await? {
            check_cache_quota(db, &cache, blob.size).await?;
        }
        let _ = attach_blob_to_cache(db, cache.id, blob.id).await?;
        let loc = format!("/v2/{}/{repo}/blobs/sha256:{}", cache.name, blob.sha256);
        let digest_hdr = format!("sha256:{}", blob.sha256);
        return Ok((
            StatusCode::CREATED,
            [
                (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
                (header::LOCATION, header_val(&loc)?),
                (OCI_DIGEST_HEADER, header_val(&digest_hdr)?),
            ],
        )
            .into_response());
    }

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
        compression: Set("none".to_owned()),
        expected_sha256: Set(None),
        expected_size: Set(None),
        bytes_received: Set(0),
        chunks_json: Set("[]".to_owned()),
        expires_at: Set(now + ttl),
        created_at: Set(now),
    })
    .exec(db)
    .await
    .map_err(ServerError::database_error)?;

    let loc = format!("/v2/{}/{repo}/blobs/uploads/{id}", cache.name);
    Ok((
        StatusCode::ACCEPTED,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (header::LOCATION, header_val(&loc)?),
            (OCI_UPLOAD_UUID_HEADER, header_val(&id)?),
            (header::RANGE, HeaderValue::from_static("0-0")),
        ],
    )
        .into_response())
}

async fn read_body_bytes(body: Body, max: usize) -> ServerResult<Bytes> {
    axum::body::to_bytes(body, max)
        .await
        .map_err(|e| ErrorKind::PayloadTooLarge(e.to_string()).into())
}

async fn handle_patch_upload(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    uuid: &str,
    headers: &HeaderMap,
    body: Body,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let session = UploadSession::find_by_id(uuid)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|s| s.cache_id == cache.id && s.expires_at > Utc::now())
        .ok_or(ErrorKind::NoSuchArtifact)?;

    if session.compression != "none" {
        return Err(ErrorKind::RequestError(anyhow!(
            "OCI upload session must use uncompressed storage"
        ))
        .into());
    }

    let start_offset = session.bytes_received.max(0) as u64;
    let content_range = if let Some(raw_cr) = headers
        .get(header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
    {
        let Some((cr_start, cr_end)) = parse_oci_content_range(raw_cr) else {
            return Err(ErrorKind::RangeNotSatisfiable {
                total: start_offset,
            }
            .into());
        };
        if cr_start != start_offset {
            return Err(ErrorKind::RangeNotSatisfiable {
                total: start_offset,
            }
            .into());
        }
        Some((cr_start, cr_end))
    } else {
        None
    };

    let mut staged: Vec<StagedChunk> =
        serde_json::from_str(&session.chunks_json).unwrap_or_default();

    let (new_items, added_bytes) = stream_stage_body_chunks(
        state,
        body,
        CompressionType::None,
        start_offset,
        state.config.artifacts.max_blob_size,
        staged.len(),
    )
    .await?;

    if let Some((cr_start, cr_end)) = content_range {
        let expected_len = cr_end.saturating_sub(cr_start).saturating_add(1);
        if added_bytes != expected_len {
            return Err(ErrorKind::RangeNotSatisfiable {
                total: start_offset,
            }
            .into());
        }
    }

    let new_total = start_offset.saturating_add(added_bytes);
    if cache.quota_bytes.is_some() {
        check_cache_quota(db, &cache, new_total as i64).await?;
    }
    if !new_items.is_empty() {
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
            Ok(res) if res.rows_affected == 1 => {}
            Ok(_) => {
                release_staged_chunk_holders(db, &new_staged).await;
                return Err(ErrorKind::Conflict(
                    "OCI upload session was concurrently modified".to_owned(),
                )
                .into());
            }
            Err(e) => {
                release_staged_chunk_holders(db, &new_staged).await;
                return Err(ServerError::database_error(e));
            }
        }
    }

    let end = new_total.saturating_sub(1);
    let loc = format!("/v2/{}/{repo}/blobs/uploads/{uuid}", cache.name);
    let range_hdr = format!("0-{end}");
    Ok((
        StatusCode::ACCEPTED,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (header::LOCATION, header_val(&loc)?),
            (OCI_UPLOAD_UUID_HEADER, header_val(uuid)?),
            (header::RANGE, header_val(&range_hdr)?),
        ],
    )
        .into_response())
}

async fn handle_put_upload(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    uuid: &str,
    query: &OciQuery,
    body: Body,
) -> ServerResult<Response> {
    let digest = query
        .digest
        .as_deref()
        .ok_or_else(|| ErrorKind::RequestError(anyhow!("missing digest query parameter")))?;
    let expected_sha256 = parse_sha256_digest(digest)?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let session = UploadSession::find_by_id(uuid)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|s| s.cache_id == cache.id && s.expires_at > Utc::now())
        .ok_or(ErrorKind::NoSuchArtifact)?;

    if session.compression != "none" {
        return Err(ErrorKind::RequestError(anyhow!(
            "OCI upload session must use uncompressed storage"
        ))
        .into());
    }

    let mut staged: Vec<StagedChunk> =
        serde_json::from_str(&session.chunks_json).unwrap_or_default();
    let orig_staged = staged.clone();

    let start_offset = session.bytes_received.max(0) as u64;
    let (extra_items, _) = stream_stage_body_chunks(
        state,
        body,
        CompressionType::None,
        start_offset,
        state.config.artifacts.max_blob_size,
        staged.len(),
    )
    .await?;

    if !claim_and_delete_upload_session(db, &session).await? {
        return Err(ErrorKind::Conflict(
            "OCI upload session was concurrently finalized, cancelled, or modified".to_owned(),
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

    let result =
        finalize_staged_chunks(state, &staged, "none", Some(&expected_sha256), None, None).await;
    drop(extra_guards);
    drop(release_guard);

    let (blob, _) = result?;
    if !is_blob_attached_to_cache(db, cache.id, blob.id).await? {
        check_cache_quota(db, &cache, blob.size).await?;
    }
    let _ = attach_blob_to_cache(db, cache.id, blob.id).await?;

    let loc = format!("/v2/{}/{repo}/blobs/sha256:{}", cache.name, blob.sha256);
    let digest_hdr = format!("sha256:{}", blob.sha256);
    Ok((
        StatusCode::CREATED,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (header::LOCATION, header_val(&loc)?),
            (OCI_DIGEST_HEADER, header_val(&digest_hdr)?),
        ],
    )
        .into_response())
}

async fn handle_delete_upload(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    uuid: &str,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let session = UploadSession::find_by_id(uuid)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .filter(|s| s.cache_id == cache.id)
        .ok_or(ErrorKind::NoSuchArtifact)?;

    if !claim_and_delete_upload_session(db, &session).await? {
        return Err(ErrorKind::Conflict(
            "OCI upload session was concurrently finalized, cancelled, or modified".to_owned(),
        )
        .into());
    }

    if let Ok(staged) = serde_json::from_str::<Vec<StagedChunk>>(&session.chunks_json) {
        release_staged_chunk_holders(db, &staged).await;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn handle_put_manifest(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    reference: &str,
    headers: &HeaderMap,
    body: Body,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_push()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let raw = read_body_bytes(body, 10 * 1024 * 1024).await?;
    let parsed: Value = serde_json::from_slice(&raw)
        .map_err(|e| ErrorKind::RequestError(anyhow!("invalid OCI manifest JSON: {e}")))?;
    if !parsed.is_object() {
        return Err(ErrorKind::RequestError(anyhow!("OCI manifest must be a JSON object")).into());
    }

    let media_type = match headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ct) => {
            if !is_valid_oci_manifest_media_type(ct) {
                return Err(ErrorKind::RequestError(anyhow!(
                    "unsupported OCI manifest Content-Type: {ct:?}"
                ))
                .into());
            }
            ct.to_owned()
        }
        None => match parsed.get("mediaType").and_then(Value::as_str) {
            Some(mt) => {
                if !is_valid_oci_manifest_media_type(mt) {
                    return Err(ErrorKind::RequestError(anyhow!(
                        "unsupported OCI manifest mediaType: {mt:?}"
                    ))
                    .into());
                }
                mt.to_owned()
            }
            None => "application/vnd.oci.image.manifest.v1+json".to_owned(),
        },
    };

    // Collect referenced config/layer digests and child manifest descriptors.
    let mut blob_ref_digests: Vec<String> = Vec::new();
    let mut child_manifest_digests: Vec<String> = Vec::new();
    if let Some(d) = parsed
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(Value::as_str)
    {
        blob_ref_digests.push(d.to_owned());
    }
    if let Some(arr) = parsed.get("layers").and_then(Value::as_array) {
        if blob_ref_digests.len().saturating_add(arr.len()) > MAX_BATCH_ITEMS {
            return Err(ErrorKind::RequestError(anyhow!(
                "OCI manifest exceeds maximum of {MAX_BATCH_ITEMS} referenced descriptors"
            ))
            .into());
        }
        for item in arr {
            if let Some(d) = item.get("digest").and_then(Value::as_str) {
                blob_ref_digests.push(d.to_owned());
            }
        }
    }
    if let Some(arr) = parsed.get("manifests").and_then(Value::as_array) {
        if blob_ref_digests
            .len()
            .saturating_add(child_manifest_digests.len())
            .saturating_add(arr.len())
            > MAX_BATCH_ITEMS
        {
            return Err(ErrorKind::RequestError(anyhow!(
                "OCI manifest exceeds maximum of {MAX_BATCH_ITEMS} referenced descriptors"
            ))
            .into());
        }
        for item in arr {
            if let Some(d) = item.get("digest").and_then(Value::as_str) {
                child_manifest_digests.push(d.to_owned());
            }
        }
    }

    let mut referenced_blob_ids = HashSet::<i64>::new();
    let mut ref_blob_guards: Vec<BlobGuard> =
        Vec::with_capacity(blob_ref_digests.len() + child_manifest_digests.len());
    for d in &blob_ref_digests {
        let hex = parse_sha256_digest(d)?;
        let guard = db
            .find_and_lock_cache_blob(cache.id, &hex, Some("none"))
            .await?
            .ok_or_else(|| ErrorKind::RequestError(anyhow!("referenced OCI blob {d} not found")))?;
        referenced_blob_ids.insert(guard.id);
        ref_blob_guards.push(guard);
    }

    for d in &child_manifest_digests {
        let hex = parse_sha256_digest(d)?;
        let child_digest = format!("sha256:{hex}");
        let child = OciManifest::find()
            .filter(oci_manifest::Column::CacheId.eq(cache.id))
            .filter(oci_manifest::Column::Repository.eq(repo))
            .filter(oci_manifest::Column::Digest.eq(&child_digest))
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .ok_or_else(|| {
                ErrorKind::RequestError(anyhow!(
                    "referenced child OCI manifest {child_digest} not found in repository"
                ))
            })?;
        let guard = db
            .find_and_lock_cache_blob(cache.id, &hex, Some("none"))
            .await?
            .ok_or_else(|| {
                ErrorKind::RequestError(anyhow!(
                    "referenced child OCI manifest blob {child_digest} not found"
                ))
            })?;
        referenced_blob_ids.insert(child.blob_id);
        ref_blob_guards.push(guard);

        let child_blobs = OciManifestBlob::find()
            .filter(oci_manifest_blob::Column::ManifestId.eq(child.id))
            .all(db)
            .await
            .map_err(ServerError::database_error)?;
        for cb in child_blobs {
            referenced_blob_ids.insert(cb.blob_id);
        }
    }

    let subject_digest = parsed
        .get("subject")
        .and_then(|s| s.get("digest"))
        .and_then(Value::as_str)
        .map(|d| parse_sha256_digest(d).map(|h| format!("sha256:{h}")))
        .transpose()?;

    let is_digest_ref = reference.contains(':');
    let expected_sha = if is_digest_ref {
        Some(parse_sha256_digest(reference)?)
    } else {
        None
    };

    let (manifest_blob, _) = ingest_body(
        state,
        Body::from(raw),
        IngestOptions {
            compression: Some(CompressionType::None),
            expected_sha256: expected_sha,
            ..Default::default()
        },
    )
    .await?;
    if !is_blob_attached_to_cache(db, cache.id, manifest_blob.id).await? {
        check_cache_quota(db, &cache, manifest_blob.size).await?;
    }
    let _ = attach_blob_to_cache(db, cache.id, manifest_blob.id).await?;

    let digest_str = format!("sha256:{}", manifest_blob.sha256);
    let mut ref_ids_vec: Vec<i64> = referenced_blob_ids.into_iter().collect();
    ref_ids_vec.sort_unstable();
    let ref_ids_json = serde_json::to_string(&ref_ids_vec).unwrap_or_else(|_| "[]".to_owned());
    let now = Utc::now();
    let created_by = req_state.auth.username().map(str::to_owned);

    let txn = db.begin().await.map_err(ServerError::database_error)?;

    OciManifest::insert(oci_manifest::ActiveModel {
        cache_id: Set(cache.id),
        repository: Set(repo.to_owned()),
        digest: Set(digest_str.clone()),
        media_type: Set(media_type),
        blob_id: Set(manifest_blob.id),
        referenced_blob_ids_json: Set(ref_ids_json),
        subject_digest: Set(subject_digest.clone()),
        created_by: Set(created_by.clone()),
        created_at: Set(now),
        ..Default::default()
    })
    .on_conflict(
        OnConflict::columns([
            oci_manifest::Column::CacheId,
            oci_manifest::Column::Repository,
            oci_manifest::Column::Digest,
        ])
        .update_columns([
            oci_manifest::Column::MediaType,
            oci_manifest::Column::BlobId,
            oci_manifest::Column::ReferencedBlobIdsJson,
            oci_manifest::Column::SubjectDigest,
        ])
        .to_owned(),
    )
    .exec_without_returning(&txn)
    .await
    .map_err(ServerError::database_error)?;

    let manifest_row = OciManifest::find()
        .filter(oci_manifest::Column::CacheId.eq(cache.id))
        .filter(oci_manifest::Column::Repository.eq(repo))
        .filter(oci_manifest::Column::Digest.eq(&digest_str))
        .one(&txn)
        .await
        .map_err(ServerError::database_error)?
        .ok_or_else(|| ErrorKind::DatabaseError(anyhow!("upserted OCI manifest missing")))?;
    let manifest_id = manifest_row.id;

    OciManifestBlob::delete_many()
        .filter(oci_manifest_blob::Column::ManifestId.eq(manifest_id))
        .exec(&txn)
        .await
        .map_err(ServerError::database_error)?;
    for blob_id in &ref_ids_vec {
        OciManifestBlob::insert(oci_manifest_blob::ActiveModel {
            manifest_id: Set(manifest_id),
            blob_id: Set(*blob_id),
        })
        .on_conflict(
            OnConflict::columns([
                oci_manifest_blob::Column::ManifestId,
                oci_manifest_blob::Column::BlobId,
            ])
            .do_nothing()
            .to_owned(),
        )
        .exec_without_returning(&txn)
        .await
        .map_err(ServerError::database_error)?;
    }

    if !is_digest_ref {
        OciTag::insert(oci_tag::ActiveModel {
            cache_id: Set(cache.id),
            repository: Set(repo.to_owned()),
            tag: Set(reference.to_owned()),
            manifest_id: Set(manifest_id),
            updated_by: Set(created_by),
            updated_at: Set(now),
            ..Default::default()
        })
        .on_conflict(
            OnConflict::columns([
                oci_tag::Column::CacheId,
                oci_tag::Column::Repository,
                oci_tag::Column::Tag,
            ])
            .update_columns([
                oci_tag::Column::ManifestId,
                oci_tag::Column::UpdatedBy,
                oci_tag::Column::UpdatedAt,
            ])
            .to_owned(),
        )
        .exec_without_returning(&txn)
        .await
        .map_err(ServerError::database_error)?;
    }

    txn.commit().await.map_err(ServerError::database_error)?;
    drop(ref_blob_guards);

    let loc = format!("/v2/{}/{repo}/manifests/{digest_str}", cache.name);
    let mut resp = (
        StatusCode::CREATED,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (header::LOCATION, header_val(&loc)?),
            (OCI_DIGEST_HEADER, header_val(&digest_str)?),
        ],
    )
        .into_response();
    if let Some(subj) = subject_digest
        && let Ok(hv) = HeaderValue::from_str(&subj)
    {
        resp.headers_mut()
            .insert(HeaderName::from_static("oci-subject"), hv);
    }
    Ok(resp)
}

pub(crate) async fn resolve_manifest(
    db: &DatabaseConnection,
    cache_id: i64,
    repo: &str,
    reference: &str,
) -> ServerResult<oci_manifest::Model> {
    if reference.contains(':') {
        let hex = parse_sha256_digest(reference)?;
        let digest = format!("sha256:{hex}");
        return OciManifest::find()
            .filter(oci_manifest::Column::CacheId.eq(cache_id))
            .filter(oci_manifest::Column::Repository.eq(repo))
            .filter(oci_manifest::Column::Digest.eq(&digest))
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .ok_or_else(|| ErrorKind::NoSuchArtifact.into());
    }

    let tag = OciTag::find()
        .filter(oci_tag::Column::CacheId.eq(cache_id))
        .filter(oci_tag::Column::Repository.eq(repo))
        .filter(oci_tag::Column::Tag.eq(reference))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchArtifact)?;

    OciManifest::find_by_id(tag.manifest_id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or_else(|| ErrorKind::NoSuchArtifact.into())
}

async fn handle_get_manifest(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    reference: &str,
    method: &Method,
    headers: &HeaderMap,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let manifest = resolve_manifest(db, cache.id, repo, reference).await?;
    let blob = Blob::find_by_id(manifest.blob_id)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::IncompleteNar)?;

    if *method == Method::GET {
        use sea_orm::ExprTrait as _;
        let _ = OciManifest::update_many()
            .col_expr(
                oci_manifest::Column::DownloadCount,
                Expr::col(oci_manifest::Column::DownloadCount).add(1),
            )
            .filter(oci_manifest::Column::Id.eq(manifest.id))
            .exec(db)
            .await;
    }

    let mut extra = vec![
        (OCI_VERSION_HEADER, "registry/2.0".to_owned()),
        (OCI_DIGEST_HEADER, manifest.digest),
    ];
    if !cache.is_public {
        extra.push((header::CACHE_CONTROL, "private, no-cache".to_owned()));
        extra.push((header::VARY, "Authorization".to_owned()));
    }

    serve_blob(
        state,
        &blob,
        method,
        headers,
        &manifest.media_type,
        None,
        extra,
        false,
    )
    .await
}

async fn handle_delete_manifest(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    reference: &str,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    if reference.contains(':') {
        let hex = parse_sha256_digest(reference)?;
        let digest = format!("sha256:{hex}");
        let target = OciManifest::find()
            .filter(oci_manifest::Column::CacheId.eq(cache.id))
            .filter(oci_manifest::Column::Repository.eq(repo))
            .filter(oci_manifest::Column::Digest.eq(&digest))
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .ok_or(ErrorKind::NoSuchArtifact)?;

        let parent_subquery = SeaQuery::select()
            .from(OciManifestBlob)
            .expr(Expr::col(oci_manifest_blob::Column::ManifestId))
            .and_where(oci_manifest_blob::Column::BlobId.eq(target.blob_id))
            .to_owned();
        let referenced_by_parent = OciManifest::find()
            .filter(oci_manifest::Column::CacheId.eq(cache.id))
            .filter(oci_manifest::Column::Repository.eq(repo))
            .filter(oci_manifest::Column::Id.ne(target.id))
            .filter(oci_manifest::Column::Id.in_subquery(parent_subquery))
            .one(db)
            .await
            .map_err(ServerError::database_error)?;
        if referenced_by_parent.is_some() {
            return Err(ErrorKind::Conflict(format!(
                "OCI manifest {digest} is referenced by a parent image index"
            ))
            .into());
        }

        let txn = db.begin().await.map_err(ServerError::database_error)?;
        OciTag::delete_many()
            .filter(oci_tag::Column::ManifestId.eq(target.id))
            .exec(&txn)
            .await
            .map_err(ServerError::database_error)?;
        OciManifestBlob::delete_many()
            .filter(oci_manifest_blob::Column::ManifestId.eq(target.id))
            .exec(&txn)
            .await
            .map_err(ServerError::database_error)?;
        let deleted = OciManifest::delete_by_id(target.id)
            .exec(&txn)
            .await
            .map_err(ServerError::database_error)?
            .rows_affected;
        txn.commit().await.map_err(ServerError::database_error)?;

        if deleted == 0 {
            return Err(ErrorKind::NoSuchArtifact.into());
        }
        return Ok(StatusCode::ACCEPTED.into_response());
    }

    let rows = OciTag::delete_many()
        .filter(oci_tag::Column::CacheId.eq(cache.id))
        .filter(oci_tag::Column::Repository.eq(repo))
        .filter(oci_tag::Column::Tag.eq(reference))
        .exec(db)
        .await
        .map_err(ServerError::database_error)?
        .rows_affected;

    if rows == 0 {
        return Err(ErrorKind::NoSuchArtifact.into());
    }
    Ok(StatusCode::ACCEPTED.into_response())
}

async fn handle_tags_list(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    query: &OciQuery,
) -> ServerResult<Response> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let mut tags: Vec<String> = OciTag::find()
        .filter(oci_tag::Column::CacheId.eq(cache.id))
        .filter(oci_tag::Column::Repository.eq(repo))
        .all(db)
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|t| t.tag)
        .collect();
    tags.sort();

    if let Some(last) = query.last.as_deref().filter(|s| !s.is_empty()) {
        tags.retain(|t| t.as_str() > last);
    }

    let mut link_hdr: Option<String> = None;
    if let Some(n) = query.n {
        if n == 0 {
            tags.clear();
        } else if tags.len() > n {
            tags.truncate(n);
            if let Some(last_tag) = tags.last() {
                let encoded_last = percent_encode_path_segment(last_tag);
                link_hdr = Some(format!(
                    "</v2/{}/{repo}/tags/list?last={encoded_last}&n={n}>; rel=\"next\"",
                    cache.name
                ));
            }
        }
    }

    let body = serde_json::to_vec(&json!({
        "name": format!("{}/{repo}", cache.name),
        "tags": tags,
    }))
    .map_err(ServerError::request_error)?;
    let mut resp = (
        StatusCode::OK,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
        ],
        body,
    )
        .into_response();
    if let Some(link) = link_hdr
        && let Ok(hv) = HeaderValue::from_str(&link)
    {
        resp.headers_mut().insert(header::LINK, hv);
    }
    Ok(resp)
}

pub(crate) async fn read_blob_bytes(
    state: &State,
    blob: &BlobModel,
    max_bytes: usize,
) -> ServerResult<Option<Vec<u8>>> {
    let db = state.database().await?;
    let storage = state.storage().await?;
    let pairs = load_blob_chunks(db, blob.id).await?;
    let mut raw = Vec::new();
    for (_, chunk) in pairs {
        let download = storage.download_file_db(&chunk.remote_file.0, true).await?;
        let Download::AsyncRead(reader) = download else {
            return Ok(None);
        };
        let remaining = max_bytes.saturating_sub(raw.len());
        let mut limited = reader.take(remaining as u64);
        limited
            .read_to_end(&mut raw)
            .await
            .map_err(ServerError::storage_error)?;
        if raw.len() >= max_bytes {
            break;
        }
    }
    Ok(Some(raw))
}

pub(crate) async fn read_manifest_blob_json(
    state: &State,
    blob: &BlobModel,
) -> ServerResult<Option<Value>> {
    const MAX_MANIFEST_BYTES: usize = 10 * 1024 * 1024;
    let Some(raw) = read_blob_bytes(state, blob, MAX_MANIFEST_BYTES).await? else {
        return Ok(None);
    };
    Ok(serde_json::from_slice::<Value>(&raw).ok())
}

async fn handle_referrers(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    digest: &str,
    query: &OciQuery,
) -> ServerResult<Response> {
    let hex = parse_sha256_digest(digest)?;
    let subject = format!("sha256:{hex}");
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let rows = OciManifest::find()
        .filter(oci_manifest::Column::CacheId.eq(cache.id))
        .filter(oci_manifest::Column::Repository.eq(repo))
        .filter(oci_manifest::Column::SubjectDigest.eq(&subject))
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut manifests = Vec::new();
    let filtered = query.artifact_type.is_some();
    for row in rows {
        let Some(blob) = Blob::find_by_id(row.blob_id)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
        else {
            continue;
        };
        let manifest_json = read_manifest_blob_json(state, &blob).await?;
        let artifact_type = manifest_json
            .as_ref()
            .and_then(|v| {
                v.get("artifactType")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        v.get("config")
                            .and_then(|c| c.get("mediaType"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    })
            })
            .unwrap_or(&row.media_type)
            .to_owned();
        let mut annotations = BTreeMap::<String, String>::new();
        if let Some(obj) = manifest_json
            .as_ref()
            .and_then(|v| v.get("annotations"))
            .and_then(Value::as_object)
        {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    annotations.insert(k.clone(), s.to_owned());
                }
            }
        }
        if let Some(want) = &query.artifact_type
            && &artifact_type != want
        {
            continue;
        }
        manifests.push(json!({
            "mediaType": row.media_type,
            "artifactType": artifact_type,
            "size": blob.size,
            "digest": row.digest,
            "annotations": annotations,
        }));
    }

    let body = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": manifests,
    }))
    .map_err(ServerError::request_error)?;
    let mut resp = (
        StatusCode::OK,
        [
            (OCI_VERSION_HEADER, HeaderValue::from_static("registry/2.0")),
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.oci.image.index.v1+json"),
            ),
        ],
        body,
    )
        .into_response();
    if filtered {
        resp.headers_mut().insert(
            HeaderName::from_static("oci-filters-applied"),
            HeaderValue::from_static("artifactType"),
        );
    }
    Ok(resp)
}
