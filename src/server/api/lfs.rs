//! Git LFS Batch API v1 backed by Bank's deduplicated uncompressed blob store.

use std::collections::BTreeMap;

use anyhow::anyhow;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use chrono::Utc;
use sea_orm::ActiveValue::Set;
use sea_orm::ExprTrait as _;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, OnConflict};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::server::blobs::{
    IngestOptions, MAX_BATCH_ITEMS, attach_blob_to_cache, ingest_body, percent_encode_path_segment,
    serve_blob, validate_hex64, validate_segment,
};
use crate::server::config::CompressionType;
use crate::server::core::cache::CacheName;
use crate::server::database::entity::blob::{self, BlobState, Entity as Blob};
use crate::server::database::entity::lfs_object::{self, Entity as LfsObject};
use crate::server::database::{BankDatabase, check_cache_quota, is_blob_attached_to_cache};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

const LFS_MIME: &str = "application/vnd.git-lfs+json";
const MAX_LFS_JSON_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_REPO_PATH_LEN: usize = 256;

pub fn get_router() -> Router {
    Router::new().route(
        "/{cache}/lfs/{*rest}",
        post(handle_lfs_post)
            .put(handle_lfs_put)
            .get(handle_lfs_get)
            .head(handle_lfs_get),
    )
}

fn parse_repo_path(raw: &str) -> ServerResult<String> {
    if raw.is_empty() || raw.len() > MAX_REPO_PATH_LEN || raw.starts_with('/') || raw.ends_with('/')
    {
        return Err(ErrorKind::RequestError(anyhow!("invalid repository path {raw:?}")).into());
    }
    let segments: Vec<&str> = raw.split('/').collect();
    if segments.len() < 2 {
        return Err(ErrorKind::RequestError(anyhow!(
            "repository path must contain at least owner/repo: {raw:?}"
        ))
        .into());
    }
    for seg in &segments {
        validate_segment(seg, "repo segment")?;
    }
    Ok(segments.join("/"))
}

fn encode_repo_path(repo_slug: &str) -> String {
    repo_slug
        .split('/')
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

async fn handle_lfs_post(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> ServerResult<Response> {
    let rest = raw_rest.trim_start_matches('/');
    if let Some(repo_raw) = rest.strip_suffix("/objects/batch") {
        if body.len() > MAX_LFS_JSON_BODY_BYTES {
            return Err(ErrorKind::PayloadTooLarge(format!(
                "LFS batch payload exceeds {MAX_LFS_JSON_BODY_BYTES} bytes"
            ))
            .into());
        }
        let repo_slug = parse_repo_path(repo_raw)?;
        let payload: BatchRequest = serde_json::from_slice(&body)
            .map_err(|e| ErrorKind::RequestError(anyhow!("invalid LFS batch JSON: {e}")))?;
        batch_objects(state, req_state, cache_name, repo_slug, headers, payload).await
    } else if let Some(repo_raw) = rest.strip_suffix("/verify") {
        if body.len() > 64 * 1024 {
            return Err(
                ErrorKind::PayloadTooLarge("LFS verify payload too large".to_owned()).into(),
            );
        }
        let repo_slug = parse_repo_path(repo_raw)?;
        let payload: VerifyRequest = serde_json::from_slice(&body)
            .map_err(|e| ErrorKind::RequestError(anyhow!("invalid LFS verify JSON: {e}")))?;
        verify_lfs_object(state, req_state, cache_name, repo_slug, payload).await
    } else {
        Err(ErrorKind::NotFound.into())
    }
}

async fn handle_lfs_put(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
    body: Body,
) -> ServerResult<StatusCode> {
    let rest = raw_rest.trim_start_matches('/');
    let Some((repo_raw, oid_raw)) = rest.rsplit_once("/objects/") else {
        return Err(ErrorKind::NotFound.into());
    };
    if oid_raw.contains('/') {
        return Err(ErrorKind::NotFound.into());
    }
    let repo_slug = parse_repo_path(repo_raw)?;
    put_lfs_object(state, req_state, cache_name, repo_slug, oid_raw, body).await
}

async fn handle_lfs_get(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
    method: Method,
    headers: HeaderMap,
) -> ServerResult<Response> {
    let rest = raw_rest.trim_start_matches('/');
    let Some((repo_raw, oid_raw)) = rest.rsplit_once("/objects/") else {
        return Err(ErrorKind::NotFound.into());
    };
    if oid_raw.contains('/') {
        return Err(ErrorKind::NotFound.into());
    }
    let repo_slug = parse_repo_path(repo_raw)?;
    get_lfs_object(
        state, req_state, cache_name, repo_slug, oid_raw, method, headers,
    )
    .await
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
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
    headers: HeaderMap,
    payload: BatchRequest,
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

    let enc_cache = percent_encode_path_segment(&cache.name);
    let enc_repo = encode_repo_path(&repo_slug);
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
                    href: format!("{base}/{enc_cache}/lfs/{enc_repo}/objects/{oid}"),
                    header: auth_headers.clone(),
                    expires_in: 3600,
                },
            );
            let mut verify_headers = auth_headers.clone();
            verify_headers.insert("Content-Type".to_owned(), LFS_MIME.to_owned());
            actions.insert(
                "verify",
                BatchAction {
                    href: format!("{base}/{enc_cache}/lfs/{enc_repo}/verify"),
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
                        href: format!("{base}/{enc_cache}/lfs/{enc_repo}/objects/{oid}"),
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
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
    oid_raw: &str,
    body: Body,
) -> ServerResult<StatusCode> {
    if !state.config.artifacts.enable_lfs {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    let oid = validate_hex64(oid_raw, "oid")?;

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
    if !is_blob_attached_to_cache(db, cache.id, blob.id).await? {
        check_cache_quota(db, &cache, blob.size).await?;
    }
    let _ = attach_blob_to_cache(db, cache.id, blob.id).await?;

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
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
    oid_raw: &str,
    method: Method,
    headers: HeaderMap,
) -> ServerResult<Response> {
    if !state.config.artifacts.enable_lfs {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    let oid = validate_hex64(oid_raw, "oid")?;

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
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

    let blob = Blob::find_by_id(rec.blob_id)
        .filter(blob::Column::State.eq(BlobState::Valid))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::IncompleteNar)?;

    if method == Method::GET {
        let _ = LfsObject::update_many()
            .col_expr(
                lfs_object::Column::DownloadCount,
                Expr::col(lfs_object::Column::DownloadCount).add(1),
            )
            .filter(lfs_object::Column::Id.eq(rec.id))
            .exec(db)
            .await;
    }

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
    state: State,
    req_state: RequestState,
    cache_name: CacheName,
    repo_slug: String,
    payload: VerifyRequest,
) -> ServerResult<Response> {
    if !state.config.artifacts.enable_lfs {
        return Err(ErrorKind::FeatureDisabled.into());
    }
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

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use chrono::{Duration as ChronoDuration, Utc};
    use reqwest::StatusCode;
    use sea_orm::ActiveValue::Set;
    use sea_orm::{Database, EntityTrait};
    use sea_orm_migration::MigratorTrait;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tokio::net::TcpListener;

    use crate::server::access::Token;
    use crate::server::build_router;
    use crate::server::config::load_config_from_str;
    use crate::server::core::signing::NixKeypair;
    use crate::server::database::entity::Json as DbJson;
    use crate::server::database::entity::cache::{self, Entity as CacheEntity};
    use crate::server::database::migration::Migrator;
    use crate::server::token::pq;

    #[tokio::test]
    async fn multi_segment_lfs_batch_and_release_paths() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("nested.db");
        let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
        let storage_dir = dir.path().join("storage");
        std::fs::create_dir_all(&storage_dir).unwrap();
        let hs_path = dir.path().join("hs512");
        std::fs::write(&hs_path, pq::keygen_hs512()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");

        let cfg_toml = format!(
            r#"
api-endpoint = "{base}/"
[database]
url = "{db_url}"
[storage]
type = "local"
path = "{}"
[chunking]
nar-size-threshold = 65536
min-size = 16384
avg-size = 65536
max-size = 262144
[auth.token]
hs512-secret-file = "{}"
issuer = "https://auth.test/"
audience = "bank"
"#,
            storage_dir.display(),
            hs_path.display(),
        );
        let cfg = load_config_from_str(&cfg_toml).unwrap();
        let db = Database::connect(&db_url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();

        let kp = NixKeypair::generate("public").unwrap();
        CacheEntity::insert(cache::ActiveModel {
            name: Set("public".to_owned()),
            keypair: Set(kp.export_keypair()),
            is_public: Set(true),
            store_dir: Set("/nix/store".to_owned()),
            priority: Set(40),
            upstream_cache_key_names: Set(DbJson(vec![])),
            created_at: Set(Utc::now()),
            ..Default::default()
        })
        .exec(&db)
        .await
        .unwrap();

        let (router, state) = build_router(cfg).await;
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let resolved = &state.config.resolved_auth;
        let exp = Utc::now() + ChronoDuration::seconds(600);
        let mut admin_tok = Token::new("alice".to_owned(), &exp);
        admin_tok.set_admin(true);
        let (admin_jwt, _) = resolved
            .keys
            .sign(
                &admin_tok,
                None,
                resolved.issuer.as_deref(),
                resolved.audiences.as_ref(),
            )
            .unwrap();

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1. Multi-segment Git LFS: alice/team/sub/app
        let lfs_bytes = b"nested-lfs-object-payload".to_vec();
        let oid = hex::encode(Sha256::digest(&lfs_bytes));
        let batch_up: Value = client
            .post(format!(
                "{base}/public/lfs/alice/team/sub/app/objects/batch"
            ))
            .bearer_auth(&admin_jwt)
            .json(&json!({
                "operation": "upload",
                "transfers": ["basic"],
                "objects": [{ "oid": oid, "size": lfs_bytes.len() }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        let upload_href = batch_up["objects"][0]["actions"]["upload"]["href"]
            .as_str()
            .unwrap();
        let verify_href = batch_up["objects"][0]["actions"]["verify"]["href"]
            .as_str()
            .unwrap();
        assert_eq!(
            upload_href,
            format!("{base}/public/lfs/alice/team/sub/app/objects/{oid}")
        );
        assert_eq!(
            verify_href,
            format!("{base}/public/lfs/alice/team/sub/app/verify")
        );

        let put_res = client
            .put(upload_href)
            .bearer_auth(&admin_jwt)
            .body(lfs_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(put_res.status(), StatusCode::OK);

        let ver_res = client
            .post(verify_href)
            .bearer_auth(&admin_jwt)
            .json(&json!({ "oid": oid, "size": lfs_bytes.len() }))
            .send()
            .await
            .unwrap();
        assert_eq!(ver_res.status(), StatusCode::OK);

        let batch_dl: Value = client
            .post(format!(
                "{base}/public/lfs/alice/team/sub/app/objects/batch"
            ))
            .json(&json!({
                "operation": "download",
                "objects": [{ "oid": oid, "size": lfs_bytes.len() }]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let dl_href = batch_dl["objects"][0]["actions"]["download"]["href"]
            .as_str()
            .unwrap();
        assert_eq!(
            dl_href,
            format!("{base}/public/lfs/alice/team/sub/app/objects/{oid}")
        );
        let dl_bytes = client
            .get(dl_href)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(dl_bytes.as_ref(), lfs_bytes.as_slice());

        // 2. Multi-segment Releases: alice/team/sub/app
        let rel_bytes = b"nested-release-binary-v1".to_vec();
        let put_rel = client
            .put(format!(
                "{base}/public/releases/alice/team/sub/app/v1.0.0/app-linux"
            ))
            .bearer_auth(&admin_jwt)
            .body(rel_bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(put_rel.status(), StatusCode::CREATED);
        let rel_json: Value = put_rel.json().await.unwrap();
        assert_eq!(
            rel_json["url"],
            format!("{base}/public/releases/alice/team/sub/app/v1.0.0/app-linux")
        );

        let put_ref = client
            .put(format!(
                "{base}/public/releases/alice/team/sub/app/-/refs/latest"
            ))
            .bearer_auth(&admin_jwt)
            .json(&json!({ "target": "v1.0.0" }))
            .send()
            .await
            .unwrap();
        assert_eq!(put_ref.status(), StatusCode::OK);

        let repo_list: Value = client
            .get(format!("{base}/public/releases/alice/team/sub/app"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(repo_list["repo"], "alice/team/sub/app");
        assert_eq!(repo_list["refs"]["latest"], "v1.0.0");
        assert_eq!(repo_list["releases"]["v1.0.0"][0]["name"], "app-linux");

        let tag_list: Value = client
            .get(format!("{base}/public/releases/alice/team/sub/app/latest"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tag_list["repo"], "alice/team/sub/app");
        assert_eq!(tag_list["tag"], "v1.0.0");
        assert_eq!(tag_list["assets"][0]["name"], "app-linux");

        let redir = client
            .get(format!(
                "{base}/public/releases/alice/team/sub/app/latest/app-linux?redirect=true"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(redir.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            redir.headers()["location"],
            "/public/releases/alice/team/sub/app/v1.0.0/app-linux"
        );

        let dl_rel = client
            .get(format!(
                "{base}/public/releases/alice/team/sub/app/latest/app-linux"
            ))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(dl_rel.as_ref(), rel_bytes.as_slice());

        let del_rel = client
            .delete(format!(
                "{base}/public/releases/alice/team/sub/app/v1.0.0/app-linux"
            ))
            .bearer_auth(&admin_jwt)
            .send()
            .await
            .unwrap();
        assert_eq!(del_rel.status(), StatusCode::NO_CONTENT);
    }
}
