//! OCI repository/manifest browsing and DSSE ML-DSA-65 attestation verification endpoints.

use std::collections::{BTreeMap, HashMap};

use anyhow::anyhow;
use axum::{
    Json, Router,
    extract::{Extension, Path, Query},
    http::HeaderMap,
    routing::get,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use oath::token::{TokenVerifier, parse_mldsa65_pubkey_bytes};
use sea_orm::entity::prelude::*;
use sea_orm::{ConnectionTrait, QueryOrder, QuerySelect, Statement};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::server::api::oci::{
    read_blob_bytes, read_manifest_blob_json, resolve_manifest, validate_oci_reference,
    validate_oci_repo,
};
use crate::server::blobs::{find_cache_blob_by_sha256, parse_sha256_digest};
use crate::server::core::cache::CacheName;
use crate::server::database::entity::blob::Entity as Blob;
use crate::server::database::entity::oci_manifest::{self, Entity as OciManifest};
use crate::server::database::entity::oci_tag::{self, Entity as OciTag};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::mldsa65_verify::{PK_LEN, SIG_LEN, verify_mldsa65};
use crate::server::{RequestState, State};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/api/v1/caches/{cache}/oci/repos", get(list_oci_repos))
        .route(
            "/api/v1/caches/{cache}/oci/repos/{*rest}",
            get(dispatch_oci_repo_get),
        )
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
struct OciListQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    pubkey: Option<String>,
}

async fn list_oci_repos(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Query(query): Query<OciListQuery>,
) -> ServerResult<Json<Value>> {
    if !state.config.artifacts.enable_oci {
        return Err(ErrorKind::FeatureDisabled.into());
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

    let backend = db.get_database_backend();
    let limit = query.limit.unwrap_or(50).min(500);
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
            "SELECT COUNT(DISTINCT repository) AS cnt FROM oci_manifest \
             WHERE cache_id = $1 AND repository LIKE $2 ESCAPE '\\'",
            [cache.id.into(), pat.clone().into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0)
    } else {
        db.query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(DISTINCT repository) AS cnt FROM oci_manifest WHERE cache_id = $1",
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
            "SELECT m.repository AS repository, \
             COUNT(DISTINCT m.id) AS manifest_count, \
             COALESCE(CAST(SUM(m.download_count) AS BIGINT), 0) AS total_downloads, \
             MAX(m.created_at) AS last_pushed_at \
             FROM oci_manifest m \
             WHERE m.cache_id = $1 AND m.repository LIKE $2 ESCAPE '\\' \
             GROUP BY m.repository ORDER BY last_pushed_at DESC, m.repository ASC LIMIT $3 OFFSET $4",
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
            "SELECT m.repository AS repository, \
             COUNT(DISTINCT m.id) AS manifest_count, \
             COALESCE(CAST(SUM(m.download_count) AS BIGINT), 0) AS total_downloads, \
             MAX(m.created_at) AS last_pushed_at \
             FROM oci_manifest m \
             WHERE m.cache_id = $1 \
             GROUP BY m.repository ORDER BY last_pushed_at DESC, m.repository ASC LIMIT $2 OFFSET $3",
            [cache.id.into(), (limit as i64).into(), (offset as i64).into()],
        ))
        .await
        .map_err(ServerError::database_error)?
    };

    let tag_counts_rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT repository, COUNT(id) AS cnt FROM oci_tag WHERE cache_id = $1 GROUP BY repository",
            [cache.id.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let mut tag_counts: HashMap<String, i64> = HashMap::new();
    for r in tag_counts_rows {
        let repo: String = r.try_get("", "repository").unwrap_or_default();
        let cnt: i64 = r.try_get("", "cnt").unwrap_or(0);
        tag_counts.insert(repo, cnt);
    }

    let size_rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT repository, COALESCE(CAST(SUM(sz) AS BIGINT), 0) AS total_bytes FROM ( \
               SELECT DISTINCT m.repository, b.id AS blob_id, b.size AS sz \
               FROM oci_manifest m INNER JOIN blob b ON b.id = m.blob_id \
               WHERE m.cache_id = $1 \
               UNION \
               SELECT DISTINCT m.repository, b.id AS blob_id, b.size AS sz \
               FROM oci_manifest m \
               INNER JOIN oci_manifest_blob mb ON mb.manifest_id = m.id \
               INNER JOIN blob b ON b.id = mb.blob_id \
               WHERE m.cache_id = $2 \
             ) t GROUP BY repository",
            [cache.id.into(), cache.id.into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let mut repo_sizes: HashMap<String, i64> = HashMap::new();
    for r in size_rows {
        let repo: String = r.try_get("", "repository").unwrap_or_default();
        let bytes: i64 = r.try_get("", "total_bytes").unwrap_or(0);
        repo_sizes.insert(repo, bytes);
    }

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let repo: String = r.try_get("", "repository").unwrap_or_default();
            let last_pushed_at: Option<DateTime<Utc>> =
                r.try_get::<DateTime<Utc>>("", "last_pushed_at").ok();
            json!({
                "repository": repo,
                "tag_count": tag_counts.get(&repo).copied().unwrap_or(0),
                "manifest_count": r.try_get::<i64>("", "manifest_count").unwrap_or(0),
                "total_size_bytes": repo_sizes.get(&repo).copied().unwrap_or(0),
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

async fn dispatch_oci_repo_get(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_rest)): Path<(CacheName, String)>,
    Query(query): Query<OciListQuery>,
    headers: HeaderMap,
) -> ServerResult<Json<Value>> {
    if !state.config.artifacts.enable_oci {
        return Err(ErrorKind::FeatureDisabled.into());
    }
    let rest = raw_rest.trim_start_matches('/');
    if let Some(repo) = rest.strip_suffix("/manifests") {
        validate_oci_repo(repo)?;
        return list_oci_manifests(&state, &req_state, &cache_name, repo, &query).await;
    }
    if let Some((repo, reference)) = rest.rsplit_once("/manifests/")
        && !reference.is_empty()
        && !reference.contains('/')
    {
        validate_oci_repo(repo)?;
        validate_oci_reference(reference)?;
        return inspect_oci_manifest(&state, &req_state, &cache_name, repo, reference).await;
    }
    if let Some((repo, digest)) = rest.rsplit_once("/attestations/")
        && !digest.is_empty()
        && !digest.contains('/')
    {
        validate_oci_repo(repo)?;
        return inspect_and_verify_attestations(
            &state,
            &req_state,
            &cache_name,
            repo,
            digest,
            &query,
            &headers,
        )
        .await;
    }
    Err(ErrorKind::NotFound.into())
}

async fn list_oci_manifests(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    query: &OciListQuery,
) -> ServerResult<Json<Value>> {
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let total = OciManifest::find()
        .filter(oci_manifest::Column::CacheId.eq(cache.id))
        .filter(oci_manifest::Column::Repository.eq(repo))
        .count(db)
        .await
        .map_err(ServerError::database_error)?;
    let limit = query.limit.unwrap_or(50).min(500);
    let offset = query.offset.unwrap_or(0);

    let rows = OciManifest::find()
        .filter(oci_manifest::Column::CacheId.eq(cache.id))
        .filter(oci_manifest::Column::Repository.eq(repo))
        .order_by_desc(oci_manifest::Column::CreatedAt)
        .order_by_desc(oci_manifest::Column::Id)
        .limit(limit)
        .offset(offset)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let tag_rows = OciTag::find()
        .filter(oci_tag::Column::CacheId.eq(cache.id))
        .filter(oci_tag::Column::Repository.eq(repo))
        .all(db)
        .await
        .map_err(ServerError::database_error)?;
    let mut tags_by_manifest: HashMap<i64, Vec<String>> = HashMap::new();
    for t in tag_rows {
        tags_by_manifest
            .entry(t.manifest_id)
            .or_default()
            .push(t.tag);
    }
    for list in tags_by_manifest.values_mut() {
        list.sort();
    }

    let backend = db.get_database_backend();
    let ref_rows = db
        .query_all_raw(Statement::from_sql_and_values(
            backend,
            "SELECT subject_digest, COUNT(id) AS cnt FROM oci_manifest \
             WHERE cache_id = $1 AND repository = $2 AND subject_digest IS NOT NULL \
             GROUP BY subject_digest",
            [cache.id.into(), repo.to_owned().into()],
        ))
        .await
        .map_err(ServerError::database_error)?;
    let mut referrer_counts: HashMap<String, i64> = HashMap::new();
    for r in ref_rows {
        if let Ok(d) = r.try_get::<String>("", "subject_digest") {
            let cnt: i64 = r.try_get("", "cnt").unwrap_or(0);
            referrer_counts.insert(d, cnt);
        }
    }

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let size = Blob::find_by_id(row.blob_id)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .map(|b| b.size)
            .unwrap_or(0);
        let tags = tags_by_manifest.remove(&row.id).unwrap_or_default();
        let referrer_count = referrer_counts.get(&row.digest).copied().unwrap_or(0);
        items.push(json!({
            "digest": row.digest,
            "media_type": row.media_type,
            "size": size,
            "tags": tags,
            "download_count": row.download_count,
            "referrer_count": referrer_count,
            "subject_digest": row.subject_digest,
            "created_by": row.created_by,
            "created_at": row.created_at.to_rfc3339(),
        }));
    }

    Ok(Json(json!({
        "repository": repo,
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

async fn inspect_oci_manifest(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    reference: &str,
) -> ServerResult<Json<Value>> {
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
    let manifest_json = read_manifest_blob_json(state, &blob).await?;

    let mut tags: Vec<String> = OciTag::find()
        .filter(oci_tag::Column::CacheId.eq(cache.id))
        .filter(oci_tag::Column::Repository.eq(repo))
        .filter(oci_tag::Column::ManifestId.eq(manifest.id))
        .all(db)
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|t| t.tag)
        .collect();
    tags.sort();

    let mut platforms: Vec<Value> = Vec::new();
    if let Some(arr) = manifest_json
        .as_ref()
        .and_then(|v| v.get("manifests"))
        .and_then(Value::as_array)
    {
        for item in arr {
            let p = item.get("platform");
            platforms.push(json!({
                "digest": item.get("digest").and_then(Value::as_str),
                "media_type": item.get("mediaType").and_then(Value::as_str),
                "size": item.get("size").and_then(Value::as_i64).unwrap_or(0),
                "os": p.and_then(|x| x.get("os")).and_then(Value::as_str),
                "architecture": p.and_then(|x| x.get("architecture")).and_then(Value::as_str),
                "variant": p.and_then(|x| x.get("variant")).and_then(Value::as_str),
                "annotations": item.get("annotations").cloned().unwrap_or_else(|| json!({})),
            }));
        }
    }

    let mut layers: Vec<Value> = Vec::new();
    let mut total_layer_bytes: i64 = 0;
    if let Some(arr) = manifest_json
        .as_ref()
        .and_then(|v| v.get("layers"))
        .and_then(Value::as_array)
    {
        for item in arr {
            let sz = item.get("size").and_then(Value::as_i64).unwrap_or(0);
            total_layer_bytes = total_layer_bytes.saturating_add(sz);
            layers.push(json!({
                "digest": item.get("digest").and_then(Value::as_str),
                "media_type": item.get("mediaType").and_then(Value::as_str),
                "size": sz,
            }));
        }
    }

    let mut config_summary: Option<Value> = None;
    if let Some(cfg_desc) = manifest_json.as_ref().and_then(|v| v.get("config")) {
        let cfg_digest = cfg_desc.get("digest").and_then(Value::as_str);
        let cfg_media_type = cfg_desc.get("mediaType").and_then(Value::as_str);
        let cfg_size = cfg_desc.get("size").and_then(Value::as_i64).unwrap_or(0);
        let mut parsed_cfg: Option<Value> = None;
        if let Some(d) = cfg_digest
            && let Ok(hex) = parse_sha256_digest(d)
            && let Some(cfg_blob) =
                find_cache_blob_by_sha256(db, cache.id, &hex, Some("none")).await?
        {
            parsed_cfg = read_manifest_blob_json(state, &cfg_blob).await?;
        }
        let cfg_obj = parsed_cfg.as_ref().and_then(|v| v.get("config"));
        config_summary = Some(json!({
            "digest": cfg_digest,
            "media_type": cfg_media_type,
            "size": cfg_size,
            "architecture": parsed_cfg.as_ref().and_then(|v| v.get("architecture")).and_then(Value::as_str),
            "os": parsed_cfg.as_ref().and_then(|v| v.get("os")).and_then(Value::as_str),
            "created": parsed_cfg.as_ref().and_then(|v| v.get("created")).and_then(Value::as_str),
            "entrypoint": cfg_obj.and_then(|c| c.get("Entrypoint")).cloned(),
            "cmd": cfg_obj.and_then(|c| c.get("Cmd")).cloned(),
            "labels": cfg_obj.and_then(|c| c.get("Labels")).cloned(),
        }));
    }

    let ref_rows = OciManifest::find()
        .filter(oci_manifest::Column::CacheId.eq(cache.id))
        .filter(oci_manifest::Column::Repository.eq(repo))
        .filter(oci_manifest::Column::SubjectDigest.eq(&manifest.digest))
        .order_by_desc(oci_manifest::Column::CreatedAt)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;
    let mut referrers = Vec::with_capacity(ref_rows.len());
    for r in ref_rows {
        let Some(rb) = Blob::find_by_id(r.blob_id)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
        else {
            continue;
        };
        let rjson = read_manifest_blob_json(state, &rb).await?;
        let artifact_type = extract_artifact_type(rjson.as_ref(), &r.media_type);
        let annotations = extract_annotations(rjson.as_ref());
        referrers.push(json!({
            "digest": r.digest,
            "media_type": r.media_type,
            "artifact_type": artifact_type,
            "size": rb.size,
            "annotations": annotations,
            "created_at": r.created_at.to_rfc3339(),
        }));
    }

    Ok(Json(json!({
        "repository": repo,
        "digest": manifest.digest,
        "media_type": manifest.media_type,
        "size": blob.size,
        "total_layer_bytes": total_layer_bytes,
        "tags": tags,
        "is_index": !platforms.is_empty(),
        "platforms": platforms,
        "layers": layers,
        "config": config_summary,
        "download_count": manifest.download_count,
        "subject_digest": manifest.subject_digest,
        "created_by": manifest.created_by,
        "created_at": manifest.created_at.to_rfc3339(),
        "referrers": referrers,
    })))
}

fn extract_artifact_type(manifest_json: Option<&Value>, fallback: &str) -> String {
    manifest_json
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
        .unwrap_or(fallback)
        .to_owned()
}

fn extract_annotations(manifest_json: Option<&Value>) -> BTreeMap<String, String> {
    let mut annotations = BTreeMap::new();
    if let Some(obj) = manifest_json
        .and_then(|v| v.get("annotations"))
        .and_then(Value::as_object)
    {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                annotations.insert(k.clone(), s.to_owned());
            }
        }
    }
    annotations
}

#[derive(Debug, Deserialize)]
struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    payload_type: String,
    payload: String,
    #[serde(default)]
    signatures: Vec<DsseSignature>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct DsseSignature {
    #[serde(default)]
    keyid: String,
    #[serde(default)]
    alg: String,
    sig: String,
}

fn decode_b64_any(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    BASE64_STANDARD
        .decode(trimmed)
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .ok()
}

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

struct CandidateKeys {
    raw_mldsa65: Vec<(String, Vec<u8>)>,
    verifiers: Vec<TokenVerifier>,
}

fn collect_candidate_keys(
    state: &State,
    pubkey_param: Option<&str>,
) -> ServerResult<CandidateKeys> {
    let mut raw_mldsa65: Vec<(String, Vec<u8>)> = Vec::new();
    let mut verifiers: Vec<TokenVerifier> = Vec::new();

    if let Some(raw_pk) = pubkey_param.map(str::trim).filter(|s| !s.is_empty()) {
        let pk = parse_mldsa65_pubkey_bytes(raw_pk.as_bytes()).map_err(|e| {
            ErrorKind::RequestError(anyhow!("invalid ML-DSA-65 pubkey parameter: {e}"))
        })?;
        let verifier = TokenVerifier::from_materials(None, None, Some(pk), None, None, None)
            .map_err(|e| ErrorKind::RequestError(anyhow!("failed building PQ verifier: {e}")))?;
        for entry in verifier.pq_jwks().keys {
            if let Some(bytes) = decode_b64_any(&entry.public_key)
                && bytes.len() == PK_LEN
            {
                raw_mldsa65.push((entry.kid, bytes));
            }
        }
        verifiers.push(verifier);
    }

    let server_oath = &state.config.resolved_auth.keys.oath;
    let jwks = server_oath.pq_jwks();
    if !jwks.keys.is_empty() {
        for entry in jwks.keys {
            if let Some(bytes) = decode_b64_any(&entry.public_key)
                && bytes.len() == PK_LEN
                && !raw_mldsa65.iter().any(|(k, _)| k == &entry.kid)
            {
                raw_mldsa65.push((entry.kid, bytes));
            }
        }
        verifiers.push(server_oath.clone());
    }

    Ok(CandidateKeys {
        raw_mldsa65,
        verifiers,
    })
}

fn verify_dsse_envelope(
    envelope: &DsseEnvelope,
    payload_bytes: &[u8],
    keys: &CandidateKeys,
) -> (bool, &'static str, String) {
    if envelope.signatures.is_empty() {
        return (
            false,
            "invalid_signature",
            "DSSE envelope contains no signatures".to_owned(),
        );
    }
    if keys.raw_mldsa65.is_empty() && keys.verifiers.is_empty() {
        return (
            false,
            "unverified_no_key",
            "no ML-DSA-65 public key configured on server or provided via ?pubkey=".to_owned(),
        );
    }

    let pae = dsse_pae(&envelope.payload_type, payload_bytes);
    let pae_sha256 = hex::encode(Sha256::digest(&pae));
    let payload_sha256 = hex::encode(Sha256::digest(payload_bytes));

    for sig_entry in &envelope.signatures {
        let alg_norm = sig_entry.alg.trim().to_ascii_uppercase();
        if !alg_norm.is_empty() && alg_norm != "ML-DSA-65" && alg_norm != "MLDSA65" {
            continue;
        }

        // 1. Compact JWS ML-DSA-65 signature verified through oath TokenVerifier.
        if sig_entry.sig.matches('.').count() == 2 {
            for v in &keys.verifiers {
                let mut relaxed = v.clone();
                relaxed.issuer = None;
                relaxed.audience = None;
                if let Ok(claims) = relaxed.verify(&sig_entry.sig) {
                    let expected_pae = format!("dsse-pae-sha256:{pae_sha256}");
                    let expected_payload = format!("sha256:{payload_sha256}");
                    if claims.sub == expected_pae
                        || claims.sub == expected_payload
                        || claims.sub == pae_sha256
                        || claims.sub == payload_sha256
                    {
                        return (
                            true,
                            "verified",
                            format!(
                                "verified ML-DSA-65 JWS signature via oath (keyid={})",
                                sig_entry.keyid
                            ),
                        );
                    }
                }
            }
            continue;
        }

        // 2. Raw FIPS 204 ML-DSA-65 signature over DSSE PAE (e.g. from cast provenance).
        let Some(sig_bytes) = decode_b64_any(&sig_entry.sig) else {
            continue;
        };
        if sig_bytes.len() != SIG_LEN {
            continue;
        }

        let mut ordered: Vec<&(String, Vec<u8>)> = Vec::with_capacity(keys.raw_mldsa65.len());
        if !sig_entry.keyid.is_empty() {
            for item in &keys.raw_mldsa65 {
                if item.0 == sig_entry.keyid {
                    ordered.push(item);
                }
            }
        }
        for item in &keys.raw_mldsa65 {
            if !ordered.iter().any(|existing| existing.0 == item.0) {
                ordered.push(item);
            }
        }

        for (kid, pk_bytes) in ordered {
            if verify_mldsa65(pk_bytes, &pae, &sig_bytes, b"") {
                return (
                    true,
                    "verified",
                    format!("verified FIPS 204 ML-DSA-65 DSSE signature (kid={kid})"),
                );
            }
        }
    }

    (
        false,
        "invalid_signature",
        "no ML-DSA-65 signature matched any trusted public key".to_owned(),
    )
}

async fn inspect_and_verify_attestations(
    state: &State,
    req_state: &RequestState,
    cache_name: &CacheName,
    repo: &str,
    digest: &str,
    query: &OciListQuery,
    headers: &HeaderMap,
) -> ServerResult<Json<Value>> {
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

    let pubkey_param = query.pubkey.as_deref().or_else(|| {
        headers
            .get("x-bank-attestation-pubkey")
            .and_then(|v| v.to_str().ok())
    });
    let candidate_keys = collect_candidate_keys(state, pubkey_param)?;

    let rows = OciManifest::find()
        .filter(oci_manifest::Column::CacheId.eq(cache.id))
        .filter(oci_manifest::Column::Repository.eq(repo))
        .filter(oci_manifest::Column::SubjectDigest.eq(&subject))
        .order_by_desc(oci_manifest::Column::CreatedAt)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut attestations = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(manifest_blob) = Blob::find_by_id(row.blob_id)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
        else {
            continue;
        };
        let manifest_json = read_manifest_blob_json(state, &manifest_blob).await?;
        let artifact_type = extract_artifact_type(manifest_json.as_ref(), &row.media_type);

        let mut dsse_bytes: Option<Vec<u8>> = None;
        if let Some(layers) = manifest_json
            .as_ref()
            .and_then(|v| v.get("layers"))
            .and_then(Value::as_array)
        {
            for layer in layers {
                let Some(layer_digest) = layer.get("digest").and_then(Value::as_str) else {
                    continue;
                };
                let Ok(layer_hex) = parse_sha256_digest(layer_digest) else {
                    continue;
                };
                let Some(layer_blob) =
                    find_cache_blob_by_sha256(db, cache.id, &layer_hex, Some("none")).await?
                else {
                    continue;
                };
                if let Some(raw) = read_blob_bytes(state, &layer_blob, 4 * 1024 * 1024).await?
                    && serde_json::from_slice::<DsseEnvelope>(&raw).is_ok()
                {
                    dsse_bytes = Some(raw);
                    break;
                }
            }
        }

        let Some(raw_env) = dsse_bytes else {
            attestations.push(json!({
                "referrer_digest": row.digest,
                "artifact_type": artifact_type,
                "payload_type": Value::Null,
                "statement": Value::Null,
                "signatures": [],
                "verified": false,
                "verification_status": "malformed_envelope",
                "verification_detail": "referrer manifest has no DSSE envelope layer",
            }));
            continue;
        };

        let envelope: DsseEnvelope = match serde_json::from_slice(&raw_env) {
            Ok(env) => env,
            Err(e) => {
                attestations.push(json!({
                    "referrer_digest": row.digest,
                    "artifact_type": artifact_type,
                    "payload_type": Value::Null,
                    "statement": Value::Null,
                    "signatures": [],
                    "verified": false,
                    "verification_status": "malformed_envelope",
                    "verification_detail": format!("failed to parse DSSE envelope: {e}"),
                }));
                continue;
            }
        };

        let Some(payload_bytes) = decode_b64_any(&envelope.payload) else {
            attestations.push(json!({
                "referrer_digest": row.digest,
                "artifact_type": artifact_type,
                "payload_type": envelope.payload_type,
                "statement": Value::Null,
                "signatures": envelope.signatures,
                "verified": false,
                "verification_status": "malformed_envelope",
                "verification_detail": "failed to base64-decode DSSE payload",
            }));
            continue;
        };

        let statement: Value = serde_json::from_slice(&payload_bytes).unwrap_or(Value::Null);
        let (verified, status, detail) =
            verify_dsse_envelope(&envelope, &payload_bytes, &candidate_keys);

        let sig_summaries: Vec<Value> = envelope
            .signatures
            .iter()
            .map(|s| {
                json!({
                    "keyid": s.keyid,
                    "alg": s.alg,
                })
            })
            .collect();

        attestations.push(json!({
            "referrer_digest": row.digest,
            "artifact_type": artifact_type,
            "payload_type": envelope.payload_type,
            "statement": statement,
            "signatures": sig_summaries,
            "verified": verified,
            "verification_status": status,
            "verification_detail": detail,
        }));
    }

    Ok(Json(json!({
        "repository": repo,
        "digest": subject,
        "attestations": attestations,
    })))
}
