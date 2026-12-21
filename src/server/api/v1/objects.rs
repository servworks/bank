//! Nix store path browser, closure inspection, deletion, and pin-aware pruning endpoints.

use std::collections::{HashMap, HashSet, VecDeque};

use anyhow::anyhow;
use axum::{
    Json, Router,
    extract::{Extension, Path, Query},
    routing::{get, post},
};
use chrono::{Duration as ChronoDuration, Utc};
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, LikeExpr, Query as SeaQuery};
use sea_orm::{
    ConnectionTrait, ExprTrait, JoinType, QueryOrder, QuerySelect, RelationTrait, Statement,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::blobs::MAX_BATCH_ITEMS;
use crate::server::core::cache::CacheName;
use crate::server::core::nix_store::StorePathHash;
use crate::server::database::BankDatabase;
use crate::server::database::entity::nar::{self, Entity as Nar};
use crate::server::database::entity::object::{self, Entity as Object};
use crate::server::database::entity::pin::{self, Entity as Pin};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/api/v1/caches/{cache}/objects", get(list_objects))
        .route(
            "/api/v1/caches/{cache}/objects/delete-batch",
            post(delete_objects_batch),
        )
        .route(
            "/api/v1/caches/{cache}/objects/{store_path_hash}",
            get(inspect_object).delete(delete_object),
        )
        .route("/api/v1/caches/{cache}/prune", post(prune_cache))
}

fn store_base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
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
struct ListObjectsQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    system: Option<String>,
    #[serde(default)]
    deriver: Option<String>,
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default)]
    created_by: Option<String>,
    #[serde(default)]
    sort: Option<String>,
    #[serde(default)]
    order: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    offset: Option<u64>,
}

async fn list_objects(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Query(query): Query<ListObjectsQuery>,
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

    let mut sel = Object::find()
        .filter(object::Column::CacheId.eq(cache.id))
        .join(JoinType::InnerJoin, object::Relation::Nar.def());

    if let Some(q) = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let pat = escape_like_contains(q);
        sel = sel.filter(
            Expr::col((Object, object::Column::StorePath))
                .like(LikeExpr::new(pat.clone()).escape('\\'))
                .or(Expr::col((Object, object::Column::StorePathHash))
                    .like(LikeExpr::new(pat).escape('\\'))),
        );
    }
    if let Some(sys) = query.system.as_deref().filter(|s| !s.is_empty()) {
        sel = sel.filter(object::Column::System.eq(sys));
    }
    if let Some(drv) = query.deriver.as_deref().filter(|s| !s.is_empty()) {
        let pat = escape_like_contains(drv);
        sel = sel.filter(
            Expr::col((Object, object::Column::Deriver)).like(LikeExpr::new(pat).escape('\\')),
        );
    }
    if let Some(by) = query.created_by.as_deref().filter(|s| !s.is_empty()) {
        sel = sel.filter(object::Column::CreatedBy.eq(by));
    }
    if let Some(pinned) = query.pinned {
        let pin_sub = SeaQuery::select()
            .from(Pin)
            .expr(Expr::val(1))
            .and_where(
                Expr::col((Pin, pin::Column::CacheId)).equals((Object, object::Column::CacheId)),
            )
            .and_where(
                Expr::col((Pin, pin::Column::StorePath))
                    .equals((Object, object::Column::StorePath)),
            )
            .to_owned();
        if pinned {
            sel = sel.filter(Expr::exists(pin_sub));
        } else {
            sel = sel.filter(Expr::exists(pin_sub).not());
        }
    }

    let total = sel
        .clone()
        .count(db)
        .await
        .map_err(ServerError::database_error)?;

    let asc = query
        .order
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("asc"));

    let ordered = match query.sort.as_deref() {
        Some("last_accessed_at") => {
            if asc {
                sel.order_by_asc(object::Column::LastAccessedAt)
            } else {
                sel.order_by_desc(object::Column::LastAccessedAt)
            }
        }
        Some("nar_size") => {
            if asc {
                sel.order_by_asc(nar::Column::NarSize)
            } else {
                sel.order_by_desc(nar::Column::NarSize)
            }
        }
        Some("downloads") | Some("download_count") => {
            if asc {
                sel.order_by_asc(object::Column::DownloadCount)
            } else {
                sel.order_by_desc(object::Column::DownloadCount)
            }
        }
        _ => {
            if asc {
                sel.order_by_asc(object::Column::CreatedAt)
            } else {
                sel.order_by_desc(object::Column::CreatedAt)
            }
        }
    };

    let limit = std::cmp::Ord::min(query.limit.unwrap_or(50), 1000);
    let offset = query.offset.unwrap_or(0);

    let rows = ordered
        .select_also(Nar)
        .limit(limit)
        .offset(offset)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let pins = Pin::find()
        .filter(pin::Column::CacheId.eq(cache.id))
        .all(db)
        .await
        .map_err(ServerError::database_error)?;
    let mut pins_by_path: HashMap<String, Vec<String>> = HashMap::new();
    for p in pins {
        pins_by_path.entry(p.store_path).or_default().push(p.name);
    }

    let items: Vec<Value> = rows
        .into_iter()
        .map(|(obj, nar_opt)| {
            let pin_names = pins_by_path
                .get(&obj.store_path)
                .cloned()
                .unwrap_or_default();
            let pinned = !pin_names.is_empty();
            let (nar_hash, nar_size, compression) = nar_opt
                .map(|n| (n.nar_hash, n.nar_size, n.compression))
                .unwrap_or_default();
            json!({
                "store_path": obj.store_path,
                "store_path_hash": obj.store_path_hash,
                "nar_hash": nar_hash,
                "nar_size": nar_size,
                "compression": compression,
                "system": obj.system,
                "deriver": obj.deriver,
                "created_by": obj.created_by,
                "created_at": obj.created_at.to_rfc3339(),
                "last_accessed_at": obj.last_accessed_at.map(|t| t.to_rfc3339()),
                "download_count": obj.download_count,
                "pinned": pinned,
                "pins": pin_names,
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

async fn inspect_object(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_hash)): Path<(CacheName, String)>,
) -> ServerResult<Json<Value>> {
    let sph = StorePathHash::new(raw_hash)?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let (object, _cache, nar, _) = db
        .find_object_and_chunks_by_store_path_hash(&cache_name, &sph, false)
        .await?;

    let chunks = if nar.num_chunks > 0 {
        db.find_object_and_chunks_by_store_path_hash(&cache_name, &sph, true)
            .await
            .map(|(_, _, _, c)| c)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let file_size: i64 = chunks
        .iter()
        .flatten()
        .map(|c| c.file_size.unwrap_or(c.chunk_size))
        .sum();

    let backend = db.get_database_backend();
    let shared_chunk_count = db
        .query_one_raw(Statement::from_sql_and_values(
            backend,
            "SELECT COUNT(DISTINCT cr.chunk_id) AS cnt \
             FROM chunkref cr \
             WHERE cr.nar_id = $1 AND cr.chunk_id IS NOT NULL \
               AND ((SELECT COUNT(*) FROM chunkref cr2 WHERE cr2.chunk_id = cr.chunk_id) \
                  + (SELECT COUNT(*) FROM blob_chunkref bcr WHERE bcr.chunk_id = cr.chunk_id)) > 1",
            [nar.id.into()],
        ))
        .await
        .map_err(ServerError::database_error)?
        .and_then(|r| r.try_get::<i64>("", "cnt").ok())
        .unwrap_or(0);

    // Load cache objects + NAR sizes to compute referrers and transitive closure.
    let cache_objs = Object::find()
        .filter(object::Column::CacheId.eq(cache.id))
        .find_also_related(Nar)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let target_base = store_base(&object.store_path).to_owned();
    let mut by_base: HashMap<String, (i64, Vec<String>)> = HashMap::new();
    let mut referrers: Vec<Value> = Vec::new();
    for (o, n_opt) in &cache_objs {
        let sz = n_opt.as_ref().map(|n| n.nar_size).unwrap_or(0);
        let b = store_base(&o.store_path).to_owned();
        if o.id != object.id && o.references.0.iter().any(|r| store_base(r) == target_base) {
            referrers.push(json!({
                "store_path": o.store_path,
                "store_path_hash": o.store_path_hash,
            }));
        }
        by_base.insert(b, (sz, o.references.0.clone()));
    }

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(target_base);
    let mut closure_count: usize = 0;
    let mut closure_size_bytes: i64 = 0;
    while let Some(cur) = queue.pop_front() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        if let Some((sz, refs)) = by_base.get(&cur) {
            closure_count += 1;
            closure_size_bytes = closure_size_bytes.saturating_add(*sz);
            for r in refs {
                let rb = store_base(r);
                if !visited.contains(rb) {
                    queue.push_back(rb.to_owned());
                }
            }
        }
    }

    let pins: Vec<String> = Pin::find()
        .filter(pin::Column::CacheId.eq(cache.id))
        .filter(pin::Column::StorePath.eq(&object.store_path))
        .all(db)
        .await
        .map_err(ServerError::database_error)?
        .into_iter()
        .map(|p| p.name)
        .collect();

    Ok(Json(json!({
        "store_path": object.store_path,
        "store_path_hash": object.store_path_hash,
        "nar_hash": nar.nar_hash,
        "nar_size": nar.nar_size,
        "file_size": file_size,
        "compression": nar.compression,
        "chunk_count": nar.num_chunks,
        "chunk_sharing_count": shared_chunk_count,
        "system": object.system,
        "deriver": object.deriver,
        "sigs": object.sigs.0,
        "ca": object.ca,
        "references": object.references.0,
        "referrers": referrers,
        "closure_count": closure_count,
        "closure_size_bytes": closure_size_bytes,
        "pins": pins,
        "download_count": object.download_count,
        "created_at": object.created_at.to_rfc3339(),
        "last_accessed_at": object.last_accessed_at.map(|t| t.to_rfc3339()),
        "created_by": object.created_by,
    })))
}

async fn pinned_closure_bases(
    db: &DatabaseConnection,
    cache_id: i64,
) -> ServerResult<(HashSet<String>, HashMap<String, Vec<String>>)> {
    let pins = Pin::find()
        .filter(pin::Column::CacheId.eq(cache_id))
        .all(db)
        .await
        .map_err(ServerError::database_error)?;
    let mut direct_pins: HashMap<String, Vec<String>> = HashMap::new();
    for p in &pins {
        direct_pins
            .entry(store_base(&p.store_path).to_owned())
            .or_default()
            .push(p.name.clone());
    }
    if pins.is_empty() {
        return Ok((HashSet::new(), direct_pins));
    }

    let objects = Object::find()
        .filter(object::Column::CacheId.eq(cache_id))
        .all(db)
        .await
        .map_err(ServerError::database_error)?;
    let by_base: HashMap<String, Vec<String>> = objects
        .into_iter()
        .map(|o| (store_base(&o.store_path).to_owned(), o.references.0))
        .collect();

    let mut protected = HashSet::new();
    let mut queue: VecDeque<String> = pins
        .into_iter()
        .map(|p| store_base(&p.store_path).to_owned())
        .collect();
    while let Some(cur) = queue.pop_front() {
        if !protected.insert(cur.clone()) {
            continue;
        }
        if let Some(refs) = by_base.get(&cur) {
            for r in refs {
                let rb = store_base(r);
                if !protected.contains(rb) {
                    queue.push_back(rb.to_owned());
                }
            }
        }
    }
    Ok((protected, direct_pins))
}

#[derive(Debug, Default, Deserialize)]
struct DeleteObjectQuery {
    #[serde(default)]
    force: Option<bool>,
}

async fn delete_object(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, raw_hash)): Path<(CacheName, String)>,
    Query(query): Query<DeleteObjectQuery>,
) -> ServerResult<Json<Value>> {
    let sph = StorePathHash::new(raw_hash)?;
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let obj = Object::find()
        .filter(object::Column::CacheId.eq(cache.id))
        .filter(object::Column::StorePathHash.eq(sph.as_str()))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NoSuchObject)?;

    let force = query.force.unwrap_or(false);
    if !force {
        let (protected, direct_pins) = pinned_closure_bases(db, cache.id).await?;
        let base = store_base(&obj.store_path);
        if protected.contains(base) {
            let detail = direct_pins
                .get(base)
                .map(|names| format!("pin(s): {}", names.join(", ")))
                .unwrap_or_else(|| "a pinned closure".to_owned());
            return Err(ErrorKind::Conflict(format!(
                "object {} is protected by {detail}; pass force=true to delete",
                obj.store_path
            ))
            .into());
        }
    }

    Object::delete_by_id(obj.id)
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;

    Ok(Json(json!({
        "deleted": true,
        "store_path_hash": obj.store_path_hash,
        "store_path": obj.store_path,
    })))
}

#[derive(Debug, Deserialize)]
struct DeleteBatchRequest {
    store_path_hashes: Vec<String>,
    #[serde(default)]
    force: bool,
}

async fn delete_objects_batch(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Json(payload): Json<DeleteBatchRequest>,
) -> ServerResult<Json<Value>> {
    if payload.store_path_hashes.len() > MAX_BATCH_ITEMS {
        return Err(ErrorKind::RequestError(anyhow!(
            "delete batch exceeds maximum of {MAX_BATCH_ITEMS} hashes"
        ))
        .into());
    }

    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let (protected, _) = if payload.force {
        (HashSet::new(), HashMap::new())
    } else {
        pinned_closure_bases(db, cache.id).await?
    };

    let mut validated = Vec::with_capacity(payload.store_path_hashes.len());
    for h in &payload.store_path_hashes {
        validated.push(StorePathHash::new(h.clone())?.to_string());
    }

    let found_rows = Object::find()
        .filter(object::Column::CacheId.eq(cache.id))
        .filter(object::Column::StorePathHash.is_in(validated.iter().cloned()))
        .all(db)
        .await
        .map_err(ServerError::database_error)?;
    let by_hash: HashMap<String, object::Model> = found_rows
        .into_iter()
        .map(|o| (o.store_path_hash.clone(), o))
        .collect();

    let mut ids_to_delete = Vec::new();
    let mut deleted = Vec::new();
    let mut skipped_pinned = Vec::new();
    let mut not_found = Vec::new();

    for h in validated {
        let Some(obj) = by_hash.get(&h) else {
            not_found.push(h);
            continue;
        };
        if !payload.force && protected.contains(store_base(&obj.store_path)) {
            skipped_pinned.push(h);
            continue;
        }
        ids_to_delete.push(obj.id);
        deleted.push(h);
    }

    for chunk in ids_to_delete.chunks(500) {
        Object::delete_many()
            .filter(object::Column::Id.is_in(chunk.iter().copied()))
            .exec(db)
            .await
            .map_err(ServerError::database_error)?;
    }

    Ok(Json(json!({
        "deleted": deleted,
        "deleted_count": ids_to_delete.len(),
        "skipped_pinned": skipped_pinned,
        "not_found": not_found,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct PruneCacheRequest {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    min_age_hours: Option<i64>,
    #[serde(default)]
    older_than: Option<String>,
}

async fn prune_cache(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    body: Option<Json<PruneCacheRequest>>,
) -> ServerResult<Json<Value>> {
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let db = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(db, &cache_name, |cache, permission| {
            permission.require_delete()?;
            Ok(cache)
        })
        .await?;
    req_state.set_public_cache(cache.is_public);

    let (protected, _) = pinned_closure_bases(db, cache.id).await?;
    let all_rows = Object::find()
        .filter(object::Column::CacheId.eq(cache.id))
        .find_also_related(Nar)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let cutoff = if let Some(h) = req.min_age_hours.filter(|h| *h > 0) {
        Some(Utc::now() - ChronoDuration::hours(h))
    } else if let Some(ref raw) = req.older_than {
        let std_dur = humantime::parse_duration(raw)
            .map_err(|e| ErrorKind::RequestError(anyhow!("invalid older_than {raw:?}: {e}")))?;
        let d = ChronoDuration::from_std(std_dur)
            .map_err(|e| ErrorKind::RequestError(anyhow!("older_than out of range: {e}")))?;
        Some(Utc::now() - d)
    } else {
        None
    };

    let mut pinned_kept_count: usize = 0;
    let mut bytes_reclaimed: i64 = 0;
    let mut pruned_ids = Vec::new();
    let mut pruned_paths = Vec::new();

    for (obj, nar_opt) in all_rows {
        let base = store_base(&obj.store_path);
        if protected.contains(base) {
            pinned_kept_count += 1;
            continue;
        }
        if let Some(c) = cutoff
            && obj.created_at >= c
        {
            continue;
        }
        bytes_reclaimed = bytes_reclaimed.saturating_add(nar_opt.map(|n| n.nar_size).unwrap_or(0));
        pruned_ids.push(obj.id);
        pruned_paths.push(obj.store_path);
    }

    if !req.dry_run && !pruned_ids.is_empty() {
        for batch in pruned_ids.chunks(500) {
            Object::delete_many()
                .filter(object::Column::Id.is_in(batch.iter().copied()))
                .exec(db)
                .await
                .map_err(ServerError::database_error)?;
        }
    }

    Ok(Json(json!({
        "dry_run": req.dry_run,
        "pruned_count": pruned_paths.len(),
        "bytes_reclaimed": bytes_reclaimed,
        "pinned_kept_count": pinned_kept_count,
        "pruned_paths": pruned_paths,
    })))
}
