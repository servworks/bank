//! Admin garbage collection trigger and run history endpoints (`/api/v1/gc`).

use axum::{
    Json, Router,
    extract::{Extension, Query},
    routing::{get, post},
};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::database::entity::cache::{self, Entity as Cache};
use crate::server::database::entity::gc_run::{self, Entity as GcRun};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::gc::{GcRunReport, run_gc_with_options};
use crate::server::{RequestState, State};

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/api/v1/gc", post(trigger_gc))
        .route("/api/v1/gc/runs", get(list_gc_runs))
}

fn require_admin(req_state: &RequestState) -> ServerResult<()> {
    if req_state.auth.is_admin() {
        return Ok(());
    }
    if req_state.auth.token().is_some() {
        return Err(crate::server::access::Error::PermissionDenied.into());
    }
    Err(ErrorKind::Unauthorized.into())
}

#[derive(Debug, Default, Deserialize)]
struct TriggerGcRequest {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    cache: Option<String>,
}

async fn trigger_gc(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    body: Option<Json<TriggerGcRequest>>,
) -> ServerResult<Json<GcRunReport>> {
    require_admin(&req_state)?;
    let req = body.map(|Json(r)| r).unwrap_or_default();

    if let Some(cache_name) = req.cache.as_deref() {
        let db = state.database().await?;
        let exists = Cache::find()
            .filter(cache::Column::Name.eq(cache_name))
            .filter(cache::Column::DeletedAt.is_null())
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .is_some();
        if !exists {
            return Err(ErrorKind::NoSuchCache.into());
        }
    }

    let report = run_gc_with_options(&state, req.dry_run, req.cache.as_deref())
        .await
        .map_err(ErrorKind::DatabaseError)?;

    Ok(Json(report))
}

#[derive(Debug, Default, Deserialize)]
struct ListGcRunsQuery {
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    offset: Option<u64>,
}

async fn list_gc_runs(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Query(query): Query<ListGcRunsQuery>,
) -> ServerResult<Json<Value>> {
    require_admin(&req_state)?;
    let db = state.database().await?;

    let total = GcRun::find()
        .count(db)
        .await
        .map_err(ServerError::database_error)?;
    let limit = query.limit.unwrap_or(50).min(200);
    let offset = query.offset.unwrap_or(0);

    let rows = GcRun::find()
        .order_by_desc(gc_run::Column::StartedAt)
        .order_by_desc(gc_run::Column::Id)
        .limit(limit)
        .offset(offset)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "started_at": r.started_at.to_rfc3339(),
                "finished_at": r.finished_at.map(|t| t.to_rfc3339()),
                "dry_run": r.dry_run,
                "cache_name": r.cache_name,
                "objects_deleted": r.objects_deleted,
                "blobs_deleted": r.blobs_deleted,
                "chunks_deleted": r.chunks_deleted,
                "bytes_reclaimed": r.bytes_reclaimed,
                "status": r.status,
                "error": r.error,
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
