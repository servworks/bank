//! Cache configuration endpoint.

use anyhow::anyhow;
use axum::extract::{Extension, Json, Path, Query};
use axum::http::StatusCode;
use chrono::Utc;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::Deserialize;
use tracing::instrument;

use crate::server::blobs::{
    StagedChunk, claim_and_delete_upload_session, release_staged_chunk_holders,
};
use crate::server::core::api::v1::cache_config::{
    CacheConfig, CreateCacheRequest, KeypairConfig, RetentionPeriodConfig,
};
use crate::server::core::cache::CacheName;
use crate::server::core::signing::NixKeypair;
use crate::server::database::entity::Json as DbJson;
use crate::server::database::entity::cache::{self, Entity as Cache};
use crate::server::database::entity::upload_session::{self, Entity as UploadSession};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::{RequestState, State};

fn cache_to_config(
    req_state: &RequestState,
    cache_name: &CacheName,
    cache: &cache::Model,
) -> ServerResult<CacheConfig> {
    let public_key = cache.keypair()?.export_public_key();
    let retention_period_config = if let Some(period) = cache.retention_period {
        RetentionPeriodConfig::Period(period as u32)
    } else {
        RetentionPeriodConfig::Global
    };

    Ok(CacheConfig {
        substituter_endpoint: Some(req_state.substituter_endpoint(cache_name.clone())?),
        api_endpoint: Some(req_state.api_endpoint()?),
        keypair: None,
        public_key: Some(public_key),
        is_public: Some(cache.is_public),
        store_dir: Some(cache.store_dir.clone()),
        priority: Some(cache.priority),
        upstream_cache_key_names: Some(cache.upstream_cache_key_names.0.clone()),
        retention_period: Some(retention_period_config),
        quota_bytes: Some(cache.quota_bytes),
    })
}

#[instrument(skip_all, fields(cache_name))]
pub(crate) async fn get_cache_config(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<Json<CacheConfig>> {
    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;

    Ok(Json(cache_to_config(&req_state, &cache_name, &cache)?))
}

#[instrument(skip_all, fields(cache_name, payload))]
pub(crate) async fn configure_cache(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Json(payload): Json<CacheConfig>,
) -> ServerResult<(StatusCode, Json<CacheConfig>)> {
    let database = state.database().await?;
    let (cache, permission) = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_configure_cache()?;
            Ok((cache, permission.clone()))
        })
        .await?;

    let mut update = cache::ActiveModel {
        id: Set(cache.id),
        ..Default::default()
    };

    let mut modified = false;

    if let Some(keypair_cfg) = payload.keypair {
        let keypair = match keypair_cfg {
            KeypairConfig::Generate => NixKeypair::generate(cache_name.as_str())?,
            KeypairConfig::Keypair(k) => k,
        };
        update.keypair = Set(keypair.export_keypair());
        modified = true;
    }

    if let Some(is_public) = payload.is_public {
        update.is_public = Set(is_public);
        modified = true;
    }

    if let Some(store_dir) = payload.store_dir {
        update.store_dir = Set(store_dir);
        modified = true;
    }

    if let Some(priority) = payload.priority {
        update.priority = Set(priority);
        modified = true;
    }

    if let Some(upstream_cache_key_names) = payload.upstream_cache_key_names {
        update.upstream_cache_key_names = Set(DbJson(upstream_cache_key_names));
        modified = true;
    }

    if let Some(retention_period_config) = payload.retention_period {
        permission.require_configure_cache_retention()?;

        match retention_period_config {
            RetentionPeriodConfig::Global => {
                update.retention_period = Set(None);
            }
            RetentionPeriodConfig::Period(period) => {
                update.retention_period =
                    Set(Some(period.try_into().map_err(|_| {
                        ErrorKind::RequestError(anyhow!("Invalid retention period"))
                    })?));
            }
        }

        modified = true;
    }

    if let Some(quota_opt) = payload.quota_bytes {
        permission.require_configure_cache_retention()?;
        if let Some(q) = quota_opt
            && q < 0
        {
            return Err(
                ErrorKind::RequestError(anyhow!("quota_bytes must be non-negative")).into(),
            );
        }
        update.quota_bytes = Set(quota_opt);
        modified = true;
    }

    if modified {
        let updated = Cache::update(update)
            .exec(database)
            .await
            .map_err(ServerError::database_error)?;

        Ok((
            StatusCode::OK,
            Json(cache_to_config(&req_state, &cache_name, &updated)?),
        ))
    } else {
        Err(ErrorKind::RequestError(anyhow!("No modifiable fields were set.")).into())
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct DestroyCacheQuery {
    #[serde(default)]
    pub(crate) hard: bool,
}

#[instrument(skip_all, fields(cache_name))]
pub(crate) async fn destroy_cache(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Query(query): Query<DestroyCacheQuery>,
) -> ServerResult<()> {
    let database = state.database().await?;
    let cache = if query.hard {
        if !req_state.auth.is_admin() {
            return if req_state.auth.token().is_some() {
                Err(crate::server::access::Error::PermissionDenied.into())
            } else {
                Err(ErrorKind::Unauthorized.into())
            };
        }
        Cache::find()
            .filter(cache::Column::Name.eq(cache_name.as_str()))
            .one(database)
            .await
            .map_err(ServerError::database_error)?
            .ok_or(ErrorKind::NoSuchCache)?
    } else {
        req_state
            .auth
            .auth_cache(database, &cache_name, |cache, permission| {
                permission.require_destroy_cache()?;
                Ok(cache)
            })
            .await?
    };

    // Release staged chunk holders from any active upload sessions of this cache before deletion.
    let sessions = UploadSession::find()
        .filter(upload_session::Column::CacheId.eq(cache.id))
        .all(database)
        .await
        .map_err(ServerError::database_error)?;
    for session in sessions {
        if claim_and_delete_upload_session(database, &session).await?
            && let Ok(staged) = serde_json::from_str::<Vec<StagedChunk>>(&session.chunks_json)
        {
            release_staged_chunk_holders(database, &staged).await;
        }
    }

    let soft_delete = state.config.soft_delete_caches && !query.hard;
    if soft_delete {
        let deletion = Cache::update_many()
            .col_expr(cache::Column::DeletedAt, Expr::value(Some(Utc::now())))
            .filter(cache::Column::Id.eq(cache.id))
            .filter(cache::Column::DeletedAt.is_null())
            .exec(database)
            .await
            .map_err(ServerError::database_error)?;

        if deletion.rows_affected == 0 {
            Err(ErrorKind::NoSuchCache.into())
        } else {
            Ok(())
        }
    } else {
        let deletion = Cache::delete_many()
            .filter(cache::Column::Id.eq(cache.id))
            .exec(database)
            .await
            .map_err(ServerError::database_error)?;

        if deletion.rows_affected == 0 {
            Err(ErrorKind::NoSuchCache.into())
        } else {
            Ok(())
        }
    }
}

#[instrument(skip_all, fields(cache_name, payload))]
pub(crate) async fn create_cache(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
    Json(payload): Json<CreateCacheRequest>,
) -> ServerResult<(StatusCode, Json<CacheConfig>)> {
    let permission = req_state.auth.get_permission_for_cache(&cache_name, false);
    permission.require_create_cache()?;

    let retention_period = match payload.retention_period {
        None | Some(RetentionPeriodConfig::Global) => None,
        Some(RetentionPeriodConfig::Period(period)) => Some(
            period
                .try_into()
                .map_err(|_| ErrorKind::RequestError(anyhow!("Invalid retention period")))?,
        ),
    };
    if let Some(q) = payload.quota_bytes
        && q < 0
    {
        return Err(ErrorKind::RequestError(anyhow!("quota_bytes must be non-negative")).into());
    }

    let database = state.database().await?;

    let keypair = match payload.keypair {
        KeypairConfig::Generate => NixKeypair::generate(cache_name.as_str())?,
        KeypairConfig::Keypair(k) => k,
    };

    let num_inserted = Cache::insert(cache::ActiveModel {
        name: Set(cache_name.to_string()),
        keypair: Set(keypair.export_keypair()),
        is_public: Set(payload.is_public),
        store_dir: Set(payload.store_dir),
        priority: Set(payload.priority),
        upstream_cache_key_names: Set(DbJson(payload.upstream_cache_key_names)),
        created_at: Set(Utc::now()),
        retention_period: Set(retention_period),
        quota_bytes: Set(payload.quota_bytes),
        ..Default::default()
    })
    .on_conflict(
        OnConflict::column(cache::Column::Name)
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(database)
    .await
    .map_err(ServerError::database_error)?;

    if num_inserted == 0 {
        Err(ErrorKind::CacheAlreadyExists.into())
    } else {
        let created = Cache::find()
            .filter(cache::Column::Name.eq(cache_name.as_str()))
            .one(database)
            .await
            .map_err(ServerError::database_error)?
            .ok_or(ErrorKind::NoSuchCache)?;
        Ok((
            StatusCode::CREATED,
            Json(cache_to_config(&req_state, &cache_name, &created)?),
        ))
    }
}
