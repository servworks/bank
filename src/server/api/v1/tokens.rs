//! Admin HTTP token CRUD and rotation endpoints (`/api/v1/tokens`).

use anyhow::anyhow;
use axum::{
    Json, Router,
    extract::{Extension, Path, Query},
    http::StatusCode,
    routing::{get, post},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use indexmap::IndexMap;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder,
    QuerySelect, TransactionTrait,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::server::access::http::is_jti_revoked_chain;
use crate::server::access::{CachePermission, Token};
use crate::server::admin::command::token::revoke_token_in_db;
use crate::server::api::v1::auth::serialize_token_permissions;
use crate::server::core::cache::CacheNamePattern;
use crate::server::database::entity::token::{self, Entity as TokenEntity};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::token::pq::{self, ServworksBankCachePerm, TokenAlg};
use crate::server::{RequestState, State};

const DEFAULT_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/api/v1/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/tokens/{jti}", get(get_token).delete(revoke_token))
        .route("/api/v1/tokens/{jti}/rotate", post(rotate_token))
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

fn parse_alg(raw: Option<&str>) -> ServerResult<Option<TokenAlg>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) if s.eq_ignore_ascii_case("hs512") => Ok(Some(TokenAlg::Hs512)),
        Some(s) if s.eq_ignore_ascii_case("mldsa65") || s.eq_ignore_ascii_case("ml-dsa-65") => {
            Ok(Some(TokenAlg::MlDsa65))
        }
        Some(other) => Err(ErrorKind::RequestError(anyhow!(
            "unsupported signing algorithm {other:?} (expected hs512 or mldsa65)"
        ))
        .into()),
    }
}

fn parse_ttl_duration(
    ttl_secs: Option<u64>,
    validity: Option<&str>,
    default_secs: u64,
) -> ServerResult<ChronoDuration> {
    if let Some(secs) = ttl_secs {
        if secs == 0 {
            return Err(ErrorKind::RequestError(anyhow!("ttl_secs must be positive")).into());
        }
        return i64::try_from(secs)
            .map(ChronoDuration::seconds)
            .map_err(|_| ErrorKind::RequestError(anyhow!("ttl_secs out of range")).into());
    }
    if let Some(v) = validity.map(str::trim).filter(|s| !s.is_empty()) {
        let std_dur = humantime::parse_duration(v)
            .map_err(|e| ErrorKind::RequestError(anyhow!("invalid validity {v:?}: {e}")))?;
        let d = ChronoDuration::from_std(std_dur)
            .map_err(|e| ErrorKind::RequestError(anyhow!("validity out of range: {e}")))?;
        if d.num_seconds() <= 0 {
            return Err(ErrorKind::RequestError(anyhow!("validity must be positive")).into());
        }
        return Ok(d);
    }
    Ok(ChronoDuration::seconds(default_secs as i64))
}

fn token_row_to_json(row: &token::Model) -> Value {
    let permissions: Option<Value> = row
        .permissions_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    json!({
        "jti": row.jti,
        "name": row.name,
        "subject": row.subject,
        "alg": row.alg,
        "permissions": permissions,
        "created_by": row.created_by,
        "expires_at": row.expires_at.map(|t| t.to_rfc3339()),
        "revoked": row.revoked,
        "created_at": row.created_at.to_rfc3339(),
        "last_used_at": row.last_used_at.map(|t| t.to_rfc3339()),
    })
}

#[derive(Debug, Default, Deserialize)]
struct ListTokensQuery {
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    revoked: Option<bool>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default)]
    offset: Option<u64>,
}

async fn list_tokens(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Query(query): Query<ListTokensQuery>,
) -> ServerResult<Json<Value>> {
    require_admin(&req_state)?;
    let db = state.database().await?;

    let mut q = TokenEntity::find();
    if let Some(sub) = query.subject.as_deref().filter(|s| !s.is_empty()) {
        q = q.filter(token::Column::Subject.eq(sub));
    }
    if let Some(rev) = query.revoked {
        q = q.filter(token::Column::Revoked.eq(rev));
    }

    let total = q
        .clone()
        .count(db)
        .await
        .map_err(ServerError::database_error)?;
    let limit = query.limit.unwrap_or(50).min(1000);
    let offset = query.offset.unwrap_or(0);

    let rows = q
        .order_by_desc(token::Column::CreatedAt)
        .limit(limit)
        .offset(offset)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let items: Vec<Value> = rows.iter().map(token_row_to_json).collect();
    Ok(Json(json!({
        "items": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

#[derive(Debug, Deserialize)]
struct CreateTokenRequest {
    #[serde(alias = "subject")]
    sub: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    validity: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    caches: IndexMap<CacheNamePattern, ServworksBankCachePerm>,
}

async fn create_token(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Json(req): Json<CreateTokenRequest>,
) -> ServerResult<(StatusCode, Json<Value>)> {
    require_admin(&req_state)?;
    pq::validate_subject(&req.sub).map_err(ServerError::from)?;

    let duration = parse_ttl_duration(
        req.ttl_secs,
        req.validity.as_deref(),
        DEFAULT_TOKEN_TTL_SECS,
    )?;
    let exp = Utc::now()
        .checked_add_signed(duration)
        .ok_or_else(|| ErrorKind::RequestError(anyhow!("expiry timestamp overflowed")))?;
    let preferred_alg = parse_alg(req.alg.as_deref())?;

    let mut token = Token::new(req.sub.clone(), &exp);
    token.set_admin(req.admin);
    for (pat, perm) in &req.caches {
        *token.get_or_insert_permission_mut(pat.clone()) = CachePermission::from(perm);
    }

    let resolved = &state.config.resolved_auth;
    let (encoded, alg) = resolved
        .keys
        .sign(
            &token,
            preferred_alg,
            resolved.issuer.as_deref(),
            resolved.audiences.as_ref(),
        )
        .map_err(ServerError::from)?;

    let jti = token
        .jti()
        .ok_or_else(|| ServerError::from(ErrorKind::InternalServerError))?
        .to_owned();
    let label = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&req.sub)
        .to_owned();
    let expires_at_ts = token.expires_at_unix();
    let expires_at = DateTime::from_timestamp(expires_at_ts, 0);
    let now = Utc::now();
    let created_by = req_state.auth.username().map(str::to_owned);
    let permissions_json = serialize_token_permissions(req.admin, token.caches());

    let db = state.database().await?;
    TokenEntity::insert(token::ActiveModel {
        jti: Set(jti.clone()),
        name: Set(label.clone()),
        subject: Set(req.sub.clone()),
        expires_at: Set(expires_at),
        revoked: Set(false),
        created_at: Set(now),
        permissions_json: Set(Some(permissions_json)),
        alg: Set(Some(alg.to_string())),
        created_by: Set(created_by.clone()),
        parent_jti: Set(None),
        last_used_at: Set(None),
    })
    .exec(db)
    .await
    .map_err(ServerError::database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "token": encoded,
            "jti": jti,
            "name": label,
            "sub": req.sub,
            "alg": alg,
            "admin": req.admin,
            "caches": req.caches,
            "expires_at": expires_at.map(|t| t.to_rfc3339()),
            "created_at": now.to_rfc3339(),
            "created_by": created_by,
        })),
    ))
}

async fn get_token(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(jti): Path<String>,
) -> ServerResult<Json<Value>> {
    require_admin(&req_state)?;
    let db = state.database().await?;
    let row = TokenEntity::find_by_id(jti)
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NotFound)?;

    Ok(Json(token_row_to_json(&row)))
}

async fn revoke_token(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(jti): Path<String>,
) -> ServerResult<Json<Value>> {
    require_admin(&req_state)?;
    let db = state.database().await?;
    revoke_token_in_db(db, &jti)
        .await
        .map_err(ErrorKind::DatabaseError)?;

    Ok(Json(json!({
        "jti": jti,
        "revoked": true,
    })))
}

#[derive(Debug, Default, Deserialize)]
struct RotateTokenRequest {
    #[serde(default)]
    validity: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    alg: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StoredPermissions {
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    caches: IndexMap<CacheNamePattern, ServworksBankCachePerm>,
}

async fn rotate_token_in_txn(
    state: &State,
    req_state: &RequestState,
    old_jti: &str,
    req: &RotateTokenRequest,
    txn: &DatabaseTransaction,
) -> ServerResult<Value> {
    let res = TokenEntity::update_many()
        .col_expr(token::Column::Revoked, Expr::value(true))
        .filter(token::Column::Jti.eq(old_jti))
        .filter(token::Column::Revoked.eq(false))
        .exec(txn)
        .await
        .map_err(ServerError::database_error)?;

    let existing = TokenEntity::find_by_id(old_jti.to_owned())
        .one(txn)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NotFound)?;

    if res.rows_affected != 1 {
        return Err(ErrorKind::Conflict("cannot rotate a revoked token".to_owned()).into());
    }
    if let Some(ref pj) = existing.parent_jti
        && is_jti_revoked_chain(txn, pj).await?
    {
        return Err(
            ErrorKind::Conflict("cannot rotate a token with a revoked parent".to_owned()).into(),
        );
    }

    let Some(raw_perms) = existing.permissions_json.as_deref() else {
        return Err(ErrorKind::Conflict(
            "cannot rotate legacy token without stored permissions".to_owned(),
        )
        .into());
    };
    let perms: StoredPermissions = serde_json::from_str(raw_perms).map_err(|e| {
        ErrorKind::Conflict(format!(
            "cannot rotate token with invalid stored permissions: {e}"
        ))
    })?;

    let default_secs = existing
        .expires_at
        .map(|exp| (exp - existing.created_at).num_seconds().max(3600) as u64)
        .unwrap_or(DEFAULT_TOKEN_TTL_SECS);
    let duration = parse_ttl_duration(req.ttl_secs, req.validity.as_deref(), default_secs)?;
    let exp = Utc::now()
        .checked_add_signed(duration)
        .ok_or_else(|| ErrorKind::RequestError(anyhow!("expiry timestamp overflowed")))?;
    let preferred_alg = parse_alg(req.alg.as_deref().or(existing.alg.as_deref()))?;

    let mut token = Token::new(existing.subject.clone(), &exp);
    token.set_admin(perms.admin);
    for (pat, perm) in &perms.caches {
        *token.get_or_insert_permission_mut(pat.clone()) = CachePermission::from(perm);
    }

    let resolved = &state.config.resolved_auth;
    let (encoded, alg) = resolved
        .keys
        .sign(
            &token,
            preferred_alg,
            resolved.issuer.as_deref(),
            resolved.audiences.as_ref(),
        )
        .map_err(ServerError::from)?;

    let new_jti = token
        .jti()
        .ok_or_else(|| ServerError::from(ErrorKind::InternalServerError))?
        .to_owned();
    let expires_at = DateTime::from_timestamp(token.expires_at_unix(), 0);
    let now = Utc::now();
    let created_by = req_state.auth.username().map(str::to_owned);
    let permissions_json = serialize_token_permissions(perms.admin, token.caches());

    TokenEntity::insert(token::ActiveModel {
        jti: Set(new_jti.clone()),
        name: Set(existing.name.clone()),
        subject: Set(existing.subject.clone()),
        expires_at: Set(expires_at),
        revoked: Set(false),
        created_at: Set(now),
        permissions_json: Set(Some(permissions_json)),
        alg: Set(Some(alg.to_string())),
        created_by: Set(created_by.clone()),
        parent_jti: Set(existing.parent_jti.clone()),
        last_used_at: Set(None),
    })
    .exec(txn)
    .await
    .map_err(ServerError::database_error)?;

    Ok(json!({
        "token": encoded,
        "jti": new_jti,
        "replaced_jti": old_jti,
        "name": existing.name,
        "sub": existing.subject,
        "alg": alg,
        "admin": perms.admin,
        "caches": perms.caches,
        "expires_at": expires_at.map(|t| t.to_rfc3339()),
        "created_at": now.to_rfc3339(),
        "created_by": created_by,
    }))
}

async fn rotate_token(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(old_jti): Path<String>,
    body: Option<Json<RotateTokenRequest>>,
) -> ServerResult<(StatusCode, Json<Value>)> {
    require_admin(&req_state)?;
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let db = state.database().await?;

    let txn = db.begin().await.map_err(ServerError::database_error)?;
    match rotate_token_in_txn(&state, &req_state, &old_jti, &req, &txn).await {
        Ok(resp) => {
            txn.commit().await.map_err(ServerError::database_error)?;
            Ok((StatusCode::CREATED, Json(resp)))
        }
        Err(err) => {
            let _ = txn.rollback().await;
            Err(err)
        }
    }
}
