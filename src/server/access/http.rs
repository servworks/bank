//! HTTP middlewares for access control.

use std::collections::HashSet;
use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Request},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use indexmap::IndexMap;
use oath::proxy::{extract_proxy_identity, get_single_header};
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter};
use tokio::sync::OnceCell;

use crate::server::access::{CachePermission, Token};
use crate::server::api::oci::oci_error_response;
use crate::server::config::ResolvedProxyAuth;
use crate::server::core::cache::CacheName;
use crate::server::database::entity::token::{self, Entity as TokenEntity};
use crate::server::database::{BankDatabase, entity::cache::CacheModel};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::token::util::extract_authorization_token;
use crate::server::{RequestState, State};

/// How the request was authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    Jwt,
    Proxy,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jwt => "jwt",
            Self::Proxy => "proxy",
        }
    }
}

/// Authenticated identity stored on per-request state.
#[derive(Debug)]
pub struct AuthIdentity {
    pub token: Token,
    pub method: AuthMethod,
}

/// Per-request auth state.
#[derive(Debug)]
pub struct AuthState {
    pub identity: OnceCell<AuthIdentity>,
}

impl Default for AuthState {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthState {
    /// Returns an auth state with no authenticated user and no permissions.
    pub fn new() -> Self {
        Self {
            identity: OnceCell::new(),
        }
    }

    pub fn set_identity(&self, token: Token, method: AuthMethod) {
        let _ = self.identity.set(AuthIdentity { token, method });
    }

    pub fn token(&self) -> Option<&Token> {
        self.identity.get().map(|id| &id.token)
    }

    pub fn auth_method(&self) -> Option<AuthMethod> {
        self.identity.get().map(|id| id.method)
    }

    pub fn is_admin(&self) -> bool {
        self.token().is_some_and(Token::is_admin)
    }

    /// Returns the authenticated subject (`sub`), if present.
    pub fn username(&self) -> Option<&str> {
        self.token().and_then(Token::sub)
    }

    /// Finds and performs authorization for a cache.
    pub async fn auth_cache<F, T>(
        &self,
        database: &DatabaseConnection,
        cache_name: &CacheName,
        f: F,
    ) -> ServerResult<T>
    where
        F: FnOnce(CacheModel, &mut CachePermission) -> ServerResult<T>,
    {
        let mut permission = if let Some(token) = self.token() {
            token.get_permission_for_cache(cache_name)
        } else {
            CachePermission::default()
        };

        let cache = match database.find_cache(cache_name).await {
            Ok(d) => {
                if d.is_public {
                    permission.add_public_permissions();
                }

                d
            }
            Err(mut e) => {
                e.set_discovery_permission(permission.can_discover());
                return Err(e);
            }
        };

        match f(cache, &mut permission) {
            Ok(t) => Ok(t),
            Err(mut e) => {
                e.set_discovery_permission(permission.can_discover());
                Err(e)
            }
        }
    }

    /// Returns permission granted for a cache.
    pub fn get_permission_for_cache(
        &self,
        cache: &CacheName,
        grant_public_permissions: bool,
    ) -> CachePermission {
        let mut permission = if let Some(token) = self.token() {
            token.get_permission_for_cache(cache)
        } else {
            CachePermission::default()
        };

        if grant_public_permissions {
            permission.add_public_permissions();
        }

        permission
    }
}

fn proxy_token_from_request(req: &Request, proxy: &ResolvedProxyAuth) -> Result<Option<Token>, ()> {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let Some(id) =
        extract_proxy_identity(&proxy.oath, req.headers(), peer_ip, false).map_err(|_| ())?
    else {
        return Ok(None);
    };

    let mut caches = IndexMap::new();
    for group in &id.groups {
        if let Some(group_caches) = proxy.cache_groups.get(group) {
            for (pat, perm) in group_caches {
                caches
                    .entry(pat.clone())
                    .or_insert_with(CachePermission::default)
                    .merge(perm);
            }
        }
    }

    Ok(Some(
        Token::from_proxy(id.sub, id.admin, caches).with_groups(id.groups),
    ))
}

fn auth_error_response(is_oci: bool, err: ServerError) -> Response {
    if is_oci {
        oci_error_response(err)
    } else {
        err.into_response()
    }
}

pub async fn is_jti_revoked_chain<C: ConnectionTrait>(
    db: &C,
    start_jti: &str,
) -> ServerResult<bool> {
    let mut visited = HashSet::new();
    let mut current = Some(start_jti.to_owned());
    for _ in 0..16 {
        let Some(jti) = current else {
            return Ok(false);
        };
        if !visited.insert(jti.clone()) {
            return Ok(true);
        }
        let Some(row) = TokenEntity::find_by_id(jti)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
        else {
            return Ok(false);
        };
        if row.revoked {
            return Ok(true);
        }
        current = row.parent_jti;
    }
    Ok(current.is_some())
}

/// Applies strict `Authorization` JWS auth, falling back to `[auth.proxy]` only when no
/// `Authorization` header is present.
pub async fn apply_auth(req: Request, next: Next) -> Response {
    let state = req.extensions().get::<State>().unwrap().clone();
    let req_state = req.extensions().get::<RequestState>().unwrap().clone();
    let resolved = &state.config.resolved_auth;
    let is_oci = req.uri().path() == "/v2" || req.uri().path().starts_with("/v2/");

    if let Some(proxy) = &resolved.proxy
        && (get_single_header(req.headers(), "x-proxy-secret").is_err()
            || get_single_header(req.headers(), proxy.oath.header.as_str()).is_err()
            || get_single_header(req.headers(), proxy.oath.groups_header.as_str()).is_err())
    {
        return auth_error_response(is_oci, ServerError::from(ErrorKind::Unauthorized));
    }

    if let Some(auth_res) = extract_authorization_token(req.headers()) {
        let raw_token = match auth_res {
            Ok(t) => t,
            Err(()) => {
                return auth_error_response(is_oci, ServerError::from(ErrorKind::Unauthorized));
            }
        };

        let token = match resolved.keys.verify(
            &raw_token,
            resolved.issuer.as_deref(),
            resolved.audiences.as_ref(),
        ) {
            Ok(t) => t,
            Err(e) => {
                tracing::debug!("Rejecting invalid JWT/JWS: {}", e);
                return auth_error_response(is_oci, ServerError::from(ErrorKind::Unauthorized));
            }
        };

        if let Some(jti) = token.jti() {
            let db = match state.database().await {
                Ok(db) => db,
                Err(e) => return auth_error_response(is_oci, e),
            };
            match TokenEntity::find_by_id(jti.to_string()).one(db).await {
                Ok(Some(row)) if row.revoked => {
                    tracing::debug!("Rejecting revoked token jti={jti}");
                    return auth_error_response(is_oci, ServerError::from(ErrorKind::Unauthorized));
                }
                Ok(Some(row)) => {
                    if let Some(ref pj) = row.parent_jti {
                        match is_jti_revoked_chain(db, pj).await {
                            Ok(true) => {
                                tracing::debug!("Rejecting token with revoked parent jti={pj}");
                                return auth_error_response(
                                    is_oci,
                                    ServerError::from(ErrorKind::Unauthorized),
                                );
                            }
                            Ok(false) => {}
                            Err(e) => return auth_error_response(is_oci, e),
                        }
                    }
                    let _ = TokenEntity::update_many()
                        .col_expr(token::Column::LastUsedAt, Expr::value(Some(Utc::now())))
                        .filter(token::Column::Jti.eq(jti))
                        .exec(db)
                        .await;
                }
                Ok(None) if resolved.require_registered_jti => {
                    tracing::debug!("Rejecting unregistered token jti={jti}");
                    return auth_error_response(is_oci, ServerError::from(ErrorKind::Unauthorized));
                }
                Ok(None) => {}
                Err(e) => return auth_error_response(is_oci, ServerError::database_error(e)),
            }
        } else if resolved.require_registered_jti {
            tracing::debug!("Rejecting token without jti while require-registered-jti is enabled");
            return auth_error_response(is_oci, ServerError::from(ErrorKind::Unauthorized));
        }

        req_state.auth.set_identity(token, AuthMethod::Jwt);
        return next.run(req).await;
    }

    if let Some(proxy) = &resolved.proxy {
        match proxy_token_from_request(&req, proxy) {
            Ok(Some(token)) => req_state.auth.set_identity(token, AuthMethod::Proxy),
            Ok(None) => {}
            Err(()) => {
                return auth_error_response(is_oci, ServerError::from(ErrorKind::Unauthorized));
            }
        }
    }

    next.run(req).await
}
