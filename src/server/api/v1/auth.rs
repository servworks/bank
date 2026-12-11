//! Unified `/api/v1/auth/*` endpoints.

use anyhow::anyhow;
use axum::{
    Json, Router,
    body::Body,
    extract::{Extension, Path, Query},
    http::{
        HeaderMap, StatusCode,
        header::{CACHE_CONTROL, LOCATION, REFERRER_POLICY},
    },
    response::Response,
    routing::{delete, get, post},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use indexmap::IndexMap;
use sea_orm::ActiveValue::Set;
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::server::access::http::AuthMethod;
use crate::server::access::ssh_auth::{
    CODE_TTL_SECS, CliLoginGrant, SSH_LOGIN_NAMESPACE, parse_and_validate_ssh_pubkey,
    validate_loopback_callback, validate_state, verify_ssh_signature,
};
use crate::server::access::{CachePermission, Token};
use crate::server::core::cache::CacheNamePattern;
use crate::server::database::entity::ssh_key::{self, Entity as SshKeyEntity};
use crate::server::database::entity::token::{self, Entity as TokenEntity};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::token::pq::ServworksBankCachePerm;
use crate::server::{RequestState, State};

pub use oath::token::{TokenExchangeResponse, WhoamiResponse};

const DEFAULT_LOGIN_TOKEN_DAYS: i64 = 30;
const SERVICE_NAME: &str = "bank";

#[derive(Debug, Deserialize)]
pub struct CliLoginQuery {
    pub callback: String,
    pub state: String,
}

#[derive(Debug, Deserialize)]
pub struct CliExchangeRequest {
    pub code: String,
    pub state: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateSshKeyRequest {
    pub name: String,
    pub public_key: String,
    #[serde(default)]
    pub admin: Option<bool>,
    #[serde(default)]
    pub caches: Option<IndexMap<CacheNamePattern, ServworksBankCachePerm>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SshKeyResponse {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub subject: String,
    pub admin: bool,
    pub created_at: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct ListSshKeysQuery {
    #[serde(default)]
    pub subject: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct SshChallengeRequest {
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SshChallengeResponse {
    pub challenge_id: String,
    pub challenge: String,
    pub namespace: String,
    pub expires_in: u64,
}

#[derive(Debug, Deserialize)]
pub struct SshVerifyRequest {
    pub challenge_id: String,
    pub public_key: String,
    pub signature: String,
}

#[derive(Debug, Serialize)]
struct DeleteSshKeyResponse {
    deleted: bool,
    id: String,
}

async fn mint_and_record_token(
    state: &State,
    db: &DatabaseConnection,
    name: String,
    sub: String,
    admin: bool,
    caches: IndexMap<CacheNamePattern, CachePermission>,
    max_exp: Option<i64>,
) -> ServerResult<TokenExchangeResponse> {
    let now = Utc::now();
    let default_exp = now + ChronoDuration::days(DEFAULT_LOGIN_TOKEN_DAYS);
    let exp = if let Some(cap) = max_exp {
        let capped_ts = default_exp.timestamp().min(cap);
        if capped_ts <= now.timestamp() {
            return Err(ErrorKind::Unauthorized.into());
        }
        DateTime::from_timestamp(capped_ts, 0).unwrap_or(default_exp)
    } else {
        default_exp
    };
    let mut token = Token::new(sub.clone(), &exp);
    token.set_admin(admin);
    for (pat, perm) in caches {
        *token.get_or_insert_permission_mut(pat) = perm;
    }

    let jti = token.jti().unwrap().to_string();
    let resolved = &state.config.resolved_auth;
    let (encoded, alg) = resolved
        .keys
        .sign(
            &token,
            None,
            resolved.issuer.as_deref(),
            resolved.audiences.as_ref(),
        )
        .map_err(ServerError::from)?;

    let expires_at_ts = token.expires_at_unix();
    let expires_at_dt = DateTime::from_timestamp(expires_at_ts, 0);

    TokenEntity::insert(token::ActiveModel {
        jti: Set(jti.clone()),
        name: Set(name),
        subject: Set(sub.clone()),
        expires_at: Set(expires_at_dt),
        revoked: Set(false),
        created_at: Set(Utc::now()),
    })
    .exec(db)
    .await
    .map_err(ServerError::database_error)?;

    Ok(TokenExchangeResponse {
        token: encoded,
        jti,
        sub,
        alg: alg.to_string(),
        expires_at: expires_at_ts.max(0) as u64,
    })
}

async fn whoami(
    Extension(req_state): Extension<RequestState>,
) -> ServerResult<Json<WhoamiResponse>> {
    let token = req_state.auth.token().ok_or(ErrorKind::Unauthorized)?;
    let method = req_state
        .auth
        .auth_method()
        .ok_or(ErrorKind::Unauthorized)?;
    let sub = token.sub().ok_or(ErrorKind::Unauthorized)?;

    Ok(Json(WhoamiResponse {
        sub: sub.to_string(),
        admin: token.is_admin(),
        auth_method: method.as_str().to_string(),
        service: SERVICE_NAME.to_string(),
    }))
}

async fn cli_login(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    headers: HeaderMap,
    Query(query): Query<CliLoginQuery>,
) -> ServerResult<Response> {
    if headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
    {
        return Err(crate::server::access::Error::PermissionDenied.into());
    }

    let token = req_state.auth.token().ok_or(ErrorKind::Unauthorized)?;
    let sub = token.sub().ok_or(ErrorKind::Unauthorized)?;

    let mut callback_url = validate_loopback_callback(&query.callback)
        .map_err(|e| ErrorKind::RequestError(anyhow!("{e}")))?;
    if !validate_state(&query.state) {
        return Err(ErrorKind::RequestError(anyhow!(
            "state must be 16..=256 ASCII URL-safe chars"
        ))
        .into());
    }

    let max_exp = match req_state.auth.auth_method() {
        Some(AuthMethod::Jwt) => Some(token.expires_at_unix()),
        _ => None,
    };
    let grant = CliLoginGrant {
        sub: sub.to_string(),
        admin: token.is_admin(),
        caches: token.caches().clone(),
        max_exp,
    };
    let code = state
        .ephemeral_auth
        .create_cli_code(grant, query.state.clone())
        .map_err(|e| ErrorKind::TooManyRequests(e.to_string()))?;

    callback_url
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &query.state);

    Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, callback_url.as_str())
        .header(CACHE_CONTROL, "no-store")
        .header(REFERRER_POLICY, "no-referrer")
        .body(Body::empty())
        .map_err(ServerError::request_error)
}

async fn cli_exchange(
    Extension(state): Extension<State>,
    Json(req): Json<CliExchangeRequest>,
) -> ServerResult<Json<TokenExchangeResponse>> {
    let grant = state
        .ephemeral_auth
        .consume_cli_code(&req.code, &req.state)
        .ok_or(ErrorKind::Unauthorized)?;

    let db = state.database().await?;
    let resp = mint_and_record_token(
        &state,
        db,
        "cli-login".to_string(),
        grant.sub,
        grant.admin,
        grant.caches,
        grant.max_exp,
    )
    .await?;

    Ok(Json(resp))
}

fn cap_ssh_key_permissions(
    caller: &Token,
    req_admin: Option<bool>,
    req_caches: Option<&IndexMap<CacheNamePattern, ServworksBankCachePerm>>,
) -> (bool, IndexMap<CacheNamePattern, CachePermission>) {
    let effective_admin = caller.is_admin() && req_admin.unwrap_or(true);

    let effective_caches = match req_caches {
        None => caller.caches().clone(),
        Some(requested) if caller.is_admin() => requested
            .iter()
            .map(|(pat, perm)| (pat.clone(), CachePermission::from(perm)))
            .collect(),
        Some(requested) => {
            // Non-admin keys may only grant permissions on patterns the caller holds,
            // intersected with the caller's own permissions.
            let mut capped = IndexMap::new();
            let wildcard = CacheNamePattern::new("*".to_string()).ok();
            let caller_wildcard = wildcard.as_ref().and_then(|w| caller.caches().get(w));

            for (pat, perm) in requested {
                let mut limit = CachePermission::default();
                if let Some(exact) = caller.caches().get(pat) {
                    limit.merge(exact);
                }
                if let Some(wc) = caller_wildcard {
                    limit.merge(wc);
                }
                let mut desired = CachePermission::from(perm);
                desired.intersect(&limit);
                if desired.can_discover() {
                    capped.insert(pat.clone(), desired);
                }
            }
            capped
        }
    };

    (effective_admin, effective_caches)
}

async fn create_ssh_key(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Json(req): Json<CreateSshKeyRequest>,
) -> ServerResult<(StatusCode, Json<SshKeyResponse>)> {
    let caller = req_state.auth.token().ok_or(ErrorKind::Unauthorized)?;
    let sub = caller.sub().ok_or(ErrorKind::Unauthorized)?;

    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(ErrorKind::RequestError(anyhow!("key name must be 1..=128 characters")).into());
    }

    let validated = parse_and_validate_ssh_pubkey(&req.public_key)
        .map_err(|e| ErrorKind::RequestError(anyhow!("{e}")))?;
    let fingerprint = validated.fingerprint;
    let normalized_pk = validated.public_key;

    let (admin, caches) = cap_ssh_key_permissions(caller, req.admin, req.caches.as_ref());
    let permissions_json = serde_json::to_string(&caches).map_err(ServerError::request_error)?;

    let db = state.database().await?;
    let existing = SshKeyEntity::find()
        .filter(ssh_key::Column::Fingerprint.eq(&fingerprint))
        .one(db)
        .await
        .map_err(ServerError::database_error)?;
    if existing.is_some() {
        return Err(ErrorKind::RequestError(anyhow!("SSH key already registered")).into());
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now();
    SshKeyEntity::insert(ssh_key::ActiveModel {
        id: Set(id.clone()),
        subject: Set(sub.to_string()),
        name: Set(name.to_string()),
        public_key: Set(normalized_pk),
        fingerprint: Set(fingerprint.clone()),
        permissions_json: Set(permissions_json),
        admin: Set(admin),
        created_at: Set(now),
    })
    .exec(db)
    .await
    .map_err(ServerError::database_error)?;

    Ok((
        StatusCode::CREATED,
        Json(SshKeyResponse {
            id,
            name: name.to_string(),
            fingerprint,
            subject: sub.to_string(),
            admin,
            created_at: now.to_rfc3339(),
        }),
    ))
}

async fn list_ssh_keys(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Query(query): Query<ListSshKeysQuery>,
) -> ServerResult<Json<Vec<SshKeyResponse>>> {
    let caller = req_state.auth.token().ok_or(ErrorKind::Unauthorized)?;
    let sub = caller.sub().ok_or(ErrorKind::Unauthorized)?;

    let db = state.database().await?;
    let mut select = SshKeyEntity::find().order_by_asc(ssh_key::Column::CreatedAt);

    if caller.is_admin() {
        match query.subject.as_deref() {
            Some("all") => {}
            Some(target) => select = select.filter(ssh_key::Column::Subject.eq(target)),
            None => select = select.filter(ssh_key::Column::Subject.eq(sub)),
        }
    } else {
        select = select.filter(ssh_key::Column::Subject.eq(sub));
    }

    let rows = select.all(db).await.map_err(ServerError::database_error)?;

    let out = rows
        .into_iter()
        .map(|row| SshKeyResponse {
            id: row.id,
            name: row.name,
            fingerprint: row.fingerprint,
            subject: row.subject,
            admin: row.admin,
            created_at: row.created_at.to_rfc3339(),
        })
        .collect();

    Ok(Json(out))
}

async fn delete_ssh_key(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(id): Path<String>,
) -> ServerResult<Json<DeleteSshKeyResponse>> {
    let caller = req_state.auth.token().ok_or(ErrorKind::Unauthorized)?;
    let sub = caller.sub().ok_or(ErrorKind::Unauthorized)?;

    let db = state.database().await?;
    let row = SshKeyEntity::find_by_id(id.clone())
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::NotFound)?;

    if row.subject != sub && !caller.is_admin() {
        return Err(crate::server::access::Error::PermissionDenied.into());
    }

    SshKeyEntity::delete_by_id(id.clone())
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;

    Ok(Json(DeleteSshKeyResponse { deleted: true, id }))
}

async fn ssh_challenge(
    Extension(state): Extension<State>,
    payload: Option<Json<SshChallengeRequest>>,
) -> ServerResult<Json<SshChallengeResponse>> {
    let username = payload.and_then(|Json(r)| r.username);
    let (challenge_id, challenge) = state
        .ephemeral_auth
        .create_ssh_challenge(username)
        .map_err(|e| ErrorKind::TooManyRequests(e.to_string()))?;

    Ok(Json(SshChallengeResponse {
        challenge_id,
        challenge,
        namespace: SSH_LOGIN_NAMESPACE.to_string(),
        expires_in: CODE_TTL_SECS,
    }))
}

async fn ssh_verify(
    Extension(state): Extension<State>,
    Json(req): Json<SshVerifyRequest>,
) -> ServerResult<Json<TokenExchangeResponse>> {
    let pending = state
        .ephemeral_auth
        .consume_ssh_challenge(&req.challenge_id)
        .ok_or(ErrorKind::Unauthorized)?;

    let fingerprint = verify_ssh_signature(
        &req.public_key,
        &pending.namespace,
        &pending.challenge,
        &req.signature,
    )
    .map_err(|_| ErrorKind::Unauthorized)?;

    let db = state.database().await?;
    let key_row = SshKeyEntity::find()
        .filter(ssh_key::Column::Fingerprint.eq(&fingerprint))
        .one(db)
        .await
        .map_err(ServerError::database_error)?
        .ok_or(ErrorKind::Unauthorized)?;

    if let Some(user) = pending.username
        && key_row.subject != user
    {
        return Err(ErrorKind::Unauthorized.into());
    }

    let caches: IndexMap<CacheNamePattern, CachePermission> =
        serde_json::from_str(&key_row.permissions_json).unwrap_or_default();

    let resp = mint_and_record_token(
        &state,
        db,
        format!("ssh-login:{}", key_row.name),
        key_row.subject,
        key_row.admin,
        caches,
        None,
    )
    .await?;

    Ok(Json(resp))
}

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/api/v1/auth/whoami", get(whoami))
        .route("/api/v1/auth/cli-login", get(cli_login))
        .route("/api/v1/auth/cli-exchange", post(cli_exchange))
        .route(
            "/api/v1/auth/ssh-keys",
            post(create_ssh_key).get(list_ssh_keys),
        )
        .route("/api/v1/auth/ssh-keys/{id}", delete(delete_ssh_key))
        .route("/api/v1/auth/ssh/challenge", post(ssh_challenge))
        .route("/api/v1/auth/ssh/verify", post(ssh_verify))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use reqwest::StatusCode;
    use reqwest::redirect::Policy;
    use sea_orm::Database;
    use sea_orm_migration::MigratorTrait;
    use tokio::net::TcpListener;

    use super::*;
    use crate::server::access::http::apply_auth;
    use crate::server::admin::command::token::revoke_token_in_db;
    use crate::server::config::load_config_from_str;
    use crate::server::core::signing::NixKeypair;
    use crate::server::database::entity::Json as DbJson;
    use crate::server::database::entity::cache::{self, Entity as CacheEntity};
    use crate::server::database::migration::Migrator;
    use crate::server::token::pq;
    use crate::server::{StateInner, api, fallback, middleware};

    use oath::golden::{GOLDEN_HS512_KEY_HEX, GOLDEN_MLDSA65_SEED_HEX, GOLDEN_MLDSA65_TOKEN};

    async fn spawn_test_server() -> (String, tempfile::TempDir, crate::server::State) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
        let storage_dir = dir.path().join("storage");
        std::fs::create_dir_all(&storage_dir).unwrap();

        let hs_path = dir.path().join("hs512");
        let ml_sk_path = dir.path().join("mldsa65");
        let proxy_secret_path = dir.path().join("proxy-secret");

        std::fs::write(&hs_path, hex::decode(GOLDEN_HS512_KEY_HEX).unwrap()).unwrap();
        std::fs::write(&ml_sk_path, hex::decode(GOLDEN_MLDSA65_SEED_HEX).unwrap()).unwrap();
        std::fs::write(&proxy_secret_path, "proxy-shared-secret\n").unwrap();

        let cfg_toml = format!(
            r#"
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
mldsa65-secret-file = "{}"
issuer = "https://auth.servworks.dev/"
audience = "bank"
require-registered-jti = false

[auth.proxy]
trusted-proxies = ["127.0.0.1", "::1"]
proxy-secret-file = "{}"
header = "X-Forwarded-Preferred-Username"
groups-header = "X-Forwarded-Groups"
admin-group = "servworks_admins"
"#,
            storage_dir.display(),
            hs_path.display(),
            ml_sk_path.display(),
            proxy_secret_path.display(),
        );

        let config = load_config_from_str(&cfg_toml).unwrap();
        let db = Database::connect(&db_url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();

        let kp = NixKeypair::generate("private-cache").unwrap();
        CacheEntity::insert(cache::ActiveModel {
            name: Set("private-cache".to_string()),
            keypair: Set(kp.export_keypair()),
            is_public: Set(false),
            store_dir: Set("/nix/store".to_string()),
            priority: Set(40),
            upstream_cache_key_names: Set(DbJson(vec![])),
            created_at: Set(Utc::now()),
            ..Default::default()
        })
        .exec(&db)
        .await
        .unwrap();

        let state = StateInner::new(config).await;
        let router = Router::new()
            .merge(api::get_router())
            .fallback(fallback)
            .layer(axum::middleware::from_fn(apply_auth))
            .layer(axum::middleware::from_fn(middleware::set_visibility_header))
            .layer(axum::middleware::from_fn(middleware::init_request_state))
            .layer(axum::middleware::from_fn(middleware::restrict_host))
            .layer(Extension(state.clone()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        (format!("http://{addr}"), dir, state)
    }

    #[tokio::test]
    async fn full_auth_pipeline_revocation_proxy_web_and_ssh() {
        let (base, _dir, state) = spawn_test_server().await;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();

        // 1. Anonymous whoami -> 401; invalid Authorization -> strict 401.
        let r = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let r = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .header("Authorization", "Bearer not-a-valid-jwt")
            .header("X-Proxy-Secret", "proxy-shared-secret")
            .header("X-Forwarded-Preferred-Username", "alice")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // 2. Private cache .narinfo/.nar return 401 (not 404) when unauthenticated.
        let r = client
            .get(format!(
                "{base}/private-cache/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.narinfo"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let r = client
            .get(format!(
                "{base}/private-cache/nar/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.nar"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // 3. Golden ML-DSA-65 token works against whoami, then fails 401 after tombstone revoke.
        let r = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .header("Authorization", format!("Bearer {GOLDEN_MLDSA65_TOKEN}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let me: WhoamiResponse = r.json().await.unwrap();
        assert_eq!(me.sub, "alice");
        assert!(!me.admin);
        assert_eq!(me.auth_method, "jwt");
        assert_eq!(me.service, "bank");

        let db = state.database().await.unwrap();
        revoke_token_in_db(db, "0195f3a4-0000-7000-8000-000000000001")
            .await
            .unwrap();
        let r = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .header("Authorization", format!("Bearer {GOLDEN_MLDSA65_TOKEN}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // 4. Reverse-proxy auth requires X-Proxy-Secret, grants admin on admin-group.
        let r = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .header("X-Forwarded-Preferred-Username", "bob")
            .header("X-Forwarded-Groups", "servworks_admins")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let r = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .header("X-Proxy-Secret", "proxy-shared-secret")
            .header("X-Forwarded-Preferred-Username", "bob")
            .header("X-Forwarded-Groups", "devs, servworks_admins")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let proxy_me: WhoamiResponse = r.json().await.unwrap();
        assert_eq!(proxy_me.sub, "bob");
        assert!(proxy_me.admin);
        assert_eq!(proxy_me.auth_method, "proxy");

        // 5. --web cli-login rejects non-loopback callback, issues single-use code on loopback.
        let bad = client
            .get(format!(
                "{base}/api/v1/auth/cli-login?callback=https://evil.example/cb&state=0123456789abcdef"
            ))
            .header("X-Proxy-Secret", "proxy-shared-secret")
            .header("X-Forwarded-Preferred-Username", "bob")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        let login_res = client
            .get(format!(
                "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:41234/cb&state=0123456789abcdef"
            ))
            .header("X-Proxy-Secret", "proxy-shared-secret")
            .header("X-Forwarded-Preferred-Username", "bob")
            .header("X-Forwarded-Groups", "servworks_admins")
            .send()
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::FOUND);
        let loc = login_res
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        let loc_url = reqwest::Url::parse(loc).unwrap();
        let code = loc_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let ex_res = client
            .post(format!("{base}/api/v1/auth/cli-exchange"))
            .json(&serde_json::json!({ "code": code, "state": "0123456789abcdef" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ex_res.status(), StatusCode::OK);
        let exchanged: TokenExchangeResponse = ex_res.json().await.unwrap();
        assert_eq!(exchanged.sub, "bob");
        assert_eq!(exchanged.alg, pq::ALG_HS512);

        // Replaying the consumed code must fail with 401.
        let replay = client
            .post(format!("{base}/api/v1/auth/cli-exchange"))
            .json(&serde_json::json!({ "code": code, "state": "0123456789abcdef" }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

        // 6. SSH key registration, challenge, SSHSIG verify, and key deletion.
        let kp = ::ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]);
        let ssh_priv = ::ssh_key::PrivateKey::from(kp);
        let ssh_pub_str = ssh_priv.public_key().to_openssh().unwrap();

        let reg_res = client
            .post(format!("{base}/api/v1/auth/ssh-keys"))
            .header("Authorization", format!("Bearer {}", exchanged.token))
            .json(&serde_json::json!({ "name": "laptop", "public_key": ssh_pub_str }))
            .send()
            .await
            .unwrap();
        assert_eq!(reg_res.status(), StatusCode::CREATED);
        let created_key: SshKeyResponse = reg_res.json().await.unwrap();
        assert_eq!(created_key.subject, "bob");
        assert!(created_key.admin);

        let list_res = client
            .get(format!("{base}/api/v1/auth/ssh-keys"))
            .header("Authorization", format!("Bearer {}", exchanged.token))
            .send()
            .await
            .unwrap();
        assert_eq!(list_res.status(), StatusCode::OK);
        let listed: Vec<SshKeyResponse> = list_res.json().await.unwrap();
        assert_eq!(listed.len(), 1);

        let ch_res = client
            .post(format!("{base}/api/v1/auth/ssh/challenge"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(ch_res.status(), StatusCode::OK);
        let ch: SshChallengeResponse = ch_res.json().await.unwrap();
        assert_eq!(ch.namespace, SSH_LOGIN_NAMESPACE);

        let sig = ssh_priv
            .sign(
                &ch.namespace,
                ::ssh_key::HashAlg::Sha512,
                ch.challenge.as_bytes(),
            )
            .unwrap();
        let sig_pem = sig.to_pem(::ssh_key::LineEnding::LF).unwrap();

        let ver_res = client
            .post(format!("{base}/api/v1/auth/ssh/verify"))
            .json(&serde_json::json!({
                "challenge_id": ch.challenge_id,
                "public_key": ssh_pub_str,
                "signature": sig_pem,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ver_res.status(), StatusCode::OK);
        let ssh_tok: TokenExchangeResponse = ver_res.json().await.unwrap();
        assert_eq!(ssh_tok.sub, "bob");

        // Verify minted SSH token works on whoami.
        let whoami_ssh = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .header("Authorization", format!("Bearer {}", ssh_tok.token))
            .send()
            .await
            .unwrap();
        assert_eq!(whoami_ssh.status(), StatusCode::OK);

        // Delete SSH key and confirm it is gone.
        let del_res = client
            .delete(format!("{base}/api/v1/auth/ssh-keys/{}", created_key.id))
            .header("Authorization", format!("Bearer {}", exchanged.token))
            .send()
            .await
            .unwrap();
        assert_eq!(del_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn duplicate_auth_headers_sec_fetch_site_and_jwt_exp_capping() {
        let (base, _dir, state) = spawn_test_server().await;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .build()
            .unwrap();

        // Duplicate X-Proxy-Secret or proxy user header -> 401.
        let mut dup_headers = reqwest::header::HeaderMap::new();
        dup_headers.append("X-Proxy-Secret", "proxy-shared-secret".parse().unwrap());
        dup_headers.append("X-Proxy-Secret", "other".parse().unwrap());
        dup_headers.insert("X-Forwarded-Preferred-Username", "bob".parse().unwrap());
        let r = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .headers(dup_headers)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let mut dup_user = reqwest::header::HeaderMap::new();
        dup_user.insert("X-Proxy-Secret", "proxy-shared-secret".parse().unwrap());
        dup_user.append("X-Forwarded-Preferred-Username", "alice".parse().unwrap());
        dup_user.append("X-Forwarded-Preferred-Username", "bob".parse().unwrap());
        let r = client
            .get(format!("{base}/api/v1/auth/whoami"))
            .headers(dup_user)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        // Sec-Fetch-Site: cross-site on cli-login -> 403 Forbidden.
        let csrf = client
            .get(format!(
                "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:41234/cb&state=0123456789abcdef"
            ))
            .header("X-Proxy-Secret", "proxy-shared-secret")
            .header("X-Forwarded-Preferred-Username", "bob")
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(csrf.status(), StatusCode::FORBIDDEN);

        // Short-lived Bearer JWT (600s) caps cli-login minted token exp <= caller_exp.
        let short_exp = Utc::now() + ChronoDuration::seconds(600);
        let short_tok = Token::new("carol".to_string(), &short_exp);
        let resolved = &state.config.resolved_auth;
        let (encoded_short, _) = resolved
            .keys
            .sign(
                &short_tok,
                None,
                resolved.issuer.as_deref(),
                resolved.audiences.as_ref(),
            )
            .unwrap();

        let login_res = client
            .get(format!(
                "{base}/api/v1/auth/cli-login?callback=http://127.0.0.1:41235/cb&state=0123456789abcdef"
            ))
            .header("Authorization", format!("Bearer {encoded_short}"))
            .send()
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::FOUND);
        assert_eq!(
            login_res.headers().get("cache-control").unwrap(),
            "no-store"
        );
        assert_eq!(
            login_res.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        let loc_url = reqwest::Url::parse(
            login_res
                .headers()
                .get("location")
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let code = loc_url
            .query_pairs()
            .find(|(k, _)| k == "code")
            .unwrap()
            .1
            .into_owned();

        let ex_res: TokenExchangeResponse = client
            .post(format!("{base}/api/v1/auth/cli-exchange"))
            .json(&serde_json::json!({ "code": code, "state": "0123456789abcdef" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            ex_res.expires_at <= short_tok.expires_at_unix() as u64,
            "minted exp {} exceeded caller exp {}",
            ex_res.expires_at,
            short_tok.expires_at_unix()
        );
    }
}
