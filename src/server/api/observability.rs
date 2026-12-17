//! Health, readiness, and Prometheus metrics endpoints.

use std::fmt::Write as _;
use std::net::SocketAddr;

use axum::{
    Json, Router,
    extract::{ConnectInfo, Extension},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use sea_orm::sea_query::{Expr, Query as SeaQuery};
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, PaginatorTrait, QueryFilter, Statement};
use serde_json::{Value, json};

use crate::server::database::entity::artifact::{self, Entity as Artifact};
use crate::server::database::entity::blob::Entity as Blob;
use crate::server::database::entity::cache::{self, Entity as Cache};
use crate::server::database::entity::token::{self, Entity as TokenEntity};
use crate::server::error::{ErrorKind, ServerResult};
use crate::server::storage::StorageBackend;
use crate::server::{RequestState, State};

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
}

async fn healthz() -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "bank",
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
}

async fn readyz(Extension(state): Extension<State>) -> (StatusCode, Json<Value>) {
    let db_ok = match state.database().await {
        Ok(db) => {
            let stmt = Statement::from_string(db.get_database_backend(), "SELECT 1".to_owned());
            match db.execute_raw(stmt).await {
                Ok(_) => true,
                Err(e) => {
                    tracing::warn!(error = %e, "Readiness check failed: database query error");
                    false
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "Readiness check failed: database connection error");
            false
        }
    };

    let storage_ok = match state.storage().await {
        Ok(storage) => match storage.health_check().await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, "Readiness check failed: storage health check error");
                false
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, "Readiness check failed: storage initialization error");
            false
        }
    };

    let ready = db_ok && storage_ok;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(json!({
            "status": if ready { "ready" } else { "degraded" },
            "service": "bank",
            "version": env!("CARGO_PKG_VERSION"),
            "checks": {
                "database": if db_ok { "ok" } else { "error" },
                "storage": if storage_ok { "ok" } else { "error" },
            }
        })),
    )
}

async fn metrics(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> ServerResult<Response> {
    let forwarded = headers.contains_key("x-forwarded-for") || headers.contains_key("forwarded");
    let direct_loopback = !forwarded
        && connect_info
            .map(|Extension(ConnectInfo(addr))| addr.ip().to_canonical().is_loopback())
            .unwrap_or(false);
    let is_admin = req_state.auth.is_admin();

    if !direct_loopback && !is_admin {
        if req_state.auth.token().is_some() {
            return Err(crate::server::access::Error::PermissionDenied.into());
        }
        return Err(ErrorKind::Unauthorized.into());
    }

    let snap = state.metrics.snapshot();
    let mut out = String::with_capacity(1024);

    let _ = writeln!(out, "# HELP bank_info Build metadata for bank.");
    let _ = writeln!(out, "# TYPE bank_info gauge");
    let _ = writeln!(
        out,
        "bank_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );

    let _ = writeln!(out, "# HELP bank_uptime_seconds Server uptime in seconds.");
    let _ = writeln!(out, "# TYPE bank_uptime_seconds gauge");
    let _ = writeln!(out, "bank_uptime_seconds {:.3}", snap.uptime_secs);

    let _ = writeln!(
        out,
        "# HELP bank_http_requests_total Total HTTP requests handled by status class."
    );
    let _ = writeln!(out, "# TYPE bank_http_requests_total counter");
    let _ = writeln!(
        out,
        "bank_http_requests_total{{status_class=\"2xx\"}} {}",
        snap.http_2xx
    );
    let _ = writeln!(
        out,
        "bank_http_requests_total{{status_class=\"3xx\"}} {}",
        snap.http_3xx
    );
    let _ = writeln!(
        out,
        "bank_http_requests_total{{status_class=\"4xx\"}} {}",
        snap.http_4xx
    );
    let _ = writeln!(
        out,
        "bank_http_requests_total{{status_class=\"5xx\"}} {}",
        snap.http_5xx
    );

    if let Ok(db) = state.database().await {
        if let Ok(caches) = Cache::find()
            .filter(cache::Column::DeletedAt.is_null())
            .count(db)
            .await
        {
            let _ = writeln!(out, "# HELP bank_caches_total Number of configured caches.");
            let _ = writeln!(out, "# TYPE bank_caches_total gauge");
            let _ = writeln!(out, "bank_caches_total {caches}");
        }
        if let Ok(blobs) = Blob::find().count(db).await {
            let _ = writeln!(out, "# HELP bank_blobs_total Number of stored blobs.");
            let _ = writeln!(out, "# TYPE bank_blobs_total gauge");
            let _ = writeln!(out, "bank_blobs_total {blobs}");
        }
        let active_caches = SeaQuery::select()
            .from(Cache)
            .expr(Expr::col(cache::Column::Id))
            .and_where(cache::Column::DeletedAt.is_null())
            .to_owned();
        if let Ok(artifacts) = Artifact::find()
            .filter(artifact::Column::CacheId.in_subquery(active_caches))
            .count(db)
            .await
        {
            let _ = writeln!(
                out,
                "# HELP bank_artifacts_total Number of stored generic and release artifacts."
            );
            let _ = writeln!(out, "# TYPE bank_artifacts_total gauge");
            let _ = writeln!(out, "bank_artifacts_total {artifacts}");
        }
        if let Ok(revoked) = TokenEntity::find()
            .filter(token::Column::Revoked.eq(true))
            .count(db)
            .await
        {
            let _ = writeln!(
                out,
                "# HELP bank_revoked_tokens_total Number of revoked JWT tombstones."
            );
            let _ = writeln!(out, "# TYPE bank_revoked_tokens_total gauge");
            let _ = writeln!(out, "bank_revoked_tokens_total {revoked}");
        }
        if let Ok(Some(row)) = db
            .query_one_raw(Statement::from_string(
                db.get_database_backend(),
                "SELECT \
                 COALESCE(CAST(SUM(u.hits) AS BIGINT), 0) AS hits, \
                 COALESCE(CAST(SUM(u.misses) AS BIGINT), 0) AS misses, \
                 COALESCE(CAST(SUM(u.errors) AS BIGINT), 0) AS errors \
                 FROM cache_upstream u \
                 INNER JOIN cache c ON c.id = u.cache_id AND c.deleted_at IS NULL"
                    .to_owned(),
            ))
            .await
        {
            let hits: i64 = row.try_get("", "hits").unwrap_or(0);
            let misses: i64 = row.try_get("", "misses").unwrap_or(0);
            let errors: i64 = row.try_get("", "errors").unwrap_or(0);
            let _ = writeln!(
                out,
                "# HELP bank_upstream_hits_total Total upstream pull-through and pre-warm hits."
            );
            let _ = writeln!(out, "# TYPE bank_upstream_hits_total counter");
            let _ = writeln!(out, "bank_upstream_hits_total {hits}");
            let _ = writeln!(
                out,
                "# HELP bank_upstream_misses_total Total upstream pull-through and pre-warm misses."
            );
            let _ = writeln!(out, "# TYPE bank_upstream_misses_total counter");
            let _ = writeln!(out, "bank_upstream_misses_total {misses}");
            let _ = writeln!(
                out,
                "# HELP bank_upstream_errors_total Total upstream pull-through and pre-warm errors."
            );
            let _ = writeln!(out, "# TYPE bank_upstream_errors_total counter");
            let _ = writeln!(out, "bank_upstream_errors_total {errors}");
        }
    }

    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::{Request, StatusCode, header};
    use chrono::{Duration as ChronoDuration, Utc};
    use http_body_util::BodyExt;
    use sea_orm::Database;
    use sea_orm_migration::MigratorTrait;
    use tower::ServiceExt;

    use crate::server::access::Token;
    use crate::server::build_router;
    use crate::server::config::load_config_from_str;
    use crate::server::database::migration::Migrator;
    use crate::server::token::pq;

    async fn build_obs_test_router() -> (
        axum::Router,
        crate::server::State,
        tempfile::TempDir,
        std::path::PathBuf,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("obs.db");
        let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
        let storage_dir = dir.path().join("storage");
        std::fs::create_dir_all(&storage_dir).unwrap();
        let hs_path = dir.path().join("hs512");
        std::fs::write(&hs_path, pq::keygen_hs512()).unwrap();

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
issuer = "https://auth.test/"
audience = "bank"
"#,
            storage_dir.display(),
            hs_path.display(),
        );
        let cfg = load_config_from_str(&cfg_toml).unwrap();
        let db = Database::connect(&db_url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();

        let (router, state) = build_router(cfg).await;
        (router, state, dir, storage_dir)
    }

    fn make_req(uri: &str, peer_ip: Ipv4Addr) -> Request<Body> {
        let mut req = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(peer_ip), 44444)));
        req
    }

    #[tokio::test]
    async fn healthz_readyz_and_metrics_access_controls() {
        let (router, state, _dir, storage_dir) = build_obs_test_router().await;

        // 1. GET /healthz and /health alias return 200 with service + version.
        for path in ["/healthz", "/health"] {
            let resp = router
                .clone()
                .oneshot(make_req(path, Ipv4Addr::new(203, 0, 113, 10)))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["status"], "ok");
            assert_eq!(json["service"], "bank");
            assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        }

        // 2. GET /readyz returns 200 when DB & storage are healthy.
        let resp = router
            .clone()
            .oneshot(make_req("/readyz", Ipv4Addr::new(203, 0, 113, 10)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ready");
        assert_eq!(json["checks"]["database"], "ok");
        assert_eq!(json["checks"]["storage"], "ok");

        // 3. GET /metrics allowed from direct loopback.
        let resp = router
            .clone()
            .oneshot(make_req("/metrics", Ipv4Addr::LOCALHOST))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            super::PROMETHEUS_CONTENT_TYPE
        );
        let text = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(text.contains("bank_info{version="));
        assert!(text.contains("bank_http_requests_total{status_class=\"2xx\"}"));

        // 4. GET /metrics denied from non-loopback anonymous (401).
        let resp = router
            .clone()
            .oneshot(make_req("/metrics", Ipv4Addr::new(203, 0, 113, 10)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 5. GET /metrics denied from loopback when X-Forwarded-For is set without admin (401).
        let mut forwarded_req = make_req("/metrics", Ipv4Addr::LOCALHOST);
        forwarded_req
            .headers_mut()
            .insert("x-forwarded-for", "203.0.113.10".parse().unwrap());
        let resp = router.clone().oneshot(forwarded_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 6. GET /metrics denied from non-loopback non-admin JWT (403), allowed for admin JWT (200).
        let resolved = &state.config.resolved_auth;
        let exp = Utc::now() + ChronoDuration::seconds(300);

        let user_tok = Token::new("alice".to_owned(), &exp);
        let (user_jwt, _) = resolved
            .keys
            .sign(
                &user_tok,
                None,
                resolved.issuer.as_deref(),
                resolved.audiences.as_ref(),
            )
            .unwrap();
        let mut req_user = make_req("/metrics", Ipv4Addr::new(203, 0, 113, 10));
        req_user.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {user_jwt}").parse().unwrap(),
        );
        let resp = router.clone().oneshot(req_user).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let mut admin_tok = Token::new("root".to_owned(), &exp);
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
        let mut req_admin = make_req("/metrics", Ipv4Addr::new(203, 0, 113, 10));
        req_admin.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {admin_jwt}").parse().unwrap(),
        );
        let resp = router.clone().oneshot(req_admin).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 7. GET /readyz returns 503 when storage directory disappears.
        std::fs::remove_dir_all(&storage_dir).unwrap();
        let resp = router
            .oneshot(make_req("/readyz", Ipv4Addr::LOCALHOST))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "degraded");
        assert_eq!(json["checks"]["storage"], "error");
    }
}
