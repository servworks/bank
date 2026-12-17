pub mod access;
pub mod admin;
pub(crate) mod api;
pub mod blobs;
mod compression;
pub mod config;
pub mod core;
pub mod database;
pub mod error;
pub mod gc;
mod middleware;
pub mod mldsa65_verify;
mod narinfo;
pub mod nix_manifest;
pub mod oobe;
pub mod serve;
mod storage;
pub mod token;
pub mod upstream;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::{
    Router,
    extract::Extension,
    http::{Uri, uri::Scheme},
};
use sea_orm::{
    ConnectionTrait, Database, DatabaseConnection, DatabaseConnectionType, query::Statement,
};
use tokio::net::TcpListener;
use tokio::sync::OnceCell;
use tokio::time;
use tokio_util::sync::CancellationToken;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::trace::TraceLayer;

use crate::server::core::cache::CacheName;
use access::http::{AuthState, apply_auth};
use access::ssh_auth::EphemeralAuthStore;
use config::{Config, StorageConfig};
use database::migration::{Migrator, MigratorTrait};
use error::{ErrorKind, ServerError, ServerResult};
use middleware::{init_request_state, record_metrics, restrict_host, set_visibility_header};
use storage::{LocalBackend, S3Backend, StorageBackendImpl};

type State = Arc<StateInner>;
type RequestState = Arc<RequestStateInner>;

/// Lightweight in-memory Prometheus metrics counters.
#[derive(Debug)]
pub struct ServerMetrics {
    started_at: Instant,
    http_2xx: AtomicU64,
    http_3xx: AtomicU64,
    http_4xx: AtomicU64,
    http_5xx: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
pub struct MetricsSnapshot {
    pub uptime_secs: f64,
    pub http_2xx: u64,
    pub http_3xx: u64,
    pub http_4xx: u64,
    pub http_5xx: u64,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            http_2xx: AtomicU64::new(0),
            http_3xx: AtomicU64::new(0),
            http_4xx: AtomicU64::new(0),
            http_5xx: AtomicU64::new(0),
        }
    }

    pub fn record_status(&self, status: u16) {
        match status {
            200..=299 => {
                self.http_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.http_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.http_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.http_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            uptime_secs: self.started_at.elapsed().as_secs_f64(),
            http_2xx: self.http_2xx.load(Ordering::Relaxed),
            http_3xx: self.http_3xx.load(Ordering::Relaxed),
            http_4xx: self.http_4xx.load(Ordering::Relaxed),
            http_5xx: self.http_5xx.load(Ordering::Relaxed),
        }
    }
}

/// Global server state.
#[derive(Debug)]
pub struct StateInner {
    /// The Bank Server configuration.
    config: Config,

    /// Handle to the database.
    database: OnceCell<DatabaseConnection>,

    /// Handle to the storage backend.
    storage: OnceCell<Arc<StorageBackendImpl>>,

    /// Ephemeral single-use codes and challenges for CLI login and SSH auth.
    ephemeral_auth: EphemeralAuthStore,

    /// Server metrics counters.
    metrics: ServerMetrics,

    /// In-memory tracking of upstream pre-warm job reports.
    prewarm_jobs: upstream::PrewarmJobStore,
}

/// Request state.
#[derive(Debug)]
pub(crate) struct RequestStateInner {
    /// Auth state.
    auth: AuthState,

    /// The canonical API endpoint.
    api_endpoint: Option<String>,

    /// The canonical substituter endpoint.
    substituter_endpoint: Option<String>,

    /// The potentially-invalid Host header supplied by the client.
    host: String,

    /// Whether the client claims the connection is HTTPS or not.
    client_claims_https: bool,

    /// Whether the cache the client's interacting with is public.
    ///
    /// This is purely informational and used to add the `X-Bank-Cache-Visibility`.
    /// header in responses.
    public_cache: AtomicBool,
}

impl StateInner {
    async fn new(config: Config) -> State {
        Arc::new(Self {
            config,
            database: OnceCell::new(),
            storage: OnceCell::new(),
            ephemeral_auth: EphemeralAuthStore::new(),
            metrics: ServerMetrics::new(),
            prewarm_jobs: upstream::PrewarmJobStore::new(),
        })
    }

    /// Returns a handle to the database.
    async fn database(&self) -> ServerResult<&DatabaseConnection> {
        self.database
            .get_or_try_init(|| async {
                let db = Database::connect(&self.config.database.url)
                    .await
                    .map_err(ServerError::database_error);
                if let Ok(db_conn) = &db
                    && let DatabaseConnectionType::SqlxSqlitePoolConnection(conn) = &db_conn.inner
                {
                    // execute some sqlite-specific performance optimizations
                    // see https://phiresky.github.io/blog/2020/sqlite-performance-tuning/ for
                    // more details
                    // intentionally ignore errors from this: this is purely for performance,
                    // not for correctness, so we can live without this
                    _ = conn
                        .execute_unprepared(
                            "
                        pragma journal_mode=WAL;
                        pragma synchronous=normal;
                        pragma temp_store=memory;
                        pragma mmap_size = 30000000000;
                        ",
                        )
                        .await;
                }

                db
            })
            .await
    }

    /// Returns a handle to the storage backend.
    async fn storage(&self) -> ServerResult<&Arc<StorageBackendImpl>> {
        self.storage
            .get_or_try_init(|| async {
                match &self.config.storage {
                    StorageConfig::Local(local_config) => {
                        let local = LocalBackend::new(local_config.clone()).await?;
                        Ok(Arc::new(local.into()))
                    }
                    StorageConfig::S3(s3_config) => {
                        let s3 = S3Backend::new(s3_config.clone()).await?;
                        Ok(Arc::new(s3.into()))
                    }
                }
            })
            .await
    }

    /// Sends periodic heartbeat queries to the database.
    async fn run_db_heartbeat(&self) -> ServerResult<()> {
        let db = self.database().await?;
        let stmt =
            Statement::from_string(db.get_database_backend(), "SELECT 'heartbeat';".to_string());

        loop {
            let _ = db.execute_raw(stmt.clone()).await;
            time::sleep(Duration::from_secs(60)).await;
        }
    }

    /// Spawns background JWKS refresh and revocation polling tasks when configured.
    pub fn spawn_auth_background_tasks(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::new();
        let resolved = &self.config.resolved_auth;

        if let Some(jwks_url) = resolved.jwks_url.clone() {
            let interval = Duration::from_secs(resolved.jwks_refresh_secs);
            tracing::info!(%jwks_url, refresh_secs = interval.as_secs(), "Spawning PQ JWKS refresher");
            handles.push(resolved.keys.oath.spawn_jwks_refresher(jwks_url, interval));
        }

        if let Some(revocations_url) = resolved.revocations_url.clone() {
            let interval = Duration::from_secs(resolved.revocations_refresh_secs);
            tracing::info!(
                %revocations_url,
                refresh_secs = interval.as_secs(),
                "Spawning revocation feed poller"
            );
            let state = Arc::clone(self);
            let cfg = oath::revocation::RevocationPollerConfig::new(
                revocations_url,
                None,
                resolved.revocations_bearer_token_file.clone(),
                interval,
            );
            handles.push(oath::revocation::spawn_revocation_poller(
                cfg,
                move |entries| {
                    let state = Arc::clone(&state);
                    async move {
                        let db = state.database().await.map_err(|e| anyhow::anyhow!("{e}"))?;
                        for entry in entries {
                            api::v1::auth::upsert_revocation_tombstone(
                                db,
                                &entry.jti,
                                Some(entry.subject.as_str()),
                                Some(entry.expires_at),
                            )
                            .await
                            .map_err(|e| anyhow::anyhow!("{e}"))?;
                        }
                        Ok(())
                    }
                },
            ));
        }

        handles
    }
}

impl RequestStateInner {
    /// Returns the base API endpoint for clients.
    ///
    /// The APIs encompass both the Bank API and the Nix binary
    /// cache API.
    fn api_endpoint(&self) -> ServerResult<String> {
        if let Some(endpoint) = &self.api_endpoint {
            Ok(endpoint.to_owned())
        } else {
            // Naively synthesize from client's Host header
            // For convenience and shouldn't be used in production!
            let uri = Uri::builder()
                .scheme(if self.client_claims_https {
                    Scheme::HTTPS
                } else {
                    Scheme::HTTP
                })
                .authority(self.host.to_owned())
                .path_and_query("/")
                .build()
                .map_err(ServerError::request_error)?;

            Ok(uri.to_string())
        }
    }

    /// Returns the Nix binary cache endpoint for clients.
    ///
    /// The binary cache endpoint may live on another host than
    /// the canonical API endpoint.
    fn substituter_endpoint(&self, cache: CacheName) -> ServerResult<String> {
        if let Some(substituter_endpoint) = &self.substituter_endpoint {
            Ok(format!("{}{}", substituter_endpoint, cache.as_str()))
        } else {
            Ok(format!("{}{}", self.api_endpoint()?, cache.as_str()))
        }
    }

    /// Indicates whether the cache the client is interacting with is public.
    fn set_public_cache(&self, public: bool) {
        self.public_cache.store(public, Ordering::Relaxed);
    }
}

/// The fallback route.
#[axum_macros::debug_handler]
async fn fallback(_: Uri) -> ServerResult<()> {
    Err(ErrorKind::NotFound.into())
}

/// Builds the fully-layered HTTP router and initialized server state.
pub async fn build_router(config: Config) -> (Router, State) {
    let state = StateInner::new(config).await;
    let rest = Router::new()
        .merge(api::get_router())
        .fallback(fallback)
        // middlewares
        .layer(axum::middleware::from_fn(apply_auth))
        .layer(axum::middleware::from_fn(set_visibility_header))
        .layer(axum::middleware::from_fn(init_request_state))
        .layer(axum::middleware::from_fn(restrict_host))
        .layer(axum::middleware::from_fn(record_metrics))
        .layer(Extension(state.clone()))
        .layer(TraceLayer::new_for_http())
        .layer(CatchPanicLayer::new());
    (rest, state)
}

/// Runs the API server until shutdown is requested.
pub async fn run_api_server(
    cli_listen: Option<SocketAddr>,
    config: Config,
    shutdown: CancellationToken,
) -> Result<()> {
    tracing::info!("Starting API server...");

    let (rest, state) = build_router(config).await;

    let listen = if let Some(cli_listen) = cli_listen {
        cli_listen
    } else {
        state.config.listen.to_owned()
    };

    tracing::info!(%listen, "Listening for HTTP requests");

    let listener = TcpListener::bind(&listen).await?;

    let server = axum::serve(
        listener,
        rest.into_make_service_with_connect_info::<SocketAddr>(),
    );

    let mut bg_handles = state.spawn_auth_background_tasks();
    if state.config.database.heartbeat {
        let state_clone = state.clone();
        bg_handles.push(tokio::spawn(async move {
            let _ = state_clone.run_db_heartbeat().await;
        }));
    }

    let server_result = server
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await;

    for handle in bg_handles {
        handle.abort();
        let _ = handle.await;
    }

    server_result?;

    Ok(())
}

/// Runs database migrations.
pub async fn run_migrations(config: Config) -> Result<()> {
    tracing::info!("Running database migrations...");

    let state = StateInner::new(config).await;
    let db = state.database().await?;
    Migrator::up(db, None).await?;

    Ok(())
}
