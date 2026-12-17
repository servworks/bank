pub(crate) mod artifacts_browse;
pub(crate) mod auth;
mod cache_config;
mod caches;
mod gc_api;
mod get_missing_paths;
pub(crate) mod lfs_browse;
mod objects;
pub(crate) mod oci_browse;
mod schema;
mod tokens;
pub(crate) mod upload_path;
mod upstreams;

use axum::{
    Router,
    routing::{delete, get, patch, post, put},
};

pub(crate) fn get_router() -> Router {
    Router::new()
        .merge(auth::get_router())
        .merge(schema::get_router())
        .merge(caches::get_router())
        .merge(objects::get_router())
        .merge(artifacts_browse::get_router())
        .merge(oci_browse::get_router())
        .merge(lfs_browse::get_router())
        .merge(tokens::get_router())
        .merge(gc_api::get_router())
        .merge(upstreams::get_router())
        .route(
            "/_api/v1/get-missing-paths",
            post(get_missing_paths::get_missing_paths),
        )
        .route("/_api/v1/upload-path", put(upload_path::upload_path))
        .route(
            "/{cache}/bank-cache-info",
            get(cache_config::get_cache_config),
        )
        .route(
            "/_api/v1/cache-config/{cache}",
            get(cache_config::get_cache_config),
        )
        .route(
            "/_api/v1/cache-config/{cache}",
            post(cache_config::create_cache),
        )
        .route(
            "/_api/v1/cache-config/{cache}",
            patch(cache_config::configure_cache),
        )
        .route(
            "/_api/v1/cache-config/{cache}",
            delete(cache_config::destroy_cache),
        )
}
