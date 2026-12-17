//! HTTP API.

pub(crate) mod artifacts;
mod binary_cache;
mod blobs;
mod lfs;
mod observability;
pub(crate) mod oci;
mod pins;
pub(crate) mod v1;

use axum::{Router, response::Html, routing::get};

async fn placeholder() -> Html<&'static str> {
    Html(include_str!("placeholder.html"))
}

pub(crate) fn get_router() -> Router {
    Router::new()
        .route("/", get(placeholder))
        .merge(observability::get_router())
        .merge(binary_cache::get_router())
        .merge(artifacts::get_router())
        .merge(blobs::get_router())
        .merge(pins::get_router())
        .merge(lfs::get_router())
        .merge(oci::get_router())
        .merge(v1::get_router())
}
