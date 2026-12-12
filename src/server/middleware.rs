use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::anyhow;
use axum::{
    extract::{Extension, Request},
    http::{HeaderValue, header::HOST},
    middleware::Next,
    response::Response,
};

use super::{AuthState, RequestState, RequestStateInner, State};
use crate::server::core::api::binary_cache::BANK_CACHE_VISIBILITY;
use crate::server::error::{ErrorKind, ServerResult};

fn host_header(req: &Request) -> ServerResult<String> {
    Ok(req
        .headers()
        .get(HOST)
        .ok_or_else(|| ErrorKind::RequestError(anyhow!("Missing Host header")))?
        .to_str()
        .map(str::to_owned)
        .map_err(|_| ErrorKind::RequestError(anyhow!("Invalid Host header")))?)
}

/// Initializes per-request state.
pub async fn init_request_state(
    Extension(state): Extension<State>,
    mut req: Request,
    next: Next,
) -> ServerResult<Response> {
    let host = host_header(&req)?;
    // X-Forwarded-Proto is an untrusted header
    let client_claims_https =
        if let Some(x_forwarded_proto) = req.headers().get("x-forwarded-proto") {
            x_forwarded_proto.as_bytes() == b"https"
        } else {
            false
        };

    let req_state = Arc::new(RequestStateInner {
        auth: AuthState::new(),
        api_endpoint: state.config.api_endpoint.to_owned(),
        substituter_endpoint: state.config.substituter_endpoint.to_owned(),
        host,
        client_claims_https,
        public_cache: AtomicBool::new(false),
    });

    req.extensions_mut().insert(req_state);
    Ok(next.run(req).await)
}

/// Restricts valid Host headers.
///
/// We also require that all request have a Host header in
/// the first place.
pub async fn restrict_host(
    Extension(state): Extension<State>,
    req: Request,
    next: Next,
) -> ServerResult<Response> {
    let host = host_header(&req)?;
    let allowed_hosts = &state.config.allowed_hosts;

    if !allowed_hosts.is_empty() && !allowed_hosts.iter().any(|h| h.as_str() == host) {
        return Err(ErrorKind::RequestError(anyhow!("Bad Host")).into());
    }

    Ok(next.run(req).await)
}

/// Sets the `X-Bank-Cache-Visibility` header in responses.
pub(crate) async fn set_visibility_header(
    Extension(req_state): Extension<RequestState>,
    req: Request,
    next: Next,
) -> ServerResult<Response> {
    let mut response = next.run(req).await;

    if req_state.public_cache.load(Ordering::Relaxed) {
        response
            .headers_mut()
            .append(BANK_CACHE_VISIBILITY, HeaderValue::from_static("public"));
    }

    Ok(response)
}

/// Records HTTP response status counters for `/metrics`.
pub(crate) async fn record_metrics(
    Extension(state): Extension<State>,
    req: Request,
    next: Next,
) -> Response {
    let response = next.run(req).await;
    state.metrics.record_status(response.status().as_u16());
    response
}
