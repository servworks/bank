//! OpenAPI 3.1 schema endpoint (`GET /api/v1/schema`).

use axum::{Json, Router, routing::get};
use serde_json::{Map, Value, json};

pub(crate) fn get_router() -> Router {
    Router::new().route("/api/v1/schema", get(get_schema))
}

async fn get_schema() -> Json<Value> {
    Json(openapi_schema())
}

pub fn openapi_schema() -> Value {
    let mut paths = Map::new();
    let entries: &[(&str, Value)] = &[
        (
            "/healthz",
            json!({ "get": { "summary": "Liveness probe", "tags": ["observability"] } }),
        ),
        (
            "/readyz",
            json!({ "get": { "summary": "Readiness probe (database & storage)", "tags": ["observability"] } }),
        ),
        (
            "/metrics",
            json!({ "get": { "summary": "Prometheus metrics", "tags": ["observability"] } }),
        ),
        (
            "/api/v1/schema",
            json!({ "get": { "summary": "OpenAPI 3.1 schema", "tags": ["meta"] } }),
        ),
        (
            "/api/v1/auth/whoami",
            json!({ "get": { "summary": "Authenticated identity, JTI, expiry, and granted cache permissions", "tags": ["auth"] } }),
        ),
        (
            "/api/v1/auth/cli-login",
            json!({ "get": { "summary": "Start CLI loopback login flow", "tags": ["auth"] } }),
        ),
        (
            "/api/v1/auth/cli-exchange",
            json!({ "post": { "summary": "Exchange single-use login code for token", "tags": ["auth"] } }),
        ),
        (
            "/api/v1/auth/ssh-keys",
            json!({
                "get": { "summary": "List registered SSH keys", "tags": ["auth"] },
                "post": { "summary": "Register SSH public key (defaults admin=false)", "tags": ["auth"] }
            }),
        ),
        (
            "/api/v1/auth/ssh-keys/{id}",
            json!({ "delete": { "summary": "Delete registered SSH key", "tags": ["auth"] } }),
        ),
        (
            "/api/v1/auth/ssh/challenge",
            json!({ "post": { "summary": "Issue single-use SSH login challenge", "tags": ["auth"] } }),
        ),
        (
            "/api/v1/auth/ssh/verify",
            json!({ "post": { "summary": "Verify signed SSH challenge and issue token", "tags": ["auth"] } }),
        ),
        (
            "/api/v1/internal/revocations",
            json!({ "post": { "summary": "Record JTI revocation tombstone", "tags": ["auth"] } }),
        ),
        (
            "/api/v1/caches",
            json!({ "get": { "summary": "List visible caches with SQL-aggregated counts and storage stats", "tags": ["caches"] } }),
        ),
        (
            "/api/v1/caches/{cache}",
            json!({ "delete": { "summary": "Destroy a cache (soft-delete by default, ?hard=true for hard delete)", "tags": ["caches"] } }),
        ),
        (
            "/api/v1/caches/{cache}/restore",
            json!({ "post": { "summary": "Restore a soft-deleted cache", "tags": ["caches"] } }),
        ),
        (
            "/api/v1/caches/{cache}/stats",
            json!({ "get": { "summary": "Per-cache storage, deduplication, download, and top-item statistics", "tags": ["caches"] } }),
        ),
        (
            "/api/v1/stats",
            json!({ "get": { "summary": "Global storage, deduplication, and download statistics (admin)", "tags": ["stats"] } }),
        ),
        (
            "/api/v1/caches/{cache}/objects",
            json!({ "get": { "summary": "Search and paginate Nix store path objects in a cache", "tags": ["objects"] } }),
        ),
        (
            "/api/v1/caches/{cache}/objects/{store_path_hash}",
            json!({
                "get": { "summary": "Inspect Nix object metadata, chunks, references, referrers, closure size, and pins", "tags": ["objects"] },
                "delete": { "summary": "Delete a Nix object (requires force=true if pinned)", "tags": ["objects"] }
            }),
        ),
        (
            "/api/v1/caches/{cache}/objects/delete-batch",
            json!({ "post": { "summary": "Batch delete Nix objects", "tags": ["objects"] } }),
        ),
        (
            "/api/v1/caches/{cache}/prune",
            json!({ "post": { "summary": "Pin-aware closure prune (supports dry_run)", "tags": ["objects"] } }),
        ),
        (
            "/api/v1/caches/{cache}/artifacts/{path}",
            json!({ "patch": { "summary": "Edit mutable artifact metadata without re-uploading bytes", "tags": ["artifacts"] } }),
        ),
        (
            "/api/v1/caches/{cache}/releases",
            json!({ "get": { "summary": "List release repositories with latest version, channels, and stats", "tags": ["releases"] } }),
        ),
        (
            "/api/v1/caches/{cache}/releases/{repo}/versions",
            json!({ "get": { "summary": "List semver-sorted release versions with channel pointers and asset totals", "tags": ["releases"] } }),
        ),
        (
            "/api/v1/caches/{cache}/pins",
            json!({ "get": { "summary": "List normalized snake_case Nix store path pins with broken-pin indicators", "tags": ["pins"] } }),
        ),
        (
            "/api/v1/caches/{cache}/oci/repos",
            json!({ "get": { "summary": "List OCI repositories in cache with tag, manifest, size, and download totals", "tags": ["oci"] } }),
        ),
        (
            "/api/v1/caches/{cache}/oci/repos/{repo}/manifests",
            json!({ "get": { "summary": "List OCI manifests for repository with tags, sizes, downloads, and referrer counts", "tags": ["oci"] } }),
        ),
        (
            "/api/v1/caches/{cache}/oci/repos/{repo}/manifests/{reference}",
            json!({ "get": { "summary": "Inspect OCI manifest or image index (platforms, layers, config summary, referrers)", "tags": ["oci"] } }),
        ),
        (
            "/api/v1/caches/{cache}/oci/repos/{repo}/attestations/{digest}",
            json!({ "get": { "summary": "Inspect and cryptographically verify attached ML-DSA-65 DSSE provenance attestations", "tags": ["oci"] } }),
        ),
        (
            "/api/v1/caches/{cache}/lfs/repos",
            json!({ "get": { "summary": "List Git LFS repositories in cache with counts and size totals", "tags": ["lfs"] } }),
        ),
        (
            "/api/v1/caches/{cache}/lfs/repos/{repo}/objects",
            json!({ "get": { "summary": "List paginated Git LFS objects in repository", "tags": ["lfs"] } }),
        ),
        (
            "/api/v1/caches/{cache}/lfs/repos/{repo}/objects/{oid}",
            json!({ "delete": { "summary": "Delete Git LFS object and detach unreferenced cache blob", "tags": ["lfs"] } }),
        ),
        (
            "/api/v1/caches/{cache}/upstreams",
            json!({
                "get": { "summary": "List configured upstream Nix binary caches", "tags": ["upstreams"] },
                "post": { "summary": "Add upstream Nix binary cache for pull-through or pre-warming", "tags": ["upstreams"] }
            }),
        ),
        (
            "/api/v1/caches/{cache}/upstreams/{id}",
            json!({
                "get": { "summary": "Inspect upstream Nix binary cache", "tags": ["upstreams"] },
                "patch": { "summary": "Update upstream Nix binary cache configuration", "tags": ["upstreams"] },
                "delete": { "summary": "Delete upstream Nix binary cache", "tags": ["upstreams"] }
            }),
        ),
        (
            "/api/v1/caches/{cache}/upstreams/{id}/prewarm",
            json!({ "post": { "summary": "Pre-warm store paths or closures from an upstream cache", "tags": ["upstreams"] } }),
        ),
        (
            "/api/v1/caches/{cache}/upstreams/{id}/prewarm/{job_id}",
            json!({ "get": { "summary": "Inspect status of an upstream pre-warm job", "tags": ["upstreams"] } }),
        ),
        (
            "/api/v1/tokens",
            json!({
                "get": { "summary": "List tokens with pagination and filters (admin)", "tags": ["tokens"] },
                "post": { "summary": "Mint and record a scoped token (admin)", "tags": ["tokens"] }
            }),
        ),
        (
            "/api/v1/tokens/{jti}",
            json!({
                "get": { "summary": "Inspect token metadata by JTI (admin)", "tags": ["tokens"] },
                "delete": { "summary": "Revoke token by JTI (admin)", "tags": ["tokens"] }
            }),
        ),
        (
            "/api/v1/tokens/{jti}/rotate",
            json!({ "post": { "summary": "Revoke old JTI and mint replacement token with identical permissions (admin)", "tags": ["tokens"] } }),
        ),
        (
            "/api/v1/gc",
            json!({ "post": { "summary": "Trigger or preview (dry_run) full garbage collection (admin)", "tags": ["gc"] } }),
        ),
        (
            "/api/v1/gc/runs",
            json!({ "get": { "summary": "List historical GC runs (admin)", "tags": ["gc"] } }),
        ),
        (
            "/_api/v1/cache-config/{cache}",
            json!({
                "get": { "summary": "Get cache configuration", "tags": ["attic-compat"] },
                "post": { "summary": "Create cache (supports retention_period and quota_bytes)", "tags": ["attic-compat"] },
                "patch": { "summary": "Configure cache (supports retention_period and quota_bytes)", "tags": ["attic-compat"] },
                "delete": { "summary": "Destroy cache", "tags": ["attic-compat"] }
            }),
        ),
        (
            "/_api/v1/get-missing-paths",
            json!({ "post": { "summary": "Query store path hashes missing from a cache", "tags": ["attic-compat"] } }),
        ),
        (
            "/_api/v1/upload-path",
            json!({ "put": { "summary": "Upload a Nix store path NAR", "tags": ["attic-compat"] } }),
        ),
        (
            "/_api/v1/blobs/missing",
            json!({ "post": { "summary": "Query CAS blobs missing from a cache", "tags": ["blobs"] } }),
        ),
        (
            "/_api/v1/blobs/{cache}/{sha256}",
            json!({
                "get": { "summary": "Download CAS blob", "tags": ["blobs"] },
                "put": { "summary": "Upload CAS blob", "tags": ["blobs"] }
            }),
        ),
        (
            "/_api/v1/blobs/{cache}/uploads",
            json!({ "post": { "summary": "Start resumable blob upload", "tags": ["blobs"] } }),
        ),
        (
            "/_api/v1/blobs/{cache}/uploads/{id}",
            json!({
                "patch": { "summary": "Append bytes to resumable blob upload", "tags": ["blobs"] },
                "put": { "summary": "Finalize resumable blob upload", "tags": ["blobs"] },
                "delete": { "summary": "Cancel resumable blob upload", "tags": ["blobs"] }
            }),
        ),
        (
            "/_api/v1/artifacts/{cache}/commit",
            json!({ "post": { "summary": "Bind an existing CAS blob to a named artifact path", "tags": ["artifacts"] } }),
        ),
        (
            "/{cache}/nix-cache-info",
            json!({ "get": { "summary": "Nix binary cache metadata", "tags": ["nix"] } }),
        ),
        (
            "/{cache}/{hash}.narinfo",
            json!({ "get": { "summary": "Signed Nix NAR info (including FileSize and FileHash)", "tags": ["nix"] } }),
        ),
        (
            "/{cache}/{hash}.ls",
            json!({ "get": { "summary": "Nix NAR file tree listing JSON", "tags": ["nix"] } }),
        ),
        (
            "/{cache}/nar/{hash}.nar",
            json!({ "get": { "summary": "Download Nix NAR archive", "tags": ["nix"] } }),
        ),
        (
            "/{cache}/artifacts",
            json!({ "get": { "summary": "List non-expired artifacts with SQL pagination and X-Total-Count", "tags": ["artifacts"] } }),
        ),
        (
            "/{cache}/artifacts/meta/{path}",
            json!({
                "get": { "summary": "Get artifact metadata", "tags": ["artifacts"] },
                "patch": { "summary": "Edit mutable artifact metadata without re-uploading bytes", "tags": ["artifacts"] }
            }),
        ),
        (
            "/{cache}/files/{path}",
            json!({
                "get": { "summary": "Download named file artifact", "tags": ["artifacts"] },
                "put": { "summary": "Upload named file artifact", "tags": ["artifacts"] },
                "delete": { "summary": "Delete named file artifact", "tags": ["artifacts"] }
            }),
        ),
        (
            "/{cache}/releases/{repo}/{tag}/{filename}",
            json!({
                "get": { "summary": "Download release asset", "tags": ["releases"] },
                "put": { "summary": "Upload immutable release asset", "tags": ["releases"] },
                "delete": { "summary": "Delete release asset", "tags": ["releases"] }
            }),
        ),
        (
            "/{cache}/releases/{repo}/-/refs/{channel}",
            json!({
                "get": { "summary": "Get mutable release channel ref", "tags": ["releases"] },
                "put": { "summary": "Update mutable release channel ref", "tags": ["releases"] },
                "delete": { "summary": "Delete mutable release channel ref", "tags": ["releases"] }
            }),
        ),
        (
            "/{cache}/-/pins",
            json!({ "get": { "summary": "List Nix store path pins in cache", "tags": ["pins"] } }),
        ),
        (
            "/{cache}/-/pins/{name}",
            json!({
                "get": { "summary": "Get Nix store path pin", "tags": ["pins"] },
                "put": { "summary": "Set Nix store path pin (validates target exists unless allow_missing=true)", "tags": ["pins"] },
                "delete": { "summary": "Delete Nix store path pin", "tags": ["pins"] }
            }),
        ),
        (
            "/{cache}/lfs/{repo}/objects/batch",
            json!({ "post": { "summary": "Git LFS Batch API v1", "tags": ["lfs"] } }),
        ),
        (
            "/{cache}/lfs/{repo}/objects/{oid}",
            json!({
                "get": { "summary": "Download Git LFS object", "tags": ["lfs"] },
                "put": { "summary": "Upload Git LFS object", "tags": ["lfs"] }
            }),
        ),
        (
            "/{cache}/lfs/{repo}/verify",
            json!({ "post": { "summary": "Verify Git LFS object", "tags": ["lfs"] } }),
        ),
        (
            "/v2/",
            json!({ "get": { "summary": "OCI Distribution v1.1 API version check", "tags": ["oci"] } }),
        ),
        (
            "/v2/_catalog",
            json!({ "get": { "summary": "Paginated OCI repository catalog filtered by caller cache visibility", "tags": ["oci"] } }),
        ),
        (
            "/v2/{cache}/{repo}/blobs/{digest}",
            json!({
                "get": { "summary": "Download OCI blob", "tags": ["oci"] },
                "delete": { "summary": "Delete unreferenced OCI blob from cache", "tags": ["oci"] }
            }),
        ),
        (
            "/v2/{cache}/{repo}/blobs/uploads/",
            json!({ "post": { "summary": "Start or perform monolithic/mounted OCI blob upload", "tags": ["oci"] } }),
        ),
        (
            "/v2/{cache}/{repo}/blobs/uploads/{uuid}",
            json!({
                "get": { "summary": "Check OCI blob upload session offset", "tags": ["oci"] },
                "patch": { "summary": "Upload OCI blob chunk", "tags": ["oci"] },
                "put": { "summary": "Finalize OCI blob upload", "tags": ["oci"] },
                "delete": { "summary": "Cancel OCI blob upload", "tags": ["oci"] }
            }),
        ),
        (
            "/v2/{cache}/{repo}/manifests/{reference}",
            json!({
                "get": { "summary": "Download OCI manifest", "tags": ["oci"] },
                "put": { "summary": "Upload OCI manifest", "tags": ["oci"] },
                "delete": { "summary": "Delete OCI manifest or tag", "tags": ["oci"] }
            }),
        ),
        (
            "/v2/{cache}/{repo}/tags/list",
            json!({ "get": { "summary": "List OCI tags for repository", "tags": ["oci"] } }),
        ),
        (
            "/v2/{cache}/{repo}/referrers/{digest}",
            json!({ "get": { "summary": "List OCI v1.1 referrer manifests", "tags": ["oci"] } }),
        ),
    ];

    for (path, spec) in entries {
        paths.insert((*path).to_owned(), spec.clone());
    }

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Bank API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Multi-tenant Nix binary cache, OCI Distribution v1.1 registry, generic artifact store, release host, and Git LFS server."
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT"
                }
            }
        },
        "paths": Value::Object(paths)
    })
}
