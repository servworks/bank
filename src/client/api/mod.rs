use std::error::Error as StdError;
use std::fmt;

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use const_format::formatcp;
use displaydoc::Display;
use futures::{
    future,
    stream::{self, StreamExt, TryStream, TryStreamExt},
};
use indexmap::IndexMap;
use reqwest::{
    Body, Client as HttpClient, Response, StatusCode, Url,
    header::{AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT},
    redirect::Policy as RedirectPolicy,
};
use serde::Deserialize;

use crate::client::config::{BANK_APP, ServerConfig};
use crate::client::version::BANK_DISTRIBUTOR;
use crate::server::api::v1::auth::{
    BankWhoamiResponse, SshChallengeResponse, SshKeyListResponse, SshKeyResponse,
    TokenExchangeResponse,
};
use crate::server::core::api::v1::cache_config::{CacheConfig, CreateCacheRequest};
use crate::server::core::api::v1::get_missing_paths::{
    GetMissingPathsRequest, GetMissingPathsResponse,
};
use crate::server::core::api::v1::upload_path::{
    BANK_NAR_INFO, BANK_NAR_INFO_PREAMBLE_SIZE, UploadPathNarInfo, UploadPathResult,
};
use crate::server::core::cache::{CacheName, CacheNamePattern};
use crate::server::core::nix_store::StorePathHash;
use crate::server::token::pq::ServworksBankCachePerm;

const BANK_USER_AGENT: &str = formatcp!("Bank/{} ({})", env!("CARGO_PKG_NAME"), BANK_DISTRIBUTOR);
const NAR_INFO_PREAMBLE_THRESHOLD: usize = 4 * 1024;

/// Validates a server URL, rejecting plain `http://` unless loopback or `insecure_http`.
pub fn validate_server_url(raw: &str, insecure_http: bool) -> Result<Url> {
    let mut url = Url::parse(raw)?;
    oath::client::validate_server_url(&url, insecure_http)?;
    if !url.path().ends_with('/') {
        let new_path = format!("{}/", url.path());
        url.set_path(&new_path);
    }
    Ok(url)
}

fn normalize_base_url(raw: &str) -> Result<Url> {
    let mut url = Url::parse(raw)?;
    if !url.path().ends_with('/') {
        let new_path = format!("{}/", url.path());
        url.set_path(&new_path);
    }
    Ok(url)
}

/// The Bank API client.
#[derive(Debug, Clone)]
pub struct ApiClient {
    endpoint: Url,
    client: HttpClient,
}

/// An API error.
#[derive(Debug, Display)]
pub enum ApiError {
    /// {0}
    Structured(StructuredApiError),

    /// HTTP {0}: {1}
    Unstructured(StatusCode, String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct StructuredApiError {
    #[allow(dead_code)]
    code: u16,
    error: String,
    message: String,
}

impl ApiClient {
    pub fn from_server_config(config: ServerConfig) -> Result<Self> {
        let validated = validate_server_url(&config.endpoint, config.insecure_http)?;
        let token = config.token()?;
        Self::from_endpoint(validated.as_str(), token.as_deref())
    }

    pub async fn from_oath_profile_async(
        profile_name: &str,
        profile: &oath::client::ServerProfile,
    ) -> Result<Self> {
        let validated = validate_server_url(profile.url.as_str(), profile.insecure_http)?;
        let token = profile
            .resolved_token_async(BANK_APP, profile_name, "bank")
            .await?;
        Self::from_endpoint(validated.as_str(), token.as_deref())
    }

    pub fn from_endpoint(endpoint: &str, token: Option<&str>) -> Result<Self> {
        let client = build_http_client(token)?;
        Ok(Self {
            endpoint: normalize_base_url(endpoint)?,
            client,
        })
    }

    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Sets the API endpoint of this client.
    pub fn set_endpoint(&mut self, endpoint: &str) -> Result<()> {
        self.endpoint = normalize_base_url(endpoint)?;
        Ok(())
    }

    /// Builds an endpoint URL by safely pushing individual percent-encoded path segments.
    pub fn url_with_segments(&self, segments: &[&str]) -> Result<Url> {
        let mut url = self.endpoint.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| anyhow!("endpoint URL cannot be a base"))?;
            path.pop_if_empty();
            for seg in segments {
                path.push(seg);
            }
        }
        Ok(url)
    }

    /// Builds an endpoint URL with safely pushed path segments and query parameters.
    pub fn url_with_segments_and_query(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Url> {
        let mut url = self.url_with_segments(segments)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    /// Queries `/api/v1/auth/whoami`.
    pub async fn whoami(&self) -> Result<BankWhoamiResponse> {
        let endpoint = self.endpoint.join("api/v1/auth/whoami")?;
        let res = self.client.get(endpoint).send().await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Exchanges a `--web` single-use code for a PQ JWS token.
    pub async fn cli_exchange(&self, code: &str, state: &str) -> Result<TokenExchangeResponse> {
        let endpoint = self.endpoint.join("api/v1/auth/cli-exchange")?;
        let res = self
            .client
            .post(endpoint)
            .json(&serde_json::json!({ "code": code, "state": state }))
            .send()
            .await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Registers a user SSH public key.
    pub async fn add_ssh_key(&self, name: &str, public_key: &str) -> Result<SshKeyResponse> {
        self.add_ssh_key_with_options(name, public_key, None, None, None, None)
            .await
    }

    /// Registers an SSH public key with optional admin flag, cache permissions, raw claims, and TTL.
    pub async fn add_ssh_key_with_options(
        &self,
        name: &str,
        public_key: &str,
        admin: Option<bool>,
        caches: Option<IndexMap<CacheNamePattern, ServworksBankCachePerm>>,
        claims: Option<serde_json::Value>,
        ttl_seconds: Option<u64>,
    ) -> Result<SshKeyResponse> {
        let endpoint = self.endpoint.join("api/v1/auth/ssh-keys")?;
        let mut payload = serde_json::json!({ "name": name, "public_key": public_key });
        if let Some(a) = admin {
            payload["admin"] = serde_json::json!(a);
        }
        if let Some(c) = caches {
            payload["caches"] = serde_json::to_value(c)?;
        }
        if let Some(cl) = claims {
            payload["claims"] = cl;
        }
        if let Some(ttl) = ttl_seconds {
            payload["ttl_seconds"] = serde_json::json!(ttl);
        }
        let res = self.client.post(endpoint).json(&payload).send().await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Lists registered SSH public keys with optional subject filter.
    pub async fn list_ssh_keys(&self, subject: Option<&str>) -> Result<Vec<SshKeyResponse>> {
        let endpoint = match subject {
            Some(s) => self.url_with_segments_and_query(
                &["api", "v1", "auth", "ssh-keys"],
                &[("subject", s)],
            )?,
            None => self.endpoint.join("api/v1/auth/ssh-keys")?,
        };
        let res = self.client.get(endpoint).send().await?;
        if res.status().is_success() {
            let list: SshKeyListResponse = res.json().await?;
            Ok(list.ssh_keys)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Revokes (deletes) a registered SSH public key by ID.
    pub async fn revoke_ssh_key(&self, id: &str) -> Result<()> {
        let endpoint = self.url_with_segments(&["api", "v1", "auth", "ssh-keys", id])?;
        let res = self.client.delete(endpoint).send().await?;
        if res.status().is_success() {
            Ok(())
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Requests a single-use SSH login challenge.
    pub async fn ssh_challenge(&self, username: Option<&str>) -> Result<SshChallengeResponse> {
        let endpoint = self.endpoint.join("api/v1/auth/ssh/challenge")?;
        let body = match username {
            Some(u) => serde_json::json!({ "username": u }),
            None => serde_json::json!({}),
        };
        let res = self.client.post(endpoint).json(&body).send().await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Submits a signed SSH challenge to obtain a PQ JWS token.
    pub async fn ssh_verify(
        &self,
        challenge_id: &str,
        public_key: &str,
        signature: &str,
    ) -> Result<TokenExchangeResponse> {
        let endpoint = self.endpoint.join("api/v1/auth/ssh/verify")?;
        let res = self
            .client
            .post(endpoint)
            .json(&serde_json::json!({
                "challenge_id": challenge_id,
                "public_key": public_key,
                "signature": signature,
            }))
            .send()
            .await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Returns the configuration of a cache.
    pub async fn get_cache_config(&self, cache: &CacheName) -> Result<CacheConfig> {
        let endpoint = self.url_with_segments(&["_api", "v1", "cache-config", cache.as_str()])?;

        let res = self.client.get(endpoint).send().await?;

        if res.status().is_success() {
            let cache_config = res.json().await?;
            Ok(cache_config)
        } else {
            let api_error = ApiError::try_from_response(res).await?;
            Err(api_error.into())
        }
    }

    /// Creates a cache.
    pub async fn create_cache(&self, cache: &CacheName, request: CreateCacheRequest) -> Result<()> {
        let endpoint = self.url_with_segments(&["_api", "v1", "cache-config", cache.as_str()])?;

        let res = self.client.post(endpoint).json(&request).send().await?;

        if res.status().is_success() {
            Ok(())
        } else {
            let api_error = ApiError::try_from_response(res).await?;
            Err(api_error.into())
        }
    }

    /// Configures a cache.
    pub async fn configure_cache(&self, cache: &CacheName, config: &CacheConfig) -> Result<()> {
        let endpoint = self.url_with_segments(&["_api", "v1", "cache-config", cache.as_str()])?;

        let res = self.client.patch(endpoint).json(&config).send().await?;

        if res.status().is_success() {
            Ok(())
        } else {
            let api_error = ApiError::try_from_response(res).await?;
            Err(api_error.into())
        }
    }

    /// Destroys a cache (soft-delete by default; pass `hard = true` for immediate deletion).
    pub async fn destroy_cache(&self, cache: &CacheName, hard: bool) -> Result<()> {
        let endpoint = if hard {
            self.url_with_segments_and_query(
                &["api", "v1", "caches", cache.as_str()],
                &[("hard", "true")],
            )?
        } else {
            self.url_with_segments(&["api", "v1", "caches", cache.as_str()])?
        };

        let res = self.client.delete(endpoint).send().await?;

        if res.status().is_success() {
            Ok(())
        } else {
            let api_error = ApiError::try_from_response(res).await?;
            Err(api_error.into())
        }
    }

    /// Returns paths missing from a cache.
    pub async fn get_missing_paths(
        &self,
        cache: &CacheName,
        store_path_hashes: Vec<StorePathHash>,
    ) -> Result<GetMissingPathsResponse> {
        let endpoint = self.endpoint.join("_api/v1/get-missing-paths")?;
        let payload = GetMissingPathsRequest {
            cache: cache.to_owned(),
            store_path_hashes,
        };

        let res = self.client.post(endpoint).json(&payload).send().await?;

        if res.status().is_success() {
            let cache_config = res.json().await?;
            Ok(cache_config)
        } else {
            let api_error = ApiError::try_from_response(res).await?;
            Err(api_error.into())
        }
    }

    /// Uploads a path.
    pub async fn upload_path<S>(
        &self,
        nar_info: UploadPathNarInfo,
        stream: S,
        force_preamble: bool,
    ) -> Result<Option<UploadPathResult>>
    where
        S: TryStream<Ok = Bytes> + Send + Sync + 'static,
        S::Error: Into<Box<dyn StdError + Send + Sync>> + Send + Sync,
    {
        let endpoint = self.endpoint.join("_api/v1/upload-path")?;
        let upload_info_json = serde_json::to_string(&nar_info)?;

        let mut req = self.client.put(endpoint);

        if force_preamble || upload_info_json.len() >= NAR_INFO_PREAMBLE_THRESHOLD {
            let preamble = Bytes::from(upload_info_json);
            let preamble_len = preamble.len();
            let preamble_stream = stream::once(future::ok(preamble));

            let chained = preamble_stream.chain(stream.into_stream());
            req = req
                .header(BANK_NAR_INFO_PREAMBLE_SIZE, preamble_len)
                .body(Body::wrap_stream(chained));
        } else {
            req = req
                .header(BANK_NAR_INFO, HeaderValue::from_str(&upload_info_json)?)
                .body(Body::wrap_stream(stream));
        }

        let res = req.send().await?;

        if res.status().is_success() {
            match res.json().await {
                Ok(r) => Ok(Some(r)),
                Err(_) => Ok(None),
            }
        } else {
            let api_error = ApiError::try_from_response(res).await?;
            Err(api_error.into())
        }
    }

    /// Queries `/_api/v1/blobs/missing` for a list of SHA-256 hex digests.
    pub async fn get_missing_blobs(
        &self,
        cache: &CacheName,
        sha256: &[String],
    ) -> Result<Vec<String>> {
        let endpoint = self.endpoint.join("_api/v1/blobs/missing")?;
        let res = self
            .client
            .post(endpoint)
            .json(&serde_json::json!({ "cache": cache.as_str(), "sha256": sha256 }))
            .send()
            .await?;
        if res.status().is_success() {
            let v: serde_json::Value = res.json().await?;
            Ok(serde_json::from_value(
                v.get("missing").cloned().unwrap_or_default(),
            )?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Commits an already-stored CAS blob to a named artifact path in 0 bytes.
    pub async fn commit_artifact(
        &self,
        cache: &CacheName,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let endpoint =
            self.url_with_segments(&["_api", "v1", "artifacts", cache.as_str(), "commit"])?;
        let res = self.client.post(endpoint).json(payload).send().await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Uploads a file via `PUT /{cache}/files/{path}` with custom metadata headers.
    pub async fn put_file(
        &self,
        cache: &CacheName,
        remote_path: &str,
        bytes: Vec<u8>,
        headers: HeaderMap,
        compression: Option<&str>,
        replace: bool,
    ) -> Result<serde_json::Value> {
        let mut segs: Vec<&str> = vec![cache.as_str(), "files"];
        segs.extend(
            remote_path
                .trim_start_matches('/')
                .split('/')
                .filter(|s| !s.is_empty()),
        );
        let mut endpoint = self.url_with_segments(&segs)?;
        {
            let mut pairs = endpoint.query_pairs_mut();
            if let Some(c) = compression {
                pairs.append_pair("compression", c);
            }
            if replace {
                pairs.append_pair("replace", "true");
            }
        }
        let res = self
            .client
            .put(endpoint)
            .headers(headers)
            .body(bytes)
            .send()
            .await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    async fn get_raw_url(&self, endpoint: Url) -> Result<Response> {
        let require_https = endpoint.scheme() == "https";
        let res = self.client.get(endpoint.clone()).send().await?;
        if res.status().is_redirection()
            && let Some(loc) = res
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
        {
            let target = endpoint.join(loc)?;
            if !matches!(target.scheme(), "https" | "http") {
                bail!(
                    "refusing redirect to unsupported scheme {:?}",
                    target.scheme()
                );
            }
            if require_https && target.scheme() != "https" {
                bail!(
                    "refusing insecure https -> {} redirect to {target}",
                    target.scheme()
                );
            }
            let plain = HttpClient::builder()
                .redirect(RedirectPolicy::custom(move |attempt| {
                    if attempt.previous().len() >= 5 {
                        return attempt.error("too many redirects");
                    }
                    let scheme = attempt.url().scheme();
                    if !matches!(scheme, "https" | "http") {
                        return attempt.error("unsupported redirect scheme");
                    }
                    if (require_https || attempt.previous().iter().any(|u| u.scheme() == "https"))
                        && scheme != "https"
                    {
                        return attempt.error("refusing insecure https -> http redirect");
                    }
                    attempt.follow()
                }))
                .build()?;
            let redirected = plain.get(target).send().await?;
            if redirected.status().is_success() {
                return Ok(redirected);
            }
            return Err(ApiError::try_from_response(redirected).await?.into());
        }
        if res.status().is_success() {
            Ok(res)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Downloads raw response from a cache-relative path (handles 307 presigned redirects without forwarding auth).
    pub async fn get_raw(&self, relative_path: &str) -> Result<Response> {
        let segs: Vec<&str> = relative_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let endpoint = self.url_with_segments(&segs)?;
        self.get_raw_url(endpoint).await
    }

    /// Downloads raw response from safely pushed path segments.
    pub async fn get_raw_segments(&self, segments: &[&str]) -> Result<Response> {
        let endpoint = self.url_with_segments(segments)?;
        self.get_raw_url(endpoint).await
    }

    /// Fetches JSON from a cache-relative path.
    pub async fn get_json(&self, relative_path: &str) -> Result<serde_json::Value> {
        let res = self.get_raw(relative_path).await?;
        Ok(res.json().await?)
    }

    /// Fetches JSON from safely pushed path segments.
    pub async fn get_json_segments(&self, segments: &[&str]) -> Result<serde_json::Value> {
        let res = self.get_raw_segments(segments).await?;
        Ok(res.json().await?)
    }

    /// Fetches JSON from safely pushed path segments and query pairs.
    pub async fn get_json_segments_query(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<serde_json::Value> {
        let endpoint = self.url_with_segments_and_query(segments, query)?;
        let res = self.get_raw_url(endpoint).await?;
        Ok(res.json().await?)
    }

    /// Sends an authenticated DELETE to a cache-relative path.
    pub async fn delete_path(&self, relative_path: &str) -> Result<()> {
        let segs: Vec<&str> = relative_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        self.delete_segments(&segs).await
    }

    /// Sends an authenticated DELETE to safely pushed path segments.
    pub async fn delete_segments(&self, segments: &[&str]) -> Result<()> {
        let endpoint = self.url_with_segments(segments)?;
        let res = self.client.delete(endpoint).send().await?;
        if res.status().is_success() {
            Ok(())
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Sends an authenticated DELETE with query parameters.
    pub async fn delete_segments_query(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<serde_json::Value> {
        let endpoint = self.url_with_segments_and_query(segments, query)?;
        let res = self.client.delete(endpoint).send().await?;
        if res.status().is_success() {
            let text = res.text().await?;
            if text.trim().is_empty() {
                Ok(serde_json::json!({ "deleted": true }))
            } else {
                Ok(serde_json::from_str(&text)
                    .unwrap_or_else(|_| serde_json::json!({ "deleted": true })))
            }
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Sends an authenticated POST with a JSON body to safely pushed path segments.
    pub async fn post_json_segments(
        &self,
        segments: &[&str],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let endpoint = self.url_with_segments(segments)?;
        let res = self.client.post(endpoint).json(body).send().await?;
        if res.status().is_success() {
            let text = res.text().await?;
            if text.trim().is_empty() {
                Ok(serde_json::json!({ "ok": true }))
            } else {
                Ok(serde_json::from_str(&text)?)
            }
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Sends an authenticated PATCH with a JSON body to safely pushed path segments.
    pub async fn patch_json_segments(
        &self,
        segments: &[&str],
        body: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let endpoint = self.url_with_segments(segments)?;
        let res = self.client.patch(endpoint).json(body).send().await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Uploads a release asset via `PUT /{cache}/releases/{repo...}/{tag}/{filename}`.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_release_asset(
        &self,
        cache: &CacheName,
        repo_segments: &[&str],
        tag: &str,
        filename: &str,
        bytes: Vec<u8>,
        headers: HeaderMap,
        replace: bool,
    ) -> Result<serde_json::Value> {
        let mut segs: Vec<&str> = vec![cache.as_str(), "releases"];
        segs.extend_from_slice(repo_segments);
        segs.push(tag);
        segs.push(filename);
        let mut endpoint = self.url_with_segments(&segs)?;
        if replace {
            endpoint.query_pairs_mut().append_pair("replace", "true");
        }
        let res = self
            .client
            .put(endpoint)
            .headers(headers)
            .body(bytes)
            .send()
            .await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Updates a mutable release channel ref (`PUT /{cache}/releases/{repo...}/-/refs/{channel}`).
    pub async fn set_release_ref(
        &self,
        cache: &CacheName,
        repo_segments: &[&str],
        channel: &str,
        target: &str,
    ) -> Result<serde_json::Value> {
        let mut segs: Vec<&str> = vec![cache.as_str(), "releases"];
        segs.extend_from_slice(repo_segments);
        segs.push("-");
        segs.push("refs");
        segs.push(channel);
        let endpoint = self.url_with_segments(&segs)?;
        let res = self
            .client
            .put(endpoint)
            .json(&serde_json::json!({ "target": target }))
            .send()
            .await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Sets a Nix pin (`PUT /{cache}/-/pins/{name}`).
    pub async fn set_pin(
        &self,
        cache: &CacheName,
        name: &str,
        store_path: &str,
        allow_missing: bool,
    ) -> Result<serde_json::Value> {
        let endpoint = if allow_missing {
            self.url_with_segments_and_query(
                &[cache.as_str(), "-", "pins", name],
                &[("allow_missing", "true")],
            )?
        } else {
            self.url_with_segments(&[cache.as_str(), "-", "pins", name])?
        };
        let res = self
            .client
            .put(endpoint)
            .body(store_path.to_owned())
            .send()
            .await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }

    /// Fetches the OpenAPI 3.1 schema (`GET /api/v1/schema`).
    pub async fn get_schema(&self) -> Result<serde_json::Value> {
        let endpoint = self.url_with_segments(&["api", "v1", "schema"])?;
        let res = self.client.get(endpoint).send().await?;
        if res.status().is_success() {
            Ok(res.json().await?)
        } else {
            Err(ApiError::try_from_response(res).await?.into())
        }
    }
}

impl StdError for ApiError {}

impl ApiError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Structured(s) => {
                StatusCode::from_u16(s.code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            }
            Self::Unstructured(status, _) => *status,
        }
    }

    async fn try_from_response(response: Response) -> Result<Self> {
        let status = response.status();
        let text = response.text().await?;
        match serde_json::from_str(&text) {
            Ok(s) => Ok(Self::Structured(s)),
            Err(_) => Ok(Self::Unstructured(status, text)),
        }
    }
}

impl fmt::Display for StructuredApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.error, self.message)
    }
}

fn build_http_client(token: Option<&str>) -> Result<HttpClient> {
    let mut headers = HeaderMap::new();

    headers.insert(USER_AGENT, HeaderValue::from_str(BANK_USER_AGENT)?);

    if let Some(token) = token {
        let auth_header = HeaderValue::from_str(&format!("Bearer {}", token))?;
        headers.insert(AUTHORIZATION, auth_header);
    }

    Ok(reqwest::Client::builder()
        .default_headers(headers)
        .redirect(RedirectPolicy::none())
        .build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_validation_rejects_non_loopback_http() {
        assert!(validate_server_url("https://bank.example.com", false).is_ok());
        assert!(validate_server_url("http://127.0.0.1:8080", false).is_ok());
        assert!(validate_server_url("http://localhost:8080", false).is_ok());
        assert!(validate_server_url("http://[::1]:8080", false).is_ok());
        assert!(validate_server_url("http://bank.example.com", false).is_err());
        assert!(validate_server_url("http://bank.example.com", true).is_ok());
    }

    #[test]
    fn url_with_segments_prevents_host_override_and_query_injection() {
        let api = ApiClient::from_endpoint("https://bank.example.com/prefix/", None).unwrap();
        let url = api
            .url_with_segments(&[
                "api",
                "v1",
                "auth",
                "ssh-keys",
                "https://evil.example/steal",
            ])
            .unwrap();
        assert_eq!(url.host_str(), Some("bank.example.com"));
        assert_eq!(url.scheme(), "https");
        assert!(url.path().starts_with("/prefix/api/v1/auth/ssh-keys/"));

        let qurl = api
            .url_with_segments_and_query(
                &["public", "artifacts"],
                &[("prefix", "a&kind=release"), ("repo", "o/r")],
            )
            .unwrap();
        let pairs: Vec<(String, String)> = qurl
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("prefix".to_owned(), "a&kind=release".to_owned()),
                ("repo".to_owned(), "o/r".to_owned()),
            ]
        );
    }
}
