//! S3 remote files.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail, ensure};
use aws_config::{BehaviorVersion, retry::RetryConfig};
use aws_credential_types::provider::{
    ProvideCredentials, error::CredentialsError,
    future::ProvideCredentials as ProvideCredentialsFuture,
};
use aws_sdk_s3::{
    Client,
    config::Builder as S3ConfigBuilder,
    config::{Credentials, Region},
    operation::get_object::builders::GetObjectFluentBuilder,
    presigning::PresigningConfig,
    types::{CompletedMultipartUpload, CompletedPart},
};
use bytes::BytesMut;
use futures::future::join_all;
use oath::config::load_secret_file;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncRead;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use super::{Download, RemoteFile, StorageBackend};
use crate::server::core::io::read_chunk_async;
use crate::server::core::util::Finally;
use crate::server::error::{ErrorKind, ServerError, ServerResult};

/// The chunk size for each part in a multipart upload.
const CHUNK_SIZE: usize = 8 * 1024 * 1024;
pub const DEFAULT_PRESIGN_TTL_SECS: u64 = 600;
pub const MIN_PRESIGN_TTL_SECS: u64 = 10;
pub const MAX_PRESIGN_TTL_SECS: u64 = 7 * 24 * 3600;

fn default_presign_ttl_secs() -> u64 {
    DEFAULT_PRESIGN_TTL_SECS
}

/// The S3 remote file storage backend.
#[derive(Debug)]
pub struct S3Backend {
    client: Client,
    config: Box<S3StorageConfig>,
    bearer_provider: Option<BearerS3CredentialsProvider>,
    region_clients: RwLock<std::collections::HashMap<String, Client>>,
}

/// S3 remote file storage configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3StorageConfig {
    /// S3 region name.
    pub region: String,

    /// Bucket name.
    pub bucket: String,

    /// Custom S3-compatible endpoint URL.
    #[serde(default)]
    pub endpoint: Option<String>,

    /// Inline static S3 credentials.
    #[serde(default)]
    pub credentials: Option<S3CredentialsConfig>,

    /// Path to file containing the S3 access key ID (honors `$CREDENTIALS_DIRECTORY`).
    #[serde(default, alias = "access-key-file")]
    pub access_key_file: Option<PathBuf>,

    /// Path to file containing the S3 secret access key (honors `$CREDENTIALS_DIRECTORY`).
    #[serde(default, alias = "secret-key-file")]
    pub secret_key_file: Option<PathBuf>,

    /// Generic bearer-to-S3 ephemeral credential exchange endpoint (`POST {credentials_url}`).
    #[serde(default, alias = "credentials-url")]
    pub credentials_url: Option<String>,

    /// Path to file containing the bearer token for `credentials_url` (honors `$CREDENTIALS_DIRECTORY`).
    #[serde(default, alias = "token-file")]
    pub token_file: Option<PathBuf>,

    /// Presigned download URL lifetime in seconds (default 600, clamped to 10..=604800).
    #[serde(default = "default_presign_ttl_secs", alias = "presign-ttl-secs")]
    pub presign_ttl_secs: u64,
}

impl S3StorageConfig {
    pub fn validate(&self) -> Result<()> {
        if self.access_key_file.is_some() != self.secret_key_file.is_some() {
            bail!("[storage] access_key_file and secret_key_file must both be set");
        }
        if self.credentials_url.is_some() != self.token_file.is_some() {
            bail!("[storage] credentials_url and token_file must both be set");
        }
        if let Some(ref url) = self.credentials_url {
            let parsed = reqwest::Url::parse(url)
                .map_err(|e| anyhow::anyhow!("[storage] invalid credentials_url {url:?}: {e}"))?;
            ensure!(
                matches!(parsed.scheme(), "http" | "https"),
                "[storage] credentials_url must use http:// or https://"
            );
        }
        if self.credentials_url.is_some()
            && (self.access_key_file.is_some() || self.credentials.is_some())
        {
            bail!(
                "[storage] cannot combine credentials_url with static credentials or access_key_file"
            );
        }
        if self.access_key_file.is_some() && self.credentials.is_some() {
            bail!(
                "[storage] cannot combine access_key_file/secret_key_file with inline credentials"
            );
        }
        Ok(())
    }

    pub fn effective_presign_ttl(&self) -> Duration {
        Duration::from_secs(
            self.presign_ttl_secs
                .clamp(MIN_PRESIGN_TTL_SECS, MAX_PRESIGN_TTL_SECS),
        )
    }

    pub fn resolve_static_credentials(
        &self,
    ) -> Result<Option<(Zeroizing<String>, Zeroizing<String>)>> {
        if let (Some(ak_path), Some(sk_path)) = (&self.access_key_file, &self.secret_key_file) {
            let ak = load_secret_file(ak_path, "s3 access_key_file")?;
            let sk = load_secret_file(sk_path, "s3 secret_key_file")?;
            return Ok(Some((ak, sk)));
        }
        if let Some(creds) = &self.credentials {
            return Ok(Some((
                Zeroizing::new(creds.access_key_id.clone()),
                Zeroizing::new(creds.secret_access_key.clone()),
            )));
        }
        Ok(None)
    }
}

/// S3 credential configuration.
#[derive(Clone, Deserialize, derive_more::Debug)]
#[serde(deny_unknown_fields)]
pub struct S3CredentialsConfig {
    /// Access key ID.
    #[debug(skip)]
    access_key_id: String,

    /// Secret access key.
    #[debug(skip)]
    secret_access_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ExpiresAtField {
    Unix(i64),
    Rfc3339(String),
}

impl ExpiresAtField {
    fn to_system_time(&self) -> Option<SystemTime> {
        let secs = match self {
            Self::Unix(ts) => (*ts).max(0) as u64,
            Self::Rfc3339(raw) => chrono::DateTime::parse_from_rfc3339(raw)
                .ok()?
                .timestamp()
                .max(0) as u64,
        };
        Some(UNIX_EPOCH + Duration::from_secs(secs))
    }
}

#[derive(Deserialize)]
struct EphemeralS3CredentialsResponse {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    expires_at: Option<ExpiresAtField>,
}

struct CachedEphemeralCreds {
    creds: Credentials,
    refresh_at: SystemTime,
}

/// Auto-refreshing `ProvideCredentials` backed by a generic bearer-to-S3 credential exchange endpoint.
#[derive(Clone)]
pub(crate) struct BearerS3CredentialsProvider {
    credentials_url: String,
    token_file: PathBuf,
    http: reqwest::Client,
    cache: Arc<RwLock<Option<CachedEphemeralCreds>>>,
}

impl fmt::Debug for BearerS3CredentialsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerS3CredentialsProvider")
            .field("credentials_url", &self.credentials_url)
            .field("token_file", &self.token_file)
            .finish()
    }
}

impl BearerS3CredentialsProvider {
    pub fn new(credentials_url: String, token_file: PathBuf) -> Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            credentials_url,
            token_file,
            http,
            cache: Arc::new(RwLock::new(None)),
        })
    }

    async fn fetch_or_cached(&self) -> std::result::Result<Credentials, CredentialsError> {
        let now = SystemTime::now();
        if let Some(entry) = self.cache.read().await.as_ref()
            && now < entry.refresh_at
        {
            return Ok(entry.creds.clone());
        }

        let mut guard = self.cache.write().await;
        let now = SystemTime::now();
        if let Some(entry) = guard.as_ref()
            && now < entry.refresh_at
        {
            return Ok(entry.creds.clone());
        }

        let token = load_secret_file(&self.token_file, "s3 token_file")
            .map_err(|e| CredentialsError::provider_error(e.to_string()))?;

        let resp = self
            .http
            .post(&self.credentials_url)
            .bearer_auth(token.as_str())
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|e| {
                CredentialsError::provider_error(format!("s3 credentials request failed: {e}"))
            })?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(CredentialsError::provider_error(format!(
                "s3 credentials endpoint {} returned HTTP {status}: {body}",
                self.credentials_url
            )));
        }

        let payload: EphemeralS3CredentialsResponse = resp.json().await.map_err(|e| {
            CredentialsError::provider_error(format!("invalid s3 credentials JSON: {e}"))
        })?;

        let expires_at = payload
            .expires_at
            .as_ref()
            .and_then(ExpiresAtField::to_system_time);
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let refresh_at = match expires_at {
            Some(exp) => {
                let exp_secs = exp
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if exp_secs <= now_secs {
                    now
                } else {
                    let target = oath::s3::compute_refresh_at(now_secs, exp_secs);
                    UNIX_EPOCH + Duration::from_secs(target)
                }
            }
            None => now + Duration::from_secs(300),
        };

        let creds = Credentials::new(
            payload.access_key_id,
            payload.secret_access_key,
            payload.session_token,
            expires_at,
            "bearer-s3-exchange",
        );
        if expires_at.is_none_or(|exp| exp > now) {
            *guard = Some(CachedEphemeralCreds {
                creds: creds.clone(),
                refresh_at,
            });
        } else {
            *guard = None;
        }
        Ok(creds)
    }

    async fn remaining_ttl(&self) -> Option<Duration> {
        let now = SystemTime::now();
        let entry = self.cache.read().await;
        let exp = entry.as_ref()?.creds.expiry()?;
        exp.duration_since(now).ok()
    }
}

impl ProvideCredentials for BearerS3CredentialsProvider {
    fn provide_credentials<'a>(&'a self) -> ProvideCredentialsFuture<'a>
    where
        Self: 'a,
    {
        ProvideCredentialsFuture::new(self.fetch_or_cached())
    }
}

/// Reference to a file in an S3-compatible storage bucket.
///
/// We store the region and bucket to facilitate migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3RemoteFile {
    /// Name of the S3 region.
    pub region: String,

    /// Name of the bucket.
    pub bucket: String,

    /// Key of the file.
    pub key: String,
}

impl S3Backend {
    pub async fn new(config: S3StorageConfig) -> ServerResult<Self> {
        config.validate().map_err(ErrorKind::StorageError)?;
        let bearer_provider = match (&config.credentials_url, &config.token_file) {
            (Some(url), Some(token_file)) => Some(
                BearerS3CredentialsProvider::new(url.clone(), token_file.clone())
                    .map_err(ErrorKind::StorageError)?,
            ),
            _ => None,
        };
        let s3_config = Self::config_builder(&config, bearer_provider.as_ref())
            .await?
            .region(Region::new(config.region.to_owned()))
            .retry_config(RetryConfig::adaptive())
            .build();

        Ok(Self {
            client: Client::from_conf(s3_config),
            config: Box::new(config),
            bearer_provider,
            region_clients: RwLock::new(std::collections::HashMap::new()),
        })
    }

    async fn config_builder(
        config: &S3StorageConfig,
        bearer_provider: Option<&BearerS3CredentialsProvider>,
    ) -> ServerResult<S3ConfigBuilder> {
        config.validate().map_err(ErrorKind::StorageError)?;
        let shared_config = aws_config::load_defaults(BehaviorVersion::v2026_01_12()).await;
        let mut builder = S3ConfigBuilder::from(&shared_config);

        if let Some(provider) = bearer_provider {
            builder = builder.credentials_provider(provider.clone());
        } else if let Some((access_key, secret_key)) = config
            .resolve_static_credentials()
            .map_err(ErrorKind::StorageError)?
        {
            builder = builder.credentials_provider(Credentials::new(
                access_key.as_str(),
                secret_key.as_str(),
                None,
                None,
                "s3",
            ));
        }

        if let Some(endpoint) = &config.endpoint {
            builder = builder.endpoint_url(endpoint).force_path_style(true);
        }

        Ok(builder)
    }

    async fn get_client_from_db_ref<'a>(
        &self,
        file: &'a RemoteFile,
    ) -> ServerResult<(Client, &'a S3RemoteFile)> {
        let file = if let RemoteFile::S3(file) = file {
            file
        } else {
            return Err(ErrorKind::StorageError(anyhow::anyhow!(
                "Does not understand the remote file reference"
            ))
            .into());
        };

        let client = if self.client.config().region().unwrap().as_ref() == file.region {
            self.client.clone()
        } else if let Some(cached) = self.region_clients.read().await.get(&file.region).cloned() {
            cached
        } else {
            let s3_conf = Self::config_builder(&self.config, self.bearer_provider.as_ref())
                .await?
                .region(Region::new(file.region.to_owned()))
                .retry_config(RetryConfig::adaptive())
                .build();
            let created = Client::from_conf(s3_conf);
            self.region_clients
                .write()
                .await
                .insert(file.region.clone(), created.clone());
            created
        };

        Ok((client, file))
    }

    async fn get_download(
        &self,
        req: GetObjectFluentBuilder,
        prefer_stream: bool,
    ) -> ServerResult<Download> {
        if prefer_stream {
            let output = req.send().await.map_err(ServerError::storage_error)?;

            Ok(Download::AsyncRead(Box::new(output.body.into_async_read())))
        } else {
            let mut ttl = self.config.effective_presign_ttl();
            if let Some(ref provider) = self.bearer_provider {
                let _ = provider.fetch_or_cached().await;
                if let Some(rem) = provider.remaining_ttl().await {
                    let safe_rem = rem
                        .saturating_sub(Duration::from_secs(5))
                        .max(Duration::from_secs(MIN_PRESIGN_TTL_SECS));
                    ttl = ttl.min(safe_rem);
                }
            }
            let presign_config =
                PresigningConfig::expires_in(ttl).map_err(ServerError::storage_error)?;

            let presigned = req
                .presigned(presign_config)
                .await
                .map_err(ServerError::storage_error)?;

            Ok(Download::Url(presigned.uri().to_string()))
        }
    }
}

impl StorageBackend for S3Backend {
    async fn upload_file(
        &self,
        name: String,
        mut stream: &mut (dyn AsyncRead + Unpin + Send),
    ) -> ServerResult<RemoteFile> {
        let buf = BytesMut::with_capacity(CHUNK_SIZE);
        let first_chunk = read_chunk_async(&mut stream, buf)
            .await
            .map_err(ServerError::storage_error)?;

        if first_chunk.len() < CHUNK_SIZE {
            // do a normal PutObject
            let put_object = self
                .client
                .put_object()
                .bucket(&self.config.bucket)
                .key(&name)
                .body(first_chunk.into())
                .send()
                .await
                .map_err(ServerError::storage_error)?;

            tracing::debug!("put_object -> {:#?}", put_object);

            return Ok(RemoteFile::S3(S3RemoteFile {
                region: self.config.region.clone(),
                bucket: self.config.bucket.clone(),
                key: name,
            }));
        }

        let multipart = self
            .client
            .create_multipart_upload()
            .bucket(&self.config.bucket)
            .key(&name)
            .send()
            .await
            .map_err(ServerError::storage_error)?;

        let upload_id = multipart.upload_id().unwrap();

        let cleanup = Finally::new({
            let bucket = self.config.bucket.clone();
            let client = self.client.clone();
            let upload_id = upload_id.to_owned();
            let name = name.clone();

            async move {
                tracing::warn!("Upload was interrupted - Aborting multipart upload");

                let r = client
                    .abort_multipart_upload()
                    .bucket(bucket)
                    .key(name)
                    .upload_id(upload_id)
                    .send()
                    .await;

                if let Err(e) = r {
                    tracing::warn!("Failed to abort multipart upload: {}", e);
                }
            }
        });

        let mut part_number = 1;
        let mut parts = Vec::new();
        let mut first_chunk = Some(first_chunk);

        loop {
            let chunk = if part_number == 1 {
                first_chunk.take().unwrap()
            } else {
                let buf = BytesMut::with_capacity(CHUNK_SIZE);
                read_chunk_async(&mut stream, buf)
                    .await
                    .map_err(ServerError::storage_error)?
            };

            if chunk.is_empty() {
                break;
            }

            let client = self.client.clone();
            let fut = tokio::task::spawn({
                client
                    .upload_part()
                    .bucket(&self.config.bucket)
                    .key(&name)
                    .upload_id(upload_id)
                    .part_number(part_number)
                    .body(chunk.clone().into())
                    .send()
            });

            parts.push(fut);
            part_number += 1;
        }

        let uploaded_parts = join_all(parts).await;
        let mut completed_parts = Vec::with_capacity(uploaded_parts.len());

        for (idx, join_result) in uploaded_parts.into_iter().enumerate() {
            let part = join_result.unwrap().map_err(ServerError::storage_error)?;
            let part_number = idx + 1;
            completed_parts.push(
                CompletedPart::builder()
                    .set_e_tag(part.e_tag().map(str::to_string))
                    .set_part_number(Some(part_number as i32))
                    .build(),
            );
        }

        let completed_multipart_upload = CompletedMultipartUpload::builder()
            .set_parts(Some(completed_parts))
            .build();

        let completion = self
            .client
            .complete_multipart_upload()
            .bucket(&self.config.bucket)
            .key(&name)
            .upload_id(upload_id)
            .multipart_upload(completed_multipart_upload)
            .send()
            .await
            .map_err(ServerError::storage_error)?;

        tracing::debug!("complete_multipart_upload -> {:#?}", completion);

        cleanup.cancel();

        Ok(RemoteFile::S3(S3RemoteFile {
            region: self.config.region.clone(),
            bucket: self.config.bucket.clone(),
            key: name,
        }))
    }

    async fn delete_file(&self, name: String) -> ServerResult<()> {
        let deletion = self
            .client
            .delete_object()
            .bucket(&self.config.bucket)
            .key(&name)
            .send()
            .await
            .map_err(ServerError::storage_error)?;

        tracing::debug!("delete_file -> {:#?}", deletion);

        Ok(())
    }

    async fn delete_file_db(&self, file: &RemoteFile) -> ServerResult<()> {
        let (client, file) = self.get_client_from_db_ref(file).await?;

        let deletion = client
            .delete_object()
            .bucket(&file.bucket)
            .key(&file.key)
            .send()
            .await
            .map_err(ServerError::storage_error)?;

        tracing::debug!("delete_file -> {:#?}", deletion);

        Ok(())
    }

    async fn download_file_db(
        &self,
        file: &RemoteFile,
        prefer_stream: bool,
    ) -> ServerResult<Download> {
        let (client, file) = self.get_client_from_db_ref(file).await?;

        let req = client.get_object().bucket(&file.bucket).key(&file.key);

        self.get_download(req, prefer_stream).await
    }

    async fn make_db_reference(&self, name: String) -> ServerResult<RemoteFile> {
        Ok(RemoteFile::S3(S3RemoteFile {
            region: self.config.region.clone(),
            bucket: self.config.bucket.clone(),
            key: name,
        }))
    }

    async fn health_check(&self) -> ServerResult<()> {
        self.client
            .head_bucket()
            .bucket(&self.config.bucket)
            .send()
            .await
            .map_err(ServerError::storage_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{Json, Router, http::HeaderMap, routing::post};
    use tokio::net::TcpListener;

    use super::*;
    use crate::server::config::{StorageConfig, load_config_from_str};
    use crate::server::token::pq;

    #[test]
    fn loads_s3_key_files_credentials_url_and_clamps_presign_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let hs_path = dir.path().join("hs512");
        let ak_path = dir.path().join("s3-access-key");
        let sk_path = dir.path().join("s3-secret-key");
        let tok_path = dir.path().join("s3-bearer-token");
        std::fs::write(&hs_path, pq::keygen_hs512()).unwrap();
        std::fs::write(&ak_path, "KEY123\n").unwrap();
        std::fs::write(&sk_path, "SECRET456\n").unwrap();
        std::fs::write(&tok_path, "bearer-tok\n").unwrap();

        // 1. Static access_key_file + secret_key_file + custom presign_ttl_secs.
        let toml_files = format!(
            r#"
[database]
url = "sqlite::memory:"
[storage]
type = "s3"
region = "us-east-1"
bucket = "artifacts"
endpoint = "https://s3.example.test"
access_key_file = "{}"
secret_key_file = "{}"
presign_ttl_secs = 900
[chunking]
nar-size-threshold = 65536
min-size = 16384
avg-size = 65536
max-size = 262144
[auth.token]
hs512-secret-file = "{}"
"#,
            ak_path.display(),
            sk_path.display(),
            hs_path.display(),
        );
        let cfg = load_config_from_str(&toml_files).unwrap();
        let StorageConfig::S3(s3) = cfg.storage else {
            panic!("expected S3 storage config");
        };
        assert_eq!(s3.effective_presign_ttl(), Duration::from_secs(900));
        let (ak, sk) = s3.resolve_static_credentials().unwrap().unwrap();
        assert_eq!(ak.as_str(), "KEY123");
        assert_eq!(sk.as_str(), "SECRET456");

        // 2. Ephemeral credentials_url + token_file + clamping checks.
        let toml_ephemeral = format!(
            r#"
[database]
url = "sqlite::memory:"
[storage]
type = "s3"
region = "us-east-1"
bucket = "artifacts"
endpoint = "https://s3.example.test"
credentials_url = "https://s3.example.test/api/v1/auth/s3-credentials"
token_file = "{}"
presign_ttl_secs = 1
[chunking]
nar-size-threshold = 65536
min-size = 16384
avg-size = 65536
max-size = 262144
[auth.token]
hs512-secret-file = "{}"
"#,
            tok_path.display(),
            hs_path.display(),
        );
        let cfg = load_config_from_str(&toml_ephemeral).unwrap();
        let StorageConfig::S3(s3) = cfg.storage else {
            panic!("expected S3 storage config");
        };
        assert_eq!(
            s3.credentials_url.as_deref(),
            Some("https://s3.example.test/api/v1/auth/s3-credentials")
        );
        assert_eq!(
            s3.effective_presign_ttl(),
            Duration::from_secs(MIN_PRESIGN_TTL_SECS)
        );

        // 3. Rejects unpaired access_key_file or credentials_url without token_file.
        let unpaired = format!(
            r#"
[database]
url = "sqlite::memory:"
[storage]
type = "s3"
region = "us-east-1"
bucket = "artifacts"
access_key_file = "{}"
[chunking]
nar-size-threshold = 65536
min-size = 16384
avg-size = 65536
max-size = 262144
[auth.token]
hs512-secret-file = "{}"
"#,
            ak_path.display(),
            hs_path.display(),
        );
        assert!(load_config_from_str(&unpaired).is_err());

        let missing_token = format!(
            r#"
[database]
url = "sqlite::memory:"
[storage]
type = "s3"
region = "us-east-1"
bucket = "artifacts"
credentials_url = "https://s3.example.test/api/v1/auth/s3-credentials"
[chunking]
nar-size-threshold = 65536
min-size = 16384
avg-size = 65536
max-size = 262144
[auth.token]
hs512-secret-file = "{}"
"#,
            hs_path.display(),
        );
        assert!(load_config_from_str(&missing_token).is_err());
    }

    #[tokio::test]
    async fn bearer_s3_credentials_provider_exchanges_and_caches_ephemeral_creds() {
        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("bearer.tok");
        std::fs::write(&tok_path, "test-bearer-jwt\n").unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let router = Router::new().route(
            "/api/v1/auth/s3-credentials",
            post(move |headers: HeaderMap| {
                let hits = Arc::clone(&hits_clone);
                async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert_eq!(auth, "Bearer test-bearer-jwt");
                    hits.fetch_add(1, Ordering::SeqCst);
                    let exp = chrono::Utc::now() + chrono::Duration::seconds(3600);
                    Json(serde_json::json!({
                        "access_key_id": "SILT_EPHEMERAL_AK",
                        "secret_access_key": "ephemeral-secret",
                        "session_token": "ephemeral-session",
                        "expires_at": exp.to_rfc3339(),
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let provider = BearerS3CredentialsProvider::new(
            format!("http://{addr}/api/v1/auth/s3-credentials"),
            tok_path,
        )
        .unwrap();

        let c1 = provider.provide_credentials().await.unwrap();
        assert_eq!(c1.access_key_id(), "SILT_EPHEMERAL_AK");
        assert_eq!(c1.secret_access_key(), "ephemeral-secret");
        assert_eq!(c1.session_token(), Some("ephemeral-session"));
        assert!(c1.expiry().is_some());

        // Second call hits cache without another HTTP exchange.
        let c2 = provider.provide_credentials().await.unwrap();
        assert_eq!(c2.access_key_id(), "SILT_EPHEMERAL_AK");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}
