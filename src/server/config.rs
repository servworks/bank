//! Server configuration.

use std::collections::{HashMap, HashSet};
use std::env;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use async_compression::Level as CompressionLevel;
use axum::http::HeaderName;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use indexmap::IndexMap;
use oath::config::{
    LoadedProxyAuth, ProxyAuthConfig, load_secret_file, parse_ip_or_cidr, resolve_credential_path,
};
use serde::{Deserialize, de};
use xdg::BaseDirectories;
use zeroize::Zeroizing;

use crate::server::access::{
    CachePermission, HS256Key, RS256KeyPair, RS256PublicKey, SignatureType, TokenKeySet,
    decode_token_hs256_secret_base64, decode_token_rs256_pubkey_base64,
    decode_token_rs256_secret_base64, pq,
};
use crate::server::core::cache::CacheNamePattern;
use crate::server::narinfo::Compression as NixCompression;
use crate::server::storage::{LocalStorageConfig, S3StorageConfig};
use crate::server::token::pq::ServworksBankCachePerm;

const XDG_PREFIX: &str = "bank";
const ENV_CONFIG_BASE64: &str = "BANK_SERVER_CONFIG_BASE64";
const ENV_TOKEN_HS256_SECRET_BASE64: &str = "BANK_SERVER_TOKEN_HS256_SECRET_BASE64";
const ENV_TOKEN_RS256_SECRET_BASE64: &str = "BANK_SERVER_TOKEN_RS256_SECRET_BASE64";
const ENV_TOKEN_RS256_PUBKEY_BASE64: &str = "BANK_SERVER_TOKEN_RS256_PUBKEY_BASE64";
const ENV_DATABASE_URL: &str = "BANK_SERVER_DATABASE_URL";

/// Configuration for the Bank Server.
#[derive(Clone, Deserialize, derive_more::Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen_address")]
    pub listen: SocketAddr,

    #[serde(rename = "allowed-hosts")]
    #[serde(default = "Vec::new")]
    pub allowed_hosts: Vec<String>,

    #[serde(rename = "api-endpoint")]
    pub api_endpoint: Option<String>,

    #[serde(rename = "substituter-endpoint")]
    pub substituter_endpoint: Option<String>,

    #[serde(rename = "soft-delete-caches")]
    #[serde(default = "default_soft_delete_caches")]
    pub soft_delete_caches: bool,

    #[serde(rename = "require-proof-of-possession")]
    #[serde(default = "default_require_proof_of_possession")]
    pub require_proof_of_possession: bool,

    #[serde(rename = "max-nar-info-size")]
    #[serde(default = "default_max_nar_info_size")]
    pub max_nar_info_size: usize,

    pub database: DatabaseConfig,

    pub storage: StorageConfig,

    pub chunking: ChunkingConfig,

    #[serde(default = "Default::default")]
    pub compression: CompressionConfig,

    #[serde(rename = "garbage-collection")]
    #[serde(default = "Default::default")]
    pub garbage_collection: GarbageCollectionConfig,

    #[serde(default)]
    pub artifacts: ArtifactsConfig,

    /// Unified authentication configuration (`[auth.token]` and `[auth.proxy]`).
    #[serde(default)]
    pub auth: AuthConfig,

    /// Legacy JSON Web Token configuration (`[jwt]`).
    #[serde(default)]
    pub jwt: Option<JWTConfig>,

    #[serde(rename = "token-hs256-secret-base64")]
    #[serde(default = "Default::default")]
    #[serde(deserialize_with = "deserialize_deprecated_token_hs256_secret")]
    #[debug(skip)]
    pub _depreated_token_hs256_secret: Option<String>,

    /// Resolved runtime auth state (populated during config load).
    #[serde(skip)]
    pub resolved_auth: ResolvedAuth,
}

/// Unified `[auth]` block.
#[derive(Clone, Default, Deserialize, derive_more::Debug)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    #[serde(default)]
    pub token: Option<AuthTokenConfig>,

    #[serde(default)]
    pub proxy: Option<AuthProxyConfig>,
}

/// Unified `[auth.token]` block.
#[derive(Clone, Deserialize, derive_more::Debug)]
#[serde(deny_unknown_fields)]
pub struct AuthTokenConfig {
    #[serde(rename = "hs512-secret-file", alias = "hs512_secret_file", default)]
    pub hs512_secret_file: Option<PathBuf>,

    #[serde(rename = "mldsa65-secret-file", alias = "mldsa65_secret_file", default)]
    pub mldsa65_secret_file: Option<PathBuf>,

    #[serde(rename = "mldsa65-pubkey-file", alias = "mldsa65_pubkey_file", default)]
    pub mldsa65_pubkey_file: Option<PathBuf>,

    #[serde(rename = "hs256-secret-file", alias = "hs256_secret_file", default)]
    pub hs256_secret_file: Option<PathBuf>,

    #[serde(rename = "jwks-url", alias = "jwks_url", default)]
    pub jwks_url: Option<String>,

    #[serde(
        rename = "jwks-refresh-secs",
        alias = "jwks_refresh_secs",
        default = "default_jwks_refresh_secs"
    )]
    pub jwks_refresh_secs: u64,

    #[serde(rename = "revocations-url", alias = "revocations_url", default)]
    pub revocations_url: Option<String>,

    #[serde(
        rename = "revocations-bearer-token-file",
        alias = "revocations_bearer_token_file",
        default
    )]
    pub revocations_bearer_token_file: Option<PathBuf>,

    #[serde(
        rename = "revocations-refresh-secs",
        alias = "revocations_refresh_secs",
        default = "default_revocations_refresh_secs"
    )]
    pub revocations_refresh_secs: u64,

    #[serde(
        rename = "revocation-webhook-secret-file",
        alias = "revocation_webhook_secret_file",
        default
    )]
    pub revocation_webhook_secret_file: Option<PathBuf>,

    #[serde(default)]
    pub issuer: Option<String>,

    #[serde(default)]
    pub audience: Option<String>,

    #[serde(default)]
    pub audiences: Option<HashSet<String>>,

    #[serde(
        rename = "require-registered-jti",
        alias = "require_registered_jti",
        default
    )]
    pub require_registered_jti: bool,
}

impl Default for AuthTokenConfig {
    fn default() -> Self {
        Self {
            hs512_secret_file: None,
            mldsa65_secret_file: None,
            mldsa65_pubkey_file: None,
            hs256_secret_file: None,
            jwks_url: None,
            jwks_refresh_secs: default_jwks_refresh_secs(),
            revocations_url: None,
            revocations_bearer_token_file: None,
            revocations_refresh_secs: default_revocations_refresh_secs(),
            revocation_webhook_secret_file: None,
            issuer: None,
            audience: None,
            audiences: None,
            require_registered_jti: false,
        }
    }
}

fn default_jwks_refresh_secs() -> u64 {
    300
}

fn default_revocations_refresh_secs() -> u64 {
    60
}

/// Validates a `trusted-proxies` IP or CIDR entry using `oath::config::parse_ip_or_cidr`,
/// rejecting invalid IPv4-mapped IPv6 prefixes shorter than `/96`.
pub fn validate_trusted_proxy_cidr(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if let Some((ip_s, pref_s)) = trimmed.split_once('/')
        && let Ok(IpAddr::V6(v6)) = ip_s.parse::<IpAddr>()
        && v6.to_ipv4_mapped().is_some()
        && let Ok(prefix) = pref_s.parse::<u8>()
        && prefix < 96
    {
        bail!("IPv4-mapped IPv6 CIDR prefix {prefix} must be >= 96 in {raw:?}");
    }
    parse_ip_or_cidr(trimmed)?;
    Ok(trimmed.to_owned())
}

/// Unified `[auth.proxy]` block.
#[derive(Clone, Deserialize, derive_more::Debug)]
#[serde(deny_unknown_fields)]
pub struct AuthProxyConfig {
    #[serde(rename = "trusted-proxies", alias = "trusted_proxies", default)]
    pub trusted_proxies: Vec<String>,

    #[serde(rename = "trusted-unix-socket", alias = "trusted_unix_socket", default)]
    pub trusted_unix_socket: bool,

    #[serde(rename = "proxy-secret-file", alias = "proxy_secret_file", default)]
    pub proxy_secret_file: Option<PathBuf>,

    #[serde(default = "default_proxy_header")]
    pub header: String,

    #[serde(
        rename = "groups-header",
        alias = "groups_header",
        default = "default_proxy_groups_header"
    )]
    pub groups_header: String,

    #[serde(rename = "admin-group", alias = "admin_group", default)]
    pub admin_group: Option<String>,

    #[serde(rename = "cache-groups", alias = "cache_groups", default)]
    pub cache_groups: HashMap<String, IndexMap<CacheNamePattern, ServworksBankCachePerm>>,
}

/// Resolved runtime authentication material (keys, issuer/audience, proxy trust anchors).
#[derive(Clone, Default, derive_more::Debug)]
pub struct ResolvedAuth {
    pub keys: TokenKeySet,
    pub issuer: Option<String>,
    pub audiences: Option<HashSet<String>>,
    pub require_registered_jti: bool,
    pub jwks_url: Option<String>,
    pub jwks_refresh_secs: u64,
    pub revocations_url: Option<String>,
    pub revocations_bearer_token_file: Option<PathBuf>,
    pub revocations_refresh_secs: u64,
    #[debug(skip)]
    pub revocation_webhook_secret: Option<Zeroizing<String>>,
    pub proxy: Option<ResolvedProxyAuth>,
}

/// Resolved reverse-proxy authentication configuration.
#[derive(Clone, derive_more::Debug)]
pub struct ResolvedProxyAuth {
    #[debug(skip)]
    pub oath: LoadedProxyAuth,
    pub cache_groups: HashMap<String, IndexMap<CacheNamePattern, CachePermission>>,
}

/// Legacy JSON Web Token configuration.
#[derive(Clone, Default, Deserialize, derive_more::Debug)]
pub struct JWTConfig {
    #[serde(rename = "token-bound-issuer")]
    #[serde(default)]
    pub token_bound_issuer: Option<String>,

    #[serde(rename = "token-bound-audiences")]
    #[serde(default)]
    pub token_bound_audiences: Option<HashSet<String>>,

    #[serde(rename = "signing")]
    #[serde(default)]
    #[debug(skip)]
    pub signing_config: Option<JWTSigningConfig>,
}

/// Legacy JSON Web Token signing configuration.
#[derive(Clone, Deserialize)]
pub enum JWTSigningConfig {
    #[serde(rename = "token-rs256-pubkey-base64")]
    #[serde(deserialize_with = "deserialize_token_rs256_pubkey_base64")]
    RS256VerifyOnly(RS256PublicKey),

    #[serde(rename = "token-rs256-secret-base64")]
    #[serde(deserialize_with = "deserialize_token_rs256_secret_base64")]
    RS256SignAndVerify(Box<RS256KeyPair>),

    #[serde(rename = "token-hs256-secret-base64")]
    #[serde(deserialize_with = "deserialize_token_hs256_secret_base64")]
    HS256SignAndVerify(HS256Key),
}

impl From<JWTSigningConfig> for SignatureType {
    fn from(value: JWTSigningConfig) -> Self {
        match value {
            JWTSigningConfig::RS256VerifyOnly(key) => Self::RS256PubkeyOnly(key),
            JWTSigningConfig::RS256SignAndVerify(key) => Self::RS256(key),
            JWTSigningConfig::HS256SignAndVerify(key) => Self::HS256(key),
        }
    }
}

/// Database connection configuration.
#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub url: String,
    pub heartbeat: bool,
}

impl<'de> Deserialize<'de> for DatabaseConfig {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawDatabaseConfig {
            url: Option<String>,
            #[serde(default = "default_db_heartbeat")]
            heartbeat: bool,
        }
        let raw = RawDatabaseConfig::deserialize(deserializer)?;
        let url = match raw.url {
            Some(u) if !u.is_empty() => u,
            _ => load_database_url_from_env().map_err(de::Error::custom)?,
        };
        Ok(Self {
            url,
            heartbeat: raw.heartbeat,
        })
    }
}

/// File storage configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum StorageConfig {
    #[serde(rename = "local")]
    Local(LocalStorageConfig),

    #[serde(rename = "s3")]
    S3(S3StorageConfig),
}

/// Data chunking configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct ChunkingConfig {
    #[serde(rename = "nar-size-threshold")]
    pub nar_size_threshold: usize,

    #[serde(rename = "min-size")]
    pub min_size: usize,

    #[serde(rename = "avg-size")]
    pub avg_size: usize,

    #[serde(rename = "max-size")]
    pub max_size: usize,
}

/// Compression configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct CompressionConfig {
    pub r#type: CompressionType,
    pub level: Option<i32>,
}

/// Compression type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum CompressionType {
    #[serde(rename = "none")]
    None,

    #[serde(rename = "brotli")]
    Brotli,

    #[serde(rename = "zstd")]
    Zstd,

    #[serde(rename = "xz")]
    Xz,
}

/// Garbage collection config.
#[derive(Debug, Clone, Deserialize)]
pub struct GarbageCollectionConfig {
    #[serde(with = "humantime_serde", default = "default_gc_interval")]
    pub interval: Duration,

    #[serde(rename = "default-retention-period")]
    #[serde(with = "humantime_serde", default = "default_default_retention_period")]
    pub default_retention_period: Duration,
}

/// Artifact, Git LFS, pin, and OCI registry configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactsConfig {
    #[serde(rename = "max-blob-size", default = "default_max_blob_size")]
    pub max_blob_size: u64,

    #[serde(
        rename = "upload-session-ttl",
        with = "humantime_serde",
        default = "default_upload_session_ttl"
    )]
    pub upload_session_ttl: Duration,

    #[serde(rename = "default-compression", default)]
    pub default_compression: ArtifactCompression,

    #[serde(rename = "default-pin-cache", default)]
    pub default_pin_cache: Option<String>,

    #[serde(rename = "enable-lfs", default = "default_true")]
    pub enable_lfs: bool,

    #[serde(rename = "enable-oci", default = "default_true")]
    pub enable_oci: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactCompression {
    #[default]
    Auto,
    None,
    Zstd,
}

impl Default for ArtifactsConfig {
    fn default() -> Self {
        Self {
            max_blob_size: default_max_blob_size(),
            upload_session_ttl: default_upload_session_ttl(),
            default_compression: ArtifactCompression::Auto,
            default_pin_cache: None,
            enable_lfs: true,
            enable_oci: true,
        }
    }
}

fn default_max_blob_size() -> u64 {
    10 * 1024 * 1024 * 1024
}

fn default_upload_session_ttl() -> Duration {
    Duration::from_secs(24 * 3600)
}

fn default_true() -> bool {
    true
}

impl Config {
    /// Resolves `[auth.token]`, `[auth.proxy]`, legacy `[jwt]`, and env fallbacks.
    pub fn resolve_auth(&mut self) -> Result<()> {
        let mut hs512 = None;
        let mut mldsa65_sk = None;
        let mut mldsa65_pk = None;
        let mut hs256 = None;
        let mut hs256_signer = None;
        let mut rs256_signer = None;
        let mut rs256_verifier = None;
        let mut issuer: Option<String> = None;
        let mut audiences: HashSet<String> = HashSet::new();
        let mut require_registered_jti = false;
        let mut jwks_url: Option<String> = None;
        let mut jwks_refresh_secs = default_jwks_refresh_secs();
        let mut revocations_url: Option<String> = None;
        let mut revocations_bearer_token_file: Option<PathBuf> = None;
        let mut revocations_refresh_secs = default_revocations_refresh_secs();
        let mut revocation_webhook_secret: Option<Zeroizing<String>> = None;

        if let Some(token_cfg) = &self.auth.token {
            if let Some(path) = &token_cfg.hs512_secret_file {
                let resolved = resolve_credential_path(path);
                hs512 = Some(pq::load_hmac_key_file(&resolved, 64)?);
            }
            if let Some(path) = &token_cfg.mldsa65_secret_file {
                let resolved = resolve_credential_path(path);
                mldsa65_sk = Some(pq::load_mldsa65_secret_file(&resolved)?);
            }
            if let Some(path) = &token_cfg.mldsa65_pubkey_file {
                let resolved = resolve_credential_path(path);
                mldsa65_pk = Some(pq::load_mldsa65_pubkey_file(&resolved)?);
            }
            if let Some(path) = &token_cfg.hs256_secret_file {
                let resolved = resolve_credential_path(path);
                let raw = pq::load_hmac_key_file(&resolved, 32)?;
                hs256_signer = Some(HS256Key::from_bytes(&raw));
                hs256 = Some(raw);
            }
            if let Some(url) = &token_cfg.jwks_url
                && !url.trim().is_empty()
            {
                jwks_url = Some(url.trim().to_owned());
            }
            jwks_refresh_secs = token_cfg.jwks_refresh_secs.max(15);
            if let Some(url) = &token_cfg.revocations_url
                && !url.trim().is_empty()
            {
                revocations_url = Some(url.trim().to_owned());
            }
            if let Some(path) = &token_cfg.revocations_bearer_token_file {
                revocations_bearer_token_file = Some(path.clone());
            }
            revocations_refresh_secs = token_cfg.revocations_refresh_secs.max(10);
            if let Some(path) = &token_cfg.revocation_webhook_secret_file {
                revocation_webhook_secret =
                    Some(load_secret_file(path, "revocation-webhook-secret-file")?);
            }
            if let Some(iss) = &token_cfg.issuer {
                issuer = Some(iss.clone());
            }
            if let Some(aud) = &token_cfg.audience {
                audiences.insert(aud.clone());
            }
            if let Some(auds) = &token_cfg.audiences {
                audiences.extend(auds.iter().cloned());
            }
            require_registered_jti = token_cfg.require_registered_jti;
        }

        if let Some(jwt_cfg) = &self.jwt {
            if issuer.is_none() {
                issuer = jwt_cfg.token_bound_issuer.clone();
            }
            if let Some(auds) = &jwt_cfg.token_bound_audiences {
                audiences.extend(auds.iter().cloned());
            }
            if let Some(signing) = &jwt_cfg.signing_config {
                apply_legacy_signing(
                    &mut hs256,
                    &mut hs256_signer,
                    &mut rs256_signer,
                    &mut rs256_verifier,
                    signing.clone(),
                );
            }
        }

        if let Some(env_signing) = load_legacy_signing_from_env()? {
            apply_legacy_signing(
                &mut hs256,
                &mut hs256_signer,
                &mut rs256_signer,
                &mut rs256_verifier,
                env_signing,
            );
        }

        let oath_verifier =
            pq::TokenVerifier::from_materials(hs512, mldsa65_sk, mldsa65_pk, hs256, None, None)?;
        let keys = TokenKeySet {
            oath: oath_verifier,
            hs256_signer,
            rs256_signer,
            rs256_verifier,
        };

        let proxy = if let Some(proxy_cfg) = &self.auth.proxy {
            if proxy_cfg.trusted_unix_socket {
                bail!(
                    "[auth.proxy] trusted-unix-socket is not supported because the server \
                     listens on TCP sockets only"
                );
            }
            if proxy_cfg.header.trim().is_empty()
                || HeaderName::from_bytes(proxy_cfg.header.as_bytes()).is_err()
            {
                bail!("[auth.proxy] invalid header name {:?}", proxy_cfg.header);
            }
            if proxy_cfg.groups_header.trim().is_empty()
                || HeaderName::from_bytes(proxy_cfg.groups_header.as_bytes()).is_err()
            {
                bail!(
                    "[auth.proxy] invalid groups-header name {:?}",
                    proxy_cfg.groups_header
                );
            }

            let mut trusted_proxies = Vec::with_capacity(proxy_cfg.trusted_proxies.len());
            for entry in &proxy_cfg.trusted_proxies {
                trusted_proxies.push(validate_trusted_proxy_cidr(entry)?);
            }

            let oath_proxy_cfg = ProxyAuthConfig {
                trusted_proxies,
                trusted_unix_socket: false,
                proxy_secret_file: proxy_cfg.proxy_secret_file.clone(),
                header: proxy_cfg.header.clone(),
                groups_header: proxy_cfg.groups_header.clone(),
                admin_group: proxy_cfg.admin_group.clone().unwrap_or_default(),
            };
            let loaded_proxy = oath_proxy_cfg.load()?;

            let cache_groups = proxy_cfg
                .cache_groups
                .iter()
                .map(|(group, map)| {
                    let converted = map
                        .iter()
                        .map(|(pat, perm)| (pat.clone(), CachePermission::from(perm)))
                        .collect();
                    (group.clone(), converted)
                })
                .collect();

            Some(ResolvedProxyAuth {
                oath: loaded_proxy,
                cache_groups,
            })
        } else {
            None
        };

        if !keys.has_any_verifier() && jwks_url.is_none() && proxy.is_none() {
            bail!(
                "No authentication keys configured. Set [auth.token] \
                 (hs512-secret-file / mldsa65-secret-file / mldsa65-pubkey-file / jwks-url), \
                 [jwt.signing], or one of {ENV_TOKEN_RS256_PUBKEY_BASE64}, \
                 {ENV_TOKEN_RS256_SECRET_BASE64}, {ENV_TOKEN_HS256_SECRET_BASE64}."
            );
        }

        if let StorageConfig::S3(s3_cfg) = &self.storage {
            s3_cfg.validate()?;
        }

        if self.chunking.nar_size_threshold > 0 {
            let c = &self.chunking;
            if c.min_size < 64
                || c.min_size > c.avg_size
                || c.avg_size > c.max_size
                || u32::try_from(c.max_size).is_err()
            {
                bail!(
                    "[chunking] invalid sizes: require 64 <= min-size ({}) <= avg-size ({}) <= max-size ({})",
                    c.min_size,
                    c.avg_size,
                    c.max_size
                );
            }
        }

        self.resolved_auth = ResolvedAuth {
            keys,
            issuer,
            audiences: if audiences.is_empty() {
                None
            } else {
                Some(audiences)
            },
            require_registered_jti,
            jwks_url,
            jwks_refresh_secs,
            revocations_url,
            revocations_bearer_token_file,
            revocations_refresh_secs,
            revocation_webhook_secret,
            proxy,
        };

        Ok(())
    }
}

fn apply_legacy_signing(
    hs256: &mut Option<Vec<u8>>,
    hs256_signer: &mut Option<HS256Key>,
    rs256_signer: &mut Option<Box<RS256KeyPair>>,
    rs256_verifier: &mut Option<RS256PublicKey>,
    signing: JWTSigningConfig,
) {
    match signing {
        JWTSigningConfig::RS256VerifyOnly(pk) => {
            if rs256_verifier.is_none() {
                *rs256_verifier = Some(pk);
            }
        }
        JWTSigningConfig::RS256SignAndVerify(kp) => {
            if rs256_signer.is_none() {
                *rs256_signer = Some(kp);
            }
        }
        JWTSigningConfig::HS256SignAndVerify(key) => {
            if hs256.is_none() {
                *hs256 = Some(key.to_bytes());
            }
            if hs256_signer.is_none() {
                *hs256_signer = Some(key);
            }
        }
    }
}

fn load_legacy_signing_from_env() -> Result<Option<JWTSigningConfig>> {
    if let Some(s) = read_non_empty_var(ENV_TOKEN_RS256_PUBKEY_BASE64)? {
        let pubkey = decode_token_rs256_pubkey_base64(&s)
            .map_err(|e| anyhow!("{ENV_TOKEN_RS256_PUBKEY_BASE64} cannot be decoded: {e}"))?;
        return Ok(Some(JWTSigningConfig::RS256VerifyOnly(pubkey)));
    }
    if let Some(s) = read_non_empty_var(ENV_TOKEN_RS256_SECRET_BASE64)? {
        let secret = decode_token_rs256_secret_base64(&s)
            .map_err(|e| anyhow!("{ENV_TOKEN_RS256_SECRET_BASE64} cannot be decoded: {e}"))?;
        return Ok(Some(JWTSigningConfig::RS256SignAndVerify(Box::new(secret))));
    }
    if let Some(s) = read_non_empty_var(ENV_TOKEN_HS256_SECRET_BASE64)? {
        let secret = decode_token_hs256_secret_base64(&s)
            .map_err(|e| anyhow!("{ENV_TOKEN_HS256_SECRET_BASE64} cannot be decoded: {e}"))?;
        return Ok(Some(JWTSigningConfig::HS256SignAndVerify(secret)));
    }
    Ok(None)
}

fn read_non_empty_var(key: &str) -> Result<Option<String>> {
    let value = match env::var(key) {
        Err(env::VarError::NotPresent) => return Ok(None),
        r => r?,
    };
    if value.is_empty() {
        Ok(None)
    } else {
        Ok(Some(value))
    }
}

fn load_database_url_from_env() -> Result<String> {
    env::var(ENV_DATABASE_URL).map_err(|_| {
        anyhow!(
            "Database URL must be specified in either database.url or the {ENV_DATABASE_URL} environment."
        )
    })
}

impl CompressionConfig {
    pub fn level(&self) -> CompressionLevel {
        if let Some(level) = self.level {
            return CompressionLevel::Precise(level);
        }

        match self.r#type {
            CompressionType::Brotli => CompressionLevel::Precise(5),
            CompressionType::Zstd => CompressionLevel::Precise(8),
            CompressionType::Xz => CompressionLevel::Precise(2),
            _ => CompressionLevel::Default,
        }
    }
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            r#type: CompressionType::Zstd,
            level: None,
        }
    }
}

impl From<CompressionType> for NixCompression {
    fn from(t: CompressionType) -> Self {
        match t {
            CompressionType::None => NixCompression::None,
            CompressionType::Brotli => NixCompression::Brotli,
            CompressionType::Zstd => NixCompression::Zstd,
            CompressionType::Xz => NixCompression::Xz,
        }
    }
}

impl Default for GarbageCollectionConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(43200),
            default_retention_period: Duration::ZERO,
        }
    }
}

fn deserialize_deprecated_token_hs256_secret<'de, D>(
    _deserializer: D,
) -> Result<Option<String>, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    Err(Error::custom(
        "token-hs256-secret-base64 has moved to [auth.token] or [jwt.signing]",
    ))
}

fn deserialize_token_hs256_secret_base64<'de, D>(deserializer: D) -> Result<HS256Key, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    let s = String::deserialize(deserializer)?;
    decode_token_hs256_secret_base64(&s).map_err(Error::custom)
}

fn deserialize_token_rs256_secret_base64<'de, D>(
    deserializer: D,
) -> Result<Box<RS256KeyPair>, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    let s = String::deserialize(deserializer)?;
    let key = decode_token_rs256_secret_base64(&s).map_err(Error::custom)?;
    Ok(Box::new(key))
}

fn deserialize_token_rs256_pubkey_base64<'de, D>(
    deserializer: D,
) -> Result<RS256PublicKey, D::Error>
where
    D: de::Deserializer<'de>,
{
    use de::Error;

    let s = String::deserialize(deserializer)?;
    decode_token_rs256_pubkey_base64(&s).map_err(Error::custom)
}

fn default_listen_address() -> SocketAddr {
    "[::]:8080".parse().unwrap()
}

fn default_proxy_header() -> String {
    "X-Forwarded-Preferred-Username".to_string()
}

fn default_proxy_groups_header() -> String {
    "X-Forwarded-Groups".to_string()
}

fn default_db_heartbeat() -> bool {
    false
}

fn default_soft_delete_caches() -> bool {
    false
}

fn default_require_proof_of_possession() -> bool {
    true
}

fn default_gc_interval() -> Duration {
    Duration::from_secs(43200)
}

fn default_default_retention_period() -> Duration {
    Duration::ZERO
}

fn default_max_nar_info_size() -> usize {
    1024 * 1024
}

pub fn load_config_from_str(s: &str) -> Result<Config> {
    let mut cfg: Config = toml::from_str(s)?;
    cfg.resolve_auth()?;
    Ok(cfg)
}

fn load_config_from_path(path: &Path) -> Result<Config> {
    tracing::info!("Using configurations: {:?}", path);

    let config = std::fs::read_to_string(path)?;
    load_config_from_str(&config)
}

/// Loads the configuration in the standard order.
pub async fn load_config(config_path: Option<&Path>, allow_oobe: bool) -> Result<Config> {
    if let Some(config_path) = config_path {
        load_config_from_path(config_path)
    } else if let Ok(config_env) = env::var(ENV_CONFIG_BASE64) {
        let decoded = String::from_utf8(BASE64_STANDARD.decode(config_env.as_bytes())?)?;
        load_config_from_str(&decoded)
    } else {
        let config_path = get_xdg_config_path()?;

        if allow_oobe {
            crate::server::oobe::run_oobe().await?;
        }

        load_config_from_path(&config_path)
    }
}

pub fn get_xdg_config_path() -> anyhow::Result<PathBuf> {
    let xdg_dirs = BaseDirectories::with_prefix(XDG_PREFIX);
    let config_path = xdg_dirs.place_config_file("server.toml")?;

    Ok(config_path)
}

pub fn get_xdg_data_path() -> anyhow::Result<PathBuf> {
    let xdg_dirs = BaseDirectories::with_prefix(XDG_PREFIX);
    let data_path = xdg_dirs.create_data_directory("")?;

    Ok(data_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_CONFIG: &str = r#"
[database]
url = "sqlite::memory:"

[storage]
type = "local"
path = "/tmp/bank-test-storage"

[chunking]
nar-size-threshold = 65536
min-size = 16384
avg-size = 65536
max-size = 262144
"#;

    #[test]
    fn rejects_proxy_without_trust_anchor() {
        let toml =
            format!("{BASE_CONFIG}\n[auth.proxy]\nheader = \"X-Forwarded-Preferred-Username\"\n");
        let err = load_config_from_str(&toml).unwrap_err();
        assert!(err.to_string().contains("trust anchor"));
    }

    #[test]
    fn loads_auth_token_and_proxy_files() {
        let dir = tempfile::tempdir().unwrap();
        let hs_path = dir.path().join("hs512");
        let ml_sk_path = dir.path().join("mldsa65");
        let ml_pk_path = dir.path().join("mldsa65.pub");
        let proxy_secret_path = dir.path().join("proxy-secret");

        std::fs::write(&hs_path, pq::keygen_hs512()).unwrap();
        let (seed, pk) = pq::keygen_mldsa65();
        std::fs::write(&ml_sk_path, seed).unwrap();
        std::fs::write(&ml_pk_path, pk).unwrap();
        std::fs::write(&proxy_secret_path, "top-secret-proxy-value\n").unwrap();

        let toml = format!(
            r#"{BASE_CONFIG}
[auth.token]
hs512-secret-file = "{}"
mldsa65-secret-file = "{}"
mldsa65-pubkey-file = "{}"
issuer = "https://auth.servworks.dev/"
audience = "bank"
require-registered-jti = false

[auth.proxy]
trusted-proxies = ["127.0.0.1", "::1"]
proxy-secret-file = "{}"
admin-group = "servworks_admins"
"#,
            hs_path.display(),
            ml_sk_path.display(),
            ml_pk_path.display(),
            proxy_secret_path.display()
        );

        let cfg = load_config_from_str(&toml).unwrap();
        assert!(cfg.resolved_auth.keys.has_hs512());
        assert!(cfg.resolved_auth.keys.has_mldsa65_signer());
        assert!(cfg.resolved_auth.keys.has_mldsa65_verifier());
        assert_eq!(
            cfg.resolved_auth.issuer.as_deref(),
            Some("https://auth.servworks.dev/")
        );
        assert!(
            cfg.resolved_auth
                .audiences
                .as_ref()
                .unwrap()
                .contains("bank")
        );
        let proxy = cfg.resolved_auth.proxy.as_ref().unwrap();
        assert_eq!(
            proxy.oath.proxy_secret.as_deref().map(String::as_str),
            Some("top-secret-proxy-value")
        );
        assert_eq!(proxy.oath.admin_group, "servworks_admins");
    }

    #[test]
    fn ip_cidr_ipv4_mapped_ipv6_normalizes_without_underflow() {
        let single = parse_ip_or_cidr("::ffff:127.0.0.1").unwrap();
        assert!(single.contains(&"127.0.0.1".parse::<IpAddr>().unwrap().to_canonical()));
        assert!(single.contains(&"::ffff:127.0.0.1".parse::<IpAddr>().unwrap().to_canonical()));
        assert!(!single.contains(&"8.8.8.8".parse::<IpAddr>().unwrap().to_canonical()));
        assert!(!single.contains(&"127.0.0.2".parse::<IpAddr>().unwrap().to_canonical()));

        let subnet = parse_ip_or_cidr("::ffff:10.0.0.0/104").unwrap();
        assert!(subnet.contains(&"10.1.2.3".parse::<IpAddr>().unwrap().to_canonical()));
        assert!(
            subnet.contains(
                &"::ffff:10.255.0.1"
                    .parse::<IpAddr>()
                    .unwrap()
                    .to_canonical()
            )
        );
        assert!(!subnet.contains(&"11.0.0.1".parse::<IpAddr>().unwrap().to_canonical()));

        assert!(validate_trusted_proxy_cidr("::ffff:127.0.0.1/64").is_err());
        assert!(validate_trusted_proxy_cidr("127.0.0.1/128").is_err());
    }

    #[test]
    fn rejects_trusted_unix_socket() {
        let toml = format!("{BASE_CONFIG}\n[auth.proxy]\ntrusted-unix-socket = true\n");
        let err = load_config_from_str(&toml).unwrap_err();
        assert!(err.to_string().contains("trusted-unix-socket"));
    }

    #[test]
    fn rejects_invalid_chunking_bounds_and_proxy_headers_and_missing_db_url() {
        let dir = tempfile::tempdir().unwrap();
        let hs_path = dir.path().join("hs512");
        std::fs::write(&hs_path, pq::keygen_hs512()).unwrap();

        let bad_chunking = format!(
            r#"
[database]
url = "sqlite::memory:"
[storage]
type = "local"
path = "/tmp/bank-test-storage"
[chunking]
nar-size-threshold = 65536
min-size = 32
avg-size = 65536
max-size = 262144
[auth.token]
hs512-secret-file = "{}"
"#,
            hs_path.display()
        );
        assert!(load_config_from_str(&bad_chunking).is_err());

        let inverted_chunking = format!(
            r#"
[database]
url = "sqlite::memory:"
[storage]
type = "local"
path = "/tmp/bank-test-storage"
[chunking]
nar-size-threshold = 65536
min-size = 65536
avg-size = 16384
max-size = 262144
[auth.token]
hs512-secret-file = "{}"
"#,
            hs_path.display()
        );
        assert!(load_config_from_str(&inverted_chunking).is_err());

        let bad_proxy_hdr = format!(
            r#"{BASE_CONFIG}
[auth.proxy]
trusted-proxies = ["127.0.0.1"]
header = "Bad Header Name"
"#
        );
        assert!(load_config_from_str(&bad_proxy_hdr).is_err());

        let bad_groups_hdr = format!(
            r#"{BASE_CONFIG}
[auth.proxy]
trusted-proxies = ["127.0.0.1"]
groups-header = "Bad\r\nHeader"
"#
        );
        assert!(load_config_from_str(&bad_groups_hdr).is_err());

        if env::var_os(ENV_DATABASE_URL).is_none() {
            let no_db_url = format!(
                r#"
[database]
heartbeat = false
[storage]
type = "local"
path = "/tmp/bank-test-storage"
[chunking]
nar-size-threshold = 65536
min-size = 16384
avg-size = 65536
max-size = 262144
[auth.token]
hs512-secret-file = "{}"
"#,
                hs_path.display()
            );
            assert!(load_config_from_str(&no_db_url).is_err());
        }
    }
}
