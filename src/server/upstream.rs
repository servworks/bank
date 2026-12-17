//! Upstream Nix binary cache pull-through caching and pre-warming engine.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::str::FromStr;
use std::sync::RwLock;
use std::time::Duration;

use anyhow::anyhow;
use async_compression::tokio::bufread::{BrotliDecoder, XzDecoder, ZstdDecoder};
use chrono::Utc;
use sea_orm::ExprTrait as _;
use sea_orm::QueryOrder;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::Expr;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, BufReader};
use uuid::Uuid;

use crate::server::State;
use crate::server::api::v1::upload_path::ingest_nar_bytes;
use crate::server::core::api::v1::upload_path::UploadPathNarInfo;
use crate::server::core::cache::CacheName;
use crate::server::core::hash::Hash;
use crate::server::core::nix_store::StorePathHash;
use crate::server::core::signing::NixPublicKey;
use crate::server::database::entity::cache::CacheModel;
use crate::server::database::entity::cache_upstream::{self, Entity as CacheUpstream};
use crate::server::database::entity::object::{self, Entity as Object};
use crate::server::error::{ErrorKind, ServerError, ServerResult};

const MAX_PREWARM_JOBS_RETAINED: usize = 256;
const MAX_UPSTREAM_NAR_BYTES: usize = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct PrewarmJobStatus {
    pub job_id: String,
    pub cache: String,
    pub upstream_id: i64,
    pub upstream_url: String,
    pub status: String,
    pub include_closure: bool,
    pub requested: usize,
    pub fetched: usize,
    pub already_cached: usize,
    pub failed: usize,
    pub errors: Vec<String>,
    pub started_at: String,
    pub finished_at: Option<String>,
}

#[derive(Debug, Default)]
pub struct PrewarmJobStore {
    jobs: RwLock<HashMap<String, PrewarmJobStatus>>,
    order: RwLock<VecDeque<String>>,
}

impl PrewarmJobStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, job: PrewarmJobStatus) {
        let id = job.job_id.clone();
        if let Ok(mut map) = self.jobs.write() {
            map.insert(id.clone(), job);
        }
        if let Ok(mut ord) = self.order.write() {
            if !ord.iter().any(|existing| existing == &id) {
                ord.push_back(id);
            }
            while ord.len() > MAX_PREWARM_JOBS_RETAINED {
                if let Some(evicted) = ord.pop_front()
                    && let Ok(mut map) = self.jobs.write()
                {
                    map.remove(&evicted);
                }
            }
        }
    }

    pub fn get(&self, job_id: &str) -> Option<PrewarmJobStatus> {
        self.jobs.read().ok().and_then(|m| m.get(job_id).cloned())
    }
}

#[derive(Debug, Clone)]
pub struct ParsedUpstreamNarInfo {
    pub store_path: String,
    pub url: String,
    pub compression: String,
    pub nar_hash: Hash,
    pub nar_size: usize,
    pub references: Vec<String>,
    pub system: Option<String>,
    pub deriver: Option<String>,
    pub ca: Option<String>,
    pub sigs: Vec<String>,
}

impl ParsedUpstreamNarInfo {
    /// Parses a Nix `.narinfo` document, retaining all `Sig:` lines.
    pub fn parse(raw: &str) -> ServerResult<Self> {
        let mut store_path: Option<String> = None;
        let mut url: Option<String> = None;
        let mut compression = "none".to_owned();
        let mut nar_hash: Option<Hash> = None;
        let mut nar_size: Option<usize> = None;
        let mut references: Vec<String> = Vec::new();
        let mut system: Option<String> = None;
        let mut deriver: Option<String> = None;
        let mut ca: Option<String> = None;
        let mut sigs: Vec<String> = Vec::new();

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((key, val)) = trimmed.split_once(':') else {
                continue;
            };
            let key = key.trim();
            let val = val.trim();
            match key {
                "StorePath" => store_path = Some(val.to_owned()),
                "URL" => url = Some(val.to_owned()),
                "Compression" if !val.is_empty() => compression = val.to_ascii_lowercase(),
                "NarHash" => {
                    nar_hash = Some(Hash::from_typed(val).map_err(|e| {
                        ErrorKind::RequestError(anyhow!("invalid upstream NarHash {val:?}: {e}"))
                    })?);
                }
                "NarSize" => {
                    nar_size = Some(val.parse::<usize>().map_err(|e| {
                        ErrorKind::RequestError(anyhow!("invalid upstream NarSize {val:?}: {e}"))
                    })?);
                }
                "References" => {
                    references = val
                        .split_whitespace()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                "System" if !val.is_empty() => system = Some(val.to_owned()),
                "Deriver" if !val.is_empty() && val != "unknown-deriver" => {
                    deriver = Some(val.to_owned())
                }
                "CA" if !val.is_empty() => ca = Some(val.to_owned()),
                "Sig" if !val.is_empty() => sigs.push(val.to_owned()),
                _ => {}
            }
        }

        Ok(Self {
            store_path: store_path.ok_or_else(|| {
                ErrorKind::RequestError(anyhow!("upstream narinfo missing StorePath"))
            })?,
            url: url
                .ok_or_else(|| ErrorKind::RequestError(anyhow!("upstream narinfo missing URL")))?,
            compression,
            nar_hash: nar_hash.ok_or_else(|| {
                ErrorKind::RequestError(anyhow!("upstream narinfo missing NarHash"))
            })?,
            nar_size: nar_size.ok_or_else(|| {
                ErrorKind::RequestError(anyhow!("upstream narinfo missing NarSize"))
            })?,
            references,
            system,
            deriver,
            ca,
            sigs,
        })
    }

    /// Computes Nix's canonical fingerprint `1;<StorePath>;<NarHash>;<NarSize>;<sorted References>`.
    pub fn fingerprint(&self) -> ServerResult<Vec<u8>> {
        let store_dir = Path::new(&self.store_path)
            .parent()
            .and_then(|p| p.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ErrorKind::RequestError(anyhow!(
                    "upstream StorePath {:?} missing store directory",
                    self.store_path
                ))
            })?;

        let mut sorted_refs: Vec<String> = self
            .references
            .iter()
            .map(|r| {
                if r.starts_with('/') {
                    r.clone()
                } else {
                    format!("{store_dir}/{r}")
                }
            })
            .collect();
        sorted_refs.sort();

        let fp = format!(
            "1;{};{};{};{}",
            self.store_path,
            self.nar_hash.to_typed_base32(),
            self.nar_size,
            sorted_refs.join(",")
        );
        Ok(fp.into_bytes())
    }

    /// Verifies that at least one `Sig:` line matches a configured Nix Ed25519 public key.
    pub fn verify_signatures(&self, public_keys: &[NixPublicKey]) -> ServerResult<()> {
        if public_keys.is_empty() {
            return Ok(());
        }
        if self.sigs.is_empty() {
            return Err(ErrorKind::RequestError(anyhow!(
                "upstream narinfo for {} is unsigned",
                self.store_path
            ))
            .into());
        }
        let fp = self.fingerprint()?;
        for pk in public_keys {
            for sig in &self.sigs {
                if pk.verify(&fp, sig).is_ok() {
                    return Ok(());
                }
            }
        }
        Err(ErrorKind::RequestError(anyhow!(
            "upstream narinfo signature verification failed for {}",
            self.store_path
        ))
        .into())
    }
}

pub fn parse_public_keys_json(raw: &str) -> ServerResult<Vec<NixPublicKey>> {
    let list: Vec<String> = serde_json::from_str(raw)
        .map_err(|e| ErrorKind::RequestError(anyhow!("invalid public_keys JSON array: {e}")))?;
    let mut keys = Vec::with_capacity(list.len());
    for item in list {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pk = NixPublicKey::from_str(trimmed).map_err(|e| {
            ErrorKind::RequestError(anyhow!("invalid Nix public key {trimmed:?}: {e}"))
        })?;
        keys.push(pk);
    }
    Ok(keys)
}

fn upstream_http_client() -> ServerResult<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(ServerError::request_error)
}

fn resolve_nar_url(upstream_base: &str, nar_url: &str) -> ServerResult<String> {
    if nar_url.starts_with("http://") || nar_url.starts_with("https://") {
        return Ok(nar_url.to_owned());
    }
    let base = upstream_base.trim_end_matches('/');
    let rel = nar_url.trim_start_matches('/');
    Ok(format!("{base}/{rel}"))
}

async fn decompress_nar(compression: &str, raw: Vec<u8>) -> ServerResult<Vec<u8>> {
    match compression {
        "" | "none" => Ok(raw),
        "zstd" => {
            let mut dec = ZstdDecoder::new(BufReader::new(std::io::Cursor::new(raw)));
            dec.multiple_members(true);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .await
                .map_err(|e| ErrorKind::RequestError(anyhow!("zstd decompression failed: {e}")))?;
            Ok(out)
        }
        "xz" => {
            let mut dec = XzDecoder::new(BufReader::new(std::io::Cursor::new(raw)));
            dec.multiple_members(true);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .await
                .map_err(|e| ErrorKind::RequestError(anyhow!("xz decompression failed: {e}")))?;
            Ok(out)
        }
        "br" | "brotli" => {
            let mut dec = BrotliDecoder::new(BufReader::new(std::io::Cursor::new(raw)));
            let mut out = Vec::new();
            dec.read_to_end(&mut out).await.map_err(|e| {
                ErrorKind::RequestError(anyhow!("brotli decompression failed: {e}"))
            })?;
            Ok(out)
        }
        other => Err(ErrorKind::RequestError(anyhow!(
            "unsupported upstream NAR compression {other:?}"
        ))
        .into()),
    }
}

enum FetchOutcome {
    Hit(Box<ParsedUpstreamNarInfo>),
    Miss,
    Error(String),
}

async fn fetch_and_ingest_from_upstream(
    state: &State,
    client: &reqwest::Client,
    cache: &CacheModel,
    upstream: &cache_upstream::Model,
    store_path_hash: &StorePathHash,
) -> FetchOutcome {
    let base = upstream.url.trim_end_matches('/');
    let narinfo_url = format!("{base}/{}.narinfo", store_path_hash.as_str());

    let resp = match client.get(&narinfo_url).send().await {
        Ok(r) => r,
        Err(e) => return FetchOutcome::Error(format!("GET {narinfo_url} failed: {e}")),
    };
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return FetchOutcome::Miss;
    }
    if !resp.status().is_success() {
        return FetchOutcome::Error(format!("GET {narinfo_url} returned HTTP {}", resp.status()));
    }
    let body = match resp.text().await {
        Ok(t) => t,
        Err(e) => return FetchOutcome::Error(format!("reading {narinfo_url} body failed: {e}")),
    };

    let info = match ParsedUpstreamNarInfo::parse(&body) {
        Ok(parsed) => parsed,
        Err(e) => return FetchOutcome::Error(format!("invalid narinfo from {base}: {e}")),
    };

    let expected_prefix = format!(
        "{}/{}-",
        cache.store_dir.trim_end_matches('/'),
        store_path_hash.as_str()
    );
    if !info.store_path.starts_with(&expected_prefix) {
        return FetchOutcome::Error(format!(
            "upstream StorePath {:?} does not match hash {}",
            info.store_path,
            store_path_hash.as_str()
        ));
    }

    let public_keys = match parse_public_keys_json(&upstream.public_keys_json) {
        Ok(k) => k,
        Err(e) => return FetchOutcome::Error(format!("invalid upstream public keys: {e}")),
    };
    if let Err(e) = info.verify_signatures(&public_keys) {
        return FetchOutcome::Error(format!("{e}"));
    }

    let nar_url = match resolve_nar_url(base, &info.url) {
        Ok(u) => u,
        Err(e) => return FetchOutcome::Error(format!("{e}")),
    };
    let nar_resp = match client.get(&nar_url).send().await {
        Ok(r) => r,
        Err(e) => return FetchOutcome::Error(format!("GET {nar_url} failed: {e}")),
    };
    if !nar_resp.status().is_success() {
        return FetchOutcome::Error(format!("GET {nar_url} returned HTTP {}", nar_resp.status()));
    }
    let compressed_bytes = match nar_resp.bytes().await {
        Ok(b) => b.to_vec(),
        Err(e) => return FetchOutcome::Error(format!("reading {nar_url} failed: {e}")),
    };
    if compressed_bytes.len() > MAX_UPSTREAM_NAR_BYTES {
        return FetchOutcome::Error("upstream NAR exceeds maximum size limit".to_owned());
    }

    let nar_bytes = match decompress_nar(&info.compression, compressed_bytes).await {
        Ok(b) => b,
        Err(e) => return FetchOutcome::Error(format!("{e}")),
    };

    if nar_bytes.len() != info.nar_size {
        return FetchOutcome::Error(format!(
            "upstream NAR size mismatch: narinfo claims {}, got {}",
            info.nar_size,
            nar_bytes.len()
        ));
    }
    let computed_sha256: [u8; 32] = Sha256::digest(&nar_bytes).into();
    let computed_hash = Hash::Sha256(computed_sha256);
    if computed_hash != info.nar_hash {
        return FetchOutcome::Error(format!(
            "upstream NAR hash mismatch: expected {}, got {}",
            info.nar_hash.to_typed_base32(),
            computed_hash.to_typed_base32()
        ));
    }

    let cache_name = match CacheName::new(cache.name.clone()) {
        Ok(cn) => cn,
        Err(e) => return FetchOutcome::Error(format!("invalid cache name: {e}")),
    };
    let upload_info = UploadPathNarInfo {
        cache: cache_name,
        store_path_hash: store_path_hash.clone(),
        store_path: info.store_path.clone(),
        references: info.references.clone(),
        system: info.system.clone(),
        deriver: info.deriver.clone(),
        sigs: info.sigs.clone(),
        ca: info.ca.clone(),
        nar_hash: info.nar_hash.clone(),
        nar_size: info.nar_size,
    };

    if let Err(e) = ingest_nar_bytes(
        state,
        cache.clone(),
        upload_info,
        nar_bytes,
        Some(format!("upstream:{}", upstream.id)),
    )
    .await
    {
        return FetchOutcome::Error(format!("ingesting upstream NAR failed: {e}"));
    }

    FetchOutcome::Hit(Box::new(info))
}

async fn record_upstream_hit(db: &DatabaseConnection, upstream_id: i64) {
    let _ = CacheUpstream::update_many()
        .col_expr(
            cache_upstream::Column::Hits,
            Expr::col(cache_upstream::Column::Hits).add(1),
        )
        .col_expr(
            cache_upstream::Column::LastSyncAt,
            Expr::value(Some(Utc::now())),
        )
        .col_expr(
            cache_upstream::Column::LastError,
            Expr::value(Option::<String>::None),
        )
        .filter(cache_upstream::Column::Id.eq(upstream_id))
        .exec(db)
        .await;
}

async fn record_upstream_miss(db: &DatabaseConnection, upstream_id: i64) {
    let _ = CacheUpstream::update_many()
        .col_expr(
            cache_upstream::Column::Misses,
            Expr::col(cache_upstream::Column::Misses).add(1),
        )
        .filter(cache_upstream::Column::Id.eq(upstream_id))
        .exec(db)
        .await;
}

async fn record_upstream_error(db: &DatabaseConnection, upstream_id: i64, err: &str) {
    let truncated: String = err.chars().take(1000).collect();
    let _ = CacheUpstream::update_many()
        .col_expr(
            cache_upstream::Column::Errors,
            Expr::col(cache_upstream::Column::Errors).add(1),
        )
        .col_expr(
            cache_upstream::Column::LastError,
            Expr::value(Some(truncated)),
        )
        .filter(cache_upstream::Column::Id.eq(upstream_id))
        .exec(db)
        .await;
}

/// Attempts pull-through fetch from enabled upstreams for `cache` in priority order.
pub(crate) async fn try_pull_through(
    state: &State,
    cache: &CacheModel,
    store_path_hash: &StorePathHash,
) -> ServerResult<bool> {
    let db = state.database().await?;
    let upstreams = CacheUpstream::find()
        .filter(cache_upstream::Column::CacheId.eq(cache.id))
        .filter(cache_upstream::Column::Enabled.eq(true))
        .filter(cache_upstream::Column::PullThrough.eq(true))
        .order_by_asc(cache_upstream::Column::Priority)
        .order_by_asc(cache_upstream::Column::Id)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    if upstreams.is_empty() {
        return Ok(false);
    }

    let client = upstream_http_client()?;
    for upstream in upstreams {
        match fetch_and_ingest_from_upstream(state, &client, cache, &upstream, store_path_hash)
            .await
        {
            FetchOutcome::Hit(_) => {
                record_upstream_hit(db, upstream.id).await;
                return Ok(true);
            }
            FetchOutcome::Miss => {
                record_upstream_miss(db, upstream.id).await;
            }
            FetchOutcome::Error(msg) => {
                tracing::warn!(
                    cache = %cache.name,
                    upstream_id = upstream.id,
                    upstream_url = %upstream.url,
                    error = %msg,
                    "Upstream pull-through fetch failed"
                );
                record_upstream_error(db, upstream.id, &msg).await;
            }
        }
    }

    Ok(false)
}

fn extract_store_path_hash(input: &str) -> ServerResult<StorePathHash> {
    let trimmed = input.trim();
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let hash_part = base.split_once('-').map(|(h, _)| h).unwrap_or(base);
    StorePathHash::new(hash_part.to_owned()).map_err(Into::into)
}

/// Pulls requested store paths (and optionally their transitive closure) from an upstream.
pub(crate) async fn run_prewarm(
    state: &State,
    cache: &CacheModel,
    upstream: &cache_upstream::Model,
    store_paths: Vec<String>,
    include_closure: bool,
) -> ServerResult<PrewarmJobStatus> {
    let db = state.database().await?;
    let client = upstream_http_client()?;
    let job_id = Uuid::new_v4().to_string();
    let started_at = Utc::now().to_rfc3339();

    let mut queue: VecDeque<StorePathHash> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut errors: Vec<String> = Vec::new();
    let requested = store_paths.len();

    for raw in store_paths {
        match extract_store_path_hash(&raw) {
            Ok(h) => {
                if visited.insert(h.as_str().to_owned()) {
                    queue.push_back(h);
                }
            }
            Err(e) => errors.push(format!("invalid store path {raw:?}: {e}")),
        }
    }

    let mut job = PrewarmJobStatus {
        job_id: job_id.clone(),
        cache: cache.name.clone(),
        upstream_id: upstream.id,
        upstream_url: upstream.url.clone(),
        status: "running".to_owned(),
        include_closure,
        requested,
        fetched: 0,
        already_cached: 0,
        failed: errors.len(),
        errors: errors.clone(),
        started_at,
        finished_at: None,
    };
    state.prewarm_jobs.put(job.clone());

    while let Some(hash) = queue.pop_front() {
        let existing = Object::find()
            .filter(object::Column::CacheId.eq(cache.id))
            .filter(object::Column::StorePathHash.eq(hash.as_str()))
            .one(db)
            .await
            .map_err(ServerError::database_error)?;

        if let Some(obj) = existing {
            job.already_cached += 1;
            if include_closure {
                for r in &obj.references.0 {
                    if let Ok(ref_hash) = extract_store_path_hash(r)
                        && visited.insert(ref_hash.as_str().to_owned())
                    {
                        queue.push_back(ref_hash);
                    }
                }
            }
            continue;
        }

        match fetch_and_ingest_from_upstream(state, &client, cache, upstream, &hash).await {
            FetchOutcome::Hit(info) => {
                record_upstream_hit(db, upstream.id).await;
                job.fetched += 1;
                if include_closure {
                    for r in &info.references {
                        if let Ok(ref_hash) = extract_store_path_hash(r)
                            && visited.insert(ref_hash.as_str().to_owned())
                        {
                            queue.push_back(ref_hash);
                        }
                    }
                }
            }
            FetchOutcome::Miss => {
                record_upstream_miss(db, upstream.id).await;
                job.failed += 1;
                job.errors
                    .push(format!("{}: not found on upstream", hash.as_str()));
            }
            FetchOutcome::Error(msg) => {
                record_upstream_error(db, upstream.id, &msg).await;
                job.failed += 1;
                job.errors.push(format!("{}: {msg}", hash.as_str()));
            }
        }
    }

    job.status = if job.failed == 0 {
        "completed".to_owned()
    } else if job.fetched > 0 || job.already_cached > 0 {
        "completed_with_errors".to_owned()
    } else {
        "failed".to_owned()
    };
    job.finished_at = Some(Utc::now().to_rfc3339());
    state.prewarm_jobs.put(job.clone());

    Ok(job)
}
