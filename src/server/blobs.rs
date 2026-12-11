//! Shared content-addressed blob storage, HTTP Range streaming, and artifact signing.

use std::collections::VecDeque;
use std::io::{Cursor, Error as IoError};
use std::path::{Component, Path};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::anyhow;
use async_compression::Level as CompressionLevel;
use async_compression::tokio::bufread::{ZstdDecoder, ZstdEncoder};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use chrono::Utc;
use futures::{StreamExt, TryStreamExt};
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::{Expr, OnConflict, Query as SeaQuery, Value as SeaValue};
use sea_orm::{ActiveValue::Set, ConnectionTrait, QueryOrder, TransactionTrait};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, BufReader};
use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;

use crate::server::State;
use crate::server::compression::{CompressionStream, CompressorFn};
use crate::server::config::{ArtifactCompression, CompressionType};
use crate::server::core::chunking::chunk_stream;
use crate::server::core::hash::Hash;
use crate::server::core::io::merge_chunks;
use crate::server::core::signing::{NixKeypair, NixPublicKey};
use crate::server::core::util::Finally;
use crate::server::database::entity::Json as DbJson;
use crate::server::database::entity::blob::{self, BlobModel, BlobState, Entity as Blob};
use crate::server::database::entity::blob_chunkref::{self, Entity as BlobChunkRef};
use crate::server::database::entity::cache_blob::{self, Entity as CacheBlob};
use crate::server::database::entity::chunk::{self, ChunkModel, ChunkState, Entity as Chunk};
use crate::server::database::entity::upload_session::{self, Entity as UploadSession};
use crate::server::database::{BankDatabase, BlobGuard, ChunkGuard};
use crate::server::error::{ErrorKind, ServerError, ServerResult};
use crate::server::narinfo::Compression;
use crate::server::storage::{Download, StorageBackend, StorageBackendImpl};

pub const MAX_ARTIFACT_PATH_LEN: usize = 512;
pub const MAX_CHUNKS_PER_UPLOAD_SESSION: usize = 4096;
pub const MAX_ACTIVE_UPLOAD_SESSIONS_PER_CACHE: u64 = 1024;
pub const MAX_BATCH_ITEMS: usize = 1000;
const MAX_STAGED_PART_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Metadata for a staged chunk in an `upload_session`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedChunk {
    pub chunk_id: i64,
    pub offset: i64,
    pub length: i64,
}

/// Validates a normalized relative artifact path inside a cache.
pub fn validate_artifact_path(path: &str) -> ServerResult<()> {
    if path.is_empty()
        || path.len() > MAX_ARTIFACT_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        return Err(ErrorKind::RequestError(anyhow!("invalid artifact path {path:?}")).into());
    }
    let mut segments = Vec::new();
    for s in path.split('/') {
        if s.is_empty() || s == "." || s == ".." {
            return Err(ErrorKind::RequestError(anyhow!(
                "artifact path must be normalized and relative: {path:?}"
            ))
            .into());
        }
        segments.push(s);
    }
    for comp in Path::new(path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(ErrorKind::RequestError(anyhow!(
                "artifact path must be normalized and relative: {path:?}"
            ))
            .into());
        }
    }
    if segments.is_empty() {
        return Err(ErrorKind::RequestError(anyhow!("empty artifact path")).into());
    }
    if matches!(
        segments[0],
        "nix-cache-info" | "bank-cache-info" | "nar" | "-"
    ) {
        return Err(ErrorKind::RequestError(anyhow!(
            "artifact path uses reserved prefix {:?}",
            segments[0]
        ))
        .into());
    }
    Ok(())
}

/// Validates a single safe URL path segment (owner, repo, tag, filename, channel, pin name).
pub fn validate_segment(seg: &str, label: &str) -> ServerResult<()> {
    if seg.is_empty()
        || seg.len() > 128
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.chars().any(char::is_control)
    {
        return Err(ErrorKind::RequestError(anyhow!("invalid {label}: {seg:?}")).into());
    }
    Ok(())
}

/// Validates a lowercase 64-character hex digest (SHA-256 or BLAKE3).
pub fn validate_hex64(value: &str, label: &str) -> ServerResult<String> {
    let lower = value.to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ErrorKind::RequestError(anyhow!("invalid {label} digest: {value:?}")).into());
    }
    Ok(lower)
}

/// Parses a strictly lowercase `sha256:<64-hex>` OCI digest and returns the 64-hex digest.
pub fn parse_sha256_digest(digest: &str) -> ServerResult<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| ErrorKind::RequestError(anyhow!("expected sha256:<hex> digest")))?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ErrorKind::RequestError(anyhow!(
            "invalid lowercase sha256 digest: {digest:?}"
        ))
        .into());
    }
    Ok(hex.to_owned())
}

/// Percent-encodes a single URL path segment (RFC 3986 unreserved characters left unencoded).
pub fn percent_encode_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Authorizes `(cache_id, blob_id)` in `cache_blob` idempotently.
/// Returns `Ok(true)` if the blob was already attached to this cache before this call.
pub async fn attach_blob_to_cache<C: ConnectionTrait>(
    db: &C,
    cache_id: i64,
    blob_id: i64,
) -> ServerResult<bool> {
    let inserted = CacheBlob::insert(cache_blob::ActiveModel {
        cache_id: Set(cache_id),
        blob_id: Set(blob_id),
    })
    .on_conflict(
        OnConflict::columns([cache_blob::Column::CacheId, cache_blob::Column::BlobId])
            .do_nothing()
            .to_owned(),
    )
    .exec_without_returning(db)
    .await
    .map_err(ServerError::database_error)?;
    Ok(inserted == 0)
}

/// Finds a valid blob matching `sha256` (and optional `compression`) authorized in `cache_id`.
pub async fn find_cache_blob_by_sha256(
    db: &DatabaseConnection,
    cache_id: i64,
    sha256: &str,
    compression: Option<&str>,
) -> ServerResult<Option<BlobModel>> {
    let in_cache = SeaQuery::select()
        .from(CacheBlob)
        .expr(Expr::col(cache_blob::Column::BlobId))
        .and_where(cache_blob::Column::CacheId.eq(cache_id))
        .to_owned();
    let mut q = Blob::find()
        .filter(blob::Column::Sha256.eq(sha256))
        .filter(blob::Column::State.eq(BlobState::Valid))
        .filter(blob::Column::Id.in_subquery(in_cache));
    if let Some(comp) = compression {
        q = q.filter(blob::Column::Compression.eq(comp));
    }
    q.one(db).await.map_err(ServerError::database_error)
}

/// Finds a valid blob matching `blake3` authorized in `cache_id`.
pub async fn find_cache_blob_by_blake3(
    db: &DatabaseConnection,
    cache_id: i64,
    blake3: &str,
) -> ServerResult<Option<BlobModel>> {
    let in_cache = SeaQuery::select()
        .from(CacheBlob)
        .expr(Expr::col(cache_blob::Column::BlobId))
        .and_where(cache_blob::Column::CacheId.eq(cache_id))
        .to_owned();
    Blob::find()
        .filter(blob::Column::Blake3.eq(blake3))
        .filter(blob::Column::State.eq(BlobState::Valid))
        .filter(blob::Column::Id.in_subquery(in_cache))
        .one(db)
        .await
        .map_err(ServerError::database_error)
}

/// Streams an HTTP upload part body into bounded staged chunks, enforcing remaining byte and chunk caps.
pub async fn stream_stage_body_chunks(
    state: &State,
    body: Body,
    compression: CompressionType,
    start_offset: u64,
    max_blob_size: u64,
    existing_chunk_count: usize,
) -> ServerResult<(Vec<(ChunkGuard, StagedChunk)>, u64)> {
    let remaining_bytes = max_blob_size.checked_sub(start_offset).ok_or_else(|| {
        ErrorKind::PayloadTooLarge(format!("upload exceeds max_blob_size ({max_blob_size})"))
    })?;
    let chunk_cap = state
        .config
        .chunking
        .max_size
        .clamp(64 * 1024, MAX_STAGED_PART_CHUNK_BYTES);

    let stream = body
        .into_data_stream()
        .map_err(|e| IoError::other(e.to_string()));
    let mut reader = StreamReader::new(stream);

    let mut staged_out: Vec<(ChunkGuard, StagedChunk)> = Vec::new();
    let mut buf = Vec::with_capacity(chunk_cap.min(256 * 1024));
    let mut scratch = vec![0u8; 64 * 1024];
    let mut read_total: u64 = 0;

    loop {
        let n = reader
            .read(&mut scratch)
            .await
            .map_err(ServerError::request_error)?;
        if n == 0 {
            break;
        }
        read_total = read_total.saturating_add(n as u64);
        if read_total > remaining_bytes {
            return Err(ErrorKind::PayloadTooLarge(format!(
                "upload exceeds max_blob_size ({max_blob_size})"
            ))
            .into());
        }
        let mut slice = &scratch[..n];
        while !slice.is_empty() {
            let space = chunk_cap - buf.len();
            let take = space.min(slice.len());
            buf.extend_from_slice(&slice[..take]);
            slice = &slice[take..];

            if buf.len() == chunk_cap {
                if existing_chunk_count + staged_out.len() >= MAX_CHUNKS_PER_UPLOAD_SESSION {
                    return Err(ErrorKind::PayloadTooLarge(format!(
                        "upload exceeds maximum of {MAX_CHUNKS_PER_UPLOAD_SESSION} chunks"
                    ))
                    .into());
                }
                let offset = start_offset + read_total - slice.len() as u64 - buf.len() as u64;
                let len = buf.len() as i64;
                let bytes = Bytes::from(std::mem::take(&mut buf));
                let (guard, _) = upload_raw_chunk(state, bytes, compression).await?;
                let chunk_id = guard.id;
                staged_out.push((
                    guard,
                    StagedChunk {
                        chunk_id,
                        offset: offset as i64,
                        length: len,
                    },
                ));
            }
        }
    }

    if !buf.is_empty() {
        if existing_chunk_count + staged_out.len() >= MAX_CHUNKS_PER_UPLOAD_SESSION {
            return Err(ErrorKind::PayloadTooLarge(format!(
                "upload exceeds maximum of {MAX_CHUNKS_PER_UPLOAD_SESSION} chunks"
            ))
            .into());
        }
        let offset = start_offset + read_total - buf.len() as u64;
        let len = buf.len() as i64;
        let bytes = Bytes::from(buf);
        let (guard, _) = upload_raw_chunk(state, bytes, compression).await?;
        let chunk_id = guard.id;
        staged_out.push((
            guard,
            StagedChunk {
                chunk_id,
                offset: offset as i64,
                length: len,
            },
        ));
    }

    Ok((staged_out, read_total))
}

/// Pins staged chunk holders in the database across resumable upload requests.
pub async fn pin_staged_chunk_holders(
    db: &DatabaseConnection,
    staged: &[StagedChunk],
) -> ServerResult<()> {
    use sea_orm::ExprTrait as _;
    for (idx, c) in staged.iter().enumerate() {
        let stmt = db.get_database_backend().build(
            &SeaQuery::update()
                .table(Chunk)
                .values([(
                    chunk::Column::HoldersCount,
                    Expr::col(chunk::Column::HoldersCount).add(SeaValue::Unsigned(Some(1))),
                )])
                .and_where(chunk::Column::Id.eq(c.chunk_id))
                .to_owned(),
        );
        if let Err(e) = db.execute_raw(stmt).await {
            release_staged_chunk_holders(db, &staged[..idx]).await;
            return Err(ServerError::database_error(e));
        }
    }
    Ok(())
}

/// Decrements database `holders_count` for staged chunks belonging to a claimed upload session.
pub async fn release_staged_chunk_holders(db: &DatabaseConnection, staged: &[StagedChunk]) {
    use sea_orm::ExprTrait as _;
    for c in staged {
        let stmt = db.get_database_backend().build(
            &SeaQuery::update()
                .table(Chunk)
                .values([(
                    chunk::Column::HoldersCount,
                    Expr::col(chunk::Column::HoldersCount).sub(SeaValue::Unsigned(Some(1))),
                )])
                .and_where(chunk::Column::Id.eq(c.chunk_id))
                .and_where(chunk::Column::HoldersCount.gt(0))
                .to_owned(),
        );
        let _ = db.execute_raw(stmt).await;
    }
}

/// Atomically claims and deletes an `upload_session` row matching its observed `bytes_received` and `chunks_json`.
/// Returns `Ok(true)` iff this caller deleted the row and now exclusively owns releasing its chunk holders.
pub async fn claim_and_delete_upload_session(
    db: &DatabaseConnection,
    session: &upload_session::Model,
) -> ServerResult<bool> {
    let res = UploadSession::delete_many()
        .filter(upload_session::Column::Id.eq(&session.id))
        .filter(upload_session::Column::CacheId.eq(session.cache_id))
        .filter(upload_session::Column::BytesReceived.eq(session.bytes_received))
        .filter(upload_session::Column::ChunksJson.eq(&session.chunks_json))
        .exec(db)
        .await
        .map_err(ServerError::database_error)?;
    Ok(res.rows_affected == 1)
}

/// Selects compression for a generic blob (`none` or `zstd`).
pub fn choose_compression(
    default: ArtifactCompression,
    requested: Option<&str>,
    filename: Option<&str>,
    content_type: Option<&str>,
    force_uncompressed: bool,
) -> ServerResult<CompressionType> {
    if force_uncompressed {
        return Ok(CompressionType::None);
    }
    if let Some(req) = requested {
        return match req.to_ascii_lowercase().as_str() {
            "none" | "raw" => Ok(CompressionType::None),
            "zstd" => Ok(CompressionType::Zstd),
            "auto" => Ok(auto_compression(filename, content_type)),
            other => Err(ErrorKind::InvalidCompressionType {
                name: other.to_owned(),
            }
            .into()),
        };
    }
    match default {
        ArtifactCompression::None => Ok(CompressionType::None),
        ArtifactCompression::Zstd => Ok(CompressionType::Zstd),
        ArtifactCompression::Auto => Ok(auto_compression(filename, content_type)),
    }
}

fn auto_compression(filename: Option<&str>, content_type: Option<&str>) -> CompressionType {
    if let Some(name) = filename {
        let lower = name.to_ascii_lowercase();
        for ext in [
            ".zst", ".zstd", ".gz", ".tgz", ".xz", ".txz", ".bz2", ".zip", ".whl", ".deb", ".rpm",
            ".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif", ".pdf", ".7z", ".lz4", ".br",
            ".mp4", ".mkv", ".webm", ".mp3", ".ogg", ".flac", ".aac", ".wasm",
        ] {
            if lower.ends_with(ext) {
                return CompressionType::None;
            }
        }
    }
    if let Some(ct) = content_type {
        let lower = ct.to_ascii_lowercase();
        if lower.contains("gzip")
            || lower.contains("zstd")
            || lower.contains("zip")
            || lower.contains("xz")
            || lower.starts_with("image/")
            || lower.starts_with("video/")
            || lower.starts_with("audio/")
        {
            return CompressionType::None;
        }
    }
    CompressionType::Zstd
}

/// Canonical signing payload for a named artifact.
pub fn artifact_signing_message(
    cache_name: &str,
    path: &str,
    sha256: &str,
    blake3: &str,
    size: i64,
) -> String {
    format!("bank-artifact-v1\n{cache_name}\n{path}\n{sha256}\n{blake3}\n{size}")
}

/// Signs artifact metadata with the cache's Ed25519 keypair.
pub fn sign_artifact(
    keypair_str: &str,
    cache_name: &str,
    path: &str,
    sha256: &str,
    blake3: &str,
    size: i64,
) -> ServerResult<String> {
    let keypair = NixKeypair::from_str(keypair_str)?;
    let msg = artifact_signing_message(cache_name, path, sha256, blake3, size);
    Ok(keypair.sign(msg.as_bytes()))
}

/// Verifies an artifact signature against a cache's canonical Ed25519 public key.
pub fn verify_artifact_signature(
    public_key_str: &str,
    signature: &str,
    cache_name: &str,
    path: &str,
    sha256: &str,
    blake3: &str,
    size: i64,
) -> anyhow::Result<()> {
    let pk = NixPublicKey::from_str(public_key_str)?;
    let msg = artifact_signing_message(cache_name, path, sha256, blake3, size);
    pk.verify(msg.as_bytes(), signature)?;
    Ok(())
}

/// Uploads a single raw chunk into the global `chunk` table with deduplication.
pub async fn upload_raw_chunk(
    state: &State,
    bytes: Bytes,
    compression_type: CompressionType,
) -> ServerResult<(ChunkGuard, bool)> {
    let db = state.database().await?;
    let compression: Compression = compression_type.into();
    let chunk_size = bytes.len();

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest: [u8; 32] = hasher.finalize().into();
    let given_hash = Hash::Sha256(digest);

    if let Some(existing) = db.find_and_lock_chunk(&given_hash, compression).await? {
        return Ok((existing, true));
    }

    let key = format!("{}.chunk", Uuid::new_v4());
    let backend = state.storage().await?;
    let remote_file = backend.make_db_reference(key.clone()).await?;
    let remote_file_id = remote_file.remote_file_id();
    let chunk_size_db = i64::try_from(chunk_size).map_err(ServerError::request_error)?;

    let chunk_id = Chunk::insert(chunk::ActiveModel {
        state: Set(ChunkState::PendingUpload),
        compression: Set(compression.to_string()),
        chunk_hash: Set(given_hash.to_typed_base16()),
        chunk_size: Set(chunk_size_db),
        remote_file: Set(DbJson(remote_file)),
        remote_file_id: Set(remote_file_id),
        created_at: Set(Utc::now()),
        ..Default::default()
    })
    .exec(db)
    .await
    .map_err(ServerError::database_error)?
    .last_insert_id;

    let cleanup = Finally::new({
        let db = db.clone();
        let backend = backend.clone();
        let key = key.clone();
        async move {
            let _ = backend.delete_file(key).await;
            let _ = Chunk::delete_by_id(chunk_id).exec(&db).await;
        }
    });

    let compressor = blob_compressor_fn(compression_type);
    let mut stream = CompressionStream::new(Cursor::new(bytes), compressor);
    backend
        .upload_file(key, stream.stream())
        .await
        .map_err(ServerError::storage_error)?;

    let (_, file_size) = stream.file_hash_and_size().unwrap();
    let (file_hash_bytes, _) = stream.file_hash_and_size().unwrap();
    let file_hash = Hash::Sha256((&file_hash_bytes[..]).try_into().unwrap());
    let file_size_db = i64::try_from(*file_size).map_err(ServerError::request_error)?;

    let chunk = Chunk::update(chunk::ActiveModel {
        id: Set(chunk_id),
        state: Set(ChunkState::Valid),
        file_hash: Set(Some(file_hash.to_typed_base16())),
        file_size: Set(Some(file_size_db)),
        holders_count: Set(1),
        ..Default::default()
    })
    .exec(db)
    .await
    .map_err(ServerError::database_error)?;

    cleanup.cancel();
    Ok((ChunkGuard::from_locked(db.clone(), chunk), false))
}

fn blob_compressor_fn<C>(compression_type: CompressionType) -> CompressorFn<C>
where
    C: AsyncBufRead + Unpin + Send + 'static,
{
    match compression_type {
        CompressionType::None => Box::new(|s| Box::new(s)),
        CompressionType::Zstd => {
            Box::new(|s| Box::new(ZstdEncoder::with_quality(s, CompressionLevel::Precise(3))))
        }
        _ => Box::new(|s| Box::new(s)),
    }
}

/// Options for ingesting a blob body stream.
#[derive(Debug, Default)]
pub struct IngestOptions {
    pub compression: Option<CompressionType>,
    pub expected_sha256: Option<String>,
    pub expected_blake3: Option<String>,
    pub expected_size: Option<u64>,
}

/// Ingests an HTTP body stream into the shared `blob` + `chunk` tables using FastCDC.
pub async fn ingest_body(
    state: &State,
    body: Body,
    opts: IngestOptions,
) -> ServerResult<(BlobGuard, bool)> {
    let compression_type = opts.compression.unwrap_or(CompressionType::None);
    let compression_str: Compression = compression_type.into();
    let db = state.database().await?;
    let max_size = state.config.artifacts.max_blob_size;

    let stream = body
        .into_data_stream()
        .map_err(|e| IoError::other(e.to_string()));
    let reader = StreamReader::new(stream);
    let chunking = &state.config.chunking;
    let use_cdc = chunking.nar_size_threshold > 0 && chunking.max_size >= chunking.min_size;

    let mut sha256_hasher = Sha256::new();
    let mut blake3_hasher = blake3::Hasher::new();
    let mut total_size: u64 = 0;
    let mut chunk_guards: Vec<(ChunkGuard, i64, i64)> = Vec::new();

    if use_cdc {
        let mut chunks = chunk_stream(
            reader,
            chunking.min_size,
            chunking.avg_size,
            chunking.max_size,
        );
        while let Some(part) = chunks.next().await {
            let bytes = part.map_err(ServerError::request_error)?;
            let offset = total_size as i64;
            let len = bytes.len() as u64;
            total_size = total_size.saturating_add(len);
            if total_size > max_size {
                return Err(ErrorKind::PayloadTooLarge(format!(
                    "blob exceeds maximum size of {max_size} bytes"
                ))
                .into());
            }
            sha256_hasher.update(&bytes);
            blake3_hasher.update(&bytes);
            let (guard, _) = upload_raw_chunk(state, bytes, compression_type).await?;
            chunk_guards.push((guard, offset, len as i64));
        }
    } else {
        let mut buf = Vec::new();
        let mut limited = reader.take(max_size.saturating_add(1));
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(ServerError::request_error)?;
        if buf.len() as u64 > max_size {
            return Err(ErrorKind::PayloadTooLarge(format!(
                "blob exceeds maximum size of {max_size} bytes"
            ))
            .into());
        }
        total_size = buf.len() as u64;
        sha256_hasher.update(&buf);
        blake3_hasher.update(&buf);
        if !buf.is_empty() {
            let (guard, _) = upload_raw_chunk(state, Bytes::from(buf), compression_type).await?;
            chunk_guards.push((guard, 0, total_size as i64));
        }
    }

    // Empty blob still stores a 0-byte chunk so chunk reassembly is uniform.
    if chunk_guards.is_empty() {
        let (guard, _) = upload_raw_chunk(state, Bytes::new(), compression_type).await?;
        chunk_guards.push((guard, 0, 0));
    }

    let sha256_hex = hex::encode(sha256_hasher.finalize());
    let blake3_hex = blake3_hasher.finalize().to_hex().to_string();

    if let Some(exp) = &opts.expected_sha256
        && *exp != sha256_hex
    {
        return Err(ErrorKind::RequestError(anyhow!(
            "SHA-256 mismatch: expected {exp}, got {sha256_hex}"
        ))
        .into());
    }
    if let Some(exp) = &opts.expected_blake3
        && *exp != blake3_hex
    {
        return Err(ErrorKind::RequestError(anyhow!(
            "BLAKE3 mismatch: expected {exp}, got {blake3_hex}"
        ))
        .into());
    }
    if let Some(exp) = opts.expected_size
        && exp != total_size
    {
        return Err(ErrorKind::RequestError(anyhow!(
            "size mismatch: expected {exp}, got {total_size}"
        ))
        .into());
    }

    if let Some(existing) = db
        .find_and_lock_blob(&sha256_hex, Some(compression_str.as_str()))
        .await?
    {
        return Ok((existing, true));
    }

    let blob_guard = commit_blob_record(
        db,
        &sha256_hex,
        &blake3_hex,
        total_size as i64,
        compression_str.as_str(),
        &chunk_guards,
    )
    .await?;

    Ok((blob_guard, false))
}

/// Commits a new `blob` + `blob_chunkref` set transactionally, handling concurrent races.
pub async fn commit_blob_record(
    db: &DatabaseConnection,
    sha256_hex: &str,
    blake3_hex: &str,
    total_size: i64,
    compression_str: &str,
    chunks: &[(ChunkGuard, i64, i64)],
) -> ServerResult<BlobGuard> {
    let txn = db.begin().await.map_err(ServerError::database_error)?;
    let inserted = Blob::insert(blob::ActiveModel {
        state: Set(BlobState::Valid),
        sha256: Set(sha256_hex.to_owned()),
        blake3: Set(blake3_hex.to_owned()),
        size: Set(total_size),
        compression: Set(compression_str.to_owned()),
        num_chunks: Set(chunks.len() as i32),
        holders_count: Set(1),
        created_at: Set(Utc::now()),
        ..Default::default()
    })
    .exec(&txn)
    .await;

    let blob_id = match inserted {
        Ok(res) => res.last_insert_id,
        Err(_) => {
            let _ = txn.rollback().await;
            if let Some(existing) = db
                .find_and_lock_blob(sha256_hex, Some(compression_str))
                .await?
            {
                return Ok(existing);
            }
            return Err(ErrorKind::DatabaseError(anyhow!("failed to commit blob")).into());
        }
    };

    for (seq, (guard, offset, length)) in chunks.iter().enumerate() {
        BlobChunkRef::insert(blob_chunkref::ActiveModel {
            blob_id: Set(blob_id),
            seq: Set(seq as i32),
            offset: Set(*offset),
            length: Set(*length),
            chunk_id: Set(Some(guard.id)),
            ..Default::default()
        })
        .exec(&txn)
        .await
        .map_err(ServerError::database_error)?;
    }

    let model = Blob::find_by_id(blob_id)
        .one(&txn)
        .await
        .map_err(ServerError::database_error)?
        .ok_or_else(|| ErrorKind::DatabaseError(anyhow!("committed blob missing")))?;
    txn.commit().await.map_err(ServerError::database_error)?;

    Ok(BlobGuard::from_locked(db.clone(), model))
}

/// Finalizes a resumable `upload_session` from its staged chunks into a verified `BlobGuard`.
pub async fn finalize_staged_chunks(
    state: &State,
    staged: &[StagedChunk],
    compression_str: &str,
    expected_sha256: Option<&str>,
    expected_blake3: Option<&str>,
    expected_size: Option<u64>,
) -> ServerResult<(BlobGuard, bool)> {
    let db = state.database().await?;
    let storage = state.storage().await?;
    let max_size = state.config.artifacts.max_blob_size;

    let mut sha256_hasher = Sha256::new();
    let mut blake3_hasher = blake3::Hasher::new();
    let mut total_size: u64 = 0;
    let mut guards: Vec<(ChunkGuard, i64, i64)> = Vec::new();
    let mut buf = vec![0u8; 65536];

    if staged.is_empty() {
        let empty_comp = if compression_str == "zstd" {
            CompressionType::Zstd
        } else {
            CompressionType::None
        };
        let (guard, _) = upload_raw_chunk(state, Bytes::new(), empty_comp).await?;
        guards.push((guard, 0, 0));
    } else {
        for item in staged {
            let model = Chunk::find_by_id(item.chunk_id)
                .one(db)
                .await
                .map_err(ServerError::database_error)?
                .ok_or_else(|| {
                    ErrorKind::RequestError(anyhow!("staged chunk {} missing", item.chunk_id))
                })?;

            let mut reader = match storage.download_file_db(&model.remote_file.0, true).await? {
                Download::AsyncRead(r) => r,
                Download::Url(_) => {
                    return Err(ErrorKind::StorageError(anyhow!(
                        "storage returned URL when stream requested"
                    ))
                    .into());
                }
            };

            let offset = total_size;
            let mut chunk_len: u64 = 0;
            if model.compression == "zstd" {
                let mut dec = ZstdDecoder::new(BufReader::new(reader));
                dec.multiple_members(true);
                loop {
                    let n = dec
                        .read(&mut buf)
                        .await
                        .map_err(ServerError::storage_error)?;
                    if n == 0 {
                        break;
                    }
                    chunk_len = chunk_len.saturating_add(n as u64);
                    total_size = total_size.saturating_add(n as u64);
                    if total_size > max_size {
                        return Err(ErrorKind::PayloadTooLarge(format!(
                            "blob exceeds maximum size of {max_size} bytes"
                        ))
                        .into());
                    }
                    sha256_hasher.update(&buf[..n]);
                    blake3_hasher.update(&buf[..n]);
                }
            } else {
                loop {
                    let n = reader
                        .read(&mut buf)
                        .await
                        .map_err(ServerError::storage_error)?;
                    if n == 0 {
                        break;
                    }
                    chunk_len = chunk_len.saturating_add(n as u64);
                    total_size = total_size.saturating_add(n as u64);
                    if total_size > max_size {
                        return Err(ErrorKind::PayloadTooLarge(format!(
                            "blob exceeds maximum size of {max_size} bytes"
                        ))
                        .into());
                    }
                    sha256_hasher.update(&buf[..n]);
                    blake3_hasher.update(&buf[..n]);
                }
            }

            // Acquire a fresh ChunkGuard so holders_count stays balanced.
            let hash = Hash::from_typed(&model.chunk_hash)?;
            let comp = Compression::from_str(&model.compression)?;
            let guard = db
                .find_and_lock_chunk(&hash, comp)
                .await?
                .ok_or_else(|| ErrorKind::StorageError(anyhow!("staged chunk disappeared")))?;
            guards.push((guard, offset as i64, chunk_len as i64));
        }
    }

    let sha256_hex = hex::encode(sha256_hasher.finalize());
    let blake3_hex = blake3_hasher.finalize().to_hex().to_string();

    if let Some(exp) = expected_sha256
        && exp != sha256_hex
    {
        return Err(ErrorKind::RequestError(anyhow!(
            "SHA-256 mismatch: expected {exp}, got {sha256_hex}"
        ))
        .into());
    }
    if let Some(exp) = expected_blake3
        && exp != blake3_hex
    {
        return Err(ErrorKind::RequestError(anyhow!(
            "BLAKE3 mismatch: expected {exp}, got {blake3_hex}"
        ))
        .into());
    }
    if let Some(exp) = expected_size
        && exp != total_size
    {
        return Err(ErrorKind::RequestError(anyhow!(
            "size mismatch: expected {exp}, got {total_size}"
        ))
        .into());
    }

    if let Some(existing) = db
        .find_and_lock_blob(&sha256_hex, Some(compression_str))
        .await?
    {
        return Ok((existing, true));
    }

    let guard = commit_blob_record(
        db,
        &sha256_hex,
        &blake3_hex,
        total_size as i64,
        compression_str,
        &guards,
    )
    .await?;
    Ok((guard, false))
}

/// Inclusive byte range `[start, end]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

/// Parses a single HTTP `Range: bytes=...` header value against `total` bytes.
pub fn parse_http_range(header_val: &str, total: u64) -> ServerResult<Option<ByteRange>> {
    let Some(spec) = header_val.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    if spec.contains(',') {
        // Multi-range not supported; fall back to full representation per RFC 9110.
        return Ok(None);
    }
    if total == 0 {
        return Err(ErrorKind::RangeNotSatisfiable { total }.into());
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return Err(ErrorKind::RangeNotSatisfiable { total }.into());
    };
    if start_s.is_empty() {
        let suffix: u64 = end_s
            .parse()
            .map_err(|_| ErrorKind::RangeNotSatisfiable { total })?;
        if suffix == 0 {
            return Err(ErrorKind::RangeNotSatisfiable { total }.into());
        }
        let start = total.saturating_sub(suffix);
        return Ok(Some(ByteRange {
            start,
            end: total - 1,
        }));
    }
    let start: u64 = start_s
        .parse()
        .map_err(|_| ErrorKind::RangeNotSatisfiable { total })?;
    if start >= total {
        return Err(ErrorKind::RangeNotSatisfiable { total }.into());
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        let parsed: u64 = end_s
            .parse()
            .map_err(|_| ErrorKind::RangeNotSatisfiable { total })?;
        if parsed < start {
            return Err(ErrorKind::RangeNotSatisfiable { total }.into());
        }
        parsed.min(total - 1)
    };
    Ok(Some(ByteRange { start, end }))
}

/// Loads all ordered `(blob_chunkref, chunk)` rows for a blob.
pub async fn load_blob_chunks(
    db: &DatabaseConnection,
    blob_id: i64,
) -> ServerResult<Vec<(blob_chunkref::Model, ChunkModel)>> {
    let refs = BlobChunkRef::find()
        .filter(blob_chunkref::Column::BlobId.eq(blob_id))
        .order_by_asc(blob_chunkref::Column::Seq)
        .all(db)
        .await
        .map_err(ServerError::database_error)?;

    let mut out = Vec::with_capacity(refs.len());
    for r in refs {
        let cid = r.chunk_id.ok_or(ErrorKind::IncompleteNar)?;
        let chunk = Chunk::find_by_id(cid)
            .one(db)
            .await
            .map_err(ServerError::database_error)?
            .ok_or(ErrorKind::IncompleteNar)?;
        out.push((r, chunk));
    }
    Ok(out)
}

/// Coerces active browser MIME types to `application/octet-stream`.
pub fn sanitize_download_content_type(content_type: &str) -> &str {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    if media_type.eq_ignore_ascii_case("text/html")
        || media_type.eq_ignore_ascii_case("image/svg+xml")
        || media_type.eq_ignore_ascii_case("application/xhtml+xml")
        || media_type.eq_ignore_ascii_case("text/javascript")
        || media_type.eq_ignore_ascii_case("application/javascript")
        || media_type.eq_ignore_ascii_case("application/ecmascript")
        || media_type.eq_ignore_ascii_case("text/ecmascript")
        || media_type.eq_ignore_ascii_case("application/xml")
        || media_type.eq_ignore_ascii_case("text/xml")
    {
        "application/octet-stream"
    } else {
        content_type
    }
}

/// Builds a safe `Content-Disposition: attachment` header value.
pub fn safe_content_disposition(filename: Option<&str>) -> HeaderValue {
    if let Some(raw) = filename {
        let sanitized: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
            .take(128)
            .collect();
        if !sanitized.is_empty()
            && sanitized != "."
            && sanitized != ".."
            && let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"{sanitized}\""))
        {
            return hv;
        }
    }
    HeaderValue::from_static("attachment")
}

fn accepts_zstd_encoding(req_headers: &HeaderMap) -> bool {
    req_headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ae| {
            ae.split(',').any(|entry| {
                let mut parts = entry.split(';');
                let enc = parts.next().unwrap_or("").trim();
                if !enc.eq_ignore_ascii_case("zstd") {
                    return false;
                }
                for param in parts {
                    if let Some((k, v)) = param.split_once('=')
                        && k.trim().eq_ignore_ascii_case("q")
                        && v.trim().parse::<f32>().ok() == Some(0.0)
                    {
                        return false;
                    }
                }
                true
            })
        })
}

fn append_vary(headers: &mut HeaderMap, token: &str) {
    if let Some(existing) = headers.get(header::VARY).and_then(|v| v.to_str().ok()) {
        if existing
            .split(',')
            .any(|p| p.trim().eq_ignore_ascii_case(token))
        {
            return;
        }
        let merged = format!("{existing}, {token}");
        if let Ok(hv) = HeaderValue::from_str(&merged) {
            headers.insert(header::VARY, hv);
        }
    } else if let Ok(hv) = HeaderValue::from_str(token) {
        headers.insert(header::VARY, hv);
    }
}

fn if_none_match_matches(req_headers: &HeaderMap, etag: &str) -> bool {
    req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| {
            let trimmed = inm.trim();
            trimmed == "*" || trimmed.split(',').any(|candidate| candidate.trim() == etag)
        })
}

fn build_redirect_response(url: &str, base_headers: &HeaderMap) -> ServerResult<Response> {
    let loc = HeaderValue::from_str(url).map_err(ServerError::storage_error)?;
    let mut headers = HeaderMap::new();
    headers.insert(header::LOCATION, loc);
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );

    let is_private = base_headers
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|cc| cc.to_ascii_lowercase().contains("private"))
        || base_headers
            .get(header::VARY)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(',')
                    .any(|p| p.trim().eq_ignore_ascii_case("authorization"))
            });
    if is_private {
        headers.insert(header::VARY, HeaderValue::from_static("Authorization"));
    }

    for name in [
        HeaderName::from_static("x-bank-signature"),
        HeaderName::from_static("x-checksum-sha256"),
        HeaderName::from_static("x-checksum-blake3"),
        header::ETAG,
        HeaderName::from_static("docker-distribution-api-version"),
        HeaderName::from_static("docker-content-digest"),
    ] {
        if let Some(val) = base_headers.get(&name) {
            headers.insert(name, val.clone());
        }
    }

    Ok((StatusCode::TEMPORARY_REDIRECT, headers).into_response())
}

/// Serves a stored `BlobModel` over HTTP (`GET`/`HEAD`, `ETag`, `If-None-Match`, `Range`, S3 redirect).
#[allow(clippy::too_many_arguments)]
pub async fn serve_blob(
    state: &State,
    blob: &BlobModel,
    method: &Method,
    req_headers: &HeaderMap,
    content_type: &str,
    download_filename: Option<&str>,
    extra_headers: Vec<(HeaderName, String)>,
    allow_redirect: bool,
) -> ServerResult<Response> {
    let total = blob.size.max(0) as u64;
    let is_uncompressed = blob.compression == "none";
    let safe_ct = sanitize_download_content_type(content_type);

    let range = match req_headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(r) => parse_http_range(r, total)?,
        None => None,
    };
    let serve_zstd_encoded =
        blob.compression == "zstd" && accepts_zstd_encoding(req_headers) && range.is_none();
    let etag = if serve_zstd_encoded {
        format!("\"sha256:{}-zstd\"", blob.sha256)
    } else {
        format!("\"sha256:{}\"", blob.sha256)
    };

    let mut base_headers = HeaderMap::new();
    base_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(safe_ct)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    base_headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    base_headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    base_headers.insert(
        header::CONTENT_DISPOSITION,
        safe_content_disposition(download_filename),
    );
    if let Ok(v) = HeaderValue::from_str(&etag) {
        base_headers.insert(header::ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(&blob.sha256) {
        base_headers.insert(HeaderName::from_static("x-checksum-sha256"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&blob.blake3) {
        base_headers.insert(HeaderName::from_static("x-checksum-blake3"), v);
    }
    base_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    for (k, v) in extra_headers {
        if let Ok(hv) = HeaderValue::from_str(&v) {
            base_headers.insert(k, hv);
        }
    }
    if blob.compression == "zstd" {
        append_vary(&mut base_headers, "Accept-Encoding");
    }
    if serve_zstd_encoded {
        base_headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("zstd"));
    }

    if if_none_match_matches(req_headers, &etag) {
        return Ok((StatusCode::NOT_MODIFIED, base_headers).into_response());
    }

    if *method == Method::HEAD {
        if let Some(r) = range {
            let len = r.end - r.start + 1;
            let content_range =
                HeaderValue::from_str(&format!("bytes {}-{}/{total}", r.start, r.end))
                    .map_err(ServerError::request_error)?;
            base_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
            base_headers.insert(header::CONTENT_RANGE, content_range);
            return Ok((StatusCode::PARTIAL_CONTENT, base_headers).into_response());
        }
        if !serve_zstd_encoded {
            base_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(total));
        }
        return Ok((StatusCode::OK, base_headers).into_response());
    }

    let db = state.database().await?;
    let storage = state.storage().await?;
    let pairs = load_blob_chunks(db, blob.id).await?;
    if pairs.is_empty() {
        return Err(ErrorKind::IncompleteNar.into());
    }

    if let Some(r) = range {
        let len = r.end - r.start + 1;
        let content_range = HeaderValue::from_str(&format!("bytes {}-{}/{total}", r.start, r.end))
            .map_err(ServerError::request_error)?;
        base_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        base_headers.insert(header::CONTENT_RANGE, content_range);
        if is_uncompressed {
            let body = stream_uncompressed_range(storage.clone(), pairs, r).await?;
            return Ok((StatusCode::PARTIAL_CONTENT, base_headers, body).into_response());
        }
        let body = stream_zstd_range(storage.clone(), pairs, r).await?;
        return Ok((StatusCode::PARTIAL_CONTENT, base_headers, body).into_response());
    }

    if is_uncompressed && pairs.len() == 1 {
        let (_, chunk) = pairs.into_iter().next().unwrap();
        let download = storage
            .download_file_db(&chunk.remote_file.0, !allow_redirect)
            .await?;
        return match download {
            Download::Url(url) => build_redirect_response(&url, &base_headers),
            Download::AsyncRead(reader) => {
                base_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(total));
                let body = Body::from_stream(ReaderStream::new(reader));
                Ok((StatusCode::OK, base_headers, body).into_response())
            }
        };
    }

    let chunks: VecDeque<ChunkModel> = pairs.into_iter().map(|(_, c)| c).collect();
    let merged = merge_blob_chunks(chunks, storage.clone());

    if blob.compression == "zstd" {
        if serve_zstd_encoded {
            let body = Body::from_stream(merged);
            return Ok((StatusCode::OK, base_headers, body).into_response());
        }
        let mut dec = ZstdDecoder::new(BufReader::new(StreamReader::new(merged)));
        dec.multiple_members(true);
        base_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(total));
        let body = Body::from_stream(ReaderStream::new(dec));
        return Ok((StatusCode::OK, base_headers, body).into_response());
    }

    base_headers.insert(header::CONTENT_LENGTH, HeaderValue::from(total));
    let body = Body::from_stream(merged);
    Ok((StatusCode::OK, base_headers, body).into_response())
}

fn merge_blob_chunks(
    chunks: VecDeque<ChunkModel>,
    storage: Arc<StorageBackendImpl>,
) -> impl futures::Stream<Item = Result<Bytes, IoError>> + Send + 'static {
    let streamer = |chunk: ChunkModel, storage: Arc<StorageBackendImpl>| async move {
        let download = storage
            .download_file_db(&chunk.remote_file.0, true)
            .await
            .map_err(|e| IoError::other(e.to_string()))?;
        match download {
            Download::AsyncRead(stream) => Ok(Box::pin(ReaderStream::new(stream))
                as futures::stream::BoxStream<'static, Result<Bytes, IoError>>),
            Download::Url(_) => Err(IoError::other("storage returned URL instead of stream")),
        }
    };
    merge_chunks(chunks, streamer, storage, 2)
}

fn select_overlapping_chunks(
    pairs: Vec<(blob_chunkref::Model, ChunkModel)>,
    range: ByteRange,
) -> Vec<(ChunkModel, u64, u64)> {
    let mut selected = Vec::new();
    for (cref, chunk) in pairs {
        let c_start = cref.offset.max(0) as u64;
        let c_len = cref.length.max(0) as u64;
        if c_len == 0 {
            continue;
        }
        let c_end = c_start + c_len - 1;
        if c_end < range.start || c_start > range.end {
            continue;
        }
        let skip = range.start.saturating_sub(c_start);
        let take_end = range.end.min(c_end);
        let take = take_end - (c_start + skip) + 1;
        selected.push((chunk, skip, take));
    }
    selected
}

async fn stream_zstd_range(
    storage: Arc<StorageBackendImpl>,
    pairs: Vec<(blob_chunkref::Model, ChunkModel)>,
    range: ByteRange,
) -> ServerResult<Body> {
    let selected = select_overlapping_chunks(pairs, range);

    let stream: futures::stream::BoxStream<'static, Result<Bytes, IoError>> =
        Box::pin(async_stream::try_stream! {
            for (chunk, skip, mut remaining) in selected {
                let download = storage
                    .download_file_db(&chunk.remote_file.0, true)
                    .await
                    .map_err(|e| IoError::other(e.to_string()))?;
                let raw_reader: Box<dyn AsyncRead + Unpin + Send> = match download {
                    Download::AsyncRead(r) => r,
                    Download::Url(_) => {
                        Err(IoError::other("storage returned URL for range stream"))?;
                        unreachable!();
                    }
                };
                let mut reader: Box<dyn AsyncRead + Unpin + Send> = if chunk.compression == "zstd" {
                    let mut dec = ZstdDecoder::new(BufReader::new(raw_reader));
                    dec.multiple_members(true);
                    Box::new(dec)
                } else {
                    raw_reader
                };

                if skip > 0 {
                    let mut to_discard = skip;
                    let mut scratch = [0u8; 8192];
                    while to_discard > 0 {
                        let want = (to_discard as usize).min(scratch.len());
                        let n = reader.read(&mut scratch[..want]).await?;
                        if n == 0 {
                            break;
                        }
                        to_discard -= n as u64;
                    }
                }
                let mut buf = vec![0u8; 65536];
                while remaining > 0 {
                    let want = (remaining as usize).min(buf.len());
                    let n = reader.read(&mut buf[..want]).await?;
                    if n == 0 {
                        break;
                    }
                    remaining -= n as u64;
                    yield Bytes::copy_from_slice(&buf[..n]);
                }
            }
        });

    Ok(Body::from_stream(stream))
}

async fn stream_uncompressed_range(
    storage: Arc<StorageBackendImpl>,
    pairs: Vec<(blob_chunkref::Model, ChunkModel)>,
    range: ByteRange,
) -> ServerResult<Body> {
    let selected = select_overlapping_chunks(pairs, range);

    let stream: futures::stream::BoxStream<'static, Result<Bytes, IoError>> =
        Box::pin(async_stream::try_stream! {
            for (chunk, skip, mut remaining) in selected {
                let download = storage
                    .download_file_db(&chunk.remote_file.0, true)
                    .await
                    .map_err(|e| IoError::other(e.to_string()))?;
                let mut reader: Box<dyn AsyncRead + Unpin + Send> = match download {
                    Download::AsyncRead(r) => r,
                    Download::Url(_) => {
                        Err(IoError::other("storage returned URL for range stream"))?;
                        unreachable!();
                    }
                };
                if skip > 0 {
                    let mut to_discard = skip;
                    let mut scratch = [0u8; 8192];
                    while to_discard > 0 {
                        let want = (to_discard as usize).min(scratch.len());
                        let n = reader.read(&mut scratch[..want]).await?;
                        if n == 0 {
                            break;
                        }
                        to_discard -= n as u64;
                    }
                }
                let mut buf = vec![0u8; 65536];
                while remaining > 0 {
                    let want = (remaining as usize).min(buf.len());
                    let n = reader.read(&mut buf[..want]).await?;
                    if n == 0 {
                        break;
                    }
                    remaining -= n as u64;
                    yield Bytes::copy_from_slice(&buf[..n]);
                }
            }
        });

    Ok(Body::from_stream(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_path_validation_blocks_traversal_and_reserved() {
        assert!(validate_artifact_path("releases/team/app/v1.0/app.tar.gz").is_ok());
        assert!(validate_artifact_path("a").is_ok());
        for bad in [
            "",
            "/leading",
            "trailing/",
            "../escape",
            "a/../b",
            "a/./b",
            "a\\b",
            "nix-cache-info",
            "bank-cache-info",
            "nar/abc.nar",
            "-/pins/foo",
            "bad\nname",
        ] {
            assert!(
                validate_artifact_path(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn http_range_parsing_handles_standard_suffix_and_bounds() {
        assert_eq!(
            parse_http_range("bytes=0-9", 100).unwrap(),
            Some(ByteRange { start: 0, end: 9 })
        );
        assert_eq!(
            parse_http_range("bytes=50-", 100).unwrap(),
            Some(ByteRange { start: 50, end: 99 })
        );
        assert_eq!(
            parse_http_range("bytes=-10", 100).unwrap(),
            Some(ByteRange { start: 90, end: 99 })
        );
        assert_eq!(
            parse_http_range("bytes=90-500", 100).unwrap(),
            Some(ByteRange { start: 90, end: 99 })
        );
        assert!(parse_http_range("bytes=100-110", 100).is_err());
        assert!(parse_http_range("bytes=50-10", 100).is_err());
        assert!(parse_http_range("bytes=0-0", 0).is_err());
    }

    #[test]
    fn ed25519_artifact_signature_roundtrip() {
        let kp = NixKeypair::generate("bank-test").unwrap();
        let kp_s = kp.export_keypair();
        let pk_s = kp.export_public_key();
        let sha = "a".repeat(64);
        let b3 = "b".repeat(64);
        let sig = sign_artifact(&kp_s, "releases", "app/v1/bin", &sha, &b3, 42).unwrap();
        verify_artifact_signature(&pk_s, &sig, "releases", "app/v1/bin", &sha, &b3, 42).unwrap();
        assert!(
            verify_artifact_signature(&pk_s, &sig, "releases", "app/v1/bin", &sha, &b3, 43)
                .is_err()
        );
    }

    #[test]
    fn download_mime_sanitization_and_content_disposition() {
        for dangerous in [
            "text/html",
            "text/html; charset=utf-8",
            "IMAGE/SVG+XML",
            "application/xhtml+xml",
            "text/javascript",
            "application/javascript; charset=utf-8",
            "application/xml",
            "text/xml",
        ] {
            assert_eq!(
                sanitize_download_content_type(dangerous),
                "application/octet-stream",
                "should coerce {dangerous:?}"
            );
        }
        assert_eq!(
            sanitize_download_content_type("application/json"),
            "application/json"
        );
        assert_eq!(
            safe_content_disposition(Some("app-1.0.tar.gz"))
                .to_str()
                .unwrap(),
            "attachment; filename=\"app-1.0.tar.gz\""
        );
        assert_eq!(
            safe_content_disposition(Some("\"evil\"\r\n"))
                .to_str()
                .unwrap(),
            "attachment; filename=\"evil\""
        );
        assert_eq!(
            safe_content_disposition(Some("..")).to_str().unwrap(),
            "attachment"
        );
        assert_eq!(
            safe_content_disposition(None).to_str().unwrap(),
            "attachment"
        );
    }

    #[test]
    fn auto_compression_uses_zstd_for_compressible_and_skips_precompressed() {
        assert_eq!(
            auto_compression(Some("report.txt"), Some("text/plain")),
            CompressionType::Zstd
        );
        assert_eq!(
            auto_compression(Some("archive.tar"), Some("application/x-tar")),
            CompressionType::Zstd
        );
        assert_eq!(auto_compression(None, None), CompressionType::Zstd);
        for precompressed in [
            "a.gz", "a.zst", "a.xz", "a.zip", "a.png", "a.jpg", "a.mp4", "a.wasm",
        ] {
            assert_eq!(
                auto_compression(Some(precompressed), None),
                CompressionType::None,
                "should skip compression for {precompressed}"
            );
        }
    }

    #[test]
    fn redirect_response_attaches_safe_metadata_headers() {
        let mut private_base = HeaderMap::new();
        private_base.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=31536000, immutable"),
        );
        private_base.insert(header::VARY, HeaderValue::from_static("Authorization"));
        private_base.insert(header::ETAG, HeaderValue::from_static("\"sha256:abcd\""));
        private_base.insert(
            HeaderName::from_static("x-bank-signature"),
            HeaderValue::from_static("cache:sig"),
        );
        private_base.insert(
            HeaderName::from_static("x-checksum-sha256"),
            HeaderValue::from_static("abcd"),
        );
        private_base.insert(
            HeaderName::from_static("x-checksum-blake3"),
            HeaderValue::from_static("1234"),
        );
        private_base.insert(
            HeaderName::from_static("docker-distribution-api-version"),
            HeaderValue::from_static("registry/2.0"),
        );
        private_base.insert(
            HeaderName::from_static("docker-content-digest"),
            HeaderValue::from_static("sha256:abcd"),
        );

        let resp = build_redirect_response("https://s3.example/presigned", &private_base).unwrap();
        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            resp.headers()[header::LOCATION],
            "https://s3.example/presigned"
        );
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(resp.headers()[header::VARY], "Authorization");
        assert_eq!(resp.headers()["x-bank-signature"], "cache:sig");
        assert_eq!(resp.headers()["x-checksum-sha256"], "abcd");
        assert_eq!(resp.headers()["x-checksum-blake3"], "1234");
        assert_eq!(resp.headers()[header::ETAG], "\"sha256:abcd\"");
        assert_eq!(
            resp.headers()["docker-distribution-api-version"],
            "registry/2.0"
        );
        assert_eq!(resp.headers()["docker-content-digest"], "sha256:abcd");

        let mut public_base = HeaderMap::new();
        public_base.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
        public_base.insert(header::ETAG, HeaderValue::from_static("\"sha256:abcd\""));
        let pub_resp =
            build_redirect_response("https://s3.example/presigned", &public_base).unwrap();
        assert_eq!(pub_resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            pub_resp.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert!(pub_resp.headers().get(header::VARY).is_none());
    }
}
