//! Nix Binary Cache server.
//!
//! This module implements the Nix Binary Cache API.
//!
//! The implementation is based on the specifications at <https://github.com/fzakaria/nix-http-binary-cache-api-spec>.

use std::collections::{BTreeMap, VecDeque};
use std::io::Error as IoError;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::anyhow;
use async_compression::tokio::bufread::{BrotliDecoder, XzDecoder, ZstdDecoder};
use axum::http;
use axum::{
    Json, Router,
    body::Body,
    extract::{Extension, Path},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use futures::TryStreamExt as _;
use futures::stream::BoxStream;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, BufReader};
use tokio_util::io::{ReaderStream, StreamReader};
use tracing::instrument;

use crate::server::core::cache::CacheName;
use crate::server::core::io::merge_chunks;
use crate::server::core::mime;
use crate::server::core::nix_store::StorePathHash;
use crate::server::database::BankDatabase;
use crate::server::database::entity::chunk::ChunkModel;
use crate::server::error::{ErrorKind, ServerResult};
use crate::server::narinfo::Compression;
use crate::server::nix_manifest;
use crate::server::storage::{Download, StorageBackend, StorageBackendImpl};
use crate::server::upstream;
use crate::server::{RequestState, State};

/// Nix cache information.
///
/// An example of a correct response is as follows:
///
/// ```text
/// StoreDir: /nix/store
/// WantMassQuery: 1
/// Priority: 40
/// ```
#[derive(Debug, Clone, Serialize)]
struct NixCacheInfo {
    /// Whether this binary cache supports bulk queries.
    #[serde(rename = "WantMassQuery")]
    want_mass_query: bool,

    /// The Nix store path this binary cache uses.
    #[serde(rename = "StoreDir")]
    store_dir: PathBuf,

    /// The priority of the binary cache.
    ///
    /// A lower number denotes a higher priority.
    /// <https://cache.nixos.org> has a priority of 40.
    #[serde(rename = "Priority")]
    priority: i32,
}

impl IntoResponse for NixCacheInfo {
    fn into_response(self) -> Response {
        match nix_manifest::to_string(&self) {
            Ok(body) => Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", mime::NIX_CACHE_INFO)
                .body(body)
                .unwrap()
                .into_response(),
            Err(e) => e.into_response(),
        }
    }
}

/// Gets information on a cache.
#[instrument(skip_all, fields(cache_name))]
async fn get_nix_cache_info(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path(cache_name): Path<CacheName>,
) -> ServerResult<NixCacheInfo> {
    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;

    req_state.set_public_cache(cache.is_public);

    let info = NixCacheInfo {
        want_mass_query: true,
        store_dir: cache.store_dir.into(),
        priority: cache.priority,
    };

    Ok(info)
}

/// Nix `.ls` NAR listing JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NarLsDocument {
    pub version: u32,
    pub root: NarLsNode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum NarLsNode {
    Regular {
        size: u64,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        executable: bool,
        #[serde(rename = "narOffset")]
        nar_offset: u64,
    },
    Symlink {
        target: String,
    },
    Directory {
        entries: BTreeMap<String, NarLsNode>,
    },
}

struct NarParser<R> {
    reader: R,
    offset: u64,
}

impl<R: AsyncRead + Unpin + Send> NarParser<R> {
    fn new(reader: R) -> Self {
        Self { reader, offset: 0 }
    }

    async fn read_u64(&mut self) -> ServerResult<u64> {
        let mut buf = [0u8; 8];
        self.reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| ErrorKind::RequestError(anyhow!("unexpected EOF in NAR stream: {e}")))?;
        self.offset = self.offset.saturating_add(8);
        Ok(u64::from_le_bytes(buf))
    }

    async fn skip_exact(&mut self, mut remaining: u64) -> ServerResult<()> {
        let mut scratch = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(scratch.len() as u64) as usize;
            self.reader
                .read_exact(&mut scratch[..want])
                .await
                .map_err(|e| {
                    ErrorKind::RequestError(anyhow!("unexpected EOF skipping NAR bytes: {e}"))
                })?;
            self.offset = self.offset.saturating_add(want as u64);
            remaining -= want as u64;
        }
        Ok(())
    }

    async fn read_str(&mut self) -> ServerResult<String> {
        const MAX_TOKEN_LEN: u64 = 64 * 1024;
        let len = self.read_u64().await?;
        if len > MAX_TOKEN_LEN {
            return Err(ErrorKind::RequestError(anyhow!("NAR token exceeds limit")).into());
        }
        let mut buf = vec![0u8; len as usize];
        self.reader
            .read_exact(&mut buf)
            .await
            .map_err(|e| ErrorKind::RequestError(anyhow!("unexpected EOF in NAR token: {e}")))?;
        self.offset = self.offset.saturating_add(len);
        let pad = (8 - (len % 8)) % 8;
        if pad > 0 {
            self.skip_exact(pad).await?;
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    async fn expect(&mut self, expected: &str) -> ServerResult<()> {
        let got = self.read_str().await?;
        if got != expected {
            return Err(ErrorKind::RequestError(anyhow!(
                "corrupt NAR stream: expected {expected:?}, got {got:?}"
            ))
            .into());
        }
        Ok(())
    }

    fn parse_node<'a>(
        &'a mut self,
        depth: usize,
    ) -> futures::future::BoxFuture<'a, ServerResult<NarLsNode>> {
        Box::pin(async move {
            if depth > 256 {
                return Err(
                    ErrorKind::RequestError(anyhow!("NAR directory depth exceeded")).into(),
                );
            }
            self.expect("(").await?;
            self.expect("type").await?;
            let kind = self.read_str().await?;
            match kind.as_str() {
                "regular" => {
                    let mut executable = false;
                    let mut tok = self.read_str().await?;
                    if tok == "executable" {
                        self.expect("").await?;
                        executable = true;
                        tok = self.read_str().await?;
                    }
                    if tok != "contents" {
                        return Err(ErrorKind::RequestError(anyhow!(
                            "corrupt NAR regular file: expected 'contents', got {tok:?}"
                        ))
                        .into());
                    }
                    let size = self.read_u64().await?;
                    let nar_offset = self.offset;
                    let pad = (8 - (size % 8)) % 8;
                    self.skip_exact(size.saturating_add(pad)).await?;
                    self.expect(")").await?;
                    Ok(NarLsNode::Regular {
                        size,
                        executable,
                        nar_offset,
                    })
                }
                "symlink" => {
                    self.expect("target").await?;
                    let target = self.read_str().await?;
                    self.expect(")").await?;
                    Ok(NarLsNode::Symlink { target })
                }
                "directory" => {
                    let mut entries = BTreeMap::new();
                    loop {
                        let tok = self.read_str().await?;
                        if tok == ")" {
                            break;
                        }
                        if tok != "entry" {
                            return Err(ErrorKind::RequestError(anyhow!(
                                "corrupt NAR directory: expected 'entry' or ')', got {tok:?}"
                            ))
                            .into());
                        }
                        self.expect("(").await?;
                        self.expect("name").await?;
                        let name = self.read_str().await?;
                        self.expect("node").await?;
                        let node = self.parse_node(depth + 1).await?;
                        self.expect(")").await?;
                        entries.insert(name, node);
                    }
                    Ok(NarLsNode::Directory { entries })
                }
                other => {
                    Err(ErrorKind::RequestError(anyhow!("unknown NAR node type {other:?}")).into())
                }
            }
        })
    }

    async fn parse_document(&mut self) -> ServerResult<NarLsDocument> {
        self.expect("nix-archive-1").await?;
        let root = self.parse_node(0).await?;
        Ok(NarLsDocument { version: 1, root })
    }
}

/// Parses a Nix NAR byte stream into its `.ls` JSON listing without unpacking to disk.
pub async fn parse_nar_ls<R: AsyncRead + Unpin + Send>(reader: R) -> ServerResult<NarLsDocument> {
    let mut parser = NarParser::new(reader);
    parser.parse_document().await
}

/// Gets various information on a store path hash.
///
/// `/:cache/:path`, which may be one of
/// - GET `/:cache/{storePathHash}.narinfo`
/// - HEAD `/:cache/{storePathHash}.narinfo`
/// - GET `/:cache/{storePathHash}.ls`
#[instrument(skip_all, fields(cache_name, path))]
async fn get_store_path_info(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, path)): Path<(CacheName, String)>,
) -> ServerResult<Response> {
    let components: Vec<&str> = path.splitn(2, '.').collect();

    if components.len() != 2 {
        return Err(ErrorKind::NotFound.into());
    }

    let ext = components[1];
    if ext != "narinfo" && ext != "ls" {
        return Err(ErrorKind::NotFound.into());
    }

    let store_path_hash = StorePathHash::new(components[0].to_string())?;

    tracing::debug!(
        "Received request for {}.{} in {:?}",
        store_path_hash.as_str(),
        ext,
        cache_name
    );

    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;

    req_state.set_public_cache(cache.is_public);

    if ext == "ls" {
        let (_object, _cache, nar, chunks) = match database
            .find_object_and_chunks_by_store_path_hash(&cache_name, &store_path_hash, true)
            .await
        {
            Ok(found) => found,
            Err(err) if matches!(err.kind(), ErrorKind::NoSuchObject) => {
                if upstream::try_pull_through(&state, &cache, &store_path_hash).await? {
                    database
                        .find_object_and_chunks_by_store_path_hash(
                            &cache_name,
                            &store_path_hash,
                            true,
                        )
                        .await?
                } else {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        };
        if chunks.iter().any(Option::is_none) {
            return Err(ErrorKind::IncompleteNar.into());
        }
        let compression: Compression = nar.compression.parse()?;
        let chunks: VecDeque<_> = chunks.into_iter().map(Option::unwrap).collect();
        let storage = state.storage().await?.clone();

        fn io_error<E: std::error::Error + Send + Sync + 'static>(e: E) -> IoError {
            IoError::other(e)
        }

        let streamer = move |chunk: ChunkModel, storage: Arc<StorageBackendImpl>| async move {
            match storage
                .download_file_db(&chunk.remote_file.0, true)
                .await
                .map_err(io_error)?
            {
                Download::Url(_) => Err(IoError::other("URLs not supported for NAR listing")),
                Download::AsyncRead(stream) => {
                    let buf = BufReader::new(stream);
                    let boxed: BoxStream<'static, Result<bytes::Bytes, IoError>> = match compression
                    {
                        Compression::None => Box::pin(ReaderStream::new(buf)),
                        Compression::Zstd => {
                            let mut dec = ZstdDecoder::new(buf);
                            dec.multiple_members(true);
                            Box::pin(ReaderStream::new(dec))
                        }
                        Compression::Xz => {
                            let mut dec = XzDecoder::new(buf);
                            dec.multiple_members(true);
                            Box::pin(ReaderStream::new(dec))
                        }
                        Compression::Brotli => Box::pin(ReaderStream::new(BrotliDecoder::new(buf))),
                        Compression::Bzip2 => {
                            return Err(IoError::other("bzip2 decompression is not supported"));
                        }
                    };
                    Ok(boxed)
                }
            }
        };

        let merged = merge_chunks(chunks, streamer, storage, 2);
        let reader = StreamReader::new(merged);
        let doc = parse_nar_ls(reader).await?;
        return Ok(Json(doc).into_response());
    }

    let (object, cache, nar, _) = match database
        .find_object_and_chunks_by_store_path_hash(&cache_name, &store_path_hash, false)
        .await
    {
        Ok(found) => found,
        Err(err) if matches!(err.kind(), ErrorKind::NoSuchObject) => {
            if upstream::try_pull_through(&state, &cache, &store_path_hash).await? {
                database
                    .find_object_and_chunks_by_store_path_hash(&cache_name, &store_path_hash, false)
                    .await?
            } else {
                return Err(err);
            }
        }
        Err(err) => return Err(err),
    };

    let chunks = if nar.num_chunks > 0 {
        database
            .find_object_and_chunks_by_store_path_hash(&cache_name, &store_path_hash, true)
            .await
            .map(|(_, _, _, c)| c)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut narinfo = object.to_nar_info_with_chunks(&nar, &chunks)?;

    if narinfo.signature().is_none() {
        let keypair = cache.keypair()?;
        narinfo.sign(&keypair)?;
    }

    Ok(narinfo.into_response())
}

/// Gets a NAR.
///
/// - GET `:cache/nar/{storePathHash}.nar`
///
/// Here we use the store path hash not the NAR hash or file hash
/// for better logging. In reality, the files are deduplicated by
/// content-addressing.
#[instrument(skip_all, fields(cache_name, path))]
async fn get_nar(
    Extension(state): Extension<State>,
    Extension(req_state): Extension<RequestState>,
    Path((cache_name, path)): Path<(CacheName, String)>,
) -> ServerResult<Response> {
    let components: Vec<&str> = path.splitn(2, '.').collect();

    if components.len() != 2 {
        return Err(ErrorKind::NotFound.into());
    }

    if components[1] != "nar" {
        return Err(ErrorKind::NotFound.into());
    }

    let store_path_hash = StorePathHash::new(components[0].to_string())?;

    tracing::debug!(
        "Received request for {}.nar in {:?}",
        store_path_hash.as_str(),
        cache_name
    );

    let database = state.database().await?;
    let cache = req_state
        .auth
        .auth_cache(database, &cache_name, |cache, permission| {
            permission.require_pull()?;
            Ok(cache)
        })
        .await?;

    req_state.set_public_cache(cache.is_public);

    let (object, _cache, _nar, chunks) = match database
        .find_object_and_chunks_by_store_path_hash(&cache_name, &store_path_hash, true)
        .await
    {
        Ok(found) => found,
        Err(err) if matches!(err.kind(), ErrorKind::NoSuchObject) => {
            if upstream::try_pull_through(&state, &cache, &store_path_hash).await? {
                database
                    .find_object_and_chunks_by_store_path_hash(&cache_name, &store_path_hash, true)
                    .await?
            } else {
                return Err(err);
            }
        }
        Err(err) => return Err(err),
    };

    // TODO: Fully kill chunk recovery
    if chunks.iter().any(Option::is_none) {
        // at least one of the chunks is missing :(
        return Err(ErrorKind::IncompleteNar.into());
    }

    database.bump_object_last_accessed(object.id).await?;

    if chunks.len() == 1 {
        // single chunk
        let chunk = chunks[0].as_ref().unwrap();
        let remote_file = &chunk.remote_file.0;
        let storage = state.storage().await?;
        match storage.download_file_db(remote_file, false).await? {
            Download::Url(url) => Ok(Redirect::temporary(&url).into_response()),
            Download::AsyncRead(stream) => {
                let stream = ReaderStream::new(stream).map_err(|e| {
                    tracing::error!(%e, "Stream error");
                    e
                });
                let body = Body::from_stream(stream);

                Ok((
                    [(
                        http::header::CONTENT_TYPE,
                        http::HeaderValue::from_static(mime::NAR),
                    )],
                    body,
                )
                    .into_response())
            }
        }
    } else {
        // reassemble NAR
        fn io_error<E: std::error::Error + Send + Sync + 'static>(e: E) -> IoError {
            IoError::other(e)
        }

        let streamer = |chunk: ChunkModel, storage: Arc<StorageBackendImpl>| async move {
            match storage
                .download_file_db(&chunk.remote_file.0, true)
                .await
                .map_err(io_error)?
            {
                Download::Url(_) => Err(IoError::other("URLs not supported for NAR reassembly")),
                Download::AsyncRead(stream) => {
                    let stream: BoxStream<_> = Box::pin(ReaderStream::new(stream));
                    Ok(stream)
                }
            }
        };

        let chunks: VecDeque<_> = chunks.into_iter().map(Option::unwrap).collect();
        let storage = state.storage().await?.clone();

        // TODO: Make num_prefetch configurable
        // The ideal size depends on the average chunk size
        let merged = merge_chunks(chunks, streamer, storage, 2).map_err(|e| {
            tracing::error!(%e, "Stream error");
            e
        });
        let body = Body::from_stream(merged);

        Ok((
            [(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static(mime::NAR),
            )],
            body,
        )
            .into_response())
    }
}

pub fn get_router() -> Router {
    Router::new()
        .route("/{cache}/nix-cache-info", get(get_nix_cache_info))
        .route("/{cache}/{path}", get(get_store_path_info))
        .route("/{cache}/nar/{path}", get(get_nar))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parse_nar_ls_reads_real_nar_fixture() {
        let raw = include_bytes!(
            "../core/nix_store/tests/nar/jk7c0acpcp03198jmzhr1ss783rq13p6-bank-test-no-deps.nar"
        );
        let doc = parse_nar_ls(std::io::Cursor::new(raw.as_slice()))
            .await
            .unwrap();
        assert_eq!(doc.version, 1);
        let json = serde_json::to_value(&doc).unwrap();
        assert_eq!(json["version"], 1);
        assert!(json["root"]["type"].is_string());
    }
}
