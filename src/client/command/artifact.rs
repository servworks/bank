use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::client::api::ApiClient;
use crate::client::cache::CacheRef;
use crate::client::cli::Opts;
use crate::client::config::Config;
use crate::server::blobs::verify_artifact_signature;

/// Manage generic files and CI artifacts in a Bank cache.
#[derive(Debug, Parser)]
pub struct ArtifactCmd {
    #[clap(subcommand)]
    command: ArtifactAction,
}

#[derive(Debug, Subcommand)]
enum ArtifactAction {
    /// Upload a local file as a named artifact (with automatic 0-byte CAS dedup).
    Push {
        cache: CacheRef,
        remote_path: String,
        local_file: PathBuf,
        #[clap(long)]
        content_type: Option<String>,
        #[clap(long)]
        repo: Option<String>,
        #[clap(long = "ref")]
        git_ref: Option<String>,
        #[clap(long)]
        platform: Option<String>,
        #[clap(long)]
        immutable: bool,
        #[clap(long)]
        replace: bool,
        #[clap(long)]
        ttl: Option<String>,
        #[clap(long)]
        compression: Option<String>,
        #[clap(long = "meta", value_name = "KEY=VAL")]
        meta: Vec<String>,
    },
    /// Download a named artifact atomically, optionally verifying its Ed25519 signature.
    Pull {
        cache: CacheRef,
        remote_path: String,
        #[clap(short = 'o', long)]
        output: Option<PathBuf>,
        #[clap(long)]
        verify: bool,
        /// Pinned Ed25519 cache public key (`<name>:<base64>`) for `--verify`.
        #[clap(long)]
        public_key: Option<String>,
    },
    /// List artifacts in a cache.
    Ls {
        cache: CacheRef,
        prefix: Option<String>,
        #[clap(long)]
        repo: Option<String>,
        #[clap(long = "ref")]
        git_ref: Option<String>,
        #[clap(long)]
        kind: Option<String>,
        #[clap(long)]
        platform: Option<String>,
    },
    /// Show metadata and signature for an artifact.
    Info {
        cache: CacheRef,
        remote_path: String,
    },
    /// Edit mutable metadata on an artifact without re-uploading bytes.
    Edit {
        cache: CacheRef,
        remote_path: String,
        #[clap(long)]
        platform: Option<String>,
        #[clap(long)]
        kind: Option<String>,
        #[clap(long)]
        content_type: Option<String>,
        #[clap(long)]
        ttl: Option<String>,
        #[clap(long)]
        ttl_secs: Option<u64>,
        #[clap(long)]
        expires_at: Option<String>,
        #[clap(long)]
        immutable: Option<bool>,
        #[clap(long)]
        metadata: Option<String>,
    },
    /// Mark an artifact as yanked with an optional reason.
    Yank {
        cache: CacheRef,
        remote_path: String,
        #[clap(long)]
        reason: Option<String>,
    },
    /// Clear the yanked flag on an artifact.
    Unyank {
        cache: CacheRef,
        remote_path: String,
    },
    /// Delete a named artifact (requires delete permission).
    Rm {
        cache: CacheRef,
        remote_path: String,
    },
}

/// Validates a single safe filename or path segment (`Component::Normal`, no separators or control chars).
pub fn validate_safe_filename(name: &str, label: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        bail!("unsafe {label}: {name:?}");
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => bail!("unsafe {label}: {name:?}"),
    }
}

pub fn hash_bytes(bytes: &[u8]) -> (String, String) {
    let sha256 = hex::encode(Sha256::digest(bytes));
    let blake3 = blake3::hash(bytes).to_hex().to_string();
    (sha256, blake3)
}

pub fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension(format!("bank-tmp-{}", uuid::Uuid::new_v4()));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_artifact().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let server_override = opts.server.as_ref();
    let as_json = opts.json;

    match &sub.command {
        ArtifactAction::Push {
            cache,
            remote_path,
            local_file,
            content_type,
            repo,
            git_ref,
            platform,
            immutable,
            replace,
            ttl,
            compression,
            meta,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let bytes = fs::read(local_file)
                .with_context(|| format!("reading {}", local_file.display()))?;
            let (sha256, blake3) = hash_bytes(&bytes);
            let ct = content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_owned());

            let mut meta_map = BTreeMap::new();
            for pair in meta {
                let (k, v) = pair
                    .split_once('=')
                    .with_context(|| format!("--meta expects KEY=VAL, got {pair:?}"))?;
                meta_map.insert(k.to_owned(), Value::String(v.to_owned()));
            }

            let missing = api
                .get_missing_blobs(&cache_name, std::slice::from_ref(&sha256))
                .await
                .unwrap_or_else(|_| vec![sha256.clone()]);

            let resp = if missing.is_empty() {
                api.commit_artifact(
                    &cache_name,
                    &json!({
                        "sha256": sha256,
                        "path": remote_path,
                        "kind": "file",
                        "content_type": ct,
                        "repo": repo,
                        "ref": git_ref,
                        "platform": platform,
                        "metadata": meta_map,
                        "immutable": immutable,
                        "replace": replace,
                        "ttl": ttl,
                    }),
                )
                .await?
            } else {
                let mut headers = HeaderMap::new();
                headers.insert(CONTENT_TYPE, HeaderValue::from_str(&ct)?);
                headers.insert(
                    HeaderName::from_static("x-bank-sha256"),
                    HeaderValue::from_str(&sha256)?,
                );
                headers.insert(
                    HeaderName::from_static("x-bank-blake3"),
                    HeaderValue::from_str(&blake3)?,
                );
                if *immutable {
                    headers.insert(
                        HeaderName::from_static("x-bank-immutable"),
                        HeaderValue::from_static("true"),
                    );
                }
                if let Some(t) = ttl {
                    headers.insert(
                        HeaderName::from_static("x-bank-ttl"),
                        HeaderValue::from_str(t)?,
                    );
                }
                if let Some(r) = repo {
                    headers.insert(
                        HeaderName::from_static("x-bank-repo"),
                        HeaderValue::from_str(r)?,
                    );
                }
                if let Some(g) = git_ref {
                    headers.insert(
                        HeaderName::from_static("x-bank-ref"),
                        HeaderValue::from_str(g)?,
                    );
                }
                if let Some(p) = platform {
                    headers.insert(
                        HeaderName::from_static("x-bank-platform"),
                        HeaderValue::from_str(p)?,
                    );
                }
                if !meta_map.is_empty() {
                    headers.insert(
                        HeaderName::from_static("x-bank-metadata"),
                        HeaderValue::from_str(&serde_json::to_string(&meta_map)?)?,
                    );
                }
                api.put_file(
                    &cache_name,
                    remote_path,
                    bytes,
                    headers,
                    compression.as_deref(),
                    *replace,
                )
                .await?
            };

            if as_json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let dedup = if resp["deduplicated"] == true {
                    " (deduplicated)"
                } else {
                    ""
                };
                println!(
                    "pushed {} ({} bytes, sha256={}){}",
                    resp["path"].as_str().unwrap_or(remote_path),
                    resp["size"].as_i64().unwrap_or(0),
                    resp["sha256"].as_str().unwrap_or(&sha256),
                    dedup,
                );
            }
        }
        ArtifactAction::Pull {
            cache,
            remote_path,
            output,
            verify,
            public_key,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let clean_path = remote_path.trim_start_matches('/');
            let path_parts: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
            if path_parts.is_empty() {
                bail!("empty remote artifact path");
            }
            for seg in &path_parts {
                validate_safe_filename(seg, "remote path segment")?;
            }
            let canonical_path = path_parts.join("/");
            let should_verify = *verify || public_key.is_some();

            let mut file_segs = vec![cache_name.as_str(), "files"];
            file_segs.extend(path_parts.iter().copied());
            let res = api.get_raw_segments(&file_segs).await?;

            let hdr_sha = res
                .headers()
                .get("x-checksum-sha256")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let hdr_b3 = res
                .headers()
                .get("x-checksum-blake3")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let hdr_sig = res
                .headers()
                .get("x-bank-signature")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            let bytes = res.bytes().await?;
            let (got_sha, got_b3) = hash_bytes(&bytes);
            if let Some(exp) = &hdr_sha
                && exp != &got_sha
            {
                bail!("SHA-256 mismatch on download: expected {exp}, got {got_sha}");
            }
            if let Some(exp) = &hdr_b3
                && exp != &got_b3
            {
                bail!("BLAKE3 mismatch on download: expected {exp}, got {got_b3}");
            }

            if should_verify {
                let mut meta_segs = vec![cache_name.as_str(), "artifacts", "meta"];
                meta_segs.extend(path_parts.iter().copied());
                let meta = api.get_json_segments(&meta_segs).await?;

                let meta_sha = meta["sha256"]
                    .as_str()
                    .context("artifact metadata missing sha256")?;
                if meta_sha != got_sha {
                    bail!(
                        "SHA-256 mismatch against signed metadata: expected {meta_sha}, got {got_sha}"
                    );
                }
                let meta_b3 = meta["blake3"]
                    .as_str()
                    .context("artifact metadata missing blake3")?;
                if meta_b3 != got_b3 {
                    bail!(
                        "BLAKE3 mismatch against signed metadata: expected {meta_b3}, got {got_b3}"
                    );
                }
                let meta_size = meta["size"]
                    .as_i64()
                    .context("artifact metadata missing size")?;
                if meta_size != bytes.len() as i64 {
                    bail!(
                        "size mismatch against signed metadata: expected {meta_size}, got {}",
                        bytes.len()
                    );
                }

                let sig = meta["signature"]
                    .as_str()
                    .map(str::to_owned)
                    .or(hdr_sig)
                    .context("server did not return an artifact signature")?;
                let pk = match public_key {
                    Some(pinned) => pinned.clone(),
                    None => api
                        .get_cache_config(&cache_name)
                        .await?
                        .public_key
                        .context("cache config missing public_key for signature verification")?,
                };
                verify_artifact_signature(
                    &pk,
                    &sig,
                    cache_name.as_str(),
                    &canonical_path,
                    &got_sha,
                    &got_b3,
                    bytes.len() as i64,
                )?;
            }

            let dest = match output {
                Some(p) => p.clone(),
                None => {
                    let basename = path_parts.last().copied().unwrap_or("artifact");
                    validate_safe_filename(basename, "output filename")?;
                    PathBuf::from(basename)
                }
            };
            write_atomic(&dest, &bytes)?;
            println!(
                "pulled {} -> {} ({} bytes{})",
                canonical_path,
                dest.display(),
                bytes.len(),
                if should_verify { ", verified" } else { "" }
            );
        }
        ArtifactAction::Ls {
            cache,
            prefix,
            repo,
            git_ref,
            kind,
            platform,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut query: Vec<(&str, &str)> = Vec::new();
            if let Some(p) = prefix {
                query.push(("prefix", p.as_str()));
            }
            if let Some(r) = repo {
                query.push(("repo", r.as_str()));
            }
            if let Some(g) = git_ref {
                query.push(("ref", g.as_str()));
            }
            if let Some(k) = kind {
                query.push(("kind", k.as_str()));
            }
            if let Some(pl) = platform {
                query.push(("platform", pl.as_str()));
            }
            let list = api
                .get_json_segments_query(&[cache_name.as_str(), "artifacts"], &query)
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if let Some(arr) = list.as_array() {
                for item in arr {
                    println!(
                        "{}\t{}\t{}\t{}",
                        item["kind"].as_str().unwrap_or("-"),
                        item["size"].as_i64().unwrap_or(0),
                        item["sha256"]
                            .as_str()
                            .map(|s| &s[..12.min(s.len())])
                            .unwrap_or("-"),
                        item["path"].as_str().unwrap_or("-"),
                    );
                }
            }
        }
        ArtifactAction::Info { cache, remote_path } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs = vec![cache_name.as_str(), "artifacts", "meta"];
            segs.extend(
                remote_path
                    .trim_start_matches('/')
                    .split('/')
                    .filter(|s| !s.is_empty()),
            );
            let meta = api.get_json_segments(&segs).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&meta)?);
            } else {
                println!(
                    "path={}\tkind={}\tsize={}\tsha256={}\tblake3={}",
                    meta["path"].as_str().unwrap_or("-"),
                    meta["kind"].as_str().unwrap_or("-"),
                    meta["size"].as_i64().unwrap_or(0),
                    meta["sha256"].as_str().unwrap_or("-"),
                    meta["blake3"].as_str().unwrap_or("-"),
                );
            }
        }
        ArtifactAction::Edit {
            cache,
            remote_path,
            platform,
            kind,
            content_type,
            ttl,
            ttl_secs,
            expires_at,
            immutable,
            metadata,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut body = serde_json::Map::new();
            if let Some(p) = platform {
                body.insert("platform".to_owned(), json!(p));
            }
            if let Some(k) = kind {
                body.insert("kind".to_owned(), json!(k));
            }
            if let Some(ct) = content_type {
                body.insert("content_type".to_owned(), json!(ct));
            }
            if let Some(t) = ttl {
                body.insert("ttl".to_owned(), json!(t));
            }
            if let Some(s) = ttl_secs {
                body.insert("ttl_secs".to_owned(), json!(s));
            }
            if let Some(e) = expires_at {
                body.insert("expires_at".to_owned(), json!(e));
            }
            if let Some(imm) = immutable {
                body.insert("immutable".to_owned(), json!(imm));
            }
            if let Some(m) = metadata {
                let parsed: Value = serde_json::from_str(m)
                    .with_context(|| format!("invalid JSON for --metadata: {m:?}"))?;
                body.insert("metadata".to_owned(), parsed);
            }
            let mut segs = vec!["api", "v1", "caches", cache_name.as_str(), "artifacts"];
            segs.extend(
                remote_path
                    .trim_start_matches('/')
                    .split('/')
                    .filter(|s| !s.is_empty()),
            );
            let updated = api.patch_json_segments(&segs, &Value::Object(body)).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "updated {} (kind={}, yanked={}, immutable={})",
                    updated["path"].as_str().unwrap_or(remote_path),
                    updated["kind"].as_str().unwrap_or("-"),
                    updated["yanked"].as_bool().unwrap_or(false),
                    updated["immutable"].as_bool().unwrap_or(false),
                );
            }
        }
        ArtifactAction::Yank {
            cache,
            remote_path,
            reason,
        } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut body = json!({ "yanked": true });
            if let Some(r) = reason {
                body["yank_reason"] = json!(r);
            }
            let mut segs = vec!["api", "v1", "caches", cache_name.as_str(), "artifacts"];
            segs.extend(
                remote_path
                    .trim_start_matches('/')
                    .split('/')
                    .filter(|s| !s.is_empty()),
            );
            let updated = api.patch_json_segments(&segs, &body).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!("yanked {}", updated["path"].as_str().unwrap_or(remote_path));
            }
        }
        ArtifactAction::Unyank { cache, remote_path } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let mut segs = vec!["api", "v1", "caches", cache_name.as_str(), "artifacts"];
            segs.extend(
                remote_path
                    .trim_start_matches('/')
                    .split('/')
                    .filter(|s| !s.is_empty()),
            );
            let updated = api
                .patch_json_segments(&segs, &json!({ "yanked": false }))
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "unyanked {}",
                    updated["path"].as_str().unwrap_or(remote_path)
                );
            }
        }
        ArtifactAction::Rm { cache, remote_path } => {
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let clean = remote_path.trim_start_matches('/');
            let mut segs = vec![cache_name.as_str(), "files"];
            segs.extend(clean.split('/').filter(|s| !s.is_empty()));
            api.delete_segments(&segs).await?;
            if as_json {
                println!("{}", json!({ "deleted": true, "path": clean }));
            } else {
                println!("deleted {clean}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_filename_rejects_traversal_and_separators() {
        assert!(validate_safe_filename("app-linux-x86_64.tar.gz", "asset").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            "a\\b",
            "/etc/passwd",
            "a\0b",
            "a\nb",
        ] {
            assert!(
                validate_safe_filename(bad, "asset").is_err(),
                "should reject {bad:?}"
            );
        }
    }
}
