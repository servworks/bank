use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use oath::cli::{GlobalArgs, Table, emit_output, print_kv};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

use crate::client::api::validate_server_url;
use crate::client::cache::CacheRef;
use crate::client::command::artifact::{hash_bytes, validate_safe_filename, write_atomic};
use crate::client::config::api_client_for_cache;
use crate::server::blobs::verify_artifact_signature;

/// Manage Git / Veco release assets hosted in Bank.
#[derive(Debug, Parser)]
pub struct ReleaseCmd {
    #[clap(subcommand)]
    pub command: ReleaseAction,
}

#[derive(Debug, Subcommand)]
pub enum ReleaseAction {
    /// List all release repositories in a cache.
    Repos {
        cache: CacheRef,
        #[clap(long)]
        q: Option<String>,
        #[clap(long)]
        limit: Option<u64>,
        #[clap(long)]
        offset: Option<u64>,
    },
    /// List semver-sorted release versions and channel pointers for OWNER/REPO.
    Versions { cache: CacheRef, repo: String },
    /// List releases or assets for OWNER/REPO.
    #[clap(alias = "list")]
    Ls {
        cache: CacheRef,
        repo: String,
        tag: Option<String>,
    },
    /// Upload one or more files as release assets for OWNER/REPO TAG.
    Push {
        cache: CacheRef,
        /// Repository in OWNER/REPO format.
        repo: String,
        tag: String,
        #[clap(required = true)]
        files: Vec<PathBuf>,
        #[clap(long)]
        platform: Option<String>,
        #[clap(long)]
        content_type: Option<String>,
        /// Update the `latest` mutable ref to point at this tag.
        #[clap(long)]
        latest: bool,
        /// Replace an existing immutable asset (requires delete permission).
        #[clap(long)]
        replace: bool,
        /// Optional Veco server URL to register release asset links automatically.
        #[clap(long, env = "VECO_URL")]
        veco_url: Option<String>,
        /// Optional Veco bearer token for registering release asset links.
        #[clap(long, env = "VECO_TOKEN")]
        veco_token: Option<String>,
        /// Allow plain `http://` for non-loopback Veco URLs.
        #[clap(long)]
        insecure_http: bool,
    },
    /// Download a single release asset (or all assets for a tag/channel like `latest`).
    Pull {
        cache: CacheRef,
        repo: String,
        tag: String,
        asset: Option<String>,
        #[clap(short = 'o', long)]
        output: Option<PathBuf>,
        #[clap(long)]
        verify: bool,
        /// Pinned Ed25519 cache public key (`<name>:<base64>`) for `--verify`.
        #[clap(long)]
        public_key: Option<String>,
        /// Allow the server to resolve a mutable channel ref to a different tag when verifying.
        #[clap(long)]
        channel: bool,
    },
    /// Delete a release asset (requires delete permission).
    #[clap(alias = "delete", alias = "remove")]
    Rm {
        cache: CacheRef,
        repo: String,
        tag: String,
        asset: String,
    },
    /// Manage mutable release channel refs (e.g. `latest`, `nightly`).
    Ref {
        #[clap(subcommand)]
        action: ReleaseRefAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum ReleaseRefAction {
    /// List mutable channel refs for a release repository.
    #[clap(alias = "list")]
    Ls { cache: CacheRef, repo: String },
    /// Show details of a single mutable release channel ref.
    #[clap(alias = "get", alias = "info")]
    Show {
        cache: CacheRef,
        repo: String,
        channel: String,
    },
    /// Set or update a mutable channel ref to point at a release tag.
    #[clap(alias = "create", alias = "edit")]
    Set {
        cache: CacheRef,
        repo: String,
        channel: String,
        target: String,
    },
    /// Delete a mutable channel ref.
    #[clap(alias = "delete", alias = "remove")]
    Rm {
        cache: CacheRef,
        repo: String,
        channel: String,
    },
}

fn parse_repo_segments(repo: &str) -> Result<Vec<&str>> {
    let trimmed = repo.trim_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() < 2 {
        bail!("repository must contain at least OWNER/REPO, got {repo:?}");
    }
    for seg in &parts {
        validate_safe_filename(seg, "repository segment")?;
        if *seg == "-" {
            bail!("repository segment cannot be '-'");
        }
    }
    Ok(parts)
}

fn verify_resolved_tag(requested_tag: &str, resolved_tag: &str, allow_channel: bool) -> Result<()> {
    validate_safe_filename(resolved_tag, "resolved tag")?;
    if resolved_tag != requested_tag && !allow_channel && requested_tag != "latest" {
        bail!(
            "tag mismatch (possible rollback): requested pinned tag {requested_tag:?}, server returned {resolved_tag:?}"
        );
    }
    Ok(())
}

async fn register_veco_link(
    veco_url: &str,
    veco_token: Option<&str>,
    insecure_http: bool,
    repo_segments: &[&str],
    asset: &Value,
) -> Result<()> {
    let mut url = validate_server_url(veco_url, insecure_http)?;
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid Veco URL"))?;
        path.pop_if_empty();
        for seg in ["api", "v1", "veco", "repo"] {
            path.push(seg);
        }
        for seg in repo_segments {
            path.push(seg);
        }
        for seg in ["-", "releases", "links"] {
            path.push(seg);
        }
    }
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut req = client.post(url).json(&json!({
        "tag": asset["tag"],
        "name": asset["name"],
        "url": asset["url"],
        "sha256": asset["sha256"],
        "size": asset["size"],
        "content_type": asset["content_type"],
        "platform": asset["platform"],
    }));
    if let Some(tok) = veco_token {
        req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let res = req.send().await?;
    if !res.status().is_success() {
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        bail!("veco release link registration failed (HTTP {status}): {text}");
    }
    Ok(())
}

pub async fn run_action(global: &GlobalArgs, action: ReleaseAction) -> Result<()> {
    match action {
        ReleaseAction::Push {
            cache,
            repo,
            tag,
            files,
            platform,
            content_type,
            latest,
            replace,
            veco_url,
            veco_token,
            insecure_http,
        } => {
            let repo_segs = parse_repo_segments(&repo)?;
            let repo_slug = repo_segs.join("/");
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let ct = content_type.unwrap_or_else(|| "application/octet-stream".to_owned());

            let mut results = Vec::new();
            for file in &files {
                let filename = file
                    .file_name()
                    .and_then(|s| s.to_str())
                    .with_context(|| format!("invalid filename {}", file.display()))?
                    .to_owned();
                let bytes =
                    fs::read(file).with_context(|| format!("reading {}", file.display()))?;
                let (sha256, blake3) = hash_bytes(&bytes);
                let missing = api
                    .get_missing_blobs(&cache_name, std::slice::from_ref(&sha256))
                    .await
                    .unwrap_or_else(|_| vec![sha256.clone()]);

                let asset = if missing.is_empty() {
                    let committed = api
                        .commit_artifact(
                            &cache_name,
                            &json!({
                                "sha256": sha256,
                                "path": format!("releases/{repo_slug}/{tag}/{filename}"),
                                "kind": "release",
                                "content_type": ct,
                                "repo": repo_slug,
                                "ref": tag,
                                "platform": platform,
                                "immutable": true,
                                "replace": replace,
                            }),
                        )
                        .await?;
                    json!({
                        "tag": tag,
                        "name": filename,
                        "url": committed["url"],
                        "sha256": committed["sha256"],
                        "blake3": committed["blake3"],
                        "size": committed["size"],
                        "content_type": committed["content_type"],
                        "platform": committed["platform"],
                        "signature": committed["signature"],
                        "immutable": true,
                        "deduplicated": true,
                    })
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
                    if let Some(ref p) = platform {
                        headers.insert(
                            HeaderName::from_static("x-bank-platform"),
                            HeaderValue::from_str(p)?,
                        );
                    }
                    api.put_release_asset(
                        &cache_name,
                        &repo_segs,
                        &tag,
                        &filename,
                        bytes,
                        headers,
                        replace,
                    )
                    .await?
                };

                if let Some(ref vurl) = veco_url {
                    register_veco_link(
                        vurl,
                        veco_token.as_deref(),
                        insecure_http,
                        &repo_segs,
                        &asset,
                    )
                    .await?;
                }
                results.push(asset);
            }

            if latest {
                api.set_release_ref(&cache_name, &repo_segs, "latest", &tag)
                    .await?;
            }

            emit_output(global, &results, |fmt| {
                let mut t = Table::new(&["ASSET", "SIZE", "SHA-256"]);
                for a in &results {
                    t.row([
                        a["name"].as_str().unwrap_or("-"),
                        &a["size"].as_i64().unwrap_or(0).to_string(),
                        a["sha256"].as_str().unwrap_or("-"),
                    ]);
                }
                t.print(fmt);
            })
        }
        ReleaseAction::Pull {
            cache,
            repo,
            tag,
            asset,
            output,
            verify,
            public_key,
            channel,
        } => {
            let repo_segs = parse_repo_segments(&repo)?;
            let repo_slug = repo_segs.join("/");
            validate_safe_filename(&tag, "tag")?;
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let should_verify = verify || public_key.is_some();

            let mut tag_segs: Vec<&str> = vec![cache_name.as_str(), "releases"];
            tag_segs.extend_from_slice(&repo_segs);
            tag_segs.push(&tag);
            let tag_info = api.get_json_segments(&tag_segs).await?;
            let resolved_tag = tag_info["tag"].as_str().unwrap_or(&tag).to_owned();
            validate_safe_filename(&resolved_tag, "resolved tag")?;
            if should_verify {
                verify_resolved_tag(&tag, &resolved_tag, channel)?;
            }

            let names: Vec<String> = if let Some(ref one) = asset {
                vec![one.clone()]
            } else {
                tag_info["assets"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|a| a["name"].as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            if names.is_empty() {
                bail!("no assets found for {repo_slug}@{resolved_tag}");
            }
            for name in &names {
                validate_safe_filename(name, "release asset name")?;
            }

            let pk = if should_verify {
                Some(match public_key {
                    Some(pinned) => pinned,
                    None => api
                        .get_cache_config(&cache_name)
                        .await?
                        .public_key
                        .context("cache config missing public_key")?,
                })
            } else {
                None
            };

            let out_dir = output.clone().unwrap_or_else(|| PathBuf::from("."));
            let mut pulled_items = Vec::new();
            for name in names {
                let mut asset_segs: Vec<&str> = vec![cache_name.as_str(), "releases"];
                asset_segs.extend_from_slice(&repo_segs);
                asset_segs.push(&resolved_tag);
                asset_segs.push(&name);
                let res = api.get_raw_segments(&asset_segs).await?;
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
                    bail!("SHA-256 mismatch for {name}: expected {exp}, got {got_sha}");
                }
                if let Some(exp) = &hdr_b3
                    && exp != &got_b3
                {
                    bail!("BLAKE3 mismatch for {name}: expected {exp}, got {got_b3}");
                }
                if let Some(pk) = &pk {
                    let mut meta_segs: Vec<&str> =
                        vec![cache_name.as_str(), "artifacts", "meta", "releases"];
                    meta_segs.extend_from_slice(&repo_segs);
                    meta_segs.push(&resolved_tag);
                    meta_segs.push(&name);
                    let meta = api.get_json_segments(&meta_segs).await?;
                    let meta_sha = meta["sha256"]
                        .as_str()
                        .context("release metadata missing sha256")?;
                    if meta_sha != got_sha {
                        bail!(
                            "SHA-256 mismatch for {name} against signed metadata: expected {meta_sha}, got {got_sha}"
                        );
                    }
                    let meta_b3 = meta["blake3"]
                        .as_str()
                        .context("release metadata missing blake3")?;
                    if meta_b3 != got_b3 {
                        bail!(
                            "BLAKE3 mismatch for {name} against signed metadata: expected {meta_b3}, got {got_b3}"
                        );
                    }
                    let meta_size = meta["size"]
                        .as_i64()
                        .context("release metadata missing size")?;
                    if meta_size != bytes.len() as i64 {
                        bail!(
                            "size mismatch for {name} against signed metadata: expected {meta_size}, got {}",
                            bytes.len()
                        );
                    }
                    let sig = meta["signature"]
                        .as_str()
                        .map(str::to_owned)
                        .or(hdr_sig)
                        .context("missing release artifact signature")?;
                    let canonical_path = format!("releases/{repo_slug}/{resolved_tag}/{name}");
                    verify_artifact_signature(
                        pk,
                        &sig,
                        cache_name.as_str(),
                        &canonical_path,
                        &got_sha,
                        &got_b3,
                        bytes.len() as i64,
                    )?;
                }
                let dest = if asset.is_some() && output.as_ref().is_some_and(|p| !p.is_dir()) {
                    out_dir.clone()
                } else {
                    out_dir.join(&name)
                };
                write_atomic(&dest, &bytes)?;
                pulled_items.push(json!({
                    "name": name,
                    "output": dest.display().to_string(),
                    "size": bytes.len(),
                    "sha256": got_sha,
                    "blake3": got_b3,
                    "verified": should_verify,
                }));
            }

            let out = json!({
                "repo": repo_slug,
                "tag": resolved_tag,
                "verified": should_verify,
                "assets": pulled_items,
            });
            emit_output(global, &out, |fmt| {
                let mut t = Table::new(&["ASSET", "OUTPUT", "SIZE", "VERIFIED"]);
                if let Some(arr) = out["assets"].as_array() {
                    for a in arr {
                        t.row([
                            a["name"].as_str().unwrap_or("-"),
                            a["output"].as_str().unwrap_or("-"),
                            &a["size"].as_u64().unwrap_or(0).to_string(),
                            if a["verified"].as_bool().unwrap_or(false) {
                                "true"
                            } else {
                                "false"
                            },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ReleaseAction::Ls { cache, repo, tag } => {
            let repo_segs = parse_repo_segments(&repo)?;
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> = vec![cache_name.as_str(), "releases"];
            segs.extend_from_slice(&repo_segs);
            if let Some(ref t) = tag {
                segs.push(t);
            }
            let data = api.get_json_segments(&segs).await?;
            emit_output(global, &data, |fmt| {
                if let Some(assets) = data.get("assets").and_then(Value::as_array) {
                    let mut t = Table::new(&["ASSET", "SIZE", "SHA-256"]);
                    for a in assets {
                        t.row([
                            a["name"].as_str().unwrap_or("-"),
                            &a["size"].as_i64().unwrap_or(0).to_string(),
                            a["sha256"].as_str().unwrap_or("-"),
                        ]);
                    }
                    t.print(fmt);
                } else if let Some(releases) = data.get("releases").and_then(Value::as_object) {
                    let mut t = Table::new(&["TAG", "ASSETS"]);
                    for (tag_name, items) in releases {
                        let count = items.as_array().map(|a| a.len()).unwrap_or(0);
                        t.row([tag_name.as_str(), &count.to_string()]);
                    }
                    t.print(fmt);
                }
            })
        }
        ReleaseAction::Repos {
            cache,
            q,
            limit,
            offset,
        } => {
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut query: Vec<(&str, String)> = Vec::new();
            if let Some(v) = q {
                query.push(("q", v));
            }
            if let Some(v) = limit {
                query.push(("limit", v.to_string()));
            }
            if let Some(v) = offset {
                query.push(("offset", v.to_string()));
            }
            let pairs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let data = api
                .get_json_segments_query(
                    &["api", "v1", "caches", cache_name.as_str(), "releases"],
                    &pairs,
                )
                .await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["REPO", "LATEST", "ASSETS", "BYTES", "DOWNLOADS"]);
                if let Some(items) = data["items"].as_array() {
                    for item in items {
                        t.row([
                            item["repo"].as_str().unwrap_or("-"),
                            item["latest_version"].as_str().unwrap_or("-"),
                            &item["asset_count"].as_i64().unwrap_or(0).to_string(),
                            &item["total_bytes"].as_i64().unwrap_or(0).to_string(),
                            &item["total_downloads"].as_i64().unwrap_or(0).to_string(),
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ReleaseAction::Versions { cache, repo } => {
            let repo_segs = parse_repo_segments(&repo)?;
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> = vec!["api", "v1", "caches", cache_name.as_str(), "releases"];
            segs.extend_from_slice(&repo_segs);
            segs.push("versions");
            let data = api.get_json_segments(&segs).await?;
            emit_output(global, &data, |fmt| {
                let mut t = Table::new(&["VERSION", "ASSETS", "BYTES", "DOWNLOADS", "CHANNELS"]);
                if let Some(versions) = data["versions"].as_array() {
                    for v in versions {
                        let chans = v["channels"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(",")
                            })
                            .unwrap_or_default();
                        t.row([
                            v["version"].as_str().unwrap_or("-"),
                            &v["asset_count"].as_u64().unwrap_or(0).to_string(),
                            &v["total_bytes"].as_i64().unwrap_or(0).to_string(),
                            &v["download_count"].as_i64().unwrap_or(0).to_string(),
                            if chans.is_empty() { "-" } else { &chans },
                        ]);
                    }
                }
                t.print(fmt);
            })
        }
        ReleaseAction::Ref { action } => match action {
            ReleaseRefAction::Ls { cache, repo } => {
                let repo_segs = parse_repo_segments(&repo)?;
                let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
                let mut segs: Vec<&str> = vec![cache_name.as_str(), "releases"];
                segs.extend_from_slice(&repo_segs);
                let data = api.get_json_segments(&segs).await?;
                let out = json!({
                    "repo": data["repo"],
                    "refs": data["refs"],
                    "ref_details": data["ref_details"],
                });
                emit_output(global, &out, |fmt| {
                    let mut t = Table::new(&["CHANNEL", "TARGET", "UPDATED BY", "UPDATED AT"]);
                    if let Some(details) = data["ref_details"].as_array() {
                        for d in details {
                            t.row([
                                d["channel"].as_str().unwrap_or("-"),
                                d["target"].as_str().unwrap_or("-"),
                                d["updated_by"].as_str().unwrap_or("-"),
                                d["updated_at"].as_str().unwrap_or("-"),
                            ]);
                        }
                    }
                    t.print(fmt);
                })
            }
            ReleaseRefAction::Show {
                cache,
                repo,
                channel,
            } => {
                let repo_segs = parse_repo_segments(&repo)?;
                let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
                let mut segs: Vec<&str> = vec![cache_name.as_str(), "releases"];
                segs.extend_from_slice(&repo_segs);
                segs.extend(["-", "refs", channel.as_str()]);
                let data = api.get_json_segments(&segs).await?;
                emit_output(global, &data, |fmt| {
                    print_kv(
                        &[
                            ("Repo", repo.clone()),
                            ("Channel", channel.clone()),
                            ("Target", data["target"].as_str().unwrap_or("-").to_owned()),
                            (
                                "Updated by",
                                data["updated_by"].as_str().unwrap_or("-").to_owned(),
                            ),
                            (
                                "Updated at",
                                data["updated_at"].as_str().unwrap_or("-").to_owned(),
                            ),
                        ],
                        fmt,
                    );
                })
            }
            ReleaseRefAction::Set {
                cache,
                repo,
                channel,
                target,
            } => {
                let repo_segs = parse_repo_segments(&repo)?;
                let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
                let data = api
                    .set_release_ref(&cache_name, &repo_segs, &channel, &target)
                    .await?;
                emit_output(global, &data, |fmt| {
                    print_kv(
                        &[("Updated ref", format!("{repo}:{channel} -> {target}"))],
                        fmt,
                    );
                })
            }
            ReleaseRefAction::Rm {
                cache,
                repo,
                channel,
            } => {
                let repo_segs = parse_repo_segments(&repo)?;
                let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
                let mut segs: Vec<&str> = vec![cache_name.as_str(), "releases"];
                segs.extend_from_slice(&repo_segs);
                segs.extend(["-", "refs", channel.as_str()]);
                api.delete_segments(&segs).await?;
                let out = json!({ "deleted": true, "repo": repo, "channel": channel });
                emit_output(global, &out, |fmt| {
                    print_kv(&[("Removed ref", format!("{repo}:{channel}"))], fmt);
                })
            }
        },
        ReleaseAction::Rm {
            cache,
            repo,
            tag,
            asset,
        } => {
            let repo_segs = parse_repo_segments(&repo)?;
            let repo_slug = repo_segs.join("/");
            let (_, _, api, cache_name) = api_client_for_cache(global, &cache).await?;
            let mut segs: Vec<&str> = vec![cache_name.as_str(), "releases"];
            segs.extend_from_slice(&repo_segs);
            segs.push(&tag);
            segs.push(&asset);
            api.delete_segments(&segs).await?;
            let out = json!({
                "deleted": true,
                "repo": repo_slug,
                "tag": tag,
                "asset": asset,
            });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Deleted", format!("{repo_slug}@{tag}/{asset}"))], fmt);
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_tag_blocks_pinned_tag_rollback_and_traversal() {
        assert!(verify_resolved_tag("v1.2.3", "v1.2.3", false).is_ok());
        assert!(verify_resolved_tag("latest", "v1.2.3", false).is_ok());
        assert!(verify_resolved_tag("stable", "v1.2.3", true).is_ok());

        assert!(verify_resolved_tag("v2.0.0", "v1.0.0", false).is_err());
        assert!(verify_resolved_tag("latest", "../evil", false).is_err());
        assert!(verify_resolved_tag("latest", "a/b", false).is_err());
    }

    #[test]
    fn parse_repo_segments_supports_nested_paths() {
        assert_eq!(
            parse_repo_segments("acme/app").unwrap(),
            vec!["acme", "app"]
        );
        assert_eq!(
            parse_repo_segments("acme/team/platform/svc").unwrap(),
            vec!["acme", "team", "platform", "svc"]
        );
        assert!(parse_repo_segments("single").is_err());
        assert!(parse_repo_segments("acme/-/svc").is_err());
        assert!(parse_repo_segments("acme/../svc").is_err());
    }
}
