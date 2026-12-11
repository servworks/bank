use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};

use crate::client::api::{ApiClient, validate_server_url};
use crate::client::cache::CacheRef;
use crate::client::cli::Opts;
use crate::client::command::artifact::{hash_bytes, validate_safe_filename, write_atomic};
use crate::client::config::Config;
use crate::server::blobs::verify_artifact_signature;

/// Manage Git / Veco release assets hosted in Bank.
#[derive(Debug, Parser)]
pub struct ReleaseCmd {
    #[clap(subcommand)]
    command: ReleaseAction,
}

#[derive(Debug, Subcommand)]
enum ReleaseAction {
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
        #[clap(long)]
        json: bool,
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
    /// List releases or assets for OWNER/REPO.
    Ls {
        cache: CacheRef,
        repo: String,
        tag: Option<String>,
        #[clap(long)]
        json: bool,
    },
    /// Delete a release asset (requires delete permission).
    Rm {
        cache: CacheRef,
        repo: String,
        tag: String,
        asset: String,
    },
}

fn split_repo(repo: &str) -> Result<(&str, &str)> {
    let (owner, name) = repo
        .split_once('/')
        .with_context(|| format!("repository must be OWNER/REPO, got {repo:?}"))?;
    validate_safe_filename(owner, "repository owner")?;
    validate_safe_filename(name, "repository name")?;
    Ok((owner, name))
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
    owner: &str,
    repo: &str,
    asset: &Value,
) -> Result<()> {
    let mut url = validate_server_url(veco_url, insecure_http)?;
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| anyhow::anyhow!("invalid Veco URL"))?;
        path.pop_if_empty();
        for seg in [
            "api", "v1", "veco", "repo", owner, repo, "-", "releases", "links",
        ] {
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

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_release().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let server_override = opts.server.as_ref();

    match &sub.command {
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
            json: as_json,
        } => {
            let (owner, repo_name) = split_repo(repo)?;
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let ct = content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_owned());

            let mut results = Vec::new();
            for file in files {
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
                                "path": format!("releases/{owner}/{repo_name}/{tag}/{filename}"),
                                "kind": "release",
                                "content_type": ct,
                                "repo": format!("{owner}/{repo_name}"),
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
                    if let Some(p) = platform {
                        headers.insert(
                            HeaderName::from_static("x-bank-platform"),
                            HeaderValue::from_str(p)?,
                        );
                    }
                    api.put_release_asset(
                        &cache_name,
                        owner,
                        repo_name,
                        tag,
                        &filename,
                        bytes,
                        headers,
                        *replace,
                    )
                    .await?
                };

                if let Some(vurl) = veco_url {
                    register_veco_link(
                        vurl,
                        veco_token.as_deref(),
                        *insecure_http,
                        owner,
                        repo_name,
                        &asset,
                    )
                    .await?;
                }
                results.push(asset);
            }

            if *latest {
                api.set_release_ref(&cache_name, owner, repo_name, "latest", tag)
                    .await?;
            }

            if *as_json {
                println!("{}", serde_json::to_string_pretty(&results)?);
            } else {
                for a in &results {
                    println!(
                        "released {owner}/{repo_name}@{tag} {} ({} bytes, sha256={})",
                        a["name"].as_str().unwrap_or("-"),
                        a["size"].as_i64().unwrap_or(0),
                        a["sha256"].as_str().unwrap_or("-"),
                    );
                }
                if *latest {
                    println!("updated ref {owner}/{repo_name}:latest -> {tag}");
                }
            }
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
            let (owner, repo_name) = split_repo(repo)?;
            validate_safe_filename(tag, "tag")?;
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let should_verify = *verify || public_key.is_some();

            let tag_info = api
                .get_json_segments(&[cache_name.as_str(), "releases", owner, repo_name, tag])
                .await?;
            let resolved_tag = tag_info["tag"].as_str().unwrap_or(tag).to_owned();
            validate_safe_filename(&resolved_tag, "resolved tag")?;
            if should_verify {
                verify_resolved_tag(tag, &resolved_tag, *channel)?;
            }

            let names: Vec<String> = if let Some(one) = asset {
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
                bail!("no assets found for {owner}/{repo_name}@{resolved_tag}");
            }
            for name in &names {
                validate_safe_filename(name, "release asset name")?;
            }

            let pk = if should_verify {
                Some(match public_key {
                    Some(pinned) => pinned.clone(),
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
            for name in names {
                let res = api
                    .get_raw_segments(&[
                        cache_name.as_str(),
                        "releases",
                        owner,
                        repo_name,
                        &resolved_tag,
                        &name,
                    ])
                    .await?;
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
                    let meta = api
                        .get_json_segments(&[
                            cache_name.as_str(),
                            "artifacts",
                            "meta",
                            "releases",
                            owner,
                            repo_name,
                            &resolved_tag,
                            &name,
                        ])
                        .await?;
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
                    let canonical_path =
                        format!("releases/{owner}/{repo_name}/{resolved_tag}/{name}");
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
                println!(
                    "pulled {owner}/{repo_name}@{resolved_tag}/{name} -> {} ({} bytes{})",
                    dest.display(),
                    bytes.len(),
                    if should_verify { ", verified" } else { "" }
                );
            }
        }
        ReleaseAction::Ls {
            cache,
            repo,
            tag,
            json: as_json,
        } => {
            let (owner, repo_name) = split_repo(repo)?;
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            let data = match tag {
                Some(t) => {
                    api.get_json_segments(&[cache_name.as_str(), "releases", owner, repo_name, t])
                        .await?
                }
                None => {
                    api.get_json_segments(&[cache_name.as_str(), "releases", owner, repo_name])
                        .await?
                }
            };
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else if let Some(assets) = data.get("assets").and_then(Value::as_array) {
                for a in assets {
                    println!(
                        "{}\t{}\t{}",
                        a["name"].as_str().unwrap_or("-"),
                        a["size"].as_i64().unwrap_or(0),
                        a["sha256"].as_str().unwrap_or("-"),
                    );
                }
            } else if let Some(releases) = data.get("releases").and_then(Value::as_object) {
                for (t, items) in releases {
                    let count = items.as_array().map(|a| a.len()).unwrap_or(0);
                    println!("{t}\t{count} asset(s)");
                }
            }
        }
        ReleaseAction::Rm {
            cache,
            repo,
            tag,
            asset,
        } => {
            let (owner, repo_name) = split_repo(repo)?;
            let (_, server, cache_name) =
                config.resolve_cache_with_overrides(cache, server_override)?;
            let api = ApiClient::from_server_config(server)?;
            api.delete_segments(&[
                cache_name.as_str(),
                "releases",
                owner,
                repo_name,
                tag,
                asset,
            ])
            .await?;
            println!("deleted {owner}/{repo_name}@{tag}/{asset}");
        }
    }
    Ok(())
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
}
