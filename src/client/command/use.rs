use std::path::PathBuf;

use anyhow::{Result, anyhow};
use clap::Parser;
use oath::cli::{GlobalArgs, emit_output, print_kv};
use oath::token::unix_now;
use reqwest::Url;
use serde_json::json;

use crate::client::cache::CacheRef;
use crate::client::config::{BANK_APP, api_client_for_cache};
use crate::client::decode_jwt_exp_sub;
use crate::client::nix_config::NixConfig;
use crate::client::nix_netrc::NixNetrc;

const SHORT_LIVED_NETRC_WARN_SECS: u64 = 24 * 3600;

/// Configure Nix to use a binary cache.
#[derive(Debug, Parser)]
pub struct Use {
    /// The cache to configure (`servername:cachename` or `cachename`).
    pub cache: CacheRef,
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

pub async fn run_args(global: &GlobalArgs, sub: Use) -> Result<()> {
    let (server_name, profile, api, cache) = api_client_for_cache(global, &sub.cache).await?;
    let cache_config = api.get_cache_config(&cache).await?;

    let substituter = cache_config
        .substituter_endpoint
        .ok_or_else(|| anyhow!("The server did not tell us where the binary cache endpoint is."))?;
    let public_key = cache_config.public_key.ok_or_else(|| {
        anyhow!(
            "The server did not tell us which public key it uses. Is signing managed by the client?"
        )
    })?;

    let mut nix_config = NixConfig::load().await?;
    nix_config.add_substituter(&substituter);
    nix_config.add_trusted_public_key(&public_key);

    let mut netrc_written: Option<String> = None;
    if let Some(token) = profile
        .resolved_token_async(BANK_APP, server_name.as_str(), "bank")
        .await?
    {
        let existing_netrc = nix_config.netrc_file().map(expand_tilde);
        let mut nix_netrc = NixNetrc::load_or_migrate(existing_netrc.as_deref()).await?;
        let host = Url::parse(&substituter)?
            .host()
            .map(|h| h.to_string())
            .ok_or_else(|| anyhow!("substituter URL missing host: {substituter}"))?;
        let (exp_opt, _) = decode_jwt_exp_sub(&token);
        nix_netrc.add_token(host, token);
        nix_netrc.save().await?;

        let netrc_path = nix_netrc
            .path()
            .ok_or_else(|| anyhow!("missing netrc path"))?
            .display()
            .to_string();
        if !global.quiet
            && let Some(exp) = exp_opt
        {
            let remaining = exp.saturating_sub(unix_now());
            if remaining < SHORT_LIVED_NETRC_WARN_SECS {
                eprintln!(
                    "warning: writing short-lived token (expires in {remaining}s) to static netrc {netrc_path}; mint a longer-lived read token with `bank auth token create` if needed"
                );
            }
        }
        nix_config.set_netrc_file(&netrc_path);
        netrc_written = Some(netrc_path);
    }

    nix_config.save().await?;

    let out = json!({
        "cache": cache.as_str(),
        "server": server_name.as_str(),
        "substituter": substituter,
        "public_key": public_key,
        "netrc_file": netrc_written,
    });
    emit_output(global, &out, |fmt| {
        let mut rows = vec![
            ("Cache", cache.as_str().to_owned()),
            ("Server", server_name.as_str().to_owned()),
            ("Substituter", substituter.clone()),
            ("Public key", public_key.clone()),
        ];
        if let Some(ref p) = netrc_written {
            rows.push(("Netrc file", p.clone()));
        }
        print_kv(&rows, fmt);
    })
}
