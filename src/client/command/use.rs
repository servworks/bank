use anyhow::{Result, anyhow};
use clap::Parser;
use oath::cli::{GlobalArgs, emit_output, print_kv};
use reqwest::Url;
use serde_json::json;

use crate::client::cache::CacheRef;
use crate::client::config::{BANK_APP, api_client_for_cache};
use crate::client::nix_config::NixConfig;
use crate::client::nix_netrc::NixNetrc;

/// Configure Nix to use a binary cache.
#[derive(Debug, Parser)]
pub struct Use {
    /// The cache to configure (`servername:cachename` or `cachename`).
    pub cache: CacheRef,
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
        let mut nix_netrc = NixNetrc::load().await?;
        let host = Url::parse(&substituter)?
            .host()
            .map(|h| h.to_string())
            .ok_or_else(|| anyhow!("substituter URL missing host: {substituter}"))?;
        nix_netrc.add_token(host, token);
        nix_netrc.save().await?;

        let netrc_path = nix_netrc
            .path()
            .ok_or_else(|| anyhow!("missing netrc path"))?
            .display()
            .to_string();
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
