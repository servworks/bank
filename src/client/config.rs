//! Client configurations (`$XDG_CONFIG_HOME/bank/config.toml`).

use std::collections::HashMap;
use std::env;
use std::fs::{self, read_to_string};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use oath::cli::GlobalArgs;
use oath::client::{
    ClientApp, ClientConfig, ServerProfile, ServiceDirectory, is_loopback_host, validate_server_url,
};
use oath::credentials::CredentialHelperConfig;
use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::client::api::ApiClient;
use crate::client::cache::{CacheName, CacheRef, ServerName};

pub const BANK_APP: ClientApp = ClientApp::new("bank", "BANK");

pub const ENV_CONFIG: &str = "BANK_CONFIG";
pub const ENV_URL: &str = "BANK_URL";
pub const ENV_TOKEN: &str = "BANK_TOKEN";
pub const ENV_SERVER: &str = "BANK_SERVER";

/// Configuration loader backed by `oath::client::ClientConfig` atomic `0600` persistence.
#[derive(Debug)]
pub struct Config {
    data: ConfigData,
    path: Option<PathBuf>,
}

/// Client configuration TOML schema (supports both `oath` snake_case and legacy kebab-case keys).
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ConfigData {
    #[serde(rename = "default_server", alias = "default-server")]
    pub default_server: Option<ServerName>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_helper: Option<CredentialHelperConfig>,

    #[serde(default = "HashMap::new")]
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub servers: HashMap<ServerName, ServerConfig>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Configuration of a single server.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    #[serde(rename = "url", alias = "endpoint")]
    pub endpoint: String,
    #[serde(flatten)]
    pub token: Option<ServerTokenConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_helper: Option<CredentialHelperConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_key: Option<String>,
    #[serde(default, alias = "insecure-http", skip_serializing_if = "is_false")]
    pub insecure_http: bool,
}

impl ServerConfig {
    pub fn from_oath_profile(profile: &ServerProfile) -> Self {
        let token = profile
            .token_file
            .as_ref()
            .map(|p| ServerTokenConfig::File {
                token_file: p.to_string_lossy().into_owned(),
            });
        Self {
            endpoint: profile.url.to_string(),
            token,
            issuer: profile.issuer.clone(),
            credential_helper: profile.credential_helper.clone(),
            credential_key: profile.credential_key.clone(),
            insecure_http: profile.insecure_http,
        }
    }

    pub fn to_oath_profile(&self) -> Result<ServerProfile> {
        let url = Url::parse(&self.endpoint)
            .with_context(|| format!("invalid server URL {:?}", self.endpoint))?;
        let (token, token_file) = match &self.token {
            Some(ServerTokenConfig::Raw { token }) => (Some(token.clone()), None),
            Some(ServerTokenConfig::File { token_file }) => (None, Some(PathBuf::from(token_file))),
            None => (None, None),
        };
        Ok(ServerProfile {
            url,
            token,
            token_file,
            issuer: self.issuer.clone(),
            credential_helper: self.credential_helper.clone(),
            credential_key: self.credential_key.clone(),
            insecure_http: self.insecure_http,
        })
    }

    pub fn has_inline_token(&self) -> bool {
        matches!(
            &self.token,
            Some(ServerTokenConfig::Raw { token }) if !token.trim().is_empty()
        )
    }

    pub fn token(&self) -> Result<Option<String>> {
        if let Ok(profile) = self.to_oath_profile() {
            return profile.resolved_token();
        }
        self.token.as_ref().map(|token| token.get()).transpose()
    }
}

/// Configured server token (legacy inline or external file).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ServerTokenConfig {
    Raw {
        token: String,
    },
    File {
        #[serde(rename = "token_file", alias = "token-file")]
        token_file: String,
    },
}

impl ServerTokenConfig {
    pub fn get(&self) -> Result<String> {
        match self {
            ServerTokenConfig::Raw { token } => Ok(token.clone()),
            ServerTokenConfig::File { token_file } => Ok(read_to_string(token_file)
                .map(|t| t.trim().to_string())
                .with_context(|| format!("Failed to read token from {token_file}"))?),
        }
    }
}

/// Wrapper that automatically saves the config once dropped.
pub struct ConfigWriteGuard<'a>(&'a mut Config);

impl Config {
    /// Loads the configuration from the default path (`BANK_CONFIG` or XDG).
    pub fn load() -> Result<Self> {
        Self::load_from(None)
    }

    /// Loads the configuration from an explicit path, `BANK_CONFIG`, or XDG.
    pub fn load_from(explicit_path: Option<&Path>) -> Result<Self> {
        let path = resolve_config_path(explicit_path)
            .map_err(|e| {
                tracing::warn!("Could not get config path: {}", e);
                e
            })
            .ok();

        let data = ConfigData::load_from_path(path.as_ref())?;

        Ok(Self { data, path })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn as_mut(&mut self) -> ConfigWriteGuard<'_> {
        ConfigWriteGuard(self)
    }

    pub fn to_oath_client_config(&self) -> Result<ClientConfig> {
        let mut oath_cfg = ClientConfig {
            default_server: self
                .data
                .default_server
                .as_ref()
                .map(|n| n.as_str().to_owned()),
            credential_helper: self.data.credential_helper.clone(),
            servers: Default::default(),
        };
        for (name, server) in &self.data.servers {
            let profile = server.to_oath_profile()?;
            oath_cfg.servers.insert(name.as_str().to_owned(), profile);
        }
        Ok(oath_cfg)
    }

    /// Atomically persists non-secret server profiles with `0600` permissions via
    /// `oath::client::ClientConfig` (auto-migrating any legacy inline tokens first).
    pub fn save(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let oath_cfg = self.to_oath_client_config()?;
            oath_cfg.save_for(BANK_APP, path)?;
            tracing::debug!("Saved modified configuration to {:?}", path);
        }

        Ok(())
    }

    /// Resolves the target server considering `GlobalArgs` (`--url`, `--token`, `--server`),
    /// `BANK_*` environment variables, saved profiles, and `services.toml`.
    pub fn resolve_profile_global(
        &self,
        global: &GlobalArgs,
        server_override: Option<&ServerName>,
    ) -> Result<(ServerName, ServerProfile)> {
        let explicit_url = global
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| non_empty_env(ENV_URL));
        let explicit_token = global
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| non_empty_env(ENV_TOKEN));

        if server_override.is_none()
            && let Some(url_str) = explicit_url
        {
            let parsed =
                Url::parse(&url_str).with_context(|| format!("parsing server URL {url_str:?}"))?;
            let insecure = is_loopback_host(parsed.host_str());
            validate_server_url(&parsed, insecure)?;
            let dir_issuer = ServiceDirectory::load_default().ok().and_then(|d| d.issuer);
            let name = ServerName::new_unchecked_env();
            return Ok((
                name,
                ServerProfile {
                    url: parsed,
                    token: explicit_token,
                    token_file: None,
                    issuer: dir_issuer,
                    credential_helper: self.data.credential_helper.clone(),
                    credential_key: None,
                    insecure_http: insecure,
                },
            ));
        }

        let global_srv = global
            .server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::parse::<ServerName>)
            .transpose()?;
        let env_srv = non_empty_env(ENV_SERVER)
            .map(|s| s.parse::<ServerName>())
            .transpose()?;
        let target_srv = server_override.or(global_srv.as_ref()).or(env_srv.as_ref());

        if let Some(srv) = target_srv {
            let cfg = self
                .data
                .servers
                .get(srv)
                .ok_or_else(|| anyhow!("Server \"{}\" does not exist", srv.as_str()))?;
            return self.finalize_profile(srv.clone(), cfg, explicit_token, global.quiet);
        }

        if let Ok((name, cfg)) = self.data.default_server() {
            return self.finalize_profile(name.clone(), cfg, explicit_token, global.quiet);
        }

        if let Ok(dir) = ServiceDirectory::load_default()
            && let Some(svc_url) = dir.url_for(BANK_APP.name)
        {
            let url = Url::parse(svc_url)
                .with_context(|| format!("parsing service directory URL {svc_url:?}"))?;
            let insecure = is_loopback_host(url.host_str());
            validate_server_url(&url, insecure)?;
            return Ok((
                "default".parse()?,
                ServerProfile {
                    url,
                    token: explicit_token,
                    token_file: None,
                    issuer: dir.issuer,
                    credential_helper: self.data.credential_helper.clone(),
                    credential_key: None,
                    insecure_http: insecure,
                },
            ));
        }

        Err(anyhow!(
            "No server configured; run `bank auth login <name> <url>` or set {ENV_URL}"
        ))
    }

    fn finalize_profile(
        &self,
        name: ServerName,
        cfg: &ServerConfig,
        explicit_token: Option<String>,
        quiet: bool,
    ) -> Result<(ServerName, ServerProfile)> {
        let mut profile = cfg.to_oath_profile()?;
        if profile.credential_helper.is_none() {
            profile.credential_helper = self.data.credential_helper.clone();
        }
        if let Some(tok) = explicit_token {
            profile.token = Some(tok);
        } else if cfg.has_inline_token()
            && !quiet
            && let Some(path) = &self.path
        {
            eprintln!(
                "warning: legacy plaintext token found in {}; run `bank auth migrate-secrets`",
                path.display()
            );
        }
        validate_server_url(&profile.url, profile.insecure_http)?;
        Ok((name, profile))
    }

    pub fn resolve_cache_global(
        &self,
        global: &GlobalArgs,
        r: &CacheRef,
    ) -> Result<(ServerName, ServerProfile, CacheName)> {
        match r {
            CacheRef::DefaultServer(cache) => {
                let (name, profile) = self.resolve_profile_global(global, None)?;
                Ok((name, profile, cache.clone()))
            }
            CacheRef::ServerQualified(server, cache) => {
                let (name, profile) = self.resolve_profile_global(global, Some(server))?;
                Ok((name, profile, cache.clone()))
            }
        }
    }

    /// Resolves the target server considering `--server`, `BANK_URL`, and `BANK_TOKEN`.
    pub fn resolve_server(
        &self,
        server_override: Option<&ServerName>,
    ) -> Result<(ServerName, ServerConfig)> {
        let env_url = non_empty_env(ENV_URL);
        let env_token = non_empty_env(ENV_TOKEN);

        if server_override.is_none()
            && let Some(url) = env_url
        {
            let parsed = Url::parse(&url).with_context(|| format!("parsing {ENV_URL} {url:?}"))?;
            let insecure = is_loopback_host(parsed.host_str());
            validate_server_url(&parsed, insecure)?;
            let name = ServerName::new_unchecked_env();
            let cfg = ServerConfig {
                endpoint: url,
                token: env_token.map(|token| ServerTokenConfig::Raw { token }),
                issuer: None,
                credential_helper: self.data.credential_helper.clone(),
                credential_key: None,
                insecure_http: insecure,
            };
            return Ok((name, cfg));
        }

        let (name, base) = if let Some(srv) = server_override {
            let cfg = self
                .data
                .servers
                .get(srv)
                .ok_or_else(|| anyhow!("Server \"{}\" does not exist", srv.as_str()))?;
            (srv.clone(), cfg.clone())
        } else {
            let (n, cfg) = self.data.default_server()?;
            (n.clone(), cfg.clone())
        };

        let mut resolved = base;
        if let Some(token) = env_token {
            resolved.token = Some(ServerTokenConfig::Raw { token });
        }

        Ok((name, resolved))
    }

    /// Resolves a `CacheRef` with optional `--server`, `BANK_URL`, and `BANK_TOKEN` overrides.
    pub fn resolve_cache_with_overrides(
        &self,
        r: &CacheRef,
        server_override: Option<&ServerName>,
    ) -> Result<(ServerName, ServerConfig, CacheName)> {
        match r {
            CacheRef::DefaultServer(cache) => {
                let (name, cfg) = self.resolve_server(server_override)?;
                Ok((name, cfg, cache.clone()))
            }
            CacheRef::ServerQualified(server, cache) => {
                let (name, cfg) = self.resolve_server(Some(server))?;
                Ok((name, cfg, cache.clone()))
            }
        }
    }
}

pub async fn api_client_for_global(global: &GlobalArgs) -> Result<(ServerName, ApiClient)> {
    let config = Config::load_from(global.config.as_deref())?;
    let (name, profile) = config.resolve_profile_global(global, None)?;
    let api = ApiClient::from_oath_profile_async(name.as_str(), &profile).await?;
    Ok((name, api))
}

pub async fn api_client_for_cache(
    global: &GlobalArgs,
    cache_ref: &CacheRef,
) -> Result<(ServerName, ServerProfile, ApiClient, CacheName)> {
    let config = Config::load_from(global.config.as_deref())?;
    let (name, profile, cache_name) = config.resolve_cache_global(global, cache_ref)?;
    let api = ApiClient::from_oath_profile_async(name.as_str(), &profile).await?;
    Ok((name, profile, api, cache_name))
}

impl Deref for Config {
    type Target = ConfigData;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl ConfigData {
    fn load_from_path(path: Option<&PathBuf>) -> Result<Self> {
        if let Some(path) = path
            && path.exists()
        {
            let contents = fs::read(path)?;
            let s = std::str::from_utf8(&contents)?;
            let data = toml::from_str(s)?;
            return Ok(data);
        }

        Ok(ConfigData::default())
    }

    pub fn default_server(&self) -> Result<(&ServerName, &ServerConfig)> {
        if let Some(name) = &self.default_server {
            let config = self.servers.get(name).ok_or_else(|| {
                anyhow!(
                    "Configured default server \"{}\" does not exist",
                    name.as_str()
                )
            })?;
            Ok((name, config))
        } else if let Some((name, config)) = self.servers.iter().next() {
            Ok((name, config))
        } else {
            Err(anyhow!("No servers are available."))
        }
    }

    pub fn resolve_cache<'a>(
        &'a self,
        r: &'a CacheRef,
    ) -> Result<(&'a ServerName, &'a ServerConfig, &'a CacheName)> {
        match r {
            CacheRef::DefaultServer(cache) => {
                let (name, config) = self.default_server()?;
                Ok((name, config, cache))
            }
            CacheRef::ServerQualified(server, cache) => {
                let config = self
                    .servers
                    .get(server)
                    .ok_or_else(|| anyhow!("Server \"{}\" does not exist", server.as_str()))?;
                Ok((server, config, cache))
            }
        }
    }
}

impl<'a> Deref for ConfigWriteGuard<'a> {
    type Target = ConfigData;

    fn deref(&self) -> &Self::Target {
        &self.0.data
    }
}

impl<'a> DerefMut for ConfigWriteGuard<'a> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0.data
    }
}

impl<'a> Drop for ConfigWriteGuard<'a> {
    fn drop(&mut self) {
        if let Err(e) = self.0.save() {
            tracing::error!("Could not save modified configuration: {}", e);
        }
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.trim().is_empty())
}

pub fn resolve_config_path(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    BANK_APP.default_config_path()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn parses_snake_and_kebab_case_and_saves_atomically_without_inline_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real-config.toml");
        let link = dir.path().join("config.toml");
        fs::write(
            &target,
            "default-server = \"prod\"\n\n[servers.prod]\nendpoint = \"https://bank.example.com/\"\ntoken-file = \"/tmp/tok\"\n",
        )
        .unwrap();
        symlink(&target, &link).unwrap();

        let mut cfg = Config::load_from(Some(&link)).unwrap();
        assert_eq!(cfg.default_server.as_ref().unwrap().as_str(), "prod");
        assert_eq!(
            cfg.servers
                .get(&"prod".parse::<ServerName>().unwrap())
                .unwrap()
                .endpoint,
            "https://bank.example.com/"
        );

        {
            let mut guard = cfg.as_mut();
            let mut profile = ServerProfile::new(
                Url::parse("http://bank.internal:8080/").unwrap(),
                Some("secret-tok".to_string()),
                true,
            )
            .unwrap();
            profile.issuer = Some("https://auth.example.com/".to_string());
            guard.servers.insert(
                "lan".parse().unwrap(),
                ServerConfig::from_oath_profile(&profile),
            );
        }

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let raw_saved = fs::read_to_string(&target).unwrap();
        assert!(
            !raw_saved.contains("secret-tok"),
            "config.toml must never serialize inline tokens"
        );

        let reloaded = Config::load_from(Some(&link)).unwrap();
        let lan = reloaded
            .servers
            .get(&"lan".parse::<ServerName>().unwrap())
            .unwrap();
        assert!(lan.insecure_http);
        assert_eq!(lan.issuer.as_deref(), Some("https://auth.example.com/"));

        let oath_reloaded = ClientConfig::load(&link).unwrap();
        assert!(oath_reloaded.servers["lan"].insecure_http);
        assert_eq!(
            oath_reloaded.servers["lan"].issuer.as_deref(),
            Some("https://auth.example.com/")
        );
    }
}
