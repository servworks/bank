//! Client configurations (`$XDG_CONFIG_HOME/bank/config.toml`).

use std::collections::HashMap;
use std::env;
use std::fs::{self, Permissions, read_to_string};
use std::io::Write;
use std::ops::{Deref, DerefMut};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use oath::client::ClientApp;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::client::cache::{CacheName, CacheRef, ServerName};

pub const BANK_APP: ClientApp = ClientApp::new("bank", "BANK");
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

pub const ENV_CONFIG: &str = "BANK_CONFIG";
pub const ENV_URL: &str = "BANK_URL";
pub const ENV_TOKEN: &str = "BANK_TOKEN";

/// Configuration loader with atomic `0600` persistence.
#[derive(Debug)]
pub struct Config {
    data: ConfigData,
    path: Option<PathBuf>,
}

/// Client configuration TOML schema.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ConfigData {
    #[serde(rename = "default_server", alias = "default-server")]
    pub default_server: Option<ServerName>,

    #[serde(default = "HashMap::new")]
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub servers: HashMap<ServerName, ServerConfig>,
}

/// Configuration of a single server.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    #[serde(rename = "url", alias = "endpoint")]
    pub endpoint: String,
    #[serde(flatten)]
    pub token: Option<ServerTokenConfig>,
}

impl ServerConfig {
    pub fn token(&self) -> Result<Option<String>> {
        self.token.as_ref().map(|token| token.get()).transpose()
    }
}

/// Configured server token (inline or external file).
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

    pub fn as_mut(&mut self) -> ConfigWriteGuard<'_> {
        ConfigWriteGuard(self)
    }

    /// Atomically persists the configuration with `0600` permissions in a `0700` directory,
    /// preserving symlink targets.
    pub fn save(&self) -> Result<()> {
        if let Some(path) = &self.path {
            let serialized = toml::to_string(&self.data)?;
            let target = resolve_symlink_target(path)?;

            if let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                if !parent.exists() {
                    fs::create_dir_all(parent)?;
                }
                let _ = fs::set_permissions(parent, Permissions::from_mode(DIR_MODE));
            }

            let parent_dir = target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));

            let mut tmp = NamedTempFile::new_in(parent_dir)?;
            tmp.as_file()
                .set_permissions(Permissions::from_mode(FILE_MODE))?;
            tmp.write_all(serialized.as_bytes())?;
            tmp.as_file().sync_all()?;
            tmp.persist(&target)
                .map_err(|e| anyhow!("Failed to persist config to {:?}: {}", target, e.error))?;

            tracing::debug!("Saved modified configuration to {:?}", target);
        }

        Ok(())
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
            let name = ServerName::new_unchecked_env();
            let cfg = ServerConfig {
                endpoint: url,
                token: env_token.map(|token| ServerTokenConfig::Raw { token }),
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

fn resolve_config_path(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    BANK_APP.default_config_path()
}

fn resolve_symlink_target(path: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if let Ok(canon) = fs::canonicalize(path) {
                return Ok(canon);
            }
            let link = fs::read_link(path)?;
            if link.is_absolute() {
                Ok(link)
            } else {
                Ok(path.parent().unwrap_or_else(|| Path::new(".")).join(link))
            }
        }
        _ => Ok(path.to_path_buf()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn parses_snake_and_kebab_case_and_saves_atomically_preserving_symlink() {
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
            guard.servers.insert(
                "local".parse().unwrap(),
                ServerConfig {
                    endpoint: "http://127.0.0.1:8080/".to_string(),
                    token: Some(ServerTokenConfig::Raw {
                        token: "secret-tok".to_string(),
                    }),
                },
            );
        }

        // Symlink itself must remain a symlink pointing to `target`, with 0600 permissions.
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let reloaded = Config::load_from(Some(&link)).unwrap();
        assert!(reloaded.servers.contains_key(&"local".parse().unwrap()));
    }
}
