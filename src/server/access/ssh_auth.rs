//! In-memory single-use stores for `--web` CLI login and `--ssh` SSHSIG auth.

use std::fmt;

use anyhow::{Result, bail};
use indexmap::IndexMap;
use oath::flows::{self, AuthFlows};
use reqwest::Url;

pub use oath::flows::{
    FLOW_TTL, MAX_PENDING_FLOWS as MAX_EPHEMERAL_ENTRIES, ValidatedSshKey,
    parse_and_validate_ssh_pubkey, ssh_login_namespace, validate_login_state, verify_ssh_signature,
};

use crate::server::core::cache::CacheNamePattern;
use crate::server::token::CachePermission;

pub const SSH_LOGIN_NAMESPACE: &str = "servworks-login:bank";
pub const CODE_TTL_SECS: u64 = FLOW_TTL.as_secs();

#[derive(Debug, Clone)]
pub struct CliLoginGrant {
    pub sub: String,
    pub admin: bool,
    pub caches: IndexMap<CacheNamePattern, CachePermission>,
    pub max_exp: Option<i64>,
    pub parent_jti: Option<String>,
}

#[derive(Clone)]
struct CliLoginScope {
    admin: bool,
    caches: IndexMap<CacheNamePattern, CachePermission>,
    max_exp: Option<i64>,
    parent_jti: Option<String>,
}

/// Ephemeral single-use code & challenge store backed by `oath::flows::AuthFlows`.
#[derive(Default)]
pub struct EphemeralAuthStore {
    flows: AuthFlows<CliLoginScope>,
}

impl fmt::Debug for EphemeralAuthStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralAuthStore").finish_non_exhaustive()
    }
}

impl EphemeralAuthStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_cli_code(&self, grant: CliLoginGrant, state: String) -> Result<String> {
        self.flows.mint_web_code(
            grant.sub,
            state,
            CliLoginScope {
                admin: grant.admin,
                caches: grant.caches,
                max_exp: grant.max_exp,
                parent_jti: grant.parent_jti,
            },
        )
    }

    pub fn consume_cli_code(&self, code: &str, state: &str) -> Option<CliLoginGrant> {
        let pending = self.flows.consume_web_code(code, state).ok()?;
        Some(CliLoginGrant {
            sub: pending.sub,
            admin: pending.scope.admin,
            caches: pending.scope.caches,
            max_exp: pending.scope.max_exp,
            parent_jti: pending.scope.parent_jti,
        })
    }

    pub fn create_ssh_challenge(&self, username: Option<String>) -> Result<(String, String)> {
        let ns = ssh_login_namespace("bank")?;
        self.flows.mint_ssh_challenge(username, ns)
    }

    pub fn consume_ssh_challenge(&self, challenge_id: &str) -> Option<flows::PendingSshChallenge> {
        self.flows.consume_ssh_challenge(challenge_id).ok()
    }
}

/// Validates a `--web` CLI login callback URL against open redirects.
pub fn validate_loopback_callback(callback: &str) -> Result<Url> {
    let url = flows::validate_loopback_callback(callback)?;
    if url.port() == Some(0) {
        bail!("callback URL must include an explicit non-zero port");
    }
    if url.query().is_some() {
        bail!("callback URL must not include a query string");
    }
    if url.fragment().is_some() {
        bail!("callback URL must not include a fragment");
    }
    Ok(url)
}

/// Validates `--web` CSRF `state` token (16..=256 ASCII URL-safe characters).
pub fn validate_state(state: &str) -> bool {
    validate_login_state(state).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_callback_validation() {
        assert!(validate_loopback_callback("http://127.0.0.1:43210/callback").is_ok());
        assert!(validate_loopback_callback("http://[::1]:43210/callback").is_ok());

        assert!(validate_loopback_callback("https://127.0.0.1:43210/callback").is_err());
        assert!(validate_loopback_callback("http://localhost:43210/callback").is_err());
        assert!(validate_loopback_callback("http://evil.example.com:80/callback").is_err());
        assert!(validate_loopback_callback("http://127.0.0.1/callback").is_err());
        assert!(validate_loopback_callback("http://127.0.0.1:0/callback").is_err());
        assert!(validate_loopback_callback("http://127.0.0.1:8080/callback?foo=bar").is_err());
        assert!(validate_loopback_callback("http://127.0.0.1:8080/callback#frag").is_err());
        assert!(validate_loopback_callback("http://user@127.0.0.1:8080/callback").is_err());
    }

    #[test]
    fn state_validation() {
        assert!(validate_state("0123456789abcdef"));
        assert!(!validate_state("short"));
        assert!(!validate_state("has spaces in state value!!"));
    }

    #[test]
    fn single_use_cli_code_and_ssh_challenge() {
        let store = EphemeralAuthStore::new();
        let grant = CliLoginGrant {
            sub: "alice".to_string(),
            admin: false,
            caches: IndexMap::new(),
            max_exp: None,
            parent_jti: None,
        };
        let state = "abcdefghijklmnop".to_string();
        let code = store.create_cli_code(grant, state.clone()).unwrap();

        assert!(store.consume_cli_code(&code, "wrong-state-value").is_none());
        assert!(store.consume_cli_code(&code, &state).is_none());

        let code2 = store
            .create_cli_code(
                CliLoginGrant {
                    sub: "alice".to_string(),
                    admin: true,
                    caches: IndexMap::new(),
                    max_exp: None,
                    parent_jti: None,
                },
                state.clone(),
            )
            .unwrap();
        let consumed = store.consume_cli_code(&code2, &state).unwrap();
        assert_eq!(consumed.sub, "alice");
        assert!(consumed.admin);
        assert!(store.consume_cli_code(&code2, &state).is_none());

        let (cid, challenge) = store
            .create_ssh_challenge(Some("alice".to_string()))
            .unwrap();
        assert_eq!(challenge.len(), 64);
        let pending = store.consume_ssh_challenge(&cid).unwrap();
        assert_eq!(pending.username.as_deref(), Some("alice"));
        assert_eq!(pending.challenge, challenge);
        assert_eq!(pending.namespace, SSH_LOGIN_NAMESPACE);
        assert!(store.consume_ssh_challenge(&cid).is_none());
    }

    #[test]
    fn ephemeral_store_caps_capacity() {
        let store = EphemeralAuthStore::new();
        for _ in 0..MAX_EPHEMERAL_ENTRIES {
            store.create_ssh_challenge(None).unwrap();
        }
        assert!(store.create_ssh_challenge(None).is_err());
    }
}
