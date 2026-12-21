//! Access control and JWT/JWS token handling.

#![deny(
    asm_sub_register,
    deprecated,
    missing_abi,
    unsafe_code,
    unused_macros,
    unused_must_use,
    unused_unsafe
)]
#![deny(clippy::from_over_into, clippy::needless_question_mark)]
#![cfg_attr(
    not(debug_assertions),
    deny(unused_imports, unused_mut, unused_variables)
)]

pub mod pq;
pub mod util;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::error::Error as StdError;
use std::fmt;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, Utc};
use displaydoc::Display;
use indexmap::IndexMap;
use jwt_simple::prelude::{Duration, RSAKeyPairLike, RSAPublicKeyLike, VerificationOptions};
pub use jwt_simple::{
    algorithms::{HS256Key, MACLike, RS256KeyPair, RS256PublicKey},
    claims::{Claims, JWTClaims},
    prelude::UnixTimeStamp,
};
use serde::{Deserialize, Serialize};
use serde_with::{BoolFromInt, serde_as};
use uuid::Uuid;

use crate::server::core::cache::{CacheName, CacheNamePattern};
use pq::{
    ALG_HS256, ALG_HS512, ALG_MLDSA65, ALG_RS256, Audience, ServworksBankCachePerm,
    ServworksBankClaims, ServworksClaims, ServworksNamespace, TokenAlg, TokenVerifier,
};

pub const CLAIM_NAMESPACE: &str = "https://jwt.bank.rs/v1";
pub const LEGACY_CLAIM_NAMESPACE: &str = "https://jwt.attic.rs/v1";

macro_rules! require_permission_function {
    ($name:ident, $descr:literal, $member:ident) => {
        pub fn $name(&self) -> Result<()> {
            if !self.$member {
                tracing::debug!("Client has no {} permission", $descr);
                if self.can_discover() {
                    Err(Error::PermissionDenied)
                } else {
                    Err(Error::NoDiscoveryPermission)
                }
            } else {
                Ok(())
            }
        }
    };
}

/// A validated token or synthesized authenticated identity.
#[derive(Debug, Clone)]
pub struct Token {
    sub: String,
    iss: Option<String>,
    aud: Option<Audience>,
    iat: Option<i64>,
    nbf: Option<i64>,
    exp: i64,
    jti: Option<String>,
    admin: bool,
    groups: Vec<String>,
    caches: IndexMap<CacheNamePattern, CachePermission>,
}

/// Legacy and Servworks custom claims container for RS256 verification via `jwt-simple`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DualCustomClaims {
    #[serde(
        rename = "https://jwt.servworks.dev/v1",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    servworks: Option<ServworksNamespace>,
    #[serde(
        rename = "https://jwt.bank.rs/v1",
        alias = "https://jwt.attic.rs/v1",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    bank_ns: Option<BankAccess>,
}

/// Legacy `https://jwt.bank.rs/v1` cache map.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BankAccess {
    pub caches: IndexMap<CacheNamePattern, CachePermission>,
}

/// Permission to a single cache.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CachePermission {
    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "r")]
    #[serde_as(as = "BoolFromInt")]
    pub pull: bool,

    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "w")]
    #[serde_as(as = "BoolFromInt")]
    pub push: bool,

    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "d")]
    #[serde_as(as = "BoolFromInt")]
    pub delete: bool,

    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "cc")]
    #[serde_as(as = "BoolFromInt")]
    pub create_cache: bool,

    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "cr")]
    #[serde_as(as = "BoolFromInt")]
    pub configure_cache: bool,

    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "cq")]
    #[serde_as(as = "BoolFromInt")]
    pub configure_cache_retention: bool,

    #[serde(default = "CachePermission::permission_default")]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[serde(rename = "cd")]
    #[serde_as(as = "BoolFromInt")]
    pub destroy_cache: bool,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Access and token verification errors.
#[derive(Debug, Display)]
#[ignore_extra_doc_attributes]
pub enum Error {
    /// User has no permission to this cache.
    NoDiscoveryPermission,

    /// User does not have permission to complete this action.
    PermissionDenied,

    /// JWT error: {0}
    TokenError(jwt_simple::Error),

    /// PQ JWS error: {0}
    PqJwsError(String),

    /// Invalid key material: {0}
    InvalidKey(String),

    /// Base64 decode error: {0}
    Base64Error(base64::DecodeError),

    /// RSA Key error: {0}
    RsaKeyError(rsa::pkcs1::Error),

    /// Failure decoding the base64 layer of the base64 encoded PEM
    Utf8Error(std::str::Utf8Error),

    /// Pubkey-only JWT authentication cannot create signed JWTs
    PubkeyOnlyCannotCreateToken,
}

/// Supported single-key signature types.
pub enum SignatureType {
    HS512(Vec<u8>),
    Oath(TokenVerifier),
    HS256(HS256Key),
    RS256(Box<RS256KeyPair>),
    RS256PubkeyOnly(RS256PublicKey),
}

/// Multi-algorithm key set used by the server for signing and verification.
#[derive(Clone)]
pub struct TokenKeySet {
    pub oath: TokenVerifier,
    pub hs256_signer: Option<HS256Key>,
    pub rs256_signer: Option<Box<RS256KeyPair>>,
    pub rs256_verifier: Option<RS256PublicKey>,
}

impl Default for TokenKeySet {
    fn default() -> Self {
        Self {
            oath: TokenVerifier::from_materials(None, None, None, None, None, None)
                .expect("empty TokenVerifier is valid"),
            hs256_signer: None,
            rs256_signer: None,
            rs256_verifier: None,
        }
    }
}

impl fmt::Debug for TokenKeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenKeySet")
            .field("oath", &self.oath)
            .field("hs256_signer", &self.hs256_signer.is_some())
            .field("rs256_signer", &self.rs256_signer.is_some())
            .field("rs256_verifier", &self.rs256_verifier.is_some())
            .finish()
    }
}

impl TokenKeySet {
    pub fn has_any_verifier(&self) -> bool {
        self.oath.has_any_verifier() || self.rs256_signer.is_some() || self.rs256_verifier.is_some()
    }

    pub fn has_hs512(&self) -> bool {
        self.oath.supported_algs().contains(&ALG_HS512)
    }

    pub fn has_mldsa65_signer(&self) -> bool {
        self.oath
            .clone()
            .with_default_alg(Some(TokenAlg::MlDsa65))
            .default_signing_alg()
            .ok()
            == Some(TokenAlg::MlDsa65)
    }

    pub fn has_mldsa65_verifier(&self) -> bool {
        self.oath.supported_algs().contains(&ALG_MLDSA65)
    }

    /// Verifies a Compact JWS against whichever configured key matches its header `alg`.
    pub fn verify(
        &self,
        token: &str,
        issuer: Option<&str>,
        audiences: Option<&HashSet<String>>,
    ) -> Result<Token> {
        let alg = pq::peek_jws_alg(token)?;
        if alg == ALG_RS256 {
            let pk = self
                .rs256_verifier
                .clone()
                .or_else(|| self.rs256_signer.as_deref().map(|kp| kp.public_key()))
                .ok_or_else(|| Error::PqJwsError("RS256 is not configured".to_string()))?;
            return verify_rs256_with_pubkey(token, &pk, issuer, audiences);
        }

        let claims = pq::verify_with_oath(
            &self.oath,
            token,
            issuer,
            audiences,
            oath::token::unix_now(),
        )?;
        Ok(Token::from_servworks_claims(claims))
    }

    /// Signs a token using the requested PQ algorithm or the server's default signing key.
    pub fn sign(
        &self,
        token: &Token,
        preferred_alg: Option<TokenAlg>,
        issuer: Option<&str>,
        audiences: Option<&HashSet<String>>,
    ) -> Result<(String, &'static str)> {
        let claims = token.to_servworks_claims(issuer, audiences);
        match preferred_alg {
            Some(TokenAlg::Hs512) => {
                let jwt = pq::sign_with_oath(&self.oath, &claims, TokenAlg::Hs512)?;
                Ok((jwt, ALG_HS512))
            }
            Some(TokenAlg::MlDsa65) => {
                let jwt = pq::sign_with_oath(&self.oath, &claims, TokenAlg::MlDsa65)?;
                Ok((jwt, ALG_MLDSA65))
            }
            Some(TokenAlg::Hs256) => {
                let key = self.hs256_signer.as_ref().ok_or_else(|| {
                    Error::InvalidKey("HS256 signing key is not configured".to_string())
                })?;
                Ok((sign_hs256_legacy(token, key, issuer, audiences)?, ALG_HS256))
            }
            None => {
                if self.has_hs512() {
                    Ok((
                        pq::sign_with_oath(&self.oath, &claims, TokenAlg::Hs512)?,
                        ALG_HS512,
                    ))
                } else if self.has_mldsa65_signer() {
                    Ok((
                        pq::sign_with_oath(&self.oath, &claims, TokenAlg::MlDsa65)?,
                        ALG_MLDSA65,
                    ))
                } else if let Some(rs_kp) = self.rs256_signer.as_deref() {
                    let jwt = sign_rs256_legacy(token, rs_kp, issuer, audiences)?;
                    Ok((jwt, ALG_RS256))
                } else if let Some(key) = self.hs256_signer.as_ref() {
                    let jwt = sign_hs256_legacy(token, key, issuer, audiences)?;
                    Ok((jwt, ALG_HS256))
                } else {
                    Err(Error::PubkeyOnlyCannotCreateToken)
                }
            }
        }
    }
}

fn verify_rs256_with_pubkey(
    token: &str,
    pk: &RS256PublicKey,
    issuer: Option<&str>,
    audiences: Option<&HashSet<String>>,
) -> Result<Token> {
    let opts = VerificationOptions {
        reject_before: None,
        accept_future: false,
        required_subject: None,
        required_key_id: None,
        required_public_key: None,
        required_nonce: None,
        allowed_issuers: issuer.map(|s| [s.to_owned()].into()),
        allowed_audiences: audiences.cloned(),
        time_tolerance: None,
        max_validity: None,
        max_token_length: None,
        max_header_length: None,
        artificial_time: None,
    };

    let verified: JWTClaims<DualCustomClaims> = pk
        .verify_token(token, Some(opts))
        .map_err(Error::TokenError)?;
    let sub = verified
        .subject
        .ok_or_else(|| Error::PqJwsError("empty 'sub' claim".to_string()))?;
    pq::validate_subject(&sub)?;
    let exp = verified
        .expires_at
        .ok_or_else(|| Error::PqJwsError("missing 'exp' claim".to_string()))?
        .as_secs() as i64;
    let now = pq::current_unix_ts();
    if now >= exp {
        return Err(Error::PqJwsError("token expired".to_string()));
    }
    let nbf = verified.invalid_before.map(|d| d.as_secs() as i64);
    if verified.custom.servworks.is_some() {
        let nbf_val =
            nbf.ok_or_else(|| Error::PqJwsError("missing required 'nbf' claim".to_string()))?;
        if nbf_val > exp {
            return Err(Error::PqJwsError("token nbf exceeds exp".to_string()));
        }
        if nbf_val > now {
            return Err(Error::PqJwsError("token not yet valid (nbf)".to_string()));
        }
    } else if let Some(nbf_val) = nbf {
        if nbf_val > exp {
            return Err(Error::PqJwsError("token nbf exceeds exp".to_string()));
        }
        if nbf_val > now {
            return Err(Error::PqJwsError("token not yet valid (nbf)".to_string()));
        }
    }
    if verified.custom.servworks.is_none() && verified.custom.bank_ns.is_none() {
        return Err(Error::PqJwsError(
            "missing servworks or legacy bank claims namespace".to_string(),
        ));
    }

    let claims = ServworksClaims {
        sub,
        iss: verified.issuer,
        aud: None,
        iat: verified.issued_at.map(|d| d.as_secs() as i64),
        nbf,
        exp,
        jti: verified.jwt_id,
        groups: Vec::new(),
        servworks: verified.custom.servworks,
        legacy_bank: verified.custom.bank_ns,
    };
    Ok(Token::from_servworks_claims(claims))
}

fn to_legacy_jwt_claims(
    token: &Token,
    issuer: Option<&str>,
    audiences: Option<&HashSet<String>>,
) -> JWTClaims<DualCustomClaims> {
    let mut jwt = JWTClaims {
        issued_at: token.iat.map(|s| Duration::from_secs(s.max(0) as u64)),
        expires_at: Some(UnixTimeStamp::from_secs(token.exp.max(0) as u64)),
        invalid_before: token.nbf.map(|s| Duration::from_secs(s.max(0) as u64)),
        issuer: token.iss.clone(),
        subject: Some(token.sub.clone()),
        audiences: None,
        jwt_id: token.jti.clone(),
        nonce: None,
        custom: DualCustomClaims {
            servworks: Some(token.to_servworks_namespace()),
            bank_ns: Some(BankAccess {
                caches: token.caches.clone(),
            }),
        },
    };
    if let Some(iss) = issuer {
        jwt = jwt.with_issuer(iss);
    }
    if let Some(auds) = audiences {
        jwt = jwt.with_audiences(auds.clone());
    }
    jwt
}

fn sign_rs256_legacy(
    token: &Token,
    kp: &RS256KeyPair,
    issuer: Option<&str>,
    audiences: Option<&HashSet<String>>,
) -> Result<String> {
    let jwt = to_legacy_jwt_claims(token, issuer, audiences);
    kp.sign(jwt).map_err(Error::TokenError)
}

fn sign_hs256_legacy(
    token: &Token,
    key: &HS256Key,
    issuer: Option<&str>,
    audiences: Option<&HashSet<String>>,
) -> Result<String> {
    let jwt = to_legacy_jwt_claims(token, issuer, audiences);
    key.authenticate(jwt).map_err(Error::TokenError)
}

impl Token {
    /// Verifies and decodes a token against a single `SignatureType`.
    pub fn from_jwt(
        token: &str,
        signature_type: &SignatureType,
        maybe_bound_issuer: &Option<String>,
        maybe_bound_audiences: &Option<HashSet<String>>,
    ) -> Result<Self> {
        let mut keys = TokenKeySet::default();
        match signature_type {
            SignatureType::HS512(secret) => {
                keys.oath = TokenVerifier::from_materials(
                    Some(secret.clone()),
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .map_err(|e| Error::InvalidKey(e.to_string()))?;
            }
            SignatureType::Oath(verifier) => keys.oath = verifier.clone(),
            SignatureType::HS256(key) => {
                keys.oath = TokenVerifier::from_materials(
                    None,
                    None,
                    None,
                    Some(key.to_bytes()),
                    None,
                    None,
                )
                .map_err(|e| Error::InvalidKey(e.to_string()))?;
                keys.hs256_signer = Some(key.clone());
            }
            SignatureType::RS256(kp) => keys.rs256_signer = Some(kp.clone()),
            SignatureType::RS256PubkeyOnly(pk) => keys.rs256_verifier = Some(pk.clone()),
        }
        keys.verify(
            token,
            maybe_bound_issuer.as_deref(),
            maybe_bound_audiences.as_ref(),
        )
    }

    /// Converts validated `ServworksClaims` into a `Token`.
    pub fn from_servworks_claims(claims: ServworksClaims) -> Self {
        let mut admin = false;
        let mut groups = claims.groups;
        let mut caches = IndexMap::new();

        if let Some(legacy) = claims.legacy_bank {
            for (pat, perm) in legacy.caches {
                caches
                    .entry(pat)
                    .or_insert_with(CachePermission::default)
                    .merge(&perm);
            }
        }
        if let Some(sw) = claims.servworks {
            admin = sw.admin;
            for g in sw.groups {
                if !groups.contains(&g) {
                    groups.push(g);
                }
            }
            if let Some(bank) = sw.bank {
                for (pat, perm) in bank.caches {
                    let converted = CachePermission::from(&perm);
                    caches
                        .entry(pat)
                        .or_insert_with(CachePermission::default)
                        .merge(&converted);
                }
            }
        }

        Self {
            sub: claims.sub,
            iss: claims.iss,
            aud: claims.aud,
            iat: claims.iat,
            nbf: claims.nbf,
            exp: claims.exp,
            jti: claims.jti,
            admin,
            groups,
            caches,
        }
    }

    /// Creates a new token with a generated `jti` and current `iat`/`nbf`.
    pub fn new(sub: String, exp: &DateTime<Utc>) -> Self {
        let now = Utc::now().timestamp();
        Self {
            sub,
            iss: None,
            aud: None,
            iat: Some(now),
            nbf: Some(now),
            exp: exp.timestamp(),
            jti: Some(Uuid::new_v4().to_string()),
            admin: false,
            groups: Vec::new(),
            caches: IndexMap::new(),
        }
    }

    /// Builds a synthesized identity for reverse-proxy authentication.
    pub fn from_proxy(
        sub: String,
        admin: bool,
        caches: IndexMap<CacheNamePattern, CachePermission>,
    ) -> Self {
        let now = Utc::now().timestamp();
        Self {
            sub,
            iss: None,
            aud: None,
            iat: Some(now),
            nbf: Some(now),
            exp: now + 3600,
            jti: None,
            admin,
            groups: Vec::new(),
            caches,
        }
    }

    pub fn with_groups(mut self, groups: Vec<String>) -> Self {
        self.groups = groups;
        self
    }

    /// Encodes the token using a single `SignatureType`.
    pub fn encode(
        &self,
        signature_type: &SignatureType,
        maybe_bound_issuer: &Option<String>,
        maybe_bound_audiences: &Option<HashSet<String>>,
    ) -> Result<String> {
        let issuer = maybe_bound_issuer.as_deref();
        let audiences = maybe_bound_audiences.as_ref();
        match signature_type {
            SignatureType::HS512(secret) => {
                let claims = self.to_servworks_claims(issuer, audiences);
                pq::sign_hs512(&claims, secret)
            }
            SignatureType::Oath(verifier) => {
                let claims = self.to_servworks_claims(issuer, audiences);
                let alg = verifier
                    .default_signing_alg()
                    .map_err(|_| Error::PubkeyOnlyCannotCreateToken)?;
                pq::sign_with_oath(verifier, &claims, alg)
            }
            SignatureType::HS256(key) => sign_hs256_legacy(self, key, issuer, audiences),
            SignatureType::RS256(kp) => sign_rs256_legacy(self, kp, issuer, audiences),
            SignatureType::RS256PubkeyOnly(_) => Err(Error::PubkeyOnlyCannotCreateToken),
        }
    }

    /// Builds `ServworksClaims` suitable for serialization or signing.
    pub fn to_servworks_claims(
        &self,
        issuer: Option<&str>,
        audiences: Option<&HashSet<String>>,
    ) -> ServworksClaims {
        let aud = audiences
            .map(|set| {
                let mut list: Vec<String> = set.iter().cloned().collect();
                list.sort();
                if list.len() == 1 {
                    Audience::One(list.remove(0))
                } else {
                    Audience::Many(list)
                }
            })
            .or_else(|| self.aud.clone());

        ServworksClaims {
            sub: self.sub.clone(),
            iss: issuer.map(str::to_owned).or_else(|| self.iss.clone()),
            aud,
            iat: self.iat,
            nbf: self.nbf,
            exp: self.exp,
            jti: self.jti.clone(),
            groups: self.groups.clone(),
            servworks: Some(self.to_servworks_namespace()),
            legacy_bank: None,
        }
    }

    fn to_servworks_namespace(&self) -> ServworksNamespace {
        let bank = if self.caches.is_empty() {
            None
        } else {
            let caches = self
                .caches
                .iter()
                .map(|(pat, perm)| (pat.clone(), ServworksBankCachePerm::from(perm)))
                .collect();
            Some(ServworksBankClaims { caches })
        };
        ServworksNamespace {
            admin: self.admin,
            groups: self.groups.clone(),
            bank,
        }
    }

    pub fn sub(&self) -> Option<&str> {
        Some(self.sub.as_str())
    }

    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }

    pub fn set_jti(&mut self, jti: String) {
        self.jti = Some(jti);
    }

    pub fn is_admin(&self) -> bool {
        self.admin
    }

    pub fn set_admin(&mut self, admin: bool) {
        self.admin = admin;
    }

    pub fn expires_at_unix(&self) -> i64 {
        self.exp
    }

    pub fn groups(&self) -> &[String] {
        &self.groups
    }

    pub fn caches(&self) -> &IndexMap<CacheNamePattern, CachePermission> {
        &self.caches
    }

    /// Returns claims formatted as `ServworksClaims` for dumping.
    pub fn opaque_claims(&self) -> ServworksClaims {
        self.to_servworks_claims(None, None)
    }

    /// Returns a mutable reference to a permission entry.
    pub fn get_or_insert_permission_mut(
        &mut self,
        pattern: CacheNamePattern,
    ) -> &mut CachePermission {
        use indexmap::map::Entry;

        match self.caches.entry(pattern) {
            Entry::Occupied(v) => v.into_mut(),
            Entry::Vacant(v) => v.insert(CachePermission::default()),
        }
    }

    /// Returns OR-merged permissions across all matching patterns, or full access when `admin`.
    pub fn get_permission_for_cache(&self, cache: &CacheName) -> CachePermission {
        if self.admin {
            return CachePermission::full();
        }

        let mut merged = CachePermission::default();
        for (pattern, permission) in &self.caches {
            if pattern.matches(cache) {
                merged.merge(permission);
            }
        }
        merged
    }
}

impl CachePermission {
    /// Returns a permission with every capability enabled.
    pub const fn full() -> Self {
        Self {
            pull: true,
            push: true,
            delete: true,
            create_cache: true,
            configure_cache: true,
            configure_cache_retention: true,
            destroy_cache: true,
        }
    }

    /// OR-merges another `CachePermission` into this one.
    pub fn merge(&mut self, other: &Self) {
        self.pull |= other.pull;
        self.push |= other.push;
        self.delete |= other.delete;
        self.create_cache |= other.create_cache;
        self.configure_cache |= other.configure_cache;
        self.configure_cache_retention |= other.configure_cache_retention;
        self.destroy_cache |= other.destroy_cache;
    }

    /// Caps this permission so it never exceeds `limit`.
    pub fn intersect(&mut self, limit: &Self) {
        self.pull &= limit.pull;
        self.push &= limit.push;
        self.delete &= limit.delete;
        self.create_cache &= limit.create_cache;
        self.configure_cache &= limit.configure_cache;
        self.configure_cache_retention &= limit.configure_cache_retention;
        self.destroy_cache &= limit.destroy_cache;
    }

    pub fn covers(&self, requested: &Self) -> bool {
        (!requested.pull || self.pull)
            && (!requested.push || self.push)
            && (!requested.delete || self.delete)
            && (!requested.create_cache || self.create_cache)
            && (!requested.configure_cache || self.configure_cache)
            && (!requested.configure_cache_retention || self.configure_cache_retention)
            && (!requested.destroy_cache || self.destroy_cache)
    }

    /// Adds implicit grants for public caches.
    pub fn add_public_permissions(&mut self) {
        self.pull = true;
    }

    /// Returns whether the user is allowed to discover this cache.
    pub const fn can_discover(&self) -> bool {
        self.push
            || self.pull
            || self.delete
            || self.create_cache
            || self.configure_cache
            || self.destroy_cache
            || self.configure_cache_retention
    }

    pub fn require_discover(&self) -> Result<()> {
        if !self.can_discover() {
            Err(Error::NoDiscoveryPermission)
        } else {
            Ok(())
        }
    }

    require_permission_function!(require_pull, "pull", pull);
    require_permission_function!(require_push, "push", push);
    require_permission_function!(require_delete, "delete", delete);
    require_permission_function!(require_create_cache, "create cache", create_cache);
    require_permission_function!(
        require_configure_cache,
        "reconfigure cache",
        configure_cache
    );
    require_permission_function!(
        require_configure_cache_retention,
        "configure cache retention",
        configure_cache_retention
    );
    require_permission_function!(require_destroy_cache, "destroy cache", destroy_cache);

    fn permission_default() -> bool {
        false
    }
}

impl StdError for Error {}

pub fn decode_token_hs256_secret_base64(s: &str) -> Result<HS256Key> {
    let decoded = BASE64_STANDARD.decode(s).map_err(Error::Base64Error)?;
    if decoded.len() < 32 {
        return Err(Error::InvalidKey(
            "HS256 secret must be at least 32 bytes".to_string(),
        ));
    }
    Ok(HS256Key::from_bytes(&decoded))
}

pub fn decode_token_rs256_secret_base64(s: &str) -> Result<RS256KeyPair> {
    let decoded = BASE64_STANDARD.decode(s).map_err(Error::Base64Error)?;
    let secret = std::str::from_utf8(&decoded).map_err(Error::Utf8Error)?;
    let keypair = RS256KeyPair::from_pem(secret).map_err(Error::TokenError)?;

    Ok(keypair)
}

pub fn decode_token_rs256_pubkey_base64(s: &str) -> Result<RS256PublicKey> {
    let decoded = BASE64_STANDARD.decode(s).map_err(Error::Base64Error)?;
    let pubkey = std::str::from_utf8(&decoded).map_err(Error::Utf8Error)?;
    let pubkey = RS256PublicKey::from_pem(pubkey).map_err(Error::TokenError)?;

    Ok(pubkey)
}
