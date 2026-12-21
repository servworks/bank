use std::collections::{BTreeMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize};

pub use oath::claims::{
    Audience, ReadWriteAdmin, SERVWORKS_CLAIMS_KEY as SERVWORKS_CLAIM_NAMESPACE,
};
pub use oath::token::{
    TokenAlg, TokenVerifier, generate_hs512_key_b64 as keygen_hs512,
    generate_mldsa65_keypair_b64 as keygen_mldsa65, load_hmac_key_file, load_mldsa65_pubkey_file,
    load_mldsa65_secret_file, parse_hmac_key_bytes, parse_mldsa65_pubkey_bytes,
    parse_mldsa65_secret_bytes,
};

use crate::server::core::cache::CacheNamePattern;
use crate::server::token::{BankAccess, CachePermission, Error, Result};

pub const ALG_HS512: &str = "HS512";
pub const ALG_MLDSA65: &str = "ML-DSA-65";
pub const ALG_HS256: &str = "HS256";
pub const ALG_RS256: &str = "RS256";
pub const MAX_SUBJECT_LEN: usize = 256;

#[derive(Debug, Deserialize)]
struct RawAlgHeader {
    alg: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServworksClaims {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(
        rename = "https://jwt.servworks.dev/v1",
        skip_serializing_if = "Option::is_none"
    )]
    pub servworks: Option<ServworksNamespace>,
    #[serde(
        rename = "https://jwt.bank.rs/v1",
        alias = "https://jwt.attic.rs/v1",
        skip_serializing_if = "Option::is_none"
    )]
    pub legacy_bank: Option<BankAccess>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServworksNamespace {
    #[serde(default)]
    pub admin: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bank: Option<ServworksBankClaims>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServworksBankClaims {
    #[serde(default)]
    pub caches: IndexMap<CacheNamePattern, ServworksBankCachePerm>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServworksBankCachePerm {
    #[serde(
        default,
        alias = "pull",
        alias = "r",
        deserialize_with = "deserialize_bool_or_int",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub read: bool,
    #[serde(
        default,
        alias = "push",
        alias = "w",
        deserialize_with = "deserialize_bool_or_int",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub write: bool,
    #[serde(
        default,
        alias = "d",
        deserialize_with = "deserialize_bool_or_int",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub delete: bool,
    #[serde(
        default,
        alias = "create-cache",
        alias = "cc",
        deserialize_with = "deserialize_bool_or_int",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub create_cache: bool,
    #[serde(
        default,
        alias = "configure-cache",
        alias = "cr",
        deserialize_with = "deserialize_bool_or_int",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub configure_cache: bool,
    #[serde(
        default,
        alias = "configure-cache-retention",
        alias = "cq",
        deserialize_with = "deserialize_bool_or_int",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub configure_cache_retention: bool,
    #[serde(
        default,
        alias = "destroy-cache",
        alias = "cd",
        deserialize_with = "deserialize_bool_or_int",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub destroy_cache: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_bool_or_int",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub admin: bool,
}

impl ServworksBankCachePerm {
    fn has_granular_only(&self) -> bool {
        !self.admin
            && (self.delete
                || self.create_cache
                || self.configure_cache
                || self.configure_cache_retention
                || self.destroy_cache)
    }
}

impl From<&ReadWriteAdmin> for CachePermission {
    fn from(p: &ReadWriteAdmin) -> Self {
        if p.admin {
            return CachePermission::full();
        }
        CachePermission {
            pull: p.read,
            push: p.write,
            ..Default::default()
        }
    }
}

impl From<&ServworksBankCachePerm> for CachePermission {
    fn from(p: &ServworksBankCachePerm) -> Self {
        if p.admin {
            return CachePermission::full();
        }
        CachePermission {
            pull: p.read,
            push: p.write,
            delete: p.delete,
            create_cache: p.create_cache,
            configure_cache: p.configure_cache,
            configure_cache_retention: p.configure_cache_retention,
            destroy_cache: p.destroy_cache,
        }
    }
}

impl From<&CachePermission> for ServworksBankCachePerm {
    fn from(p: &CachePermission) -> Self {
        let all = p.pull
            && p.push
            && p.delete
            && p.create_cache
            && p.configure_cache
            && p.configure_cache_retention
            && p.destroy_cache;
        Self {
            read: p.pull,
            write: p.push,
            delete: p.delete,
            create_cache: p.create_cache,
            configure_cache: p.configure_cache,
            configure_cache_retention: p.configure_cache_retention,
            destroy_cache: p.destroy_cache,
            admin: all,
        }
    }
}

fn deserialize_bool_or_int<'de, D>(deserializer: D) -> std::result::Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrInt {
        Bool(bool),
        Int(u8),
    }

    match BoolOrInt::deserialize(deserializer)? {
        BoolOrInt::Bool(b) => Ok(b),
        BoolOrInt::Int(0) => Ok(false),
        BoolOrInt::Int(1) => Ok(true),
        BoolOrInt::Int(n) => Err(serde::de::Error::custom(format!(
            "expected boolean or 0/1, got {n}"
        ))),
    }
}

pub fn validate_subject(sub: &str) -> Result<()> {
    if sub.is_empty()
        || sub.len() > MAX_SUBJECT_LEN
        || sub.trim() != sub
        || sub.chars().any(char::is_control)
    {
        return Err(Error::PqJwsError("invalid 'sub' claim".to_string()));
    }
    Ok(())
}

pub fn peek_jws_alg(token: &str) -> Result<String> {
    let header_b64 = token
        .split('.')
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::PqJwsError("malformed JWS".to_string()))?;
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|e| Error::PqJwsError(format!("invalid JWS header encoding: {e}")))?;
    let header: RawAlgHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| Error::PqJwsError(format!("invalid JWS header JSON: {e}")))?;
    if header.alg.eq_ignore_ascii_case("none") || header.alg.is_empty() {
        return Err(Error::PqJwsError(
            "algorithm 'none' is rejected".to_string(),
        ));
    }
    Ok(header.alg)
}

fn to_oath_claims(claims: &ServworksClaims) -> Result<oath::token::Claims> {
    let mut servworks = oath::claims::ServworksClaims::default();
    if let Some(ref sw) = claims.servworks {
        servworks.admin = sw.admin;
        let mut all_groups = claims.groups.clone();
        for g in &sw.groups {
            if !all_groups.contains(g) {
                all_groups.push(g.clone());
            }
        }
        if !all_groups.is_empty() {
            servworks.extra.insert(
                "groups".to_string(),
                serde_json::Value::Array(
                    all_groups
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        if let Some(ref bank) = sw.bank {
            let needs_granular = bank
                .caches
                .values()
                .any(ServworksBankCachePerm::has_granular_only);
            if needs_granular {
                let val =
                    serde_json::to_value(bank).map_err(|e| Error::PqJwsError(e.to_string()))?;
                servworks.extra.insert("bank".to_string(), val);
            } else {
                let mut caches = BTreeMap::new();
                for (pat, perm) in &bank.caches {
                    caches.insert(
                        pat.as_str().to_string(),
                        ReadWriteAdmin {
                            read: perm.read,
                            write: perm.write,
                            admin: perm.admin,
                        },
                    );
                }
                servworks.bank = Some(oath::claims::BankAccess { caches });
            }
        }
    }

    Ok(oath::token::Claims {
        sub: claims.sub.clone(),
        iss: claims.iss.clone(),
        aud: claims.aud.clone(),
        iat: claims.iat.unwrap_or(0).max(0) as u64,
        nbf: claims.nbf.unwrap_or(0).max(0) as u64,
        exp: claims.exp.max(0) as u64,
        jti: claims.jti.clone().unwrap_or_default(),
        servworks,
    })
}

pub fn sign_with_oath(
    verifier: &TokenVerifier,
    claims: &ServworksClaims,
    alg: TokenAlg,
) -> Result<String> {
    let oath_claims = to_oath_claims(claims)?;
    verifier
        .sign_claims(&oath_claims, alg)
        .map_err(|e| Error::PqJwsError(e.to_string()))
}

pub fn sign_hs512(claims: &ServworksClaims, secret: &[u8]) -> Result<String> {
    let verifier =
        TokenVerifier::from_materials(Some(secret.to_vec()), None, None, None, None, None)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
    sign_with_oath(&verifier, claims, TokenAlg::Hs512)
}

pub fn verify_with_oath(
    verifier: &TokenVerifier,
    token: &str,
    issuer: Option<&str>,
    audiences: Option<&HashSet<String>>,
    now: u64,
) -> Result<ServworksClaims> {
    let mut v = verifier.clone();
    v.issuer = issuer.map(str::to_owned);
    v.audience = None;

    v.verify_at(token, now)
        .map_err(|e| Error::PqJwsError(e.to_string()))?;

    let payload_b64 = token
        .split('.')
        .nth(1)
        .ok_or_else(|| Error::PqJwsError("malformed JWS".to_string()))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| Error::PqJwsError(format!("invalid JWS payload encoding: {e}")))?;

    decode_and_validate_claims(&payload_bytes, issuer, audiences, now as i64)
}

pub fn verify_hs512(
    token: &str,
    secret: &[u8],
    issuer: Option<&str>,
    audiences: Option<&HashSet<String>>,
    now: i64,
) -> Result<ServworksClaims> {
    let verifier =
        TokenVerifier::from_materials(Some(secret.to_vec()), None, None, None, None, None)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
    verify_with_oath(&verifier, token, issuer, audiences, now.max(0) as u64)
}

pub fn verify_hs256(
    token: &str,
    secret: &[u8],
    issuer: Option<&str>,
    audiences: Option<&HashSet<String>>,
    now: i64,
) -> Result<ServworksClaims> {
    let verifier =
        TokenVerifier::from_materials(None, None, None, Some(secret.to_vec()), None, None)
            .map_err(|e| Error::InvalidKey(e.to_string()))?;
    verify_with_oath(&verifier, token, issuer, audiences, now.max(0) as u64)
}

pub fn decode_and_validate_claims(
    payload_bytes: &[u8],
    issuer: Option<&str>,
    audiences: Option<&HashSet<String>>,
    now: i64,
) -> Result<ServworksClaims> {
    let claims: ServworksClaims = serde_json::from_slice(payload_bytes)
        .map_err(|e| Error::PqJwsError(format!("invalid JWT claims JSON: {e}")))?;

    validate_subject(&claims.sub)?;
    if now >= claims.exp {
        return Err(Error::PqJwsError("token expired".to_string()));
    }
    if claims.servworks.is_some() {
        let nbf = claims
            .nbf
            .ok_or_else(|| Error::PqJwsError("missing required 'nbf' claim".to_string()))?;
        if nbf > claims.exp {
            return Err(Error::PqJwsError("token nbf exceeds exp".to_string()));
        }
        if nbf > now {
            return Err(Error::PqJwsError("token not yet valid (nbf)".to_string()));
        }
    } else if let Some(nbf) = claims.nbf {
        if nbf > claims.exp {
            return Err(Error::PqJwsError("token nbf exceeds exp".to_string()));
        }
        if nbf > now {
            return Err(Error::PqJwsError("token not yet valid (nbf)".to_string()));
        }
    }

    if claims.servworks.is_none() && claims.legacy_bank.is_none() {
        return Err(Error::PqJwsError(
            "missing servworks or legacy bank claims namespace".to_string(),
        ));
    }

    if let Some(expected_iss) = issuer
        && claims.iss.as_deref() != Some(expected_iss)
    {
        return Err(Error::PqJwsError("mismatched 'iss' claim".to_string()));
    }

    if let Some(allowed_aud) = audiences {
        let matched = claims
            .aud
            .as_ref()
            .is_some_and(|aud| allowed_aud.iter().any(|a| aud.contains(a)));
        if !matched {
            return Err(Error::PqJwsError("mismatched 'aud' claim".to_string()));
        }
    }

    Ok(claims)
}

pub fn current_unix_ts() -> i64 {
    oath::token::unix_now() as i64
}

#[cfg(test)]
mod tests {
    use oath::golden::{
        GOLDEN_HS512_KEY_HEX, GOLDEN_HS512_TOKEN, GOLDEN_MLDSA65_PK_B64, GOLDEN_MLDSA65_SEED_HEX,
        GOLDEN_MLDSA65_TOKEN,
    };

    use super::*;

    #[test]
    fn golden_hs512_conformance() {
        let key = hex::decode(GOLDEN_HS512_KEY_HEX).unwrap();
        let aud: HashSet<String> = ["bank".to_string()].into_iter().collect();
        let claims = verify_hs512(
            GOLDEN_HS512_TOKEN,
            &key,
            Some("https://auth.servworks.dev/"),
            Some(&aud),
            1763308800,
        )
        .unwrap();

        assert_eq!(claims.sub, "alice");
        assert_eq!(
            claims.jti.as_deref(),
            Some("0195f3a4-0000-7000-8000-000000000001")
        );
        let sw = claims.servworks.as_ref().unwrap();
        assert!(!sw.admin);
        let bank = sw.bank.as_ref().unwrap();
        let pat = CacheNamePattern::new("prod*".to_string()).unwrap();
        let perm = CachePermission::from(bank.caches.get(&pat).unwrap());
        assert!(perm.pull);
        assert!(perm.push);
        assert!(!perm.delete);
    }

    #[test]
    fn golden_mldsa65_conformance() {
        let seed = hex::decode(GOLDEN_MLDSA65_SEED_HEX).unwrap();
        let sk = parse_mldsa65_secret_bytes(&seed).unwrap();
        let from_sk =
            TokenVerifier::from_materials(None, Some(sk), None, None, None, None).unwrap();
        assert_eq!(
            from_sk.mldsa65_public_key_b64().as_deref(),
            Some(GOLDEN_MLDSA65_PK_B64)
        );

        let pk = parse_mldsa65_pubkey_bytes(GOLDEN_MLDSA65_PK_B64.as_bytes()).unwrap();
        let verifier =
            TokenVerifier::from_materials(None, None, Some(pk), None, None, None).unwrap();
        let aud: HashSet<String> = ["bank".to_string()].into_iter().collect();
        let claims = verify_with_oath(
            &verifier,
            GOLDEN_MLDSA65_TOKEN,
            Some("https://auth.servworks.dev/"),
            Some(&aud),
            1763308800,
        )
        .unwrap();

        assert_eq!(claims.sub, "alice");
        assert_eq!(
            claims.jti.as_deref(),
            Some("0195f3a4-0000-7000-8000-000000000001")
        );
    }

    #[test]
    fn negative_conformance_cases() {
        let key = hex::decode(GOLDEN_HS512_KEY_HEX).unwrap();
        let pk = parse_mldsa65_pubkey_bytes(GOLDEN_MLDSA65_PK_B64.as_bytes()).unwrap();
        let ml_verifier =
            TokenVerifier::from_materials(None, None, Some(pk), None, None, None).unwrap();
        let aud: HashSet<String> = ["bank".to_string()].into_iter().collect();

        let none_header = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"none"}"#);
        let payload = GOLDEN_HS512_TOKEN.split('.').nth(1).unwrap();
        let none_token = format!("{none_header}.{payload}.AAAA");
        assert!(verify_hs512(&none_token, &key, None, None, 1763308800).is_err());

        let parts: Vec<&str> = GOLDEN_HS512_TOKEN.split('.').collect();
        let mut tampered_payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        tampered_payload[5] ^= 0x01;
        let tampered_hs = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(&tampered_payload),
            parts[2]
        );
        assert!(verify_hs512(&tampered_hs, &key, None, None, 1763308800).is_err());

        let mparts: Vec<&str> = GOLDEN_MLDSA65_TOKEN.split('.').collect();
        let tampered_ml = format!(
            "{}.{}.{}",
            mparts[0],
            URL_SAFE_NO_PAD.encode(&tampered_payload),
            mparts[2]
        );
        assert!(verify_with_oath(&ml_verifier, &tampered_ml, None, None, 1763308800).is_err());

        assert!(verify_hs512(GOLDEN_HS512_TOKEN, &key, None, None, 4102444800).is_err());
        assert!(verify_hs512(GOLDEN_HS512_TOKEN, &key, None, None, 1763308799).is_err());

        assert!(
            verify_hs512(
                GOLDEN_HS512_TOKEN,
                &key,
                Some("https://other.invalid/"),
                Some(&aud),
                1763308800
            )
            .is_err()
        );
        let wrong_aud: HashSet<String> = ["other".to_string()].into_iter().collect();
        assert!(
            verify_hs512(
                GOLDEN_HS512_TOKEN,
                &key,
                Some("https://auth.servworks.dev/"),
                Some(&wrong_aud),
                1763308800
            )
            .is_err()
        );
    }

    #[test]
    fn roundtrip_sign_and_verify() {
        let hs_b64 = keygen_hs512();
        let hs_key = parse_hmac_key_bytes(hs_b64.as_bytes(), 64).unwrap();
        let (ml_seed_b64, ml_pk_b64) = keygen_mldsa65();
        let ml_sk = parse_mldsa65_secret_bytes(ml_seed_b64.as_bytes()).unwrap();
        let ml_pk = parse_mldsa65_pubkey_bytes(ml_pk_b64.as_bytes()).unwrap();

        let signer = TokenVerifier::from_materials(
            Some(hs_key.clone()),
            Some(ml_sk),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let ml_verifier =
            TokenVerifier::from_materials(None, None, Some(ml_pk), None, None, None).unwrap();

        let claims = ServworksClaims {
            sub: "bob".to_string(),
            iss: Some("https://auth.servworks.dev/".to_string()),
            aud: Some(Audience::One("bank".to_string())),
            iat: Some(1763308800),
            nbf: Some(1763308800),
            exp: 4102444800,
            jti: Some("test-jti-1".to_string()),
            groups: Vec::new(),
            servworks: Some(ServworksNamespace {
                admin: true,
                groups: Vec::new(),
                bank: None,
            }),
            legacy_bank: None,
        };

        let hs_tok = sign_with_oath(&signer, &claims, TokenAlg::Hs512).unwrap();
        let ml_tok = sign_with_oath(&signer, &claims, TokenAlg::MlDsa65).unwrap();

        let aud: HashSet<String> = ["bank".to_string()].into_iter().collect();
        let c1 = verify_hs512(
            &hs_tok,
            &hs_key,
            Some("https://auth.servworks.dev/"),
            Some(&aud),
            1763308800,
        )
        .unwrap();
        let c2 = verify_with_oath(
            &ml_verifier,
            &ml_tok,
            Some("https://auth.servworks.dev/"),
            Some(&aud),
            1763308800,
        )
        .unwrap();
        assert_eq!(c1.sub, "bob");
        assert_eq!(c2.sub, "bob");
        assert!(c1.servworks.unwrap().admin);
        assert!(c2.servworks.unwrap().admin);
    }

    #[test]
    fn hex_secrets_decode_before_base64_and_redact_debug() {
        let decoded_512 = parse_hmac_key_bytes(GOLDEN_HS512_KEY_HEX.as_bytes(), 64).unwrap();
        assert_eq!(decoded_512.len(), 64);
        assert_eq!(
            decoded_512.as_slice(),
            hex::decode(GOLDEN_HS512_KEY_HEX).unwrap().as_slice()
        );
        let verifier =
            TokenVerifier::from_materials(Some(decoded_512), None, None, None, None, None).unwrap();
        let dbg = format!("{verifier:?}");
        assert!(dbg.contains("hs512: true"));
        assert!(!dbg.contains(GOLDEN_HS512_KEY_HEX));

        let hex_256 = "ab".repeat(32);
        let decoded_256 = parse_hmac_key_bytes(hex_256.as_bytes(), 32).unwrap();
        assert_eq!(decoded_256.len(), 32);
        assert_eq!(
            decoded_256.as_slice(),
            hex::decode(&hex_256).unwrap().as_slice()
        );
    }

    #[test]
    fn rejects_invalid_subject_and_inverted_nbf_exp() {
        assert!(validate_subject("alice").is_ok());
        assert!(validate_subject("").is_err());
        assert!(validate_subject(" alice").is_err());
        assert!(validate_subject("alice ").is_err());
        assert!(validate_subject("ali\nce").is_err());
        assert!(validate_subject("ali\0ce").is_err());
        assert!(validate_subject(&"a".repeat(257)).is_err());

        let inverted = ServworksClaims {
            sub: "alice".to_string(),
            iss: None,
            aud: None,
            iat: Some(100),
            nbf: Some(200),
            exp: 150,
            jti: None,
            groups: Vec::new(),
            servworks: Some(ServworksNamespace::default()),
            legacy_bank: None,
        };
        let payload = serde_json::to_vec(&inverted).unwrap();
        assert!(decode_and_validate_claims(&payload, None, None, 120).is_err());
    }
}
