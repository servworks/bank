use super::*;

use crate::server::core::cache::CacheName;

macro_rules! cache {
    ($n:expr) => {
        CacheName::new($n.to_string()).unwrap()
    };
}

#[test]
fn test_basic() {
    /*
    $ cat json
      {
        "sub": "meow",
        "exp": 4102324986,
        "nbf": 0,
        "https://jwt.bank.rs/v1": {
          "caches": {
            "all-*": {"r":1},
            "all-ci-*": {"w":1},
            "cache-rw": {"r":1,"w":1},
            "cache-ro": {"r":1},
            "team-*": {"r":1,"w":1,"cc":1}
          }
        }
      }
    */

    type TokenCase<'a> = (&'a str, Box<dyn Fn() -> Token>);
    let tokens: &[TokenCase<'_>] = &[
        (
            "hs256",
            Box::new(|| {
                let raw_secret = [
                    0xc3u8, 0x28, 0x20, 0x3c, 0x2d, 0x20, 0x69, 0x6e, 0x76, 0x61, 0x6c, 0x69, 0x64,
                    0x20, 0x75, 0x74, 0x66, 0x38, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                ];
                let base64_secret = BASE64_STANDARD.encode(raw_secret);
                let dec_key = decode_token_hs256_secret_base64(&base64_secret).unwrap();

                let claims = JWTClaims {
                    issued_at: Some(Duration::from_secs(1728232996)),
                    expires_at: Some(UnixTimeStamp::from_secs(4102324986)),
                    invalid_before: Some(Duration::from_secs(0)),
                    issuer: None,
                    subject: Some("meow".to_string()),
                    audiences: None,
                    jwt_id: None,
                    nonce: None,
                    custom: serde_json::json!({
                        "https://jwt.bank.rs/v1": {
                            "caches": {
                                "all-*": {"r": 1},
                                "all-ci-*": {"w": 1},
                                "cache-ro": {"r": 1},
                                "cache-rw": {"r": 1, "w": 1},
                                "team-*": {"cc": 1, "r": 1, "w": 1}
                            }
                        }
                    }),
                };
                let token = dec_key.authenticate(claims).unwrap();

                Token::from_jwt(&token, &SignatureType::HS256(dec_key), &None, &None).unwrap()
            }),
        ),
        (
            "rs256",
            Box::new(|| {
                // nix shell nixpkgs#jwt-cli
                // openssl genpkey -out rs256 -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform der
                // BASE64_SECRET=$(openssl rsa -in rs256 -outform PEM -traditional | base64 -w0)
                let base64_secret = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVBNUZranRMRzV5eS9pMFlnYkQxeUJBK21GckNmLzZiQ2F0TDFFQ3ppNG1tZWhSZTcwCkFEL0dSSHhTVUErc0pZeCtZNjlyL0RqQWs2OFJlQ1c4b2FQWXhtc21RNG5VM2ZwZ2E3WWFqZ3ZoWmVsa3JtaC8KZ1ZURWtFTG1IZlJtQkwvOWlsT20yRHNtYTVhUFo0SFl6ellpdjJvcFF5UGRndXcyWXFtbzE3Nk5MdllCMmpJTwovR3FkdE55K3NPV296NktVSVlJa0hWWU5HMENVcFNzdXBqUTJ6VTVZMFc2UXlNQWFWd1BONElJT3lXWUNwZXRECjFJbWxYekhROXM4NXFSWnlLa21iZFhtTVBVWmUvekRxc2FFd3lscFlpT0RjbDdRYU5QTzEzZnk3UGtQMmVwdUkKTk5tZ1E0WEF0MkF4ZXNKck5ibUs4aG1iM3doRXZkNjRFMGdEV1FJREFRQUJBb0lCQUJEemNRd2IyVi8wK1JCMgoyeE5qMll2eHpPTi93S2FYWHBTbUxDUHRIUDhSVEU2RnM0VkZOckdrelBOMmhsL3ZNdjZ4YWdHNk1NbUZ5SFV6CnovSHIyTTY1NjRnOTloaFlXc29FSmFwL3hVYXNjYlhrdWZwZTBZeW4rcThra21JdDRtTmZYRlpXNWI0ODJmNWsKRERVdG5weTVBOEVoSzNOcGw0dnhia0E5dS90TlVlT1NHTkhPYVZjcHdERVhDNXJ4bmFxTm5wMkMwa1A4ODRINgpSb2lZVkF4bytHaVpNVzhIOFRmSXVsenh3c04yQnVNcUNmOGVhNG1EM0pRVHZ2REhhUHM4eVJTUlB3UmlHYUkzCnVybFRmdjg4U20va09oL0N2SkpoRnhCVkVNVjIydWRNUmU3L3NpTWtlbVlvUnhaTWJjRGVQK2h1RktJWTRSMEoKNnRJUHQ3VUNnWUVBOTlhL2IzeFBsQWh0ck02dUlUUXNQd0FYQUg3Q1NXL1FSdVJUTWVhYXVIMk9sRitjZmpMNApJS1Nsdy9QaUtaUEk1TFRWM2ZVZk5WNTVsOFZHTytsT2ViTFhnaXBYM3BqSDBma3AyY3Q2Smk3aGw0aUlXK0h0ClpJNE9KYkYwTTBETHdySkd3T25QL2trRHNxSW9IbC9MdTBRM2FxSm1RVCsvcG54R083R21kbDhDZ1lFQTY5NFcKZHF2NnF4VjF5V0Z4QWZOOE1hZStpTC9xY1VhTm85ZzMva2YvOXZ3VXdtcERvR0xnaVVLMWZKb3BUYlBjcWgwRwptbUZEQ3V2M1Q0OS9yU2k5dU4zYm82cmlXRUl4VFg1YUtFSjlpSEFMWDJGWDdGSDJRdUZGWEwzQ2c0ckdvL1pDCmdjUkxuS3dma3JUVnRxeEdaNjN4YmsvcFpHWjZtTW01VkNDck1VY0NnWUVBc3JUT1pQMG1CSC92VldQU2UyNjcKV05JZncrT2pCSUR6bGFxZHNxV3Rlc3BPUFA2VVFRdFBqM29wYlJvMlFmU21Md09XRXUzbEN2Nk1mcnRvNFZwaAprNjg1WmtwU0FkZjRmWmRFYmg4aWZOWGhKUHIyR0FyWXVtRVVJbW5LZUFxSTRtTGFVZEJHZ2Z6MEJhS1hldzlvClFDZjRMWlBjVjhBMzJUeFRDRWdZMTlFQ2dZQU04U2F5WkVWZzFkQ2N1Q2dIUDJEMUtJc2YzY2Z6WnplbVlkclEKclFxeWRxcDg4Rys5Z1M5bzJLdzBwaERXSHFSaEFTNjNrZGFuNXNLdkx1U0dqOUc1THhNNks4bzNwWW9uQW1QWQpDYTN4cXBRMUs1WXpkVnZaMTVxQ3VEYlFHUEZGVmVIWVZQa0JJOENud0J4cDVaSUhabGYxQVpXQTJNNnBTNGhMCndXOGpTUUtCZ1FDQmNJbjU4Y0lmZkhmMjM4SUJvZnR1UVVzREZGcnkzaUVpaWpTYmJ1WnB1Vm8zL2pWbUsyaEYKS2xUL2xoRDdWdGJ1V3phMG9WQmZDaWZqMnZ2S2pmZ0l6NnF3Um1UbC9DSjlWdUNHTUI1VG55cGl3OEtodXorSAo0L2twdDdNcW9WQ0dRSjd1WVQyQzY1K0JqNklnUnBQT09za3VKNW1RZ0FlbTQ3eDBrVnRSemc9PQotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQo=";

                let dec_key = decode_token_rs256_secret_base64(base64_secret).unwrap();

                // TOKEN=$(jq -c < json | jwt encode --alg RS256 --secret @./rs256 -)
                let token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJleHAiOjQxMDIzMjQ5ODYsImh0dHBzOi8vand0LmJhbmsucnMvdjEiOnsiY2FjaGVzIjp7ImFsbC0qIjp7InIiOjF9LCJhbGwtY2ktKiI6eyJ3IjoxfSwiY2FjaGUtcm8iOnsiciI6MX0sImNhY2hlLXJ3Ijp7InIiOjEsInciOjF9LCJ0ZWFtLSoiOnsiY2MiOjEsInIiOjEsInciOjF9fX0sImlhdCI6MTcyMjAwNTA3OSwibmJmIjowLCJzdWIiOiJtZW93In0.uQut_33sNNxr0CRFS8hsxU-ytZ8wLsURLRYYhqMSd0J_7KIEdmjgoXQmaeYBS8rVydY0i-X-toSsiOxq37gtaDVnxZqRlW9o3m4s9hJ2hZEQvgAJwdje30n0wm7tkbs39e812IWT0Uk-V3qzi9ooohx8VWewDgfbcn5HQfpB_LoVdUFXI5NFIgpPhwFVWMiNehfi95GGS5t0UNdF-xuorp54NDxsf5SrIBHLa5Dj0vI-wvlvey1r5AL_GD_OYugzdL4qYrkRsmqPA-Ce9qxW4E9WO88wqrdI13DGH3lM1nItU0DArs5C6UFBIra7C19lWa0TdF0DszCUoDagW_vbqA";

                Token::from_jwt(
                    token,
                    &SignatureType::RS256(Box::new(dec_key)),
                    &None,
                    &None,
                )
                .unwrap()
            }),
        ),
        (
            "hs256-legacy-attic",
            Box::new(|| {
                let raw_secret = [0x5au8; 32];
                let base64_secret = BASE64_STANDARD.encode(raw_secret);
                let dec_key = decode_token_hs256_secret_base64(&base64_secret).unwrap();

                let claims = JWTClaims {
                    issued_at: Some(Duration::from_secs(1728232996)),
                    expires_at: Some(UnixTimeStamp::from_secs(4102324986)),
                    invalid_before: Some(Duration::from_secs(0)),
                    issuer: None,
                    subject: Some("meow".to_string()),
                    audiences: None,
                    jwt_id: None,
                    nonce: None,
                    custom: serde_json::json!({
                        "https://jwt.attic.rs/v1": {
                            "caches": {
                                "all-*": {"r": 1},
                                "all-ci-*": {"w": 1},
                                "cache-ro": {"r": 1},
                                "cache-rw": {"r": 1, "w": 1},
                                "team-*": {"cc": 1, "r": 1, "w": 1}
                            }
                        }
                    }),
                };
                let token = dec_key.authenticate(claims).unwrap();

                Token::from_jwt(&token, &SignatureType::HS256(dec_key), &None, &None).unwrap()
            }),
        ),
        (
            "rs256-legacy-attic",
            Box::new(|| {
                let base64_secret = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVBNUZranRMRzV5eS9pMFlnYkQxeUJBK21GckNmLzZiQ2F0TDFFQ3ppNG1tZWhSZTcwCkFEL0dSSHhTVUErc0pZeCtZNjlyL0RqQWs2OFJlQ1c4b2FQWXhtc21RNG5VM2ZwZ2E3WWFqZ3ZoWmVsa3JtaC8KZ1ZURWtFTG1IZlJtQkwvOWlsT20yRHNtYTVhUFo0SFl6ellpdjJvcFF5UGRndXcyWXFtbzE3Nk5MdllCMmpJTwovR3FkdE55K3NPV296NktVSVlJa0hWWU5HMENVcFNzdXBqUTJ6VTVZMFc2UXlNQWFWd1BONElJT3lXWUNwZXRECjFJbWxYekhROXM4NXFSWnlLa21iZFhtTVBVWmUvekRxc2FFd3lscFlpT0RjbDdRYU5QTzEzZnk3UGtQMmVwdUkKTk5tZ1E0WEF0MkF4ZXNKck5ibUs4aG1iM3doRXZkNjRFMGdEV1FJREFRQUJBb0lCQUJEemNRd2IyVi8wK1JCMgoyeE5qMll2eHpPTi93S2FYWHBTbUxDUHRIUDhSVEU2RnM0VkZOckdrelBOMmhsL3ZNdjZ4YWdHNk1NbUZ5SFV6CnovSHIyTTY1NjRnOTloaFlXc29FSmFwL3hVYXNjYlhrdWZwZTBZeW4rcThra21JdDRtTmZYRlpXNWI0ODJmNWsKRERVdG5weTVBOEVoSzNOcGw0dnhia0E5dS90TlVlT1NHTkhPYVZjcHdERVhDNXJ4bmFxTm5wMkMwa1A4ODRINgpSb2lZVkF4bytHaVpNVzhIOFRmSXVsenh3c04yQnVNcUNmOGVhNG1EM0pRVHZ2REhhUHM4eVJTUlB3UmlHYUkzCnVybFRmdjg4U20va09oL0N2SkpoRnhCVkVNVjIydWRNUmU3L3NpTWtlbVlvUnhaTWJjRGVQK2h1RktJWTRSMEoKNnRJUHQ3VUNnWUVBOTlhL2IzeFBsQWh0ck02dUlUUXNQd0FYQUg3Q1NXL1FSdVJUTWVhYXVIMk9sRitjZmpMNApJS1Nsdy9QaUtaUEk1TFRWM2ZVZk5WNTVsOFZHTytsT2ViTFhnaXBYM3BqSDBma3AyY3Q2Smk3aGw0aUlXK0h0ClpJNE9KYkYwTTBETHdySkd3T25QL2trRHNxSW9IbC9MdTBRM2FxSm1RVCsvcG54R083R21kbDhDZ1lFQTY5NFcKZHF2NnF4VjF5V0Z4QWZOOE1hZStpTC9xY1VhTm85ZzMva2YvOXZ3VXdtcERvR0xnaVVLMWZKb3BUYlBjcWgwRwptbUZEQ3V2M1Q0OS9yU2k5dU4zYm82cmlXRUl4VFg1YUtFSjlpSEFMWDJGWDdGSDJRdUZGWEwzQ2c0ckdvL1pDCmdjUkxuS3dma3JUVnRxeEdaNjN4YmsvcFpHWjZtTW01VkNDck1VY0NnWUVBc3JUT1pQMG1CSC92VldQU2UyNjcKV05JZncrT2pCSUR6bGFxZHNxV3Rlc3BPUFA2VVFRdFBqM29wYlJvMlFmU21Md09XRXUzbEN2Nk1mcnRvNFZwaAprNjg1WmtwU0FkZjRmWmRFYmg4aWZOWGhKUHIyR0FyWXVtRVVJbW5LZUFxSTRtTGFVZEJHZ2Z6MEJhS1hldzlvClFDZjRMWlBjVjhBMzJUeFRDRWdZMTlFQ2dZQU04U2F5WkVWZzFkQ2N1Q2dIUDJEMUtJc2YzY2Z6WnplbVlkclEKclFxeWRxcDg4Rys5Z1M5bzJLdzBwaERXSHFSaEFTNjNrZGFuNXNLdkx1U0dqOUc1THhNNks4bzNwWW9uQW1QWQpDYTN4cXBRMUs1WXpkVnZaMTVxQ3VEYlFHUEZGVmVIWVZQa0JJOENud0J4cDVaSUhabGYxQVpXQTJNNnBTNGhMCndXOGpTUUtCZ1FDQmNJbjU4Y0lmZkhmMjM4SUJvZnR1UVVzREZGcnkzaUVpaWpTYmJ1WnB1Vm8zL2pWbUsyaEYKS2xUL2xoRDdWdGJ1V3phMG9WQmZDaWZqMnZ2S2pmZ0l6NnF3Um1UbC9DSjlWdUNHTUI1VG55cGl3OEtodXorSAo0L2twdDdNcW9WQ0dRSjd1WVQyQzY1K0JqNklnUnBQT09za3VKNW1RZ0FlbTQ3eDBrVnRSemc9PQotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQo=";
                let dec_key = decode_token_rs256_secret_base64(base64_secret).unwrap();

                let token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJleHAiOjQxMDIzMjQ5ODYsImh0dHBzOi8vand0LmF0dGljLnJzL3YxIjp7ImNhY2hlcyI6eyJhbGwtKiI6eyJyIjoxfSwiYWxsLWNpLSoiOnsidyI6MX0sImNhY2hlLXJvIjp7InIiOjF9LCJjYWNoZS1ydyI6eyJyIjoxLCJ3IjoxfSwidGVhbS0qIjp7ImNjIjoxLCJyIjoxLCJ3IjoxfX19LCJpYXQiOjE3MjIwMDUwNzksIm5iZiI6MCwic3ViIjoibWVvdyJ9.Zs24IUbQOpOjhEe0sfsoSSJhDrzf4v-_wX_ceKqHeb2MERY8XSIQ1RPTNVeOW4LfJHumJj_rxh8Wv2BRGZSMldrTt0Ab_N7FnkhA37_jnRvgvEjSG3V4fC8aA4KoOa-43NRpg4HmPxiXte5-6LneBOR94Wss868wC1b_2yX2zCc1wQoZA3LNo-CRLnL4Yp5wY4Bbgyguv_9mfqXVYZykZnxumyGwVFD-Rub3KQ9d53Rf9tKcvRk9qxO2q8F2PKjeaUBG2xZtGwkWTMvSmwR1dKtkPUyPggOzbLoUG-6fxfo7D3NyL5qWCSN_7CkI-xlsRSLY1gTq-FqXvcpHeZbc8w";

                Token::from_jwt(
                    token,
                    &SignatureType::RS256(Box::new(dec_key)),
                    &None,
                    &None,
                )
                .unwrap()
            }),
        ),
    ];

    for (name, decode) in tokens {
        eprintln!("Testing {name}");

        // Overlapping patterns (`all-*` with pull, `all-ci-*` with push) must OR-merge.
        let decoded = decode();
        let perm_all_ci = decoded.get_permission_for_cache(&cache! { "all-ci-abc" });
        assert!(perm_all_ci.require_pull().is_ok());
        assert!(perm_all_ci.require_push().is_ok());
        assert!(perm_all_ci.require_delete().is_err());

        let perm_rw = decoded.get_permission_for_cache(&cache! { "cache-rw" });

        assert!(perm_rw.pull);
        assert!(perm_rw.push);
        assert!(!perm_rw.delete);
        assert!(!perm_rw.create_cache);

        assert!(perm_rw.require_pull().is_ok());
        assert!(perm_rw.require_push().is_ok());
        assert!(perm_rw.require_delete().is_err());
        assert!(perm_rw.require_create_cache().is_err());

        let perm_ro = decoded.get_permission_for_cache(&cache! { "cache-ro" });

        assert!(perm_ro.pull);
        assert!(!perm_ro.push);
        assert!(!perm_ro.delete);
        assert!(!perm_ro.create_cache);

        assert!(perm_ro.require_pull().is_ok());
        assert!(perm_ro.require_push().is_err());
        assert!(perm_ro.require_delete().is_err());
        assert!(perm_ro.require_create_cache().is_err());

        let perm_team = decoded.get_permission_for_cache(&cache! { "team-xyz" });

        assert!(perm_team.pull);
        assert!(perm_team.push);
        assert!(!perm_team.delete);
        assert!(perm_team.create_cache);

        assert!(perm_team.require_pull().is_ok());
        assert!(perm_team.require_push().is_ok());
        assert!(perm_team.require_delete().is_err());
        assert!(perm_team.require_create_cache().is_ok());

        assert!(
            !decoded
                .get_permission_for_cache(&cache! { "forbidden-cache" })
                .can_discover()
        );
    }
}

#[test]
fn test_admin_and_or_merged_pq_tokens() {
    let hs512_secret = pq::parse_hmac_key_bytes(pq::keygen_hs512().as_bytes(), 64).unwrap();
    let (ml_seed, _) = pq::keygen_mldsa65();
    let ml_sk = pq::parse_mldsa65_secret_bytes(ml_seed.as_bytes()).unwrap();

    let keys = TokenKeySet {
        oath: pq::TokenVerifier::from_materials(
            Some(hs512_secret),
            Some(ml_sk),
            None,
            None,
            None,
            None,
        )
        .unwrap(),
        ..Default::default()
    };

    let exp = Utc::now() + chrono::Duration::hours(1);

    // Admin token gets full permissions on any cache.
    let mut admin_tok = Token::new("admin-user".to_string(), &exp);
    admin_tok.set_admin(true);
    let (encoded, alg) = keys
        .sign(&admin_tok, Some(pq::TokenAlg::MlDsa65), None, None)
        .unwrap();
    assert_eq!(alg, pq::ALG_MLDSA65);

    let verified = keys.verify(&encoded, None, None).unwrap();
    assert!(verified.is_admin());
    let perm = verified.get_permission_for_cache(&cache! { "anything" });
    assert!(perm.pull && perm.push && perm.delete && perm.create_cache && perm.destroy_cache);

    // Non-admin token OR-merges overlapping wildcards.
    let mut user_tok = Token::new("alice".to_string(), &exp);
    user_tok
        .get_or_insert_permission_mut(CacheNamePattern::new("prod*".to_string()).unwrap())
        .pull = true;
    user_tok
        .get_or_insert_permission_mut(CacheNamePattern::new("prod-ci-*".to_string()).unwrap())
        .push = true;
    let (encoded_hs, alg_hs) = keys
        .sign(&user_tok, Some(pq::TokenAlg::Hs512), None, None)
        .unwrap();
    assert_eq!(alg_hs, pq::ALG_HS512);

    let verified_hs = keys.verify(&encoded_hs, None, None).unwrap();
    assert!(!verified_hs.is_admin());
    let merged = verified_hs.get_permission_for_cache(&cache! { "prod-ci-1" });
    assert!(merged.pull);
    assert!(merged.push);
    assert!(!merged.delete);
}

#[test]
fn rejects_short_hs256_secrets() {
    let short_b64 = BASE64_STANDARD.encode([0x11u8; 31]);
    assert!(decode_token_hs256_secret_base64(&short_b64).is_err());

    let short_secret = [0x11u8; 16];
    let dummy_tok =
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIiwiZXhwIjo0MTAyMzI0OTg2fQ.AAAA";
    assert!(pq::verify_hs256(dummy_tok, &short_secret, None, None, 1000).is_err());
}
