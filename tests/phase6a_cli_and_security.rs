use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;

use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use indexmap::IndexMap;
use reqwest::{Client, StatusCode};
use sea_orm::{ConnectionTrait, Database};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::process::Command;

use bank::server::build_router;
use bank::server::config::{Config, load_config};
use bank::server::core::cache::CacheNamePattern;
use bank::server::core::hash::Hash as BankHash;
use bank::server::core::signing::NixKeypair;
use bank::server::token::{CachePermission, pq};

struct TestServer {
    dir: TempDir,
    cfg_path: std::path::PathBuf,
    base_url: String,
    admin_token: String,
    user_token: String,
    user_jti: String,
    client: Client,
    _config: Config,
}

fn build_minimal_nar(content: &[u8]) -> Vec<u8> {
    fn write_str(buf: &mut Vec<u8>, s: &[u8]) {
        buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
        buf.extend_from_slice(s);
        let pad = (8 - (s.len() % 8)) % 8;
        buf.resize(buf.len() + pad, 0);
    }
    let mut out = Vec::new();
    write_str(&mut out, b"nix-archive-1");
    write_str(&mut out, b"(");
    write_str(&mut out, b"type");
    write_str(&mut out, b"regular");
    write_str(&mut out, b"contents");
    write_str(&mut out, content);
    write_str(&mut out, b")");
    out
}

async fn spawn_server() -> Result<TestServer> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("bank.db");
    let storage_path = dir.path().join("storage");
    let key_path = dir.path().join("hs512.key");
    let proxy_secret_path = dir.path().join("proxy.secret");
    fs::create_dir_all(&storage_path)?;

    let raw_key = [0x33u8; 64];
    fs::write(&key_path, format!("{}\n", URL_SAFE_NO_PAD.encode(raw_key)))?;
    fs::write(&proxy_secret_path, "phase6a-proxy-secret\n")?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base_url = format!("http://{addr}");

    let cfg_path = dir.path().join("server.toml");
    fs::write(
        &cfg_path,
        format!(
            r#"
listen = "{addr}"
api-endpoint = "{base_url}/"
allowed-hosts = []
soft-delete-caches = true

[database]
url = "sqlite://{}?mode=rwc"

[storage]
type = "local"
path = "{}"

[chunking]
nar-size-threshold = 65536
min-size = 16384
avg-size = 65536
max-size = 262144

[compression]
type = "zstd"

[garbage-collection]
interval = "0s"
default-retention-period = "1 hour"

[artifacts]
default-pin-cache = "packages"
enable-lfs = true
enable-oci = true

[auth.token]
hs512-secret-file = "{}"
issuer = "https://auth.test/"
audience = "bank"

[auth.proxy]
trusted-proxies = ["127.0.0.1", "::1"]
proxy-secret-file = "{}"
header = "X-Forwarded-Preferred-Username"
groups-header = "X-Forwarded-Groups"
admin-group = "admins"
"#,
            db_path.display(),
            storage_path.display(),
            key_path.display(),
            proxy_secret_path.display(),
        ),
    )?;

    let config = load_config(Some(&cfg_path), false).await?;
    bank::server::run_migrations(config.clone()).await?;

    let db = Database::connect(&config.database.url).await?;
    let kp_pkg = NixKeypair::generate("packages")?;
    let kp_pub = NixKeypair::generate("public")?;
    let now = Utc::now().to_rfc3339();
    db.execute_unprepared(&format!(
        "INSERT INTO cache (id, name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at) VALUES \
         (1, 'packages', '{}', 1, '/nix/store', 40, '[]', '{now}'), \
         (2, 'public', '{}', 1, '/nix/store', 40, '[]', '{now}');",
        kp_pkg.export_keypair(),
        kp_pub.export_keypair(),
    ))
    .await?;

    let mint = |sub: &str,
                admin: bool,
                caches: IndexMap<CacheNamePattern, CachePermission>|
     -> Result<(String, String)> {
        let now_s = Utc::now().timestamp();
        let jti = uuid::Uuid::new_v4().to_string();
        let serv_caches = caches
            .into_iter()
            .map(|(k, v)| (k, pq::ServworksBankCachePerm::from(&v)))
            .collect();
        let claims = pq::ServworksClaims {
            sub: sub.to_owned(),
            iss: Some("https://auth.test/".to_owned()),
            aud: Some(pq::Audience::One("bank".to_owned())),
            iat: Some(now_s),
            nbf: Some(now_s - 5),
            exp: now_s + 3600,
            jti: Some(jti.clone()),
            groups: vec!["builders".to_owned()],
            servworks: Some(pq::ServworksNamespace {
                admin,
                groups: Vec::new(),
                bank: Some(pq::ServworksBankClaims {
                    caches: serv_caches,
                }),
            }),
            legacy_bank: None,
        };
        Ok((pq::sign_hs512(&claims, &raw_key)?, jti))
    };

    let (admin_token, _) = mint("admin", true, IndexMap::new())?;
    let mut user_caches = IndexMap::new();
    user_caches.insert(
        CacheNamePattern::new("public".to_owned())?,
        CachePermission {
            pull: true,
            push: true,
            ..Default::default()
        },
    );
    let (user_token, user_jti) = mint("alice", false, user_caches)?;

    let (router, _state) = build_router(config.clone()).await;
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    Ok(TestServer {
        dir,
        cfg_path,
        base_url,
        admin_token,
        user_token,
        user_jti,
        client,
        _config: config,
    })
}

fn assert_dir_contains_no_secret(root: &Path, secret: &str) {
    if !root.exists() {
        return;
    }
    for entry in fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_dir_contains_no_secret(&path, secret);
        } else if let Ok(text) = fs::read_to_string(&path) {
            assert!(
                !text.contains(secret),
                "secret leaked under config dir in {}",
                path.display()
            );
        }
    }
}

#[tokio::test]
async fn whoami_fields_ssh_subset_parent_jti_cascade_and_hard_destroy() -> Result<()> {
    let s = spawn_server().await?;

    // 1. whoami returns sub, admin, jti, exp, groups, caches, service="bank".
    let who_jwt: Value = s
        .client
        .get(format!("{}/api/v1/auth/whoami", s.base_url))
        .bearer_auth(&s.user_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(who_jwt["sub"], "alice");
    assert_eq!(who_jwt["admin"], false);
    assert_eq!(who_jwt["jti"], s.user_jti);
    assert!(who_jwt["exp"].as_i64().is_some());
    assert_eq!(who_jwt["groups"], json!(["builders"]));
    assert_eq!(who_jwt["caches"]["public"]["read"], true);
    assert_eq!(who_jwt["caches"]["public"]["write"], true);
    assert_eq!(who_jwt["service"], "bank");

    let who_proxy: Value = s
        .client
        .get(format!("{}/api/v1/auth/whoami", s.base_url))
        .header("X-Proxy-Secret", "phase6a-proxy-secret")
        .header("X-Forwarded-Preferred-Username", "bob")
        .header("X-Forwarded-Groups", "devs, admins")
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(who_proxy["sub"], "bob");
    assert_eq!(who_proxy["admin"], true);
    assert_eq!(who_proxy["groups"], json!(["devs", "admins"]));
    assert_eq!(who_proxy["service"], "bank");

    // 2. SSH key scoping: non-admin escalation rejected with 403 Forbidden.
    let kp_alice =
        ssh_key::PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[11u8; 32]));
    let pub_alice = kp_alice.public_key().to_openssh()?;

    let esc_admin = s
        .client
        .post(format!("{}/api/v1/auth/ssh-keys", s.base_url))
        .bearer_auth(&s.user_token)
        .json(&json!({
            "name": "esc-admin",
            "public_key": pub_alice,
            "admin": true,
        }))
        .send()
        .await?;
    assert_eq!(esc_admin.status(), StatusCode::FORBIDDEN);

    let esc_cache = s
        .client
        .post(format!("{}/api/v1/auth/ssh-keys", s.base_url))
        .bearer_auth(&s.user_token)
        .json(&json!({
            "name": "esc-cache",
            "public_key": pub_alice,
            "caches": { "packages": { "read": true } },
        }))
        .send()
        .await?;
    assert_eq!(esc_cache.status(), StatusCode::FORBIDDEN);

    let esc_claims = s
        .client
        .post(format!("{}/api/v1/auth/ssh-keys", s.base_url))
        .bearer_auth(&s.user_token)
        .json(&json!({
            "name": "esc-claims",
            "public_key": pub_alice,
            "claims": { "bank": { "caches": { "public": { "delete": true } } } },
        }))
        .send()
        .await?;
    assert_eq!(esc_claims.status(), StatusCode::FORBIDDEN);

    // Non-admin subset registration succeeds and inherits parent_jti + capped expires_at.
    let reg_ok = s
        .client
        .post(format!("{}/api/v1/auth/ssh-keys", s.base_url))
        .bearer_auth(&s.user_token)
        .json(&json!({
            "name": "alice-ci",
            "public_key": pub_alice,
            "caches": { "public": { "read": true } },
        }))
        .send()
        .await?;
    assert_eq!(reg_ok.status(), StatusCode::CREATED);
    let reg_json: Value = reg_ok.json().await?;
    assert!(reg_json["expires_at"].is_string());

    // ?subject=<other|all> is admin-only (403 for non-admin, 200 for admin).
    let list_forbidden = s
        .client
        .get(format!("{}/api/v1/auth/ssh-keys?subject=all", s.base_url))
        .bearer_auth(&s.user_token)
        .send()
        .await?;
    assert_eq!(list_forbidden.status(), StatusCode::FORBIDDEN);

    let list_admin: Value = s
        .client
        .get(format!("{}/api/v1/auth/ssh-keys?subject=all", s.base_url))
        .bearer_auth(&s.admin_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(list_admin["ssh_keys"].as_array().unwrap().len(), 1);
    assert_eq!(list_admin["ssh_keys"][0]["subject"], "alice");

    // 3. SSH verify succeeds before parent JTI revocation.
    let ch1: Value = s
        .client
        .post(format!("{}/api/v1/auth/ssh/challenge", s.base_url))
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    let sig1 = kp_alice
        .sign(
            ch1["namespace"].as_str().unwrap(),
            ssh_key::HashAlg::Sha512,
            ch1["challenge"].as_str().unwrap().as_bytes(),
        )?
        .to_pem(ssh_key::LineEnding::LF)?;
    let ver1 = s
        .client
        .post(format!("{}/api/v1/auth/ssh/verify", s.base_url))
        .json(&json!({
            "challenge_id": ch1["challenge_id"],
            "public_key": pub_alice,
            "signature": sig1,
        }))
        .send()
        .await?;
    assert_eq!(ver1.status(), StatusCode::OK);
    let ssh_tok1: Value = ver1.json().await?;
    let ssh_jwt = ssh_tok1["token"].as_str().unwrap().to_owned();

    // Minted SSH token works before parent revocation.
    assert_eq!(
        s.client
            .get(format!("{}/api/v1/auth/whoami", s.base_url))
            .bearer_auth(&ssh_jwt)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    // Revoke parent JTI -> BOTH existing SSH-minted token AND new ssh/verify immediately return 401!
    assert_eq!(
        s.client
            .delete(format!("{}/api/v1/tokens/{}", s.base_url, s.user_jti))
            .bearer_auth(&s.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        s.client
            .get(format!("{}/api/v1/auth/whoami", s.base_url))
            .bearer_auth(&ssh_jwt)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let ch2: Value = s
        .client
        .post(format!("{}/api/v1/auth/ssh/challenge", s.base_url))
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    let sig2 = kp_alice
        .sign(
            ch2["namespace"].as_str().unwrap(),
            ssh_key::HashAlg::Sha512,
            ch2["challenge"].as_str().unwrap().as_bytes(),
        )?
        .to_pem(ssh_key::LineEnding::LF)?;
    let ver2 = s
        .client
        .post(format!("{}/api/v1/auth/ssh/verify", s.base_url))
        .json(&json!({
            "challenge_id": ch2["challenge_id"],
            "public_key": pub_alice,
            "signature": sig2,
        }))
        .send()
        .await?;
    assert_eq!(ver2.status(), StatusCode::UNAUTHORIZED);

    // 4. DELETE /api/v1/caches/{name} preserves default soft-delete; ?hard=true hard-deletes.
    let create_req = json!({
        "keypair": "Generate",
        "is_public": true,
        "store_dir": "/nix/store",
        "priority": 41,
        "upstream_cache_key_names": []
    });
    assert_eq!(
        s.client
            .post(format!("{}/_api/v1/cache-config/scratch", s.base_url))
            .bearer_auth(&s.admin_token)
            .json(&create_req)
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    // Default soft-delete -> can restore!
    assert_eq!(
        s.client
            .delete(format!("{}/api/v1/caches/scratch", s.base_url))
            .bearer_auth(&s.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        s.client
            .post(format!("{}/api/v1/caches/scratch/restore", s.base_url))
            .bearer_auth(&s.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    // ?hard=true -> permanently deleted, cannot restore, can re-create immediately!
    assert_eq!(
        s.client
            .delete(format!("{}/api/v1/caches/scratch?hard=true", s.base_url))
            .bearer_auth(&s.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        s.client
            .post(format!("{}/api/v1/caches/scratch/restore", s.base_url))
            .bearer_auth(&s.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.client
            .post(format!("{}/_api/v1/cache-config/scratch", s.base_url))
            .bearer_auth(&s.admin_token)
            .json(&create_req)
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    Ok(())
}

#[tokio::test]
async fn critical_pins_narinfo_nar_xdg_state_netrc_and_cli_json_regression() -> Result<()> {
    let s = spawn_server().await?;
    let bin = env!("CARGO_BIN_EXE_bank");

    // 1. Upload a real NAR and verify /.narinfo, /nar/*, /-/pins, /{cache}/-/pins!
    let nar_bytes = build_minimal_nar(b"hello nix binary cache regression");
    let sha: [u8; 32] = Sha256::digest(&nar_bytes).into();
    let nar_hash = BankHash::Sha256(sha).to_typed_base16();
    let hash1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let store_path1 = format!("/nix/store/{hash1}-demo-1.0");
    let info1 = json!({
        "cache": "packages",
        "store_path_hash": hash1,
        "store_path": store_path1,
        "references": [],
        "system": "x86_64-linux",
        "sigs": [],
        "nar_hash": nar_hash,
        "nar_size": nar_bytes.len(),
    });
    assert_eq!(
        s.client
            .put(format!("{}/_api/v1/upload-path", s.base_url))
            .bearer_auth(&s.admin_token)
            .header("X-Bank-Nar-Info", info1.to_string())
            .body(nar_bytes.clone())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    // Verify /{cache}/{hash}.narinfo and /nar/* read path (bootstrap critical!).
    let narinfo_res = s
        .client
        .get(format!("{}/packages/{hash1}.narinfo", s.base_url))
        .send()
        .await?;
    assert_eq!(narinfo_res.status(), StatusCode::OK);
    let narinfo_body = narinfo_res.text().await?;
    assert!(narinfo_body.contains(&format!("StorePath: {store_path1}")));
    let nar_url_line = narinfo_body
        .lines()
        .find(|l| l.starts_with("URL: "))
        .expect("narinfo missing URL");
    let nar_rel = nar_url_line.trim_start_matches("URL: ").trim();
    let nar_res = s
        .client
        .get(format!("{}/packages/{nar_rel}", s.base_url))
        .send()
        .await?;
    assert_eq!(nar_res.status(), StatusCode::OK);
    assert!(!nar_res.bytes().await?.is_empty());

    // Set pin and verify BOTH `/-/pins` (Cachix-compatible JSON) AND `/{cache}/-/pins`.
    assert_eq!(
        s.client
            .put(format!("{}/packages/-/pins/oslo", s.base_url))
            .bearer_auth(&s.admin_token)
            .body(store_path1.clone())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let root_pins: Value = s
        .client
        .get(format!("{}/-/pins", s.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(root_pins["oslo"]["storePath"], store_path1);
    let cache_pins: Value = s
        .client
        .get(format!("{}/packages/-/pins", s.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(cache_pins["oslo"]["storePath"], store_path1);

    // 2. Isolated XDG dirs: auth login --token-stdin + nix use -> ZERO secrets under XDG_CONFIG_HOME!
    let xdg_cfg = s.dir.path().join("xdg-config");
    let xdg_state = s.dir.path().join("xdg-state");
    let xdg_rt = s.dir.path().join("xdg-rt");

    let mut child = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "auth",
            "login",
            "local",
            &s.base_url,
            "--token-stdin",
            "--set-default",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(s.admin_token.as_bytes())
        .await?;
    let login_out = child.wait_with_output().await?;
    assert!(
        login_out.status.success(),
        "auth login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let login_json: Value = serde_json::from_slice(&login_out.stdout)?;
    assert_eq!(login_json["authenticated"], true);

    let tokens_toml = xdg_state.join("oath/tokens.toml");
    assert!(tokens_toml.exists());
    assert_eq!(
        fs::metadata(&tokens_toml)?.permissions().mode() & 0o777,
        0o600
    );
    assert_dir_contains_no_secret(&xdg_cfg, &s.admin_token);

    // Run `bank nix use packages --json` -> writes $XDG_STATE_HOME/bank/netrc (0600), ZERO secrets in XDG_CONFIG_HOME!
    let use_out = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["nix", "use", "packages", "--json"])
        .output()
        .await?;
    assert!(
        use_out.status.success(),
        "nix use failed: {}",
        String::from_utf8_lossy(&use_out.stderr)
    );
    let use_json: Value = serde_json::from_slice(&use_out.stdout)?;
    let expected_netrc = xdg_state.join("bank/netrc");
    assert_eq!(use_json["netrc_file"], expected_netrc.to_str().unwrap());
    assert!(expected_netrc.exists());
    assert_eq!(
        fs::metadata(&expected_netrc)?.permissions().mode() & 0o777,
        0o600
    );
    assert!(!xdg_cfg.join("nix/netrc").exists());
    assert_dir_contains_no_secret(&xdg_cfg, &s.admin_token);

    // 3. Verify `nix object files` human table AND `--json`, plus `nix object rm-batch --json`, `admin --json`, and exit codes!
    let files_human = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["nix", "object", "files", "packages", hash1])
        .output()
        .await?;
    assert!(files_human.status.success());
    let human_str = String::from_utf8_lossy(&files_human.stdout);
    assert!(human_str.contains("TYPE") && human_str.contains("file"));

    let files_json_out = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["nix", "object", "files", "packages", hash1, "--json"])
        .output()
        .await?;
    assert!(files_json_out.status.success());
    let files_json: Value = serde_json::from_slice(&files_json_out.stdout)?;
    assert_eq!(files_json["root"]["type"], "regular");

    let rm_batch = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "nix",
            "object",
            "rm-batch",
            "packages",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "--json",
        ])
        .output()
        .await?;
    assert!(rm_batch.status.success());
    let batch_json: Value = serde_json::from_slice(&rm_batch.stdout)?;
    assert_eq!(batch_json["deleted_count"], 0);
    assert_eq!(
        batch_json["not_found"],
        json!(["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"])
    );

    // Admin commands: check-config --json, make-token raw vs --json!
    let cfg_check = Command::new(bin)
        .args([
            "admin",
            "-f",
            s.cfg_path.to_str().unwrap(),
            "check-config",
            "--json",
        ])
        .output()
        .await?;
    assert!(cfg_check.status.success());
    let cfg_check_json: Value = serde_json::from_slice(&cfg_check.stdout)?;
    assert_eq!(cfg_check_json["valid"], true);

    let make_tok_raw = Command::new(bin)
        .args([
            "admin",
            "-f",
            s.cfg_path.to_str().unwrap(),
            "make-token",
            "--sub",
            "halo-ui",
            "--validity",
            "1d",
            "--admin",
            "--pull",
            "*",
        ])
        .output()
        .await?;
    assert!(make_tok_raw.status.success());
    let raw_jwt = String::from_utf8_lossy(&make_tok_raw.stdout)
        .trim()
        .to_owned();
    assert_eq!(raw_jwt.split('.').count(), 3);

    // Exit code 5 on 404 Not Found (`nix pin show` missing pin).
    let not_found_out = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["nix", "pin", "show", "packages", "does-not-exist"])
        .output()
        .await?;
    assert_eq!(not_found_out.status.code(), Some(5));

    Ok(())
}

#[tokio::test]
async fn hard_delete_requires_admin_even_with_destroy_cache_perm() -> Result<()> {
    let s = spawn_server().await?;
    let raw_key = [0x33u8; 64];
    let now_s = Utc::now().timestamp();

    let mut destroyer_caches = IndexMap::new();
    destroyer_caches.insert(
        CacheNamePattern::new("scratch-nonadmin".to_owned())?,
        pq::ServworksBankCachePerm::from(&CachePermission {
            pull: true,
            destroy_cache: true,
            ..Default::default()
        }),
    );
    let destroyer_claims = pq::ServworksClaims {
        sub: "destroyer".to_owned(),
        iss: Some("https://auth.test/".to_owned()),
        aud: Some(pq::Audience::One("bank".to_owned())),
        iat: Some(now_s),
        nbf: Some(now_s - 5),
        exp: now_s + 3600,
        jti: Some(uuid::Uuid::new_v4().to_string()),
        groups: Vec::new(),
        servworks: Some(pq::ServworksNamespace {
            admin: false,
            groups: Vec::new(),
            bank: Some(pq::ServworksBankClaims {
                caches: destroyer_caches,
            }),
        }),
        legacy_bank: None,
    };
    let destroyer_token = pq::sign_hs512(&destroyer_claims, &raw_key)?;

    let create_req = json!({
        "keypair": "Generate",
        "is_public": true,
        "store_dir": "/nix/store",
        "priority": 41,
        "upstream_cache_key_names": []
    });
    assert_eq!(
        s.client
            .post(format!(
                "{}/_api/v1/cache-config/scratch-nonadmin",
                s.base_url
            ))
            .bearer_auth(&s.admin_token)
            .json(&create_req)
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    assert_eq!(
        s.client
            .delete(format!(
                "{}/api/v1/caches/scratch-nonadmin?hard=true",
                s.base_url
            ))
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        s.client
            .delete(format!(
                "{}/api/v1/caches/scratch-nonadmin?hard=true",
                s.base_url
            ))
            .bearer_auth(&destroyer_token)
            .send()
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    assert_eq!(
        s.client
            .delete(format!("{}/api/v1/caches/scratch-nonadmin", s.base_url))
            .bearer_auth(&destroyer_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        s.client
            .post(format!(
                "{}/api/v1/caches/scratch-nonadmin/restore",
                s.base_url
            ))
            .bearer_auth(&s.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    Ok(())
}

#[tokio::test]
async fn revocation_chain_fail_closed_and_rotate_preserves_parent_jti() -> Result<()> {
    use bank::server::access::http::is_jti_revoked_chain;
    use bank::server::database::entity::token::{self, Entity as TokenEntity};
    use sea_orm::ActiveValue::Set;
    use sea_orm::EntityTrait;

    let s = spawn_server().await?;
    let db = Database::connect(&s._config.database.url).await?;
    let now = Utc::now();

    let insert_tok = |jti: &str, parent: Option<&str>, revoked: bool| token::ActiveModel {
        jti: Set(jti.to_owned()),
        name: Set(jti.to_owned()),
        subject: Set("alice".to_owned()),
        expires_at: Set(Some(now + chrono::Duration::hours(1))),
        revoked: Set(revoked),
        created_at: Set(now),
        permissions_json: Set(Some(
            json!({ "admin": false, "caches": { "public": { "read": true } } }).to_string(),
        )),
        alg: Set(Some("HS512".to_owned())),
        created_by: Set(Some("admin".to_owned())),
        parent_jti: Set(parent.map(ToOwned::to_owned)),
        last_used_at: Set(None),
    };

    // Valid 16-hop chain: hop-0 -> hop-1 -> ... -> hop-15 (parent = None).
    for i in (0..16).rev() {
        let parent = (i + 1 < 16).then(|| format!("hop-{}", i + 1));
        TokenEntity::insert(insert_tok(&format!("hop-{i}"), parent.as_deref(), false))
            .exec(&db)
            .await?;
    }
    assert!(!is_jti_revoked_chain(&db, "hop-0").await?);

    // 17-hop chain exceeds depth cap and must fail closed.
    TokenEntity::insert(insert_tok("deep-16", None, false))
        .exec(&db)
        .await?;
    for i in (0..16).rev() {
        let parent = format!("deep-{}", i + 1);
        TokenEntity::insert(insert_tok(&format!("deep-{i}"), Some(&parent), false))
            .exec(&db)
            .await?;
    }
    assert!(is_jti_revoked_chain(&db, "deep-0").await?);

    // Self-loop and 2-node cycle must both fail closed.
    TokenEntity::insert(insert_tok("cyc-self", Some("cyc-self"), false))
        .exec(&db)
        .await?;
    assert!(is_jti_revoked_chain(&db, "cyc-self").await?);

    TokenEntity::insert(insert_tok("cyc-a", Some("cyc-b"), false))
        .exec(&db)
        .await?;
    TokenEntity::insert(insert_tok("cyc-b", Some("cyc-a"), false))
        .exec(&db)
        .await?;
    assert!(is_jti_revoked_chain(&db, "cyc-a").await?);

    // Rotating a child token preserves parent_jti and rejects rotation if parent is revoked.
    TokenEntity::insert(insert_tok("parent-root", None, false))
        .exec(&db)
        .await?;
    TokenEntity::insert(insert_tok("child-1", Some("parent-root"), false))
        .exec(&db)
        .await?;
    TokenEntity::insert(insert_tok("child-2", Some("parent-root"), false))
        .exec(&db)
        .await?;

    let rot_resp = s
        .client
        .post(format!("{}/api/v1/tokens/child-1/rotate", s.base_url))
        .bearer_auth(&s.admin_token)
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(rot_resp.status(), StatusCode::CREATED);
    let rot_json: Value = rot_resp.json().await?;
    let rotated_jti = rot_json["jti"].as_str().unwrap().to_owned();
    let rotated_jwt = rot_json["token"].as_str().unwrap().to_owned();

    let rotated_row = TokenEntity::find_by_id(rotated_jti)
        .one(&db)
        .await?
        .expect("rotated token row missing");
    assert_eq!(rotated_row.parent_jti.as_deref(), Some("parent-root"));

    assert_eq!(
        s.client
            .get(format!("{}/api/v1/auth/whoami", s.base_url))
            .bearer_auth(&rotated_jwt)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        s.client
            .delete(format!("{}/api/v1/tokens/parent-root", s.base_url))
            .bearer_auth(&s.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    assert_eq!(
        s.client
            .get(format!("{}/api/v1/auth/whoami", s.base_url))
            .bearer_auth(&rotated_jwt)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        s.client
            .post(format!("{}/api/v1/tokens/child-2/rotate", s.base_url))
            .bearer_auth(&s.admin_token)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );

    Ok(())
}

#[tokio::test]
async fn nix_use_migrates_existing_netrc_warns_short_lived_and_login_preserves_sso() -> Result<()> {
    let s = spawn_server().await?;
    let bin = env!("CARGO_BIN_EXE_bank");

    let xdg_cfg = s.dir.path().join("xdg-config");
    let xdg_state = s.dir.path().join("xdg-state");
    let xdg_rt = s.dir.path().join("xdg-rt");

    // Pre-populate both ~/.config/nix/netrc and a custom netrc-file referenced in nix.conf.
    let nix_cfg_dir = xdg_cfg.join("nix");
    fs::create_dir_all(&nix_cfg_dir)?;
    let custom_netrc = s.dir.path().join("custom.netrc");
    fs::write(
        &custom_netrc,
        "machine custom.private.example login bob password custom-secret\n",
    )?;
    fs::write(
        nix_cfg_dir.join("netrc"),
        "machine legacy.private.example login alice password legacy-secret\n",
    )?;
    fs::write(
        nix_cfg_dir.join("nix.conf"),
        format!("netrc-file = {}\n", custom_netrc.display()),
    )?;

    // Login with --issuer must not write plaintext sessions.toml or overwrite Gate SSO session.
    let mut child = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "auth",
            "login",
            "local",
            &s.base_url,
            "--token-stdin",
            "--issuer",
            "https://gate.example",
            "--set-default",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(s.admin_token.as_bytes())
        .await?;
    let login_out = child.wait_with_output().await?;
    assert!(
        login_out.status.success(),
        "auth login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    assert!(!xdg_state.join("oath/sessions.toml").exists());
    let tokens_toml = fs::read_to_string(xdg_state.join("oath/tokens.toml"))?;
    assert!(!tokens_toml.contains("https://gate.example"));

    // First `bank nix use` migrates both legacy and configured netrc hosts and warns on <24h JWT.
    let use_out = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["nix", "use", "packages", "--json"])
        .output()
        .await?;
    assert!(
        use_out.status.success(),
        "nix use failed: {}",
        String::from_utf8_lossy(&use_out.stderr)
    );
    let stderr_str = String::from_utf8_lossy(&use_out.stderr);
    assert!(
        stderr_str.contains("short-lived"),
        "expected short-lived token warning on stderr, got: {stderr_str}"
    );

    let state_netrc = xdg_state.join("bank/netrc");
    let netrc_content = fs::read_to_string(&state_netrc)?;
    assert!(netrc_content.contains("machine custom.private.example"));
    assert!(netrc_content.contains("password custom-secret"));
    assert!(netrc_content.contains("machine legacy.private.example"));
    assert!(netrc_content.contains("password legacy-secret"));
    assert!(netrc_content.contains("machine 127.0.0.1"));
    assert!(netrc_content.contains(&s.admin_token));

    // `--quiet` suppresses the short-lived token warning.
    let quiet_out = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["nix", "use", "packages", "--quiet"])
        .output()
        .await?;
    assert!(quiet_out.status.success());
    assert!(!String::from_utf8_lossy(&quiet_out.stderr).contains("short-lived"));

    // Legacy inline token in config.toml is auto-migrated on profile save rather than wiped.
    let bank_cfg_path = xdg_cfg.join("bank/config.toml");
    fs::write(
        &bank_cfg_path,
        format!(
            "default-server = \"legacy\"\n\n[servers.legacy]\nendpoint = \"{}\"\ntoken = \"inline-legacy-secret\"\n",
            s.base_url
        ),
    )?;
    let prof_use = Command::new(bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["auth", "profile", "use", "legacy", "--json"])
        .output()
        .await?;
    assert!(
        prof_use.status.success(),
        "profile use failed: {}",
        String::from_utf8_lossy(&prof_use.stderr)
    );
    assert!(!fs::read_to_string(&bank_cfg_path)?.contains("inline-legacy-secret"));
    assert!(
        fs::read_to_string(xdg_state.join("oath/tokens.toml"))?.contains("inline-legacy-secret")
    );

    Ok(())
}

#[tokio::test]
async fn rotate_token_concurrent_double_and_legacy_null_permissions_conflict() -> Result<()> {
    use bank::server::database::entity::token::{self, Entity as TokenEntity};
    use sea_orm::ActiveValue::Set;
    use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

    let s = spawn_server().await?;
    let db = Database::connect(&s._config.database.url).await?;

    let created: Value = s
        .client
        .post(format!("{}/api/v1/tokens", s.base_url))
        .bearer_auth(&s.admin_token)
        .json(&json!({
            "sub": "rotate-race-user",
            "ttl_secs": 3600,
            "caches": { "packages": { "read": true } }
        }))
        .send()
        .await?
        .json()
        .await?;
    let jti = created["jti"].as_str().unwrap().to_owned();

    let url = format!("{}/api/v1/tokens/{jti}/rotate", s.base_url);
    let req1 = s
        .client
        .post(&url)
        .bearer_auth(&s.admin_token)
        .json(&json!({}))
        .send();
    let req2 = s
        .client
        .post(&url)
        .bearer_auth(&s.admin_token)
        .json(&json!({}))
        .send();
    let (r1, r2) = tokio::join!(req1, req2);
    let mut statuses = [r1?.status(), r2?.status()];
    statuses.sort_by_key(|st| st.as_u16());
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);

    // Sequential double-rotation also returns 409 Conflict.
    assert_eq!(
        s.client
            .post(&url)
            .bearer_auth(&s.admin_token)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );

    let rows = TokenEntity::find()
        .filter(token::Column::Subject.eq("rotate-race-user"))
        .all(&db)
        .await?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows.iter().filter(|r| !r.revoked).count(), 1);

    // Legacy token row with permissions_json IS NULL must fail closed with 409 and remain unrevoked.
    let now = Utc::now();
    TokenEntity::insert(token::ActiveModel {
        jti: Set("legacy-null-perms".to_owned()),
        name: Set("legacy".to_owned()),
        subject: Set("legacy-user".to_owned()),
        expires_at: Set(Some(now + chrono::Duration::hours(1))),
        revoked: Set(false),
        created_at: Set(now),
        permissions_json: Set(None),
        alg: Set(Some("HS512".to_owned())),
        created_by: Set(Some("admin".to_owned())),
        parent_jti: Set(None),
        last_used_at: Set(None),
    })
    .exec(&db)
    .await?;

    assert_eq!(
        s.client
            .post(format!(
                "{}/api/v1/tokens/legacy-null-perms/rotate",
                s.base_url
            ))
            .bearer_auth(&s.admin_token)
            .json(&json!({}))
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );

    let legacy_row = TokenEntity::find_by_id("legacy-null-perms")
        .one(&db)
        .await?
        .expect("legacy row missing");
    assert!(!legacy_row.revoked);

    Ok(())
}

#[tokio::test]
async fn nix_use_migrates_relative_netrc_with_comments_and_login_default() -> Result<()> {
    let s = spawn_server().await?;
    let bin = env!("CARGO_BIN_EXE_bank");

    let xdg_cfg = s.dir.path().join("xdg-config");
    let xdg_state = s.dir.path().join("xdg-state");
    let xdg_rt = s.dir.path().join("xdg-rt");
    let other_cwd = s.dir.path().join("unrelated-cwd");
    let nix_cfg_dir = xdg_cfg.join("nix");
    fs::create_dir_all(nix_cfg_dir.join("sub"))?;
    fs::create_dir_all(&other_cwd)?;

    fs::write(
        nix_cfg_dir.join("sub/custom.netrc"),
        "# Header comment\nmachine rel.private.example\n  # password rotated\n  login default\n  password rel-secret#1\n",
    )?;
    fs::write(
        nix_cfg_dir.join("nix.conf"),
        "netrc-file = sub/custom.netrc\n",
    )?;

    let mut child = Command::new(bin)
        .current_dir(&other_cwd)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "auth",
            "login",
            "local",
            &s.base_url,
            "--token-stdin",
            "--set-default",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(s.admin_token.as_bytes())
        .await?;
    let login_out = child.wait_with_output().await?;
    assert!(
        login_out.status.success(),
        "auth login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );

    let use_out = Command::new(bin)
        .current_dir(&other_cwd)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["nix", "use", "packages", "--json"])
        .output()
        .await?;
    assert!(
        use_out.status.success(),
        "nix use failed: {}",
        String::from_utf8_lossy(&use_out.stderr)
    );

    let netrc_content = fs::read_to_string(xdg_state.join("bank/netrc"))?;
    assert!(netrc_content.contains("machine rel.private.example"));
    assert!(netrc_content.contains("password rel-secret#1"));
    assert!(netrc_content.contains("login default"));
    assert!(!netrc_content.lines().any(|l| l.trim() == "default"));
    assert!(!netrc_content.contains("password rotated"));

    Ok(())
}
