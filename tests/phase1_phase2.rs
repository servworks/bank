use std::fs;
use std::net::SocketAddr;

use anyhow::Result;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration as ChronoDuration, Utc};
use indexmap::IndexMap;
use reqwest::{Client, StatusCode};
use sea_orm::entity::prelude::*;
use sea_orm::{ConnectionTrait, Database};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;

use bank::server::build_router;
use bank::server::config::{Config, load_config};
use bank::server::core::cache::CacheNamePattern;
use bank::server::core::signing::NixKeypair;
use bank::server::database::entity::chunk::Entity as Chunk;
use bank::server::token::{CachePermission, pq};

struct Harness {
    _dir: TempDir,
    config: Config,
    base_url: String,
    admin_token: String,
    rw_token: String,
    storage_path: std::path::PathBuf,
    client: Client,
}

async fn spawn_harness() -> Result<Harness> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("bank.db");
    let storage_path = dir.path().join("storage");
    let key_path = dir.path().join("hs512.key");
    let proxy_secret_path = dir.path().join("proxy.secret");
    fs::create_dir_all(&storage_path)?;

    let raw_key = [0x55u8; 64];
    fs::write(&key_path, format!("{}\n", URL_SAFE_NO_PAD.encode(raw_key)))?;
    fs::write(&proxy_secret_path, "test-proxy-secret\n")?;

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
default-pin-cache = "public"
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
    let kp = NixKeypair::generate("public")?;
    let now = Utc::now().to_rfc3339();
    db.execute_unprepared(&format!(
        "INSERT INTO cache (id, name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at) VALUES \
         (1, 'public', '{}', 1, '/nix/store', 40, '[]', '{now}');",
        kp.export_keypair(),
    ))
    .await?;

    let mint = |sub: &str,
                admin: bool,
                caches: IndexMap<CacheNamePattern, CachePermission>|
     -> Result<String> {
        let now_s = Utc::now().timestamp();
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
            jti: Some(uuid::Uuid::new_v4().to_string()),
            groups: Vec::new(),
            servworks: Some(pq::ServworksNamespace {
                admin,
                groups: Vec::new(),
                bank: Some(pq::ServworksBankClaims {
                    caches: serv_caches,
                }),
            }),
            legacy_bank: None,
        };
        Ok(pq::sign_hs512(&claims, &raw_key)?)
    };

    let admin_token = mint("admin", true, IndexMap::new())?;
    let mut rw_map = IndexMap::new();
    rw_map.insert(
        CacheNamePattern::new("public".to_owned())?,
        CachePermission {
            pull: true,
            push: true,
            delete: true,
            ..Default::default()
        },
    );
    let rw_token = mint("builder", false, rw_map)?;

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

    Ok(Harness {
        _dir: dir,
        config,
        base_url,
        admin_token,
        rw_token,
        storage_path,
        client,
    })
}

#[tokio::test]
async fn phase1_cache_quota_artifact_pagination_pins_oci_envelope_auth_and_schema() -> Result<()> {
    let h = spawn_harness().await?;

    // 1. Create cache with retention_period + quota_bytes returns 201 JSON; duplicate returns 409.
    let create_body = json!({
        "keypair": "Generate",
        "is_public": false,
        "store_dir": "/nix/store",
        "priority": 42,
        "upstream_cache_key_names": [],
        "retention_period": { "Period": 7200 },
        "quota_bytes": 64
    });
    let res = h
        .client
        .post(format!("{}/_api/v1/cache-config/small", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&create_body)
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created: Value = res.json().await?;
    assert_eq!(created["quota_bytes"], 64);
    assert_eq!(created["retention_period"]["Period"], 7200);

    let dup = h
        .client
        .post(format!("{}/_api/v1/cache-config/small", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&create_body)
        .send()
        .await?;
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // 2. PATCH cache without retention_period preserves custom retention and returns 200 JSON.
    let patched = h
        .client
        .patch(format!("{}/_api/v1/cache-config/small", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "is_public": true }))
        .send()
        .await?;
    assert_eq!(patched.status(), StatusCode::OK);
    let patched_json: Value = patched.json().await?;
    assert_eq!(patched_json["is_public"], true);
    assert_eq!(patched_json["retention_period"]["Period"], 7200);
    assert_eq!(patched_json["quota_bytes"], 64);

    // 3. Quota enforcement (507 Insufficient Storage) across artifact, LFS, OCI, and Nix uploads.
    let big_payload = vec![b'x'; 100];
    let art_over = h
        .client
        .put(format!("{}/small/files/too-big.bin", h.base_url))
        .bearer_auth(&h.admin_token)
        .body(big_payload.clone())
        .send()
        .await?;
    assert_eq!(art_over.status(), StatusCode::INSUFFICIENT_STORAGE);

    let lfs_oid = hex::encode(Sha256::digest(&big_payload));
    let lfs_over = h
        .client
        .put(format!(
            "{}/small/lfs/acme/app/objects/{lfs_oid}",
            h.base_url
        ))
        .bearer_auth(&h.admin_token)
        .body(big_payload.clone())
        .send()
        .await?;
    assert_eq!(lfs_over.status(), StatusCode::INSUFFICIENT_STORAGE);

    let oci_over = h
        .client
        .post(format!(
            "{}/v2/small/acme/app/blobs/uploads/?digest=sha256:{lfs_oid}",
            h.base_url
        ))
        .bearer_auth(&h.admin_token)
        .body(big_payload.clone())
        .send()
        .await?;
    assert_eq!(oci_over.status(), StatusCode::INSUFFICIENT_STORAGE);
    assert_eq!(
        oci_over.headers()["docker-distribution-api-version"],
        "registry/2.0"
    );
    let oci_err: Value = oci_over.json().await?;
    assert!(oci_err["errors"].is_array());

    let nar_hash = format!("sha256:{}", hex::encode(Sha256::digest(&big_payload)));
    let upload_info = json!({
        "cache": "small",
        "store_path_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "store_path": "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-big",
        "references": [],
        "system": "x86_64-linux",
        "deriver": null,
        "sigs": [],
        "ca": null,
        "nar_hash": nar_hash,
        "nar_size": big_payload.len(),
    });
    let info_bytes = serde_json::to_vec(&upload_info)?;
    let mut nix_body = info_bytes.clone();
    nix_body.extend_from_slice(&big_payload);
    let nix_over = h
        .client
        .put(format!("{}/_api/v1/upload-path", h.base_url))
        .bearer_auth(&h.admin_token)
        .header("X-Bank-Nar-Info-Preamble-Size", info_bytes.len())
        .body(nix_body)
        .send()
        .await?;
    assert_eq!(nix_over.status(), StatusCode::INSUFFICIENT_STORAGE);

    // 4. Artifact pagination filters expired rows BEFORE LIMIT/OFFSET and sets X-Total-Count.
    let db = Database::connect(&h.config.database.url).await?;
    for (name, expired) in [
        ("a-exp.txt", true),
        ("b-live.txt", false),
        ("c-exp.txt", true),
        ("d-live.txt", false),
        ("e-live.txt", false),
    ] {
        let mut req = h
            .client
            .put(format!("{}/public/files/pag/{name}", h.base_url))
            .bearer_auth(&h.rw_token)
            .body(name.as_bytes().to_vec());
        if expired {
            req = req.header("X-Bank-Ttl", "1s");
        }
        assert_eq!(req.send().await?.status(), StatusCode::CREATED);
    }
    let past = (Utc::now() - ChronoDuration::hours(1)).to_rfc3339();
    db.execute_unprepared(&format!(
        "UPDATE artifact SET expires_at = '{past}' WHERE expires_at IS NOT NULL;"
    ))
    .await?;

    let page1 = h
        .client
        .get(format!(
            "{}/public/artifacts?prefix=pag/&limit=2&offset=0",
            h.base_url
        ))
        .send()
        .await?;
    assert_eq!(page1.status(), StatusCode::OK);
    assert_eq!(page1.headers()["x-total-count"], "3");
    let arr1: Vec<Value> = page1.json().await?;
    assert_eq!(arr1.len(), 2);
    assert_eq!(arr1[0]["path"], "pag/b-live.txt");
    assert_eq!(arr1[1]["path"], "pag/d-live.txt");

    let env_page = h
        .client
        .get(format!(
            "{}/public/artifacts?prefix=pag/&limit=2&offset=2&envelope=true",
            h.base_url
        ))
        .send()
        .await?
        .json::<Value>()
        .await?;
    assert_eq!(env_page["total"], 3);
    assert_eq!(env_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(env_page["items"][0]["path"], "pag/e-live.txt");

    // 5. Dangling pin rejected without ?allow_missing=true, allowed with ?allow_missing=true.
    let missing_pin = h
        .client
        .put(format!("{}/public/-/pins/dangling", h.base_url))
        .bearer_auth(&h.rw_token)
        .body("/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-missing")
        .send()
        .await?;
    assert_eq!(missing_pin.status(), StatusCode::NOT_FOUND);

    let allowed_pin = h
        .client
        .put(format!(
            "{}/public/-/pins/dangling?allow_missing=true",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .body("/nix/store/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-missing")
        .send()
        .await?;
    assert_eq!(allowed_pin.status(), StatusCode::OK);

    // 6. OCI errors on /v2/* return standard OCI JSON envelope + Docker-Distribution-Api-Version.
    let oci_404 = h
        .client
        .get(format!("{}/v2/public/acme/app/manifests/nope", h.base_url))
        .send()
        .await?;
    assert_eq!(oci_404.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        oci_404.headers()["docker-distribution-api-version"],
        "registry/2.0"
    );
    let err_json: Value = oci_404.json().await?;
    assert_eq!(err_json["errors"][0]["code"], "MANIFEST_UNKNOWN");

    // 7. Extended whoami, Proxy admin revocation, and OpenAPI 3.1 schema.
    let who: Value = h
        .client
        .get(format!("{}/api/v1/auth/whoami", h.base_url))
        .bearer_auth(&h.rw_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(who["sub"], "builder");
    assert!(who["jti"].is_string());
    assert!(who["exp"].is_i64());
    assert_eq!(who["caches"]["public"]["read"], true);
    assert_eq!(who["caches"]["public"]["write"], true);

    let proxy_rev = h
        .client
        .post(format!("{}/api/v1/internal/revocations", h.base_url))
        .header("X-Proxy-Secret", "test-proxy-secret")
        .header("X-Forwarded-Preferred-Username", "ops")
        .header("X-Forwarded-Groups", "admins")
        .json(&json!({ "jti": "proxy-revoked-jti", "revoked": true }))
        .send()
        .await?;
    assert_eq!(proxy_rev.status(), StatusCode::OK);

    let schema: Value = h
        .client
        .get(format!("{}/api/v1/schema", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(schema["openapi"], "3.1.0");
    assert!(schema["paths"]["/api/v1/caches"].is_object());
    assert!(schema["paths"]["/api/v1/gc"].is_object());
    assert!(schema["paths"]["/{cache}/{hash}.ls"].is_object());

    // 8. Soft-delete cache hides from /api/v1/caches and /metrics; restore brings it back.
    assert_eq!(
        h.client
            .delete(format!("{}/_api/v1/cache-config/small", h.base_url))
            .bearer_auth(&h.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let active_list: Value = h
        .client
        .get(format!("{}/api/v1/caches", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(active_list["caches"].as_array().unwrap().len(), 1);

    let with_del: Value = h
        .client
        .get(format!("{}/api/v1/caches?include_deleted=true", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(with_del["caches"].as_array().unwrap().len(), 2);

    let metrics_txt = h
        .client
        .get(format!("{}/metrics", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?
        .text()
        .await?;
    assert!(metrics_txt.contains("bank_caches_total 1\n"));

    let restored = h
        .client
        .post(format!("{}/api/v1/caches/small/restore", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?;
    assert_eq!(restored.status(), StatusCode::OK);
    let active_after: Value = h
        .client
        .get(format!("{}/api/v1/caches", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(active_after["caches"].as_array().unwrap().len(), 2);

    Ok(())
}

#[tokio::test]
async fn phase2_objects_nar_ls_closures_prune_tokens_and_gc_drain() -> Result<()> {
    let h = spawn_harness().await?;

    // 1. Upload two real NARs: dep (no-deps) and app (referencing dep), plus an orphan NAR.
    let dep_nar = include_bytes!(
        "../src/server/core/nix_store/tests/nar/jk7c0acpcp03198jmzhr1ss783rq13p6-bank-test-no-deps.nar"
    )
    .to_vec();
    let app_nar = include_bytes!(
        "../src/server/core/nix_store/tests/nar/hj4gzka57qxpszn247y8xqxm83g09cb0-bank-test-with-deps-c-final.nar"
    )
    .to_vec();

    let dep_hash = "jk7c0acpcp03198jmzhr1ss783rq13p6";
    let dep_base = format!("{dep_hash}-bank-test-no-deps");
    let dep_sp = format!("/nix/store/{dep_base}");

    let app_hash = "hj4gzka57qxpszn247y8xqxm83g09cb0";
    let app_sp = format!("/nix/store/{app_hash}-bank-test-with-deps-c-final");

    let orphan_hash = "pdrl49vgyvqsvzb2idvqz5wrxmdpw55n";
    let orphan_sp = format!("/nix/store/{orphan_hash}-bank-test-orphan");

    for (sph, sp, refs, bytes) in [
        (dep_hash, dep_sp.as_str(), vec![], dep_nar.clone()),
        (
            app_hash,
            app_sp.as_str(),
            vec![dep_base.clone()],
            app_nar.clone(),
        ),
        (orphan_hash, orphan_sp.as_str(), vec![], dep_nar.clone()),
    ] {
        let nar_sha = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        let info = json!({
            "cache": "public",
            "store_path_hash": sph,
            "store_path": sp,
            "references": refs,
            "system": "x86_64-linux",
            "deriver": "test.drv",
            "sigs": [],
            "ca": null,
            "nar_hash": nar_sha,
            "nar_size": bytes.len(),
        });
        let info_bytes = serde_json::to_vec(&info)?;
        let mut body = info_bytes.clone();
        body.extend_from_slice(&bytes);
        let res = h
            .client
            .put(format!("{}/_api/v1/upload-path", h.base_url))
            .bearer_auth(&h.rw_token)
            .header("X-Bank-Nar-Info-Preamble-Size", info_bytes.len())
            .body(body)
            .send()
            .await?;
        assert_eq!(res.status(), StatusCode::OK);
    }

    // 2. Verify .narinfo populates FileSize and FileHash, .ls returns Nix NAR listing, and .nar increments download_count.
    let narinfo_txt = h
        .client
        .get(format!("{}/public/{dep_hash}.narinfo", h.base_url))
        .send()
        .await?
        .text()
        .await?;
    assert!(
        narinfo_txt.contains("FileSize: "),
        "missing FileSize: {narinfo_txt}"
    );
    assert!(
        narinfo_txt.contains("FileHash: sha256:"),
        "missing FileHash: {narinfo_txt}"
    );

    let ls_resp = h
        .client
        .get(format!("{}/public/{dep_hash}.ls", h.base_url))
        .send()
        .await?;
    assert_eq!(ls_resp.status(), StatusCode::OK);
    let ls_json: Value = ls_resp.json().await?;
    assert_eq!(ls_json["version"], 1);
    assert!(ls_json["root"]["type"].is_string());

    let nar_dl = h
        .client
        .get(format!("{}/public/nar/{dep_hash}.nar", h.base_url))
        .send()
        .await?;
    assert_eq!(nar_dl.status(), StatusCode::OK);
    let _ = nar_dl.bytes().await?;

    // 3. Pin `app_sp`, then browse and inspect objects (references, referrers, closure, pins, downloads).
    assert_eq!(
        h.client
            .put(format!("{}/public/-/pins/prod", h.base_url))
            .bearer_auth(&h.rw_token)
            .body(app_sp.clone())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let list_pinned: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/objects?pinned=true",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(list_pinned["total"], 1);
    assert_eq!(list_pinned["items"][0]["store_path_hash"], app_hash);

    let app_detail: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/objects/{app_hash}",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(app_detail["closure_count"], 2);
    assert_eq!(
        app_detail["closure_size_bytes"],
        (app_nar.len() + dep_nar.len()) as i64
    );
    assert_eq!(app_detail["pins"], json!(["prod"]));

    let dep_detail: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/objects/{dep_hash}",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(dep_detail["download_count"], 1);
    assert_eq!(dep_detail["referrers"].as_array().unwrap().len(), 1);
    assert_eq!(dep_detail["referrers"][0]["store_path_hash"], app_hash);

    // 4. Delete refuses pinned object (and transitive dep) unless force=true; prune preserves pinned closure.
    let del_pinned = h
        .client
        .delete(format!(
            "{}/api/v1/caches/public/objects/{dep_hash}",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .send()
        .await?;
    assert_eq!(del_pinned.status(), StatusCode::CONFLICT);

    let dry_prune: Value = h
        .client
        .post(format!("{}/api/v1/caches/public/prune", h.base_url))
        .bearer_auth(&h.rw_token)
        .json(&json!({ "dry_run": true }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(dry_prune["dry_run"], true);
    assert_eq!(dry_prune["pruned_count"], 1);
    assert_eq!(dry_prune["pinned_kept_count"], 2);
    assert_eq!(dry_prune["pruned_paths"], json!([orphan_sp]));

    let exec_prune: Value = h
        .client
        .post(format!("{}/api/v1/caches/public/prune", h.base_url))
        .bearer_auth(&h.rw_token)
        .json(&json!({ "dry_run": false }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(exec_prune["pruned_count"], 1);
    assert_eq!(exec_prune["pinned_kept_count"], 2);

    // Stats endpoints reflect accurate counts & downloads.
    let cstats: Value = h
        .client
        .get(format!("{}/api/v1/caches/public/stats", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(cstats["counts"]["objects"], 2);
    assert_eq!(cstats["downloads"]["objects"], 1);

    let gstats: Value = h
        .client
        .get(format!("{}/api/v1/stats", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(gstats["cache_count"], 1);
    assert_eq!(gstats["downloads"]["total"], 1);

    // 5. HTTP Token CRUD, last_used_at, rotation, and revocation.
    let minted: Value = h
        .client
        .post(format!("{}/api/v1/tokens", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&json!({
            "sub": "ci-bot",
            "name": "nightly",
            "validity": "7d",
            "caches": { "public": { "read": true, "write": true } }
        }))
        .send()
        .await?
        .json()
        .await?;
    let tok1 = minted["token"].as_str().unwrap().to_owned();
    let jti1 = minted["jti"].as_str().unwrap().to_owned();

    // Use minted token -> updates last_used_at.
    assert_eq!(
        h.client
            .get(format!("{}/api/v1/auth/whoami", h.base_url))
            .bearer_auth(&tok1)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let inspected_tok: Value = h
        .client
        .get(format!("{}/api/v1/tokens/{jti1}", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?
        .json()
        .await?;
    assert!(inspected_tok["last_used_at"].is_string());
    assert_eq!(inspected_tok["alg"], "HS512");

    // Rotate -> old JTI revoked (401), new JTI works with identical permissions.
    let rotated: Value = h
        .client
        .post(format!("{}/api/v1/tokens/{jti1}/rotate", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&json!({}))
        .send()
        .await?
        .json()
        .await?;
    let tok2 = rotated["token"].as_str().unwrap().to_owned();
    let jti2 = rotated["jti"].as_str().unwrap().to_owned();
    assert_eq!(rotated["replaced_jti"], jti1);

    assert_eq!(
        h.client
            .get(format!("{}/api/v1/auth/whoami", h.base_url))
            .bearer_auth(&tok1)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let who2: Value = h
        .client
        .get(format!("{}/api/v1/auth/whoami", h.base_url))
        .bearer_auth(&tok2)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(who2["sub"], "ci-bot");
    assert_eq!(who2["caches"]["public"]["write"], true);

    // Revoke tok2 via DELETE /api/v1/tokens/{jti2}.
    assert_eq!(
        h.client
            .delete(format!("{}/api/v1/tokens/{jti2}", h.base_url))
            .bearer_auth(&h.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.client
            .get(format!("{}/api/v1/auth/whoami", h.base_url))
            .bearer_auth(&tok2)
            .send()
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 6. Seed 1,050 orphan chunks (> SQLite 500-row batch limit), dry_run + execute GC in ONE call!
    let db = Database::connect(&h.config.database.url).await?;
    let now_str = Utc::now().to_rfc3339();
    let shard_dir = h.storage_path.join("o").join("or");
    fs::create_dir_all(&shard_dir)?;
    for batch_start in (0..1050).step_by(100) {
        let mut values = Vec::new();
        for i in batch_start..(batch_start + 100).min(1050) {
            let fname = format!("orphan-{i}.chunk");
            fs::write(shard_dir.join(&fname), b"o")?;
            values.push(format!(
                "('V', 'sha256:orphan{i:06}', 10, 'sha256:f{i:06}', 10, 'none', '{{\"Local\":{{\"name\":\"{fname}\"}}}}', 'local-{fname}', 0, '{now_str}')"
            ));
        }
        db.execute_unprepared(&format!(
            "INSERT INTO chunk (state, chunk_hash, chunk_size, file_hash, file_size, compression, remote_file, remote_file_id, holders_count, created_at) VALUES {};",
            values.join(",")
        ))
        .await?;
    }

    let gc_dry: Value = h
        .client
        .post(format!("{}/api/v1/gc", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "dry_run": true }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(gc_dry["dry_run"], true);
    assert_eq!(gc_dry["chunks_deleted"], 1050);
    assert_eq!(gc_dry["bytes_reclaimed"], 10500);

    let gc_real: Value = h
        .client
        .post(format!("{}/api/v1/gc", h.base_url))
        .bearer_auth(&h.admin_token)
        .json(&json!({ "dry_run": false }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(gc_real["dry_run"], false);
    assert_eq!(gc_real["chunks_deleted"], 1050);
    assert_eq!(gc_real["bytes_reclaimed"], 10500);
    assert_eq!(gc_real["status"], "ok");

    // Verify only the 2 active NAR chunks remain (all 1,050 orphans drained in one GC call!).
    let remaining_chunks = Chunk::find().all(&db).await?;
    assert_eq!(remaining_chunks.len(), 2);

    let runs: Value = h
        .client
        .get(format!("{}/api/v1/gc/runs", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(runs["total"], 2);
    assert_eq!(runs["items"].as_array().unwrap().len(), 2);

    Ok(())
}
