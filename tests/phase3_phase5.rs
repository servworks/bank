use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use async_compression::tokio::bufread::ZstdEncoder;
use axum::Router;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::StatusCode as AxumStatus;
use axum::routing::get;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
use chrono::Utc;
use indexmap::IndexMap;
use oath::claims::ServworksClaims as OathServworksClaims;
use oath::token::{
    Claims as OathClaims, TokenAlg, TokenVerifier, generate_mldsa65_keypair_b64,
    parse_mldsa65_secret_bytes,
};
use reqwest::{Client, StatusCode};
use sea_orm::{ConnectionTrait, Database};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::oneshot;

use bank::server::build_router;
use bank::server::config::{Config, load_config};
use bank::server::core::cache::CacheNamePattern;
use bank::server::core::hash::Hash as BankHash;
use bank::server::core::signing::NixKeypair;
use bank::server::token::{CachePermission, pq};

struct Harness {
    dir: TempDir,
    _config: Config,
    base_url: String,
    admin_token: String,
    push_only_token: String,
    rw_token: String,
    client: Client,
}

async fn spawn_harness() -> Result<Harness> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("bank.db");
    let storage_path = dir.path().join("storage");
    let key_path = dir.path().join("hs512.key");
    fs::create_dir_all(&storage_path)?;

    let raw_key = [0x42u8; 64];
    fs::write(&key_path, format!("{}\n", URL_SAFE_NO_PAD.encode(raw_key)))?;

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
"#,
            db_path.display(),
            storage_path.display(),
            key_path.display(),
        ),
    )?;

    let config = load_config(Some(&cfg_path), false).await?;
    bank::server::run_migrations(config.clone()).await?;

    let db = Database::connect(&config.database.url).await?;
    let kp_pub = NixKeypair::generate("public")?;
    let kp_priv = NixKeypair::generate("priv")?;
    let now = Utc::now().to_rfc3339();
    db.execute_unprepared(&format!(
        "INSERT INTO cache (id, name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at) VALUES \
         (1, 'public', '{}', 1, '/nix/store', 40, '[]', '{now}'), \
         (2, 'priv', '{}', 0, '/nix/store', 40, '[]', '{now}');",
        kp_pub.export_keypair(),
        kp_priv.export_keypair(),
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
    let mut push_map = IndexMap::new();
    push_map.insert(
        CacheNamePattern::new("public".to_owned())?,
        CachePermission {
            pull: true,
            push: true,
            ..Default::default()
        },
    );
    let push_only_token = mint("ci-bot", false, push_map)?;

    let mut rw_map = IndexMap::new();
    rw_map.insert(
        CacheNamePattern::new("public".to_owned())?,
        CachePermission {
            pull: true,
            push: true,
            delete: true,
            configure_cache: true,
            ..Default::default()
        },
    );
    let rw_token = mint("maintainer", false, rw_map)?;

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
        dir,
        _config: config,
        base_url,
        admin_token,
        push_only_token,
        rw_token,
        client,
    })
}

async fn upload_nix_object(
    h: &Harness,
    cache: &str,
    hash: &str,
    name: &str,
    nar_bytes: &[u8],
    refs: &[&str],
) -> Result<()> {
    let sha: [u8; 32] = Sha256::digest(nar_bytes).into();
    let nar_hash = BankHash::Sha256(sha).to_typed_base16();
    let info = json!({
        "cache": cache,
        "store_path_hash": hash,
        "store_path": format!("/nix/store/{hash}-{name}"),
        "references": refs,
        "system": "x86_64-linux",
        "sigs": [],
        "nar_hash": nar_hash,
        "nar_size": nar_bytes.len(),
    });
    let res = h
        .client
        .put(format!("{}/_api/v1/upload-path", h.base_url))
        .bearer_auth(&h.admin_token)
        .header("X-Bank-Nar-Info", info.to_string())
        .body(nar_bytes.to_vec())
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::OK, "upload_path failed");
    Ok(())
}

async fn push_oci_blob(h: &Harness, cache: &str, repo: &str, bytes: &[u8]) -> Result<String> {
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    let res = h
        .client
        .post(format!(
            "{}/v2/{cache}/{repo}/blobs/uploads/?digest={digest}",
            h.base_url
        ))
        .bearer_auth(&h.admin_token)
        .body(bytes.to_vec())
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::CREATED);
    Ok(digest)
}

#[tokio::test]
async fn phase3_artifacts_releases_versions_refs_and_pins() -> Result<()> {
    let h = spawn_harness().await?;

    // Upload multi-version releases under nested repo `acme/platform/svc`.
    for (tag, payload) in [
        ("v0.9.0", b"bin-0.9.0".as_slice()),
        ("v1.0.0-beta.1", b"bin-1.0.0-beta.1".as_slice()),
        ("v1.0.0", b"bin-1.0.0".as_slice()),
        ("v1.10.0", b"bin-1.10.0".as_slice()),
        ("v2.0.0", b"bin-2.0.0".as_slice()),
    ] {
        let res = h
            .client
            .put(format!(
                "{}/public/releases/acme/platform/svc/{tag}/svc-linux.tar.zst",
                h.base_url
            ))
            .bearer_auth(&h.rw_token)
            .header("x-bank-platform", "linux-x86_64")
            .body(payload.to_vec())
            .send()
            .await?;
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    // Set `latest` -> v2.0.0 and `nightly` -> v1.0.0-beta.1.
    for (ch, target) in [("latest", "v2.0.0"), ("nightly", "v1.0.0-beta.1")] {
        let res = h
            .client
            .put(format!(
                "{}/public/releases/acme/platform/svc/-/refs/{ch}",
                h.base_url
            ))
            .bearer_auth(&h.rw_token)
            .json(&json!({ "target": target }))
            .send()
            .await?;
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = res.json().await?;
        assert_eq!(body["updated_by"], "maintainer");
    }

    // Download v2.0.0 asset once to increment download_count.
    let dl = h
        .client
        .get(format!(
            "{}/public/releases/acme/platform/svc/v2.0.0/svc-linux.tar.zst?direct=true",
            h.base_url
        ))
        .send()
        .await?;
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(dl.bytes().await?.as_ref(), b"bin-2.0.0");

    // Enriched repo release listing: backward-compatible `refs` + structured `ref_details` + verified assets.
    let repo_listing: Value = h
        .client
        .get(format!("{}/public/releases/acme/platform/svc", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(repo_listing["refs"]["latest"], "v2.0.0");
    assert_eq!(repo_listing["refs"]["nightly"], "v1.0.0-beta.1");
    let ref_details = repo_listing["ref_details"].as_array().unwrap();
    assert_eq!(ref_details.len(), 2);
    assert!(ref_details.iter().any(|d| d["channel"] == "latest"
        && d["target"] == "v2.0.0"
        && d["updated_by"] == "maintainer"
        && d["updated_at"].is_string()));
    let v2_assets = repo_listing["releases"]["v2.0.0"].as_array().unwrap();
    assert_eq!(v2_assets[0]["download_count"], 1);
    assert_eq!(v2_assets[0]["verified"], true);
    assert_eq!(v2_assets[0]["yanked"], false);

    // Enriched tag listing.
    let tag_listing: Value = h
        .client
        .get(format!(
            "{}/public/releases/acme/platform/svc/v2.0.0",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(tag_listing["assets"][0]["download_count"], 1);
    assert_eq!(tag_listing["assets"][0]["verified"], true);
    assert_eq!(tag_listing["ref_details"][0]["channel"], "latest");

    // SQL-grouped release repository catalog (`GET /api/v1/caches/{cache}/releases`).
    let rel_repos: Value = h
        .client
        .get(format!("{}/api/v1/caches/public/releases", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(rel_repos["total"], 1);
    assert_eq!(rel_repos["items"][0]["repo"], "acme/platform/svc");
    assert_eq!(rel_repos["items"][0]["latest_version"], "v2.0.0");
    assert_eq!(rel_repos["items"][0]["asset_count"], 5);
    assert_eq!(rel_repos["items"][0]["total_downloads"], 1);

    // Semver-aware version history (`GET /api/v1/caches/{cache}/releases/{*repo}/versions`).
    let versions_resp: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/releases/acme/platform/svc/versions",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    let ordered: Vec<&str> = versions_resp["versions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_str().unwrap())
        .collect();
    assert_eq!(
        ordered,
        vec!["v2.0.0", "v1.10.0", "v1.0.0", "v1.0.0-beta.1", "v0.9.0"]
    );
    assert_eq!(versions_resp["versions"][0]["channels"], json!(["latest"]));
    assert_eq!(versions_resp["versions"][3]["channels"], json!(["nightly"]));

    // Editable metadata via PATCH without re-uploading bytes + immutability enforcement.
    let put_art = h
        .client
        .put(format!("{}/public/files/ci/app.bin", h.base_url))
        .bearer_auth(&h.push_only_token)
        .body(b"artifact-bytes".to_vec())
        .send()
        .await?;
    assert_eq!(put_art.status(), StatusCode::CREATED);
    let orig_meta: Value = put_art.json().await?;

    // PATCH via legacy meta path: edit platform, content_type, ttl_secs, metadata, lock immutable.
    let patched: Value = h
        .client
        .patch(format!("{}/public/artifacts/meta/ci/app.bin", h.base_url))
        .bearer_auth(&h.push_only_token)
        .json(&json!({
            "platform": "linux-aarch64",
            "content_type": "application/x-executable",
            "ttl_secs": 7200,
            "metadata": { "commit": "abc123" },
            "immutable": true,
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(patched["sha256"], orig_meta["sha256"]);
    assert_eq!(patched["platform"], "linux-aarch64");
    assert_eq!(patched["content_type"], "application/x-executable");
    assert_eq!(patched["immutable"], true);
    assert_eq!(patched["metadata"]["commit"], "abc123");
    assert!(patched["expires_at"].is_string());

    // Push-only caller cannot modify platform or unlock immutable artifact (409).
    let blocked = h
        .client
        .patch(format!(
            "{}/api/v1/caches/public/artifacts/ci/app.bin",
            h.base_url
        ))
        .bearer_auth(&h.push_only_token)
        .json(&json!({ "platform": "darwin-arm64" }))
        .send()
        .await?;
    assert_eq!(blocked.status(), StatusCode::CONFLICT);

    let blocked_unlock = h
        .client
        .patch(format!(
            "{}/api/v1/caches/public/artifacts/ci/app.bin",
            h.base_url
        ))
        .bearer_auth(&h.push_only_token)
        .json(&json!({ "immutable": false }))
        .send()
        .await?;
    assert_eq!(blocked_unlock.status(), StatusCode::CONFLICT);

    // Push-only caller CAN yank & unyank an immutable artifact via v1 PATCH endpoint.
    let yanked: Value = h
        .client
        .patch(format!(
            "{}/api/v1/caches/public/artifacts/ci/app.bin",
            h.base_url
        ))
        .bearer_auth(&h.push_only_token)
        .json(&json!({ "yanked": true, "yank_reason": "CVE-2026-0001" }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(yanked["yanked"], true);
    assert_eq!(yanked["yank_reason"], "CVE-2026-0001");

    // Delete-capable caller CAN unlock immutable and unyank.
    let unlocked: Value = h
        .client
        .patch(format!(
            "{}/api/v1/caches/public/artifacts/ci/app.bin",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .json(&json!({ "immutable": false, "yanked": false }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(unlocked["immutable"], false);
    assert_eq!(unlocked["yanked"], false);
    assert!(unlocked.get("yank_reason").is_none());

    // Delete mutable release channel ref `nightly`.
    let del_ref = h
        .client
        .delete(format!(
            "{}/public/releases/acme/platform/svc/-/refs/nightly",
            h.base_url
        ))
        .bearer_auth(&h.push_only_token)
        .send()
        .await?;
    assert_eq!(del_ref.status(), StatusCode::NO_CONTENT);

    let after_del: Value = h
        .client
        .get(format!("{}/public/releases/acme/platform/svc", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert!(after_del["refs"].get("nightly").is_none());
    assert_eq!(after_del["refs"]["latest"], "v2.0.0");

    // Normalized snake_case `/api/v1/caches/{cache}/pins` with broken-pin detection.
    let obj_hash = "00000000000000000000000000000001";
    let missing_hash = "00000000000000000000000000000002";
    upload_nix_object(&h, "public", obj_hash, "hello", b"dummy-nar-payload", &[]).await?;

    let put_valid_pin = h
        .client
        .put(format!("{}/public/-/pins/prod", h.base_url))
        .bearer_auth(&h.rw_token)
        .body(format!("/nix/store/{obj_hash}-hello"))
        .send()
        .await?;
    assert_eq!(put_valid_pin.status(), StatusCode::OK);

    let put_broken_pin = h
        .client
        .put(format!(
            "{}/public/-/pins/dangling?allow_missing=true",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .body(format!("/nix/store/{missing_hash}-gone"))
        .send()
        .await?;
    assert_eq!(put_broken_pin.status(), StatusCode::OK);

    // Legacy camelCase pins map untouched.
    let legacy_pins: Value = h
        .client
        .get(format!("{}/public/-/pins", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(
        legacy_pins["prod"]["storePath"],
        format!("/nix/store/{obj_hash}-hello")
    );

    // Normalized snake_case pins list.
    let v1_pins: Value = h
        .client
        .get(format!("{}/api/v1/caches/public/pins", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(v1_pins["total"], 2);
    let items = v1_pins["items"].as_array().unwrap();
    let dangling = items.iter().find(|p| p["name"] == "dangling").unwrap();
    assert_eq!(dangling["object_exists"], false);
    assert_eq!(dangling["broken"], true);
    let prod = items.iter().find(|p| p["name"] == "prod").unwrap();
    assert_eq!(prod["object_exists"], true);
    assert_eq!(prod["broken"], false);
    assert_eq!(prod["nar_size"], 17);
    assert!(prod["created_at"].is_string());

    Ok(())
}

#[tokio::test]
async fn phase3_oci_v11_completeness_and_mldsa65_attestations() -> Result<()> {
    let h = spawn_harness().await?;

    // Push config & layers for amd64 and arm64 child manifests.
    let cfg_amd64 = serde_json::to_vec(&json!({
        "architecture": "amd64",
        "os": "linux",
        "config": { "Entrypoint": ["/bin/app"] }
    }))?;
    let cfg_arm64 = serde_json::to_vec(&json!({
        "architecture": "arm64",
        "os": "linux",
        "config": { "Entrypoint": ["/bin/app"] }
    }))?;
    let layer_amd64 = b"amd64-rootfs-layer";
    let layer_arm64 = b"arm64-rootfs-layer";

    let cfg_amd64_d = push_oci_blob(&h, "public", "org/app", &cfg_amd64).await?;
    let cfg_arm64_d = push_oci_blob(&h, "public", "org/app", &cfg_arm64).await?;
    let layer_amd64_d = push_oci_blob(&h, "public", "org/app", layer_amd64).await?;
    let layer_arm64_d = push_oci_blob(&h, "public", "org/app", layer_arm64).await?;

    let m_amd64_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_amd64_d, "size": cfg_amd64.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": layer_amd64_d, "size": layer_amd64.len() }]
    }))?;
    let m_amd64_d = format!("sha256:{}", hex::encode(Sha256::digest(&m_amd64_bytes)));

    let m_arm64_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_arm64_d, "size": cfg_arm64.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd", "digest": layer_arm64_d, "size": layer_arm64.len() }]
    }))?;
    let m_arm64_d = format!("sha256:{}", hex::encode(Sha256::digest(&m_arm64_bytes)));

    for (d, bytes) in [(&m_amd64_d, &m_amd64_bytes), (&m_arm64_d, &m_arm64_bytes)] {
        let r = h
            .client
            .put(format!("{}/v2/public/org/app/manifests/{d}", h.base_url))
            .bearer_auth(&h.admin_token)
            .header("content-type", "application/vnd.oci.image.manifest.v1+json")
            .body(bytes.clone())
            .send()
            .await?;
        assert_eq!(r.status(), StatusCode::CREATED);
    }

    // Push multi-arch Image Index tagged v1, v2, v3.
    let index_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": m_amd64_d,
                "size": m_amd64_bytes.len(),
                "platform": { "architecture": "amd64", "os": "linux" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": m_arm64_d,
                "size": m_arm64_bytes.len(),
                "platform": { "architecture": "arm64", "os": "linux" }
            }
        ]
    }))?;
    let index_digest = format!("sha256:{}", hex::encode(Sha256::digest(&index_bytes)));
    for tag in ["v1", "v2", "v3"] {
        let r = h
            .client
            .put(format!("{}/v2/public/org/app/manifests/{tag}", h.base_url))
            .bearer_auth(&h.admin_token)
            .header("content-type", "application/vnd.oci.image.index.v1+json")
            .body(index_bytes.clone())
            .send()
            .await?;
        assert_eq!(r.status(), StatusCode::CREATED);
    }

    // Push a manifest in the private cache `priv/secret/img` to verify `_catalog` visibility filtering.
    let priv_cfg = b"{}";
    let priv_cfg_d = push_oci_blob(&h, "priv", "secret/img", priv_cfg).await?;
    let priv_manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": priv_cfg_d, "size": priv_cfg.len() },
        "layers": []
    }))?;
    let pm = h
        .client
        .put(format!(
            "{}/v2/priv/secret/img/manifests/latest",
            h.base_url
        ))
        .bearer_auth(&h.admin_token)
        .header("content-type", "application/vnd.oci.image.manifest.v1+json")
        .body(priv_manifest)
        .send()
        .await?;
    assert_eq!(pm.status(), StatusCode::CREATED);

    // 1. `/v2/_catalog` visibility + pagination.
    let anon_cat: Value = h
        .client
        .get(format!("{}/v2/_catalog", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(anon_cat["repositories"], json!(["public/org/app"]));

    let admin_p1_resp = h
        .client
        .get(format!("{}/v2/_catalog?n=1", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?;
    assert_eq!(admin_p1_resp.status(), StatusCode::OK);
    let link_hdr = admin_p1_resp
        .headers()
        .get("link")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(link_hdr.contains("rel=\"next\""));
    let admin_p1: Value = admin_p1_resp.json().await?;
    assert_eq!(admin_p1["repositories"], json!(["priv/secret/img"]));

    let admin_p2_resp = h
        .client
        .get(format!(
            "{}/v2/_catalog?n=1&last=priv/secret/img",
            h.base_url
        ))
        .bearer_auth(&h.admin_token)
        .send()
        .await?;
    assert!(admin_p2_resp.headers().get("link").is_none());
    let admin_p2: Value = admin_p2_resp.json().await?;
    assert_eq!(admin_p2["repositories"], json!(["public/org/app"]));

    // 2. Paginated `tags/list` with `n` and `last` + `Link` header.
    let t1_resp = h
        .client
        .get(format!("{}/v2/public/org/app/tags/list?n=2", h.base_url))
        .send()
        .await?;
    assert!(t1_resp.headers().get("link").is_some());
    let t1: Value = t1_resp.json().await?;
    assert_eq!(t1["tags"], json!(["v1", "v2"]));

    let t2_resp = h
        .client
        .get(format!(
            "{}/v2/public/org/app/tags/list?n=2&last=v2",
            h.base_url
        ))
        .send()
        .await?;
    assert!(t2_resp.headers().get("link").is_none());
    let t2: Value = t2_resp.json().await?;
    assert_eq!(t2["tags"], json!(["v3"]));

    // 3. `GET /v2/{cache}/{repo}/blobs/uploads/{uuid}` upload offset status.
    let start_res = h
        .client
        .post(format!("{}/v2/public/org/app/blobs/uploads/", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?;
    assert_eq!(start_res.status(), StatusCode::ACCEPTED);
    let upload_loc = start_res
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let patch_res = h
        .client
        .patch(format!("{}{upload_loc}", h.base_url))
        .bearer_auth(&h.admin_token)
        .body(b"0123456789".to_vec())
        .send()
        .await?;
    assert_eq!(patch_res.status(), StatusCode::ACCEPTED);

    let status_res = h
        .client
        .get(format!("{}{upload_loc}", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?;
    assert_eq!(status_res.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        status_res.headers().get("range").unwrap().to_str().unwrap(),
        "0-9"
    );
    assert!(status_res.headers().get("docker-upload-uuid").is_some());
    // Clean up staged session.
    let del_up = h
        .client
        .delete(format!("{}{upload_loc}", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?;
    assert_eq!(del_up.status(), StatusCode::NO_CONTENT);

    // 4. `DELETE /v2/{cache}/{repo}/blobs/{digest}`: 409 when referenced, 202 when unreferenced.
    let del_refd = h
        .client
        .delete(format!(
            "{}/v2/public/org/app/blobs/{layer_amd64_d}",
            h.base_url
        ))
        .bearer_auth(&h.admin_token)
        .send()
        .await?;
    assert_eq!(del_refd.status(), StatusCode::CONFLICT);
    let err_env: Value = del_refd.json().await?;
    assert!(err_env["errors"].is_array());

    let orphan_digest = push_oci_blob(&h, "public", "org/app", b"unreferenced-blob").await?;
    let del_orphan = h
        .client
        .delete(format!(
            "{}/v2/public/org/app/blobs/{orphan_digest}",
            h.base_url
        ))
        .bearer_auth(&h.admin_token)
        .send()
        .await?;
    assert_eq!(del_orphan.status(), StatusCode::ACCEPTED);
    let gone = h
        .client
        .get(format!(
            "{}/v2/public/org/app/blobs/{orphan_digest}",
            h.base_url
        ))
        .send()
        .await?;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);

    // 5. Push an ML-DSA-65 signed DSSE provenance attestation as an OCI v1.1 referrer.
    let (seed_b64, pk_b64) = generate_mldsa65_keypair_b64();
    let sk = parse_mldsa65_secret_bytes(seed_b64.as_bytes())?;
    let signer = TokenVerifier::from_materials(None, Some(sk), None, None, None, None)?;
    let kid = signer.pq_jwks().keys[0].kid.clone();

    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "org/app", "digest": { "sha256": index_digest.strip_prefix("sha256:").unwrap() } }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": { "buildDefinition": { "buildType": "https://servworks.dev/cast/build/v1" } }
    });
    let payload_bytes = serde_json::to_vec(&statement)?;
    let payload_type = "application/vnd.in-toto+json";
    let pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut pae_full = pae.into_bytes();
    pae_full.extend_from_slice(&payload_bytes);
    let pae_sha = hex::encode(Sha256::digest(&pae_full));

    let now_u64 = Utc::now().timestamp() as u64;
    let claims = OathClaims {
        sub: format!("dsse-pae-sha256:{pae_sha}"),
        iss: None,
        aud: None,
        iat: now_u64,
        nbf: now_u64.saturating_sub(5),
        exp: now_u64 + 3600,
        jti: uuid::Uuid::new_v4().to_string(),
        servworks: OathServworksClaims::default(),
    };
    let mldsa_jws = signer.sign_claims(&claims, TokenAlg::MlDsa65)?;

    let dsse_bytes = serde_json::to_vec(&json!({
        "payloadType": payload_type,
        "payload": BASE64_STANDARD.encode(&payload_bytes),
        "signatures": [{
            "keyid": kid,
            "alg": "ML-DSA-65",
            "sig": mldsa_jws,
        }]
    }))?;
    let empty_cfg = b"{}";
    let empty_cfg_d = push_oci_blob(&h, "public", "org/app", empty_cfg).await?;
    let dsse_d = push_oci_blob(&h, "public", "org/app", &dsse_bytes).await?;

    let ref_manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": payload_type,
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": empty_cfg_d, "size": empty_cfg.len() },
        "layers": [{ "mediaType": payload_type, "digest": dsse_d, "size": dsse_bytes.len() }],
        "subject": {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "digest": index_digest,
            "size": index_bytes.len()
        }
    }))?;
    let ref_digest = format!("sha256:{}", hex::encode(Sha256::digest(&ref_manifest)));
    let put_ref = h
        .client
        .put(format!(
            "{}/v2/public/org/app/manifests/{ref_digest}",
            h.base_url
        ))
        .bearer_auth(&h.admin_token)
        .header("content-type", "application/vnd.oci.image.manifest.v1+json")
        .body(ref_manifest)
        .send()
        .await?;
    assert_eq!(put_ref.status(), StatusCode::CREATED);

    // 6. Browse `/api/v1/caches/public/oci/repos`, `/manifests`, `/manifests/v1`, `/manifests/{amd64}`.
    let repos_v1: Value = h
        .client
        .get(format!("{}/api/v1/caches/public/oci/repos", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(repos_v1["total"], 1);
    assert_eq!(repos_v1["items"][0]["repository"], "org/app");
    assert_eq!(repos_v1["items"][0]["tag_count"], 3);
    assert_eq!(repos_v1["items"][0]["manifest_count"], 4);

    let manifests_v1: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/oci/repos/org/app/manifests",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(manifests_v1["total"], 4);

    let idx_inspect: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/oci/repos/org/app/manifests/v1",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(idx_inspect["is_index"], true);
    assert_eq!(idx_inspect["platforms"].as_array().unwrap().len(), 2);
    assert_eq!(idx_inspect["referrers"].as_array().unwrap().len(), 1);
    assert_eq!(idx_inspect["tags"], json!(["v1", "v2", "v3"]));

    let child_inspect: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/oci/repos/org/app/manifests/{m_amd64_d}",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(child_inspect["layers"].as_array().unwrap().len(), 1);
    assert_eq!(child_inspect["config"]["architecture"], "amd64");

    // 7. Cryptographic attestation verification: valid pubkey, wrong pubkey, and no key.
    let att_ok: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/oci/repos/org/app/attestations/{index_digest}?pubkey={pk_b64}",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(att_ok["attestations"][0]["verified"], true);
    assert_eq!(att_ok["attestations"][0]["verification_status"], "verified");
    assert_eq!(
        att_ok["attestations"][0]["statement"]["predicateType"],
        "https://slsa.dev/provenance/v1"
    );

    let (_, other_pk_b64) = generate_mldsa65_keypair_b64();
    let att_bad: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/oci/repos/org/app/attestations/{index_digest}?pubkey={other_pk_b64}",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(att_bad["attestations"][0]["verified"], false);
    assert_eq!(
        att_bad["attestations"][0]["verification_status"],
        "invalid_signature"
    );

    let att_nokey: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/oci/repos/org/app/attestations/{index_digest}",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(att_nokey["attestations"][0]["verified"], false);
    assert_eq!(
        att_nokey["attestations"][0]["verification_status"],
        "unverified_no_key"
    );

    Ok(())
}

#[tokio::test]
async fn phase3_git_lfs_browse_and_delete() -> Result<()> {
    let h = spawn_harness().await?;

    let payload1 = b"lfs-large-asset-one".to_vec();
    let payload2 = b"lfs-large-asset-two-longer".to_vec();
    let oid1 = hex::encode(Sha256::digest(&payload1));
    let oid2 = hex::encode(Sha256::digest(&payload2));

    for (oid, data) in [(&oid1, &payload1), (&oid2, &payload2)] {
        let r = h
            .client
            .put(format!(
                "{}/public/lfs/acme/team/assets/objects/{oid}",
                h.base_url
            ))
            .bearer_auth(&h.rw_token)
            .body(data.clone())
            .send()
            .await?;
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Download oid1 once to bump download_count.
    let dl = h
        .client
        .get(format!(
            "{}/public/lfs/acme/team/assets/objects/{oid1}",
            h.base_url
        ))
        .send()
        .await?;
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(dl.bytes().await?.as_ref(), payload1.as_slice());

    // List LFS repos.
    let repos: Value = h
        .client
        .get(format!("{}/api/v1/caches/public/lfs/repos", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(repos["total"], 1);
    assert_eq!(repos["items"][0]["repository"], "acme/team/assets");
    assert_eq!(repos["items"][0]["object_count"], 2);
    assert_eq!(
        repos["items"][0]["total_size_bytes"],
        (payload1.len() + payload2.len()) as i64
    );
    assert_eq!(repos["items"][0]["total_downloads"], 1);

    // Paginated LFS objects.
    let page: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/lfs/repos/acme/team/assets/objects?limit=1&offset=0",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(page["total"], 2);
    assert_eq!(page["items"].as_array().unwrap().len(), 1);

    // Delete oid1 via HTTP API.
    let del = h
        .client
        .delete(format!(
            "{}/api/v1/caches/public/lfs/repos/acme/team/assets/objects/{oid1}",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .send()
        .await?;
    assert_eq!(del.status(), StatusCode::NO_CONTENT);

    let after: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/lfs/repos/acme/team/assets/objects",
            h.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(after["total"], 1);
    assert_eq!(after["items"][0]["oid"], oid2);

    let missing = h
        .client
        .get(format!(
            "{}/public/lfs/acme/team/assets/objects/{oid1}",
            h.base_url
        ))
        .send()
        .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    Ok(())
}

#[derive(Clone)]
struct MockUpstreamData {
    narinfos: HashMap<String, String>,
    nars: HashMap<String, Vec<u8>>,
}

async fn zstd_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = ZstdEncoder::new(std::io::Cursor::new(data));
    let mut out = Vec::new();
    enc.read_to_end(&mut out).await?;
    Ok(out)
}

fn build_signed_narinfo(
    kp: &NixKeypair,
    store_path: &str,
    nar_url: &str,
    compression: &str,
    nar_bytes: &[u8],
    refs: &[&str],
    tamper_sig: bool,
) -> String {
    let sha: [u8; 32] = Sha256::digest(nar_bytes).into();
    let nar_hash = BankHash::Sha256(sha).to_typed_base32();
    let mut sorted_full: Vec<String> = refs.iter().map(|r| format!("/nix/store/{r}")).collect();
    sorted_full.sort();
    let fp = format!(
        "1;{store_path};{nar_hash};{};{}",
        nar_bytes.len(),
        sorted_full.join(",")
    );
    let mut sig = kp.sign(fp.as_bytes());
    if tamper_sig {
        let mut chars: Vec<char> = sig.chars().collect();
        let last = chars.len() - 3;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        sig = chars.into_iter().collect();
    }
    let refs_line = if refs.is_empty() {
        String::new()
    } else {
        format!("References: {}\n", refs.join(" "))
    };
    format!(
        "StorePath: {store_path}\nURL: {nar_url}\nCompression: {compression}\nNarHash: {nar_hash}\nNarSize: {}\n{refs_line}Sig: {sig}\n",
        nar_bytes.len()
    )
}

#[tokio::test]
async fn phase4_upstream_pull_through_signature_verification_and_prewarm() -> Result<()> {
    let h = spawn_harness().await?;

    let upstream_kp = NixKeypair::generate("upstream-cache-1")?;
    let upstream_pk = upstream_kp.export_public_key();

    let dep_hash = "11111111111111111111111111111111";
    let app_hash = "22222222222222222222222222222222";
    let bad_sig_hash = "33333333333333333333333333333333";
    let bad_body_hash = "44444444444444444444444444444444";

    let dep_nar = b"upstream-dependency-nar-bytes".to_vec();
    let app_nar = b"upstream-application-nar-bytes-with-dep".to_vec();
    let bad_nar = b"tampered-nar-bytes".to_vec();

    let dep_zstd = zstd_compress(&dep_nar).await?;
    let app_zstd = zstd_compress(&app_nar).await?;

    let dep_base = format!("{dep_hash}-dep-lib");
    let app_sp = format!("/nix/store/{app_hash}-my-app");
    let dep_sp = format!("/nix/store/{dep_base}");
    let bad_sig_sp = format!("/nix/store/{bad_sig_hash}-tampered-sig");
    let bad_body_sp = format!("/nix/store/{bad_body_hash}-tampered-body");

    let mut narinfos = HashMap::new();
    narinfos.insert(
        format!("{dep_hash}.narinfo"),
        build_signed_narinfo(
            &upstream_kp,
            &dep_sp,
            "nar/dep.nar.zst",
            "zstd",
            &dep_nar,
            &[],
            false,
        ),
    );
    narinfos.insert(
        format!("{app_hash}.narinfo"),
        build_signed_narinfo(
            &upstream_kp,
            &app_sp,
            "nar/app.nar.zst",
            "zstd",
            &app_nar,
            &[dep_base.as_str()],
            false,
        ),
    );
    narinfos.insert(
        format!("{bad_sig_hash}.narinfo"),
        build_signed_narinfo(
            &upstream_kp,
            &bad_sig_sp,
            "nar/bad.nar",
            "none",
            &bad_nar,
            &[],
            true,
        ),
    );
    narinfos.insert(
        format!("{bad_body_hash}.narinfo"),
        build_signed_narinfo(
            &upstream_kp,
            &bad_body_sp,
            "nar/corrupt.nar",
            "none",
            &bad_nar,
            &[],
            false,
        ),
    );

    let mut nars = HashMap::new();
    nars.insert("dep.nar.zst".to_owned(), dep_zstd);
    nars.insert("app.nar.zst".to_owned(), app_zstd);
    nars.insert("bad.nar".to_owned(), bad_nar);
    nars.insert("corrupt.nar".to_owned(), b"CORRUPTED-BYTES!!!".to_vec());

    let mock_data = Arc::new(MockUpstreamData { narinfos, nars });
    let mock_router = Router::new()
        .route(
            "/nar/{file}",
            get(
                |AxumState(d): AxumState<Arc<MockUpstreamData>>,
                 AxumPath(file): AxumPath<String>| async move {
                    match d.nars.get(&file) {
                        Some(b) => (AxumStatus::OK, b.clone()),
                        None => (AxumStatus::NOT_FOUND, Vec::new()),
                    }
                },
            ),
        )
        .route(
            "/{file}",
            get(
                |AxumState(d): AxumState<Arc<MockUpstreamData>>,
                 AxumPath(file): AxumPath<String>| async move {
                    match d.narinfos.get(&file) {
                        Some(s) => (AxumStatus::OK, s.clone()),
                        None => (AxumStatus::NOT_FOUND, String::new()),
                    }
                },
            ),
        )
        .with_state(mock_data);

    let mock_listener = TcpListener::bind("127.0.0.1:0").await?;
    let mock_addr = mock_listener.local_addr()?;
    let mock_url = format!("http://{mock_addr}");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    // Configure upstream via CRUD API.
    let create_res = h
        .client
        .post(format!("{}/api/v1/caches/public/upstreams", h.base_url))
        .bearer_auth(&h.rw_token)
        .json(&json!({
            "url": mock_url,
            "public_keys": [upstream_pk],
            "priority": 30,
            "enabled": true,
            "pull_through": true,
            "mirror_mode": "pull_through",
        }))
        .send()
        .await?;
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let created_up: Value = create_res.json().await?;
    let up_id = created_up["id"].as_i64().unwrap();

    // Update priority via PATCH.
    let patched_up: Value = h
        .client
        .patch(format!(
            "{}/api/v1/caches/public/upstreams/{up_id}",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .json(&json!({ "priority": 25 }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(patched_up["priority"], 25);

    // 1. Pull-through miss fetches, verifies Ed25519 signature, ingests, and re-signs with tenant key!
    let ni_resp = h
        .client
        .get(format!("{}/public/{app_hash}.narinfo", h.base_url))
        .send()
        .await?;
    assert_eq!(ni_resp.status(), StatusCode::OK);
    let ni_text = ni_resp.text().await?;
    assert!(ni_text.contains(&format!("StorePath: {app_sp}")));
    assert!(ni_text.contains("Sig: public:"));

    // 2. Tampered Ed25519 signature MUST be rejected.
    let bad_sig_resp = h
        .client
        .get(format!("{}/public/{bad_sig_hash}.narinfo", h.base_url))
        .send()
        .await?;
    assert_eq!(bad_sig_resp.status(), StatusCode::NOT_FOUND);

    // 3. Corrupted NAR bytes (hash mismatch) MUST be rejected.
    let bad_body_resp = h
        .client
        .get(format!("{}/public/{bad_body_hash}.narinfo", h.base_url))
        .send()
        .await?;
    assert_eq!(bad_body_resp.status(), StatusCode::NOT_FOUND);

    // 4. Pre-warm closure pulls `dep_hash` transitively from `app_hash` while recognizing `app_hash` is already cached!
    let prewarm_resp: Value = h
        .client
        .post(format!(
            "{}/api/v1/caches/public/upstreams/{up_id}/prewarm",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .json(&json!({
            "store_paths": [app_sp],
            "include_closure": true,
        }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(prewarm_resp["status"], "completed");
    assert_eq!(prewarm_resp["already_cached"], 1);
    assert_eq!(prewarm_resp["fetched"], 1);
    assert_eq!(prewarm_resp["failed"], 0);
    let job_id = prewarm_resp["job_id"].as_str().unwrap();

    // Check prewarm job lookup endpoint.
    let job_status: Value = h
        .client
        .get(format!(
            "{}/api/v1/caches/public/upstreams/{up_id}/prewarm/{job_id}",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(job_status["job_id"], job_id);
    assert_eq!(job_status["fetched"], 1);

    // 5. SHUT DOWN the mock upstream server completely and confirm both paths serve directly from Bank!
    let _ = shutdown_tx.send(());
    let _ = mock_handle.await;

    for (hash, expected_sp) in [(app_hash, &app_sp), (dep_hash, &dep_sp)] {
        let cached_resp = h
            .client
            .get(format!("{}/public/{hash}.narinfo", h.base_url))
            .send()
            .await?;
        assert_eq!(cached_resp.status(), StatusCode::OK);
        let text = cached_resp.text().await?;
        assert!(text.contains(&format!("StorePath: {expected_sp}")));
        assert!(text.contains("Sig: public:"));
    }

    // 6. Verify upstream hit/miss/error metrics in `/api/v1/caches/{cache}/stats` and `/metrics`.
    let stats: Value = h
        .client
        .get(format!("{}/api/v1/caches/public/stats", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(stats["upstreams"]["count"], 1);
    assert!(stats["upstreams"]["hits"].as_i64().unwrap() >= 2);
    assert!(stats["upstreams"]["errors"].as_i64().unwrap() >= 2);

    let metrics_text = h
        .client
        .get(format!("{}/metrics", h.base_url))
        .bearer_auth(&h.admin_token)
        .send()
        .await?
        .text()
        .await?;
    assert!(metrics_text.contains("bank_upstream_hits_total"));
    assert!(metrics_text.contains("bank_upstream_misses_total"));
    assert!(metrics_text.contains("bank_upstream_errors_total"));

    // 7. Verify OpenAPI 3.1 schema includes Phase 3 & Phase 4 routes.
    let schema: Value = h
        .client
        .get(format!("{}/api/v1/schema", h.base_url))
        .send()
        .await?
        .json()
        .await?;
    let paths = schema["paths"].as_object().unwrap();
    for expected in [
        "/api/v1/caches/{cache}/artifacts/{path}",
        "/api/v1/caches/{cache}/releases",
        "/api/v1/caches/{cache}/releases/{repo}/versions",
        "/api/v1/caches/{cache}/pins",
        "/api/v1/caches/{cache}/oci/repos",
        "/api/v1/caches/{cache}/oci/repos/{repo}/attestations/{digest}",
        "/api/v1/caches/{cache}/lfs/repos",
        "/api/v1/caches/{cache}/upstreams",
        "/api/v1/caches/{cache}/upstreams/{id}/prewarm",
        "/v2/_catalog",
    ] {
        assert!(
            paths.contains_key(expected),
            "OpenAPI schema missing {expected}"
        );
    }

    // Delete upstream via DELETE.
    let del_up = h
        .client
        .delete(format!(
            "{}/api/v1/caches/public/upstreams/{up_id}",
            h.base_url
        ))
        .bearer_auth(&h.rw_token)
        .send()
        .await?;
    assert_eq!(del_up.status(), StatusCode::NO_CONTENT);

    Ok(())
}

#[tokio::test]
async fn phase5_cli_parity_smoke_and_live_json_commands() -> Result<()> {
    let bin = env!("CARGO_BIN_EXE_bank");

    // 1. CLI help checks across all 9 top-level subcommand trees (verifies zero clap flag collisions).
    for args in [
        vec!["--help"],
        vec!["serve", "--help"],
        vec!["admin", "--help"],
        vec!["admin", "cache", "--help"],
        vec!["auth", "--help"],
        vec!["auth", "ssh-key", "add", "--help"],
        vec!["auth", "token", "--help"],
        vec!["cache", "--help"],
        vec!["cache", "upstream", "--help"],
        vec!["nix", "--help"],
        vec!["nix", "object", "--help"],
        vec!["nix", "pin", "--help"],
        vec!["artifact", "--help"],
        vec!["release", "--help"],
        vec!["release", "ref", "--help"],
        vec!["registry", "--help"],
        vec!["registry", "oci", "--help"],
        vec!["registry", "lfs", "--help"],
        vec!["system", "--help"],
        vec!["system", "gc", "--help"],
    ] {
        let out = Command::new(bin).args(&args).output().await?;
        assert!(
            out.status.success(),
            "bank {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Live CLI commands against a running Bank server with global `--json` before and after subcommands.
    let h = spawn_harness().await?;
    let client_cfg = h.dir.path().join("client.toml");
    fs::write(
        &client_cfg,
        format!(
            r#"
default-server = "local"
[servers.local]
endpoint = "{}"
token = "{}"
"#,
            h.base_url, h.admin_token
        ),
    )?;
    let cfg_str = client_cfg.to_string_lossy().to_string();

    let schema_out = Command::new(bin)
        .args(["-f", &cfg_str, "system", "schema"])
        .output()
        .await?;
    assert!(
        schema_out.status.success(),
        "bank system schema failed: {}",
        String::from_utf8_lossy(&schema_out.stderr)
    );
    let schema_json: Value = serde_json::from_slice(&schema_out.stdout)?;
    assert_eq!(schema_json["openapi"], "3.1.0");

    // Test global `--json` BEFORE and AFTER subcommands.
    for args in [
        vec!["-f", &cfg_str, "--json", "cache", "ls"],
        vec!["-f", &cfg_str, "cache", "ls", "--json"],
    ] {
        let out = Command::new(bin).args(&args).output().await?;
        assert!(
            out.status.success(),
            "bank {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout)?;
        assert!(parsed["caches"].is_array());
    }

    for args in [
        vec!["-f", &cfg_str, "--json", "cache", "stats", "public"],
        vec!["-f", &cfg_str, "--json", "system", "stats"],
        vec!["-f", &cfg_str, "--json", "system", "health"],
        vec!["-f", &cfg_str, "--json", "auth", "whoami"],
        vec!["-f", &cfg_str, "--json", "auth", "token", "ls"],
        vec!["-f", &cfg_str, "--json", "system", "gc", "run", "--dry-run"],
        vec!["-f", &cfg_str, "--json", "system", "gc", "runs"],
        vec!["-f", &cfg_str, "--json", "registry", "oci", "catalog"],
        vec![
            "-f", &cfg_str, "--json", "registry", "lfs", "repos", "public",
        ],
        vec!["-f", &cfg_str, "--json", "release", "repos", "public"],
        vec!["-f", &cfg_str, "--json", "nix", "object", "ls", "public"],
    ] {
        let out = Command::new(bin).args(&args).output().await?;
        assert!(
            out.status.success(),
            "bank {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let _: Value = serde_json::from_slice(&out.stdout)?;
    }

    Ok(())
}
