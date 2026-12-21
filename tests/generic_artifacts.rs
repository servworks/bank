use std::fs;
use std::net::SocketAddr;
use std::process::Command;

use anyhow::Result;
use chrono::{Duration as ChronoDuration, Utc};
use indexmap::IndexMap;
use reqwest::{Client, StatusCode};
use sea_orm::entity::prelude::*;
use sea_orm::{ConnectionTrait, Database};
use sea_orm_migration::MigratorTrait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;

use bank::server::blobs::verify_artifact_signature;
use bank::server::build_router;
use bank::server::config::{Config, load_config};
use bank::server::core::cache::CacheNamePattern;
use bank::server::core::signing::NixKeypair;
use bank::server::database::entity::cache_blob::Entity as CacheBlob;
use bank::server::database::entity::chunk::Entity as Chunk;
use bank::server::database::entity::object::Entity as Object;
use bank::server::database::entity::oci_manifest_blob::Entity as OciManifestBlob;
use bank::server::database::migration::Migrator;
use bank::server::gc::run_garbage_collection_once;
use bank::server::token::{CachePermission, pq};

struct TestBank {
    _dir: TempDir,
    config: Config,
    base_url: String,
    admin_token: String,
    rw_token: String,
    public_rw_token: String,
    ro_token: String,
    client: Client,
    public_key: String,
}

async fn spawn_bank() -> Result<TestBank> {
    let dir = TempDir::new()?;
    let db_path = dir.path().join("bank.db");
    let storage_path = dir.path().join("storage");
    let key_path = dir.path().join("hs512.key");
    fs::create_dir_all(&storage_path)?;

    let raw_key = [0x42u8; 64];
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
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

    // Seed two caches: `public` (is_public=true) and `private` (is_public=false).
    let db = Database::connect(&config.database.url).await?;
    let kp = NixKeypair::generate("public")?;
    let public_key = kp.export_public_key();
    let kp_priv = NixKeypair::generate("private")?;
    let now = Utc::now().to_rfc3339();
    db.execute_unprepared(&format!(
        "INSERT INTO cache (id, name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at) VALUES \
         (1, 'public', '{}', 1, '/nix/store', 40, '[]', '{now}'), \
         (2, 'private', '{}', 0, '/nix/store', 40, '[]', '{now}');",
        kp.export_keypair(),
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
            .map(|(k, v)| {
                (
                    k,
                    pq::ServworksBankCachePerm {
                        read: v.pull,
                        write: v.push,
                        delete: v.delete,
                        create_cache: v.create_cache,
                        configure_cache: v.configure_cache,
                        configure_cache_retention: v.configure_cache_retention,
                        destroy_cache: v.destroy_cache,
                        admin: false,
                    },
                )
            })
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
        CacheNamePattern::new("*".to_owned())?,
        CachePermission {
            pull: true,
            push: true,
            ..Default::default()
        },
    );
    let rw_token = mint("builder", false, rw_map)?;
    let mut pub_rw_map = IndexMap::new();
    pub_rw_map.insert(
        CacheNamePattern::new("public".to_owned())?,
        CachePermission {
            pull: true,
            push: true,
            ..Default::default()
        },
    );
    let public_rw_token = mint("public-only", false, pub_rw_map)?;
    let mut ro_map = IndexMap::new();
    ro_map.insert(
        CacheNamePattern::new("public".to_owned())?,
        CachePermission {
            pull: true,
            ..Default::default()
        },
    );
    let ro_token = mint("viewer", false, ro_map)?;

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

    Ok(TestBank {
        _dir: dir,
        config,
        base_url,
        admin_token,
        rw_token,
        public_rw_token,
        ro_token,
        client,
        public_key,
    })
}

#[tokio::test]
async fn migration_m20261210_000003_down_and_up() -> Result<()> {
    let db = Database::connect("sqlite::memory:").await?;
    Migrator::up(&db, None).await?;
    Migrator::down(&db, Some(5)).await?;
    Migrator::up(&db, None).await?;
    Ok(())
}

#[tokio::test]
async fn generic_artifacts_releases_range_signing_cas_dedup_and_private_401() -> Result<()> {
    let b = spawn_bank().await?;
    let payload = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz".to_vec();
    let sha = hex::encode(Sha256::digest(&payload));
    let b3 = blake3::hash(&payload).to_hex().to_string();

    // 1. Private cache returns 401 to anonymous and unauthorized tokens (never 404/403).
    let res = b
        .client
        .get(format!("{}/private/files/secret.bin", b.base_url))
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let res = b
        .client
        .get(format!("{}/private/files/secret.bin", b.base_url))
        .bearer_auth(&b.ro_token)
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 2. Upload generic artifact to public cache with immutable=true.
    let res = b
        .client
        .put(format!("{}/public/files/ci/app/v1/tool.bin", b.base_url))
        .bearer_auth(&b.rw_token)
        .header("X-Bank-Sha256", &sha)
        .header("X-Bank-Blake3", &b3)
        .header("X-Bank-Immutable", "true")
        .header("X-Bank-Platform", "x86_64-linux")
        .body(payload.clone())
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::CREATED);
    let created: Value = res.json().await?;
    assert_eq!(created["sha256"], sha);
    assert_eq!(created["blake3"], b3);
    assert_eq!(created["deduplicated"], false);
    let sig = created["signature"].as_str().unwrap();
    verify_artifact_signature(
        &b.public_key,
        sig,
        "public",
        "ci/app/v1/tool.bin",
        &sha,
        &b3,
        payload.len() as i64,
    )?;

    // 3. Overwriting immutable artifact returns 409 Conflict.
    let conflict = b
        .client
        .put(format!("{}/public/files/ci/app/v1/tool.bin", b.base_url))
        .bearer_auth(&b.rw_token)
        .body(b"different".to_vec())
        .send()
        .await?;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);

    // 4. Download with ETag (304) and HTTP Range (206 + 416).
    let full = b
        .client
        .get(format!("{}/public/files/ci/app/v1/tool.bin", b.base_url))
        .send()
        .await?;
    assert_eq!(full.status(), StatusCode::OK);
    let etag = full.headers()["etag"].to_str()?.to_owned();
    assert_eq!(full.headers()["x-bank-signature"].to_str()?, sig);
    assert_eq!(full.bytes().await?.as_ref(), payload.as_slice());

    let not_mod = b
        .client
        .get(format!("{}/public/files/ci/app/v1/tool.bin", b.base_url))
        .header("If-None-Match", &etag)
        .send()
        .await?;
    assert_eq!(not_mod.status(), StatusCode::NOT_MODIFIED);

    let partial = b
        .client
        .get(format!("{}/public/files/ci/app/v1/tool.bin", b.base_url))
        .header("Range", "bytes=10-19")
        .send()
        .await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        partial.headers()["content-range"].to_str()?,
        format!("bytes 10-19/{}", payload.len())
    );
    assert_eq!(partial.bytes().await?.as_ref(), &payload[10..20]);

    let bad_range = b
        .client
        .get(format!("{}/public/files/ci/app/v1/tool.bin", b.base_url))
        .header("Range", "bytes=999-1000")
        .send()
        .await?;
    assert_eq!(bad_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // 5. CAS missing check + 0-byte commit into another path!
    let miss: Value = b
        .client
        .post(format!("{}/_api/v1/blobs/missing", b.base_url))
        .bearer_auth(&b.rw_token)
        .json(&json!({ "cache": "public", "sha256": [&sha, "f".repeat(64)] }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(miss["missing"], json!(["f".repeat(64)]));

    let committed = b
        .client
        .post(format!("{}/_api/v1/artifacts/public/commit", b.base_url))
        .bearer_auth(&b.rw_token)
        .json(&json!({
            "sha256": sha,
            "path": "ci/app/v1/copy.bin",
            "kind": "file"
        }))
        .send()
        .await?;
    assert_eq!(committed.status(), StatusCode::CREATED);
    let comm_json: Value = committed.json().await?;
    assert_eq!(comm_json["deduplicated"], true);

    // 6. Resumable multipart upload (POST -> PATCH -> PUT).
    let start: Value = b
        .client
        .post(format!("{}/_api/v1/blobs/public/uploads", b.base_url))
        .bearer_auth(&b.rw_token)
        .send()
        .await?
        .json()
        .await?;
    let loc = start["location"].as_str().unwrap();
    let patch_res = b
        .client
        .patch(format!("{}{}", b.base_url, loc))
        .bearer_auth(&b.rw_token)
        .body(b"hello ".to_vec())
        .send()
        .await?;
    assert_eq!(patch_res.status(), StatusCode::ACCEPTED);
    let expected_multi_sha = hex::encode(Sha256::digest(b"hello world"));
    let fin_res = b
        .client
        .put(format!(
            "{}{}?sha256={}&path=multi/hello.txt",
            b.base_url, loc, expected_multi_sha
        ))
        .bearer_auth(&b.rw_token)
        .body(b"world".to_vec())
        .send()
        .await?;
    assert_eq!(fin_res.status(), StatusCode::CREATED);
    let fetched = b
        .client
        .get(format!("{}/public/files/multi/hello.txt", b.base_url))
        .send()
        .await?
        .bytes()
        .await?;
    assert_eq!(fetched.as_ref(), b"hello world");

    // 7. Git/Veco releases + `latest` channel + sha256sums + delete permission enforcement.
    let rel = b
        .client
        .put(format!(
            "{}/public/releases/team/cast/v0.2.0/cast-linux",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .header("X-Bank-Platform", "x86_64-linux")
        .body(payload.clone())
        .send()
        .await?;
    assert_eq!(rel.status(), StatusCode::CREATED);
    let rel_json: Value = rel.json().await?;
    assert_eq!(rel_json["tag"], "v0.2.0");
    assert_eq!(rel_json["name"], "cast-linux");
    assert_eq!(rel_json["deduplicated"], true);

    let set_ref = b
        .client
        .put(format!(
            "{}/public/releases/team/cast/-/refs/latest",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .json(&json!({ "target": "v0.2.0" }))
        .send()
        .await?;
    assert_eq!(set_ref.status(), StatusCode::OK);

    let via_latest = b
        .client
        .get(format!(
            "{}/public/releases/team/cast/latest/cast-linux",
            b.base_url
        ))
        .send()
        .await?;
    assert_eq!(via_latest.status(), StatusCode::OK);
    assert_eq!(via_latest.bytes().await?.as_ref(), payload.as_slice());

    let sums = b
        .client
        .get(format!(
            "{}/public/releases/team/cast/latest?format=sha256sums",
            b.base_url
        ))
        .send()
        .await?
        .text()
        .await?;
    assert!(sums.contains(&format!("{sha}  cast-linux")));

    // Delete requires explicit `delete` permission (`rw_token` gets 403, `admin_token` gets 204).
    let del_forbid = b
        .client
        .delete(format!(
            "{}/public/releases/team/cast/v0.2.0/cast-linux",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .send()
        .await?;
    assert_eq!(del_forbid.status(), StatusCode::FORBIDDEN);

    let del_ok = b
        .client
        .delete(format!(
            "{}/public/releases/team/cast/v0.2.0/cast-linux",
            b.base_url
        ))
        .bearer_auth(&b.admin_token)
        .send()
        .await?;
    assert_eq!(del_ok.status(), StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
async fn git_lfs_batch_upload_dedup_download_and_verify() -> Result<()> {
    let b = spawn_bank().await?;
    let data = b"large git lfs binary blob contents 1234567890".to_vec();
    let oid = hex::encode(Sha256::digest(&data));
    let size = data.len() as i64;

    // 1. Batch upload request returns upload + verify actions.
    let res = b
        .client
        .post(format!("{}/public/lfs/team/app/objects/batch", b.base_url))
        .bearer_auth(&b.rw_token)
        .json(&json!({
            "operation": "upload",
            "transfers": ["basic"],
            "objects": [{ "oid": oid, "size": size }]
        }))
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::OK);
    let batch: Value = res.json().await?;
    let upload_href = batch["objects"][0]["actions"]["upload"]["href"]
        .as_str()
        .unwrap();
    let verify_href = batch["objects"][0]["actions"]["verify"]["href"]
        .as_str()
        .unwrap();

    // 2. Upload object + verify.
    let put = b
        .client
        .put(upload_href)
        .bearer_auth(&b.rw_token)
        .body(data.clone())
        .send()
        .await?;
    assert_eq!(put.status(), StatusCode::OK);

    let ver = b
        .client
        .post(verify_href)
        .bearer_auth(&b.rw_token)
        .json(&json!({ "oid": oid, "size": size }))
        .send()
        .await?;
    assert_eq!(ver.status(), StatusCode::OK);

    // 3. Second upload in a DIFFERENT repo deduplicates with ZERO actions!
    let dedup: Value = b
        .client
        .post(format!(
            "{}/public/lfs/other/repo/objects/batch",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .json(&json!({
            "operation": "upload",
            "objects": [{ "oid": oid, "size": size }]
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(dedup["objects"][0].get("actions").is_none());

    // 4. Download batch + Range GET.
    let dl_batch: Value = b
        .client
        .post(format!(
            "{}/public/lfs/other/repo/objects/batch",
            b.base_url
        ))
        .json(&json!({
            "operation": "download",
            "objects": [{ "oid": oid, "size": size }]
        }))
        .send()
        .await?
        .json()
        .await?;
    let dl_href = dl_batch["objects"][0]["actions"]["download"]["href"]
        .as_str()
        .unwrap();
    let got = b
        .client
        .get(dl_href)
        .header("Range", "bytes=0-4")
        .send()
        .await?;
    assert_eq!(got.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(got.bytes().await?.as_ref(), b"large");
    Ok(())
}

#[tokio::test]
async fn oci_v2_registry_blobs_manifests_tags_and_referrers() -> Result<()> {
    let b = spawn_bank().await?;
    let v2 = b.client.get(format!("{}/v2/", b.base_url)).send().await?;
    assert_eq!(v2.status(), StatusCode::OK);
    assert_eq!(
        v2.headers()["docker-distribution-api-version"],
        "registry/2.0"
    );

    // 1. Chunked blob upload for config + monolithic upload for layer.
    let config_bytes = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
    let config_digest = format!("sha256:{}", hex::encode(Sha256::digest(&config_bytes)));
    let start = b
        .client
        .post(format!("{}/v2/public/team/app/blobs/uploads/", b.base_url))
        .bearer_auth(&b.rw_token)
        .send()
        .await?;
    assert_eq!(start.status(), StatusCode::ACCEPTED);
    let loc = start.headers()["location"].to_str()?.to_owned();

    let patch = b
        .client
        .patch(format!("{}{}", b.base_url, loc))
        .bearer_auth(&b.rw_token)
        .body(config_bytes[..10].to_vec())
        .send()
        .await?;
    assert_eq!(patch.status(), StatusCode::ACCEPTED);

    let put_cfg = b
        .client
        .put(format!("{}{}?digest={}", b.base_url, loc, config_digest))
        .bearer_auth(&b.rw_token)
        .body(config_bytes[10..].to_vec())
        .send()
        .await?;
    assert_eq!(put_cfg.status(), StatusCode::CREATED);

    let layer_bytes = b"fake-oci-layer-tarball".to_vec();
    let layer_digest = format!("sha256:{}", hex::encode(Sha256::digest(&layer_bytes)));
    let put_layer = b
        .client
        .post(format!(
            "{}/v2/public/team/app/blobs/uploads/?digest={}",
            b.base_url, layer_digest
        ))
        .bearer_auth(&b.rw_token)
        .body(layer_bytes.clone())
        .send()
        .await?;
    assert_eq!(put_layer.status(), StatusCode::CREATED);

    // 2. Push manifest tagged `v1` and fetch by tag + list tags.
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": config_digest, "size": config_bytes.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_digest, "size": layer_bytes.len() }]
    });
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let put_man = b
        .client
        .put(format!("{}/v2/public/team/app/manifests/v1", b.base_url))
        .bearer_auth(&b.rw_token)
        .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
        .body(manifest_bytes.clone())
        .send()
        .await?;
    assert_eq!(put_man.status(), StatusCode::CREATED);
    let man_digest = put_man.headers()["docker-content-digest"]
        .to_str()?
        .to_owned();

    let got_man = b
        .client
        .get(format!("{}/v2/public/team/app/manifests/v1", b.base_url))
        .send()
        .await?;
    assert_eq!(got_man.status(), StatusCode::OK);
    assert_eq!(got_man.bytes().await?.as_ref(), manifest_bytes.as_slice());

    let tags: Value = b
        .client
        .get(format!("{}/v2/public/team/app/tags/list", b.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(tags["tags"], json!(["v1"]));

    // 3. Push SBOM referrer manifest pointing to `subject = man_digest` and query `/referrers/{digest}`.
    let sbom_man = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": config_digest, "size": config_bytes.len() },
        "layers": [],
        "subject": { "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": man_digest, "size": manifest_bytes.len() }
    });
    let sbom_bytes = serde_json::to_vec(&sbom_man)?;
    let sbom_digest = format!("sha256:{}", hex::encode(Sha256::digest(&sbom_bytes)));
    let put_sbom = b
        .client
        .put(format!(
            "{}/v2/public/team/app/manifests/{}",
            b.base_url, sbom_digest
        ))
        .bearer_auth(&b.rw_token)
        .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
        .body(sbom_bytes)
        .send()
        .await?;
    assert_eq!(put_sbom.status(), StatusCode::CREATED);

    let refs: Value = b
        .client
        .get(format!(
            "{}/v2/public/team/app/referrers/{}",
            b.base_url, man_digest
        ))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(refs["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(refs["manifests"][0]["digest"], sbom_digest);
    Ok(())
}

#[tokio::test]
async fn gc_protects_pins_immutable_releases_and_shared_chunks_and_reaps_orphans() -> Result<()> {
    let b = spawn_bank().await?;
    let db = Database::connect(&b.config.database.url).await?;
    let old_ts = (Utc::now() - ChronoDuration::hours(48)).to_rfc3339();

    // Seed two old Nix objects: one pinned via `PUT /-/pins/prod`, one unpinned.
    let pinned_sp = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pinned-1.0";
    let dep_sp = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep-1.0";
    let unpinned_sp = "/nix/store/cccccccccccccccccccccccccccccccc-old-1.0";
    db.execute_unprepared(&format!(
        "INSERT INTO nar (id, state, nar_hash, nar_size, compression, num_chunks, holders_count, created_at) VALUES \
         (1, 'V', 'sha256:aa', 100, 'zstd', 0, 0, '{old_ts}'), \
         (2, 'V', 'sha256:bb', 100, 'zstd', 0, 0, '{old_ts}'), \
         (3, 'V', 'sha256:cc', 100, 'zstd', 0, 0, '{old_ts}');"
    ))
    .await?;
    db.execute_unprepared(&format!(
        "INSERT INTO object (id, cache_id, nar_id, store_path_hash, store_path, \"references\", system, sigs, created_at) VALUES \
         (1, 1, 1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '{pinned_sp}', '[\"{dep_sp}\"]', 'x86_64-linux', '[]', '{old_ts}'), \
         (2, 1, 2, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '{dep_sp}', '[]', 'x86_64-linux', '[]', '{old_ts}'), \
         (3, 1, 3, 'cccccccccccccccccccccccccccccccc', '{unpinned_sp}', '[]', 'x86_64-linux', '[]', '{old_ts}');"
    ))
    .await?;

    // Pin `pinned_sp` via native unprefixed `PUT /-/pins/prod` (uses default-pin-cache = "public").
    let pin_res = b
        .client
        .put(format!("{}/-/pins/prod", b.base_url))
        .bearer_auth(&b.rw_token)
        .body(pinned_sp)
        .send()
        .await?;
    assert_eq!(pin_res.status(), StatusCode::OK);

    // Upload an immutable release and an ephemeral artifact with past created_at.
    let rel_bytes = b"immutable release payload".to_vec();
    let res = b
        .client
        .put(format!(
            "{}/public/releases/team/app/v1.0.0/bin",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .body(rel_bytes.clone())
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::CREATED);

    let eph_bytes = b"ephemeral temp payload".to_vec();
    let res = b
        .client
        .put(format!("{}/public/files/tmp/old.txt", b.base_url))
        .bearer_auth(&b.rw_token)
        .body(eph_bytes)
        .send()
        .await?;
    assert_eq!(res.status(), StatusCode::CREATED);

    // Backdate artifacts and blobs past retention and upload_session_ttl grace period.
    db.execute_unprepared(&format!("UPDATE artifact SET created_at = '{old_ts}';"))
        .await?;
    db.execute_unprepared(&format!("UPDATE blob SET created_at = '{old_ts}';"))
        .await?;

    // Run GC!
    run_garbage_collection_once(b.config.clone()).await?;

    // 1. Pinned Nix object AND its transitive dep survived; unpinned was deleted.
    let remaining_objs: Vec<String> = Object::find()
        .all(&db)
        .await?
        .into_iter()
        .map(|o| o.store_path)
        .collect();
    assert!(remaining_objs.contains(&pinned_sp.to_owned()));
    assert!(remaining_objs.contains(&dep_sp.to_owned()));
    assert!(!remaining_objs.contains(&unpinned_sp.to_owned()));

    // 2. Immutable release survived AND its chunk was NOT reaped by orphan chunk GC!
    let rel_get = b
        .client
        .get(format!(
            "{}/public/releases/team/app/v1.0.0/bin",
            b.base_url
        ))
        .send()
        .await?;
    assert_eq!(rel_get.status(), StatusCode::OK);
    assert_eq!(rel_get.bytes().await?.as_ref(), rel_bytes.as_slice());

    // 3. Non-immutable old artifact was deleted AND its chunk was reaped!
    let eph_get = b
        .client
        .get(format!("{}/public/files/tmp/old.txt", b.base_url))
        .send()
        .await?;
    assert_eq!(eph_get.status(), StatusCode::NOT_FOUND);
    assert_eq!(Chunk::find().all(&db).await?.len(), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_artifact_release_and_pin_e2e() -> Result<()> {
    let b = spawn_bank().await?;
    let work = TempDir::new()?;
    let cfg_dir = work.path().join("xdg-config");
    let state_dir = work.path().join("xdg-state");
    let rt_dir = work.path().join("xdg-runtime");
    let cfg_file = cfg_dir.join("bank/config.toml");
    let bank_bin = env!("CARGO_BIN_EXE_bank");

    let run_cli = |args: &[&str]| -> std::io::Result<std::process::Output> {
        Command::new(bank_bin)
            .env("XDG_CONFIG_HOME", &cfg_dir)
            .env("XDG_STATE_HOME", &state_dir)
            .env("XDG_RUNTIME_DIR", &rt_dir)
            .args(args)
            .output()
    };

    // Login via hidden compat `bank login` stores token in XDG_STATE_HOME (zero secrets in config.toml).
    let login_out = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "login",
        "local",
        &b.base_url,
        &b.admin_token,
        "--set-default",
    ])?;
    assert!(
        login_out.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    assert!(
        !fs::read_to_string(&cfg_file)?.contains(&b.admin_token),
        "config.toml must never contain plaintext tokens"
    );

    // Create sample file and push via `bank artifact push` twice (second hits 0-byte dedup!).
    let sample = work.path().join("hello.bin");
    fs::write(&sample, b"cli e2e artifact payload")?;

    let out1 = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "artifact",
        "push",
        "public",
        "builds/hello.bin",
        sample.to_str().unwrap(),
        "--immutable",
        "--json",
    ])?;
    assert!(
        out1.status.success(),
        "artifact push failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1: Value = serde_json::from_slice(&out1.stdout)?;
    assert_eq!(j1["deduplicated"], false);

    let out2 = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "artifact",
        "push",
        "public",
        "builds/hello-dup.bin",
        sample.to_str().unwrap(),
        "--json",
    ])?;
    assert!(out2.status.success());
    let j2: Value = serde_json::from_slice(&out2.stdout)?;
    assert_eq!(j2["deduplicated"], true);

    // Pull with cryptographic Ed25519 `--verify` and `--json`.
    let pulled = work.path().join("pulled.bin");
    let pull_out = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "artifact",
        "pull",
        "public",
        "builds/hello.bin",
        "-o",
        pulled.to_str().unwrap(),
        "--verify",
        "--json",
    ])?;
    assert!(
        pull_out.status.success(),
        "artifact pull --verify failed: {}",
        String::from_utf8_lossy(&pull_out.stderr)
    );
    let pull_json: Value = serde_json::from_slice(&pull_out.stdout)?;
    assert_eq!(pull_json["verified"], true);
    assert_eq!(fs::read(&pulled)?, b"cli e2e artifact payload");

    // Release push --latest + release pull latest --verify --json.
    let rel_push = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "release",
        "push",
        "public",
        "team/tool",
        "v1.2.3",
        sample.to_str().unwrap(),
        "--platform",
        "x86_64-linux",
        "--latest",
        "--json",
    ])?;
    assert!(
        rel_push.status.success(),
        "release push failed: {}",
        String::from_utf8_lossy(&rel_push.stderr)
    );

    let rel_dir = work.path().join("rel-out");
    let rel_pull = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "release",
        "pull",
        "public",
        "team/tool",
        "latest",
        "-o",
        rel_dir.to_str().unwrap(),
        "--verify",
        "--json",
    ])?;
    assert!(
        rel_pull.status.success(),
        "release pull --verify failed: {}",
        String::from_utf8_lossy(&rel_pull.stderr)
    );
    let rel_pull_json: Value = serde_json::from_slice(&rel_pull.stdout)?;
    assert_eq!(rel_pull_json["verified"], true);
    assert_eq!(
        fs::read(rel_dir.join("hello.bin"))?,
        b"cli e2e artifact payload"
    );

    // Pin set -> show -> ls -> rm under `bank nix pin`.
    let pin_set = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "nix",
        "pin",
        "set",
        "public",
        "main",
        "/nix/store/dddddddddddddddddddddddddddddddd-main",
        "--allow-missing",
    ])?;
    assert!(pin_set.status.success());

    let pin_show = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "nix",
        "pin",
        "show",
        "public",
        "main",
        "--json",
    ])?;
    assert!(pin_show.status.success());
    let pin_rec: Value = serde_json::from_slice(&pin_show.stdout)?;
    assert_eq!(
        pin_rec["storePath"],
        "/nix/store/dddddddddddddddddddddddddddddddd-main"
    );

    let pin_ls = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "nix",
        "pin",
        "ls",
        "public",
        "--json",
    ])?;
    assert!(pin_ls.status.success());
    let pins: Value = serde_json::from_slice(&pin_ls.stdout)?;
    assert_eq!(
        pins["main"]["storePath"],
        "/nix/store/dddddddddddddddddddddddddddddddd-main"
    );

    let pin_rm = run_cli(&[
        "-f",
        cfg_file.to_str().unwrap(),
        "nix",
        "pin",
        "rm",
        "public",
        "main",
    ])?;
    assert!(pin_rm.status.success());
    Ok(())
}

#[tokio::test]
async fn cross_tenant_blob_isolation_and_oci_mount() -> Result<()> {
    let b = spawn_bank().await?;
    let secret_payload = b"top secret private cache blob contents 987654321".to_vec();
    let sha = hex::encode(Sha256::digest(&secret_payload));
    let digest = format!("sha256:{sha}");

    // Upload secret blob ONLY into `private` cache (uncompressed).
    let put_priv = b
        .client
        .put(format!("{}/_api/v1/blobs/private/{sha}", b.base_url))
        .bearer_auth(&b.admin_token)
        .body(secret_payload.clone())
        .send()
        .await?;
    assert_eq!(put_priv.status(), StatusCode::CREATED);

    // Tenant with push+pull on `public` (no access to `private`) cannot read, probe, commit, dedup, or mount it.
    let get_blob = b
        .client
        .get(format!("{}/_api/v1/blobs/public/{sha}", b.base_url))
        .bearer_auth(&b.public_rw_token)
        .send()
        .await?;
    assert_eq!(get_blob.status(), StatusCode::NOT_FOUND);

    let miss: Value = b
        .client
        .post(format!("{}/_api/v1/blobs/missing", b.base_url))
        .bearer_auth(&b.public_rw_token)
        .json(&json!({ "cache": "public", "sha256": [&sha] }))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(miss["missing"], json!([&sha]));

    let commit = b
        .client
        .post(format!("{}/_api/v1/artifacts/public/commit", b.base_url))
        .bearer_auth(&b.public_rw_token)
        .json(&json!({ "sha256": sha, "path": "stolen.bin" }))
        .send()
        .await?;
    assert_eq!(commit.status(), StatusCode::NOT_FOUND);

    let lfs_batch: Value = b
        .client
        .post(format!("{}/public/lfs/team/app/objects/batch", b.base_url))
        .bearer_auth(&b.public_rw_token)
        .json(&json!({
            "operation": "upload",
            "objects": [{ "oid": sha, "size": secret_payload.len() as i64 }]
        }))
        .send()
        .await?
        .json()
        .await?;
    assert!(lfs_batch["objects"][0]["actions"]["upload"].is_object());

    let oci_get = b
        .client
        .get(format!("{}/v2/public/team/app/blobs/{digest}", b.base_url))
        .bearer_auth(&b.public_rw_token)
        .send()
        .await?;
    assert_eq!(oci_get.status(), StatusCode::NOT_FOUND);

    let bad_man = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest, "size": secret_payload.len() },
        "layers": []
    });
    let put_man = b
        .client
        .put(format!("{}/v2/public/team/app/manifests/v1", b.base_url))
        .bearer_auth(&b.public_rw_token)
        .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
        .body(serde_json::to_vec(&bad_man)?)
        .send()
        .await?;
    assert_eq!(put_man.status(), StatusCode::BAD_REQUEST);

    // Unauthorized OCI cross-cache mount falls through to 202 Accepted (not 201 Created).
    let unauth_mount = b
        .client
        .post(format!(
            "{}/v2/public/team/app/blobs/uploads/?mount={digest}&from=private/team/app",
            b.base_url
        ))
        .bearer_auth(&b.public_rw_token)
        .send()
        .await?;
    assert_eq!(unauth_mount.status(), StatusCode::ACCEPTED);

    // Authorized caller (pull on `private` + push on `public`) succeeds with 201 Created and authorizes blob in `public`.
    let auth_mount = b
        .client
        .post(format!(
            "{}/v2/public/team/app/blobs/uploads/?mount={digest}&from=private/team/app",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .send()
        .await?;
    assert_eq!(auth_mount.status(), StatusCode::CREATED);

    let mounted_get = b
        .client
        .get(format!("{}/v2/public/team/app/blobs/{digest}", b.base_url))
        .bearer_auth(&b.public_rw_token)
        .send()
        .await?;
    assert_eq!(mounted_get.status(), StatusCode::OK);
    assert_eq!(
        mounted_get.bytes().await?.as_ref(),
        secret_payload.as_slice()
    );
    Ok(())
}

#[tokio::test]
async fn gc_grace_period_and_oci_manifest_blob_protection() -> Result<()> {
    let b = spawn_bank().await?;
    let db = Database::connect(&b.config.database.url).await?;

    // 1. Fresh uncommitted raw blob survives GC during upload_session_ttl grace period.
    let raw_data = b"uncommitted two-step upload blob".to_vec();
    let raw_sha = hex::encode(Sha256::digest(&raw_data));
    let put = b
        .client
        .put(format!("{}/_api/v1/blobs/public/{raw_sha}", b.base_url))
        .bearer_auth(&b.rw_token)
        .body(raw_data.clone())
        .send()
        .await?;
    assert_eq!(put.status(), StatusCode::CREATED);

    run_garbage_collection_once(b.config.clone()).await?;
    let still_there = b
        .client
        .get(format!("{}/_api/v1/blobs/public/{raw_sha}", b.base_url))
        .send()
        .await?;
    assert_eq!(still_there.status(), StatusCode::OK);

    // 2. Upload OCI config + layer + manifest, then backdate ALL blobs past grace period.
    let cfg_bytes = br#"{"os":"linux"}"#.to_vec();
    let cfg_digest = format!("sha256:{}", hex::encode(Sha256::digest(&cfg_bytes)));
    assert_eq!(
        b.client
            .post(format!(
                "{}/v2/public/team/img/blobs/uploads/?digest={cfg_digest}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(cfg_bytes.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let layer_bytes = b"oci layer protected by oci_manifest_blob".to_vec();
    let layer_digest = format!("sha256:{}", hex::encode(Sha256::digest(&layer_bytes)));
    assert_eq!(
        b.client
            .post(format!(
                "{}/v2/public/team/img/blobs/uploads/?digest={layer_digest}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(layer_bytes.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_digest, "size": cfg_bytes.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_digest, "size": layer_bytes.len() }]
    });
    assert_eq!(
        b.client
            .put(format!("{}/v2/public/team/img/manifests/v1", b.base_url))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body(serde_json::to_vec(&manifest)?)
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    let old_ts = (Utc::now() - ChronoDuration::hours(48)).to_rfc3339();
    db.execute_unprepared(&format!("UPDATE blob SET created_at = '{old_ts}';"))
        .await?;
    run_garbage_collection_once(b.config.clone()).await?;

    // Unreferenced raw blob was reaped after grace period.
    assert_eq!(
        b.client
            .get(format!("{}/_api/v1/blobs/public/{raw_sha}", b.base_url))
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );
    // OCI layer blob referenced via oci_manifest_blob survived!
    let layer_res = b
        .client
        .get(format!(
            "{}/v2/public/team/img/blobs/{layer_digest}",
            b.base_url
        ))
        .send()
        .await?;
    assert_eq!(layer_res.status(), StatusCode::OK);
    assert_eq!(layer_res.bytes().await?.as_ref(), layer_bytes.as_slice());
    Ok(())
}

#[tokio::test]
async fn xss_headers_private_cache_control_and_multichunk_zstd() -> Result<()> {
    let b = spawn_bank().await?;

    // 1. Active MIME types are coerced to application/octet-stream with nosniff + CSP + attachment + private Cache-Control.
    let html = b"<script>alert(1)</script>".to_vec();
    assert_eq!(
        b.client
            .put(format!("{}/private/files/web/evil.html", b.base_url))
            .bearer_auth(&b.admin_token)
            .header("Content-Type", "text/html; charset=utf-8")
            .body(html.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    let got = b
        .client
        .get(format!("{}/private/files/web/evil.html", b.base_url))
        .bearer_auth(&b.admin_token)
        .send()
        .await?;
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(got.headers()["content-type"], "application/octet-stream");
    assert_eq!(got.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        got.headers()["content-security-policy"],
        "sandbox; default-src 'none'"
    );
    assert_eq!(
        got.headers()["content-disposition"],
        "attachment; filename=\"evil.html\""
    );
    assert_eq!(got.headers()["cache-control"], "private, no-cache");
    assert_eq!(got.headers()["vary"], "Authorization, Accept-Encoding");
    assert_eq!(got.bytes().await?.as_ref(), html.as_slice());

    // 2. Private LFS batch returns Cache-Control: no-store.
    let oid = hex::encode(Sha256::digest(&html));
    let lfs_res = b
        .client
        .post(format!("{}/private/lfs/team/app/objects/batch", b.base_url))
        .bearer_auth(&b.admin_token)
        .json(&json!({
            "operation": "upload",
            "objects": [{ "oid": oid, "size": html.len() as i64 }]
        }))
        .send()
        .await?;
    assert_eq!(lfs_res.status(), StatusCode::OK);
    assert_eq!(lfs_res.headers()["cache-control"], "no-store");

    // 3. Multi-chunk zstd (>128 KiB with FastCDC max_size=262144 / avg_size=65536 -> multiple chunks!)
    //    decompresses ALL zstd members cleanly.
    let mut big = Vec::with_capacity(400_000);
    for i in 0u32..100_000 {
        big.extend_from_slice(&i.to_le_bytes());
    }
    let big_sha = hex::encode(Sha256::digest(&big));
    assert_eq!(
        b.client
            .put(format!(
                "{}/public/files/big/multi.txt?compression=zstd",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .header("X-Bank-Sha256", &big_sha)
            .body(big.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let dl = b
        .client
        .get(format!("{}/public/files/big/multi.txt", b.base_url))
        .send()
        .await?;
    assert_eq!(dl.status(), StatusCode::OK);
    let dl_bytes = dl.bytes().await?;
    assert_eq!(dl_bytes.len(), big.len());
    assert_eq!(dl_bytes.as_ref(), big.as_slice());
    Ok(())
}

#[tokio::test]
async fn upload_hardening_limits_like_escape_release_shadowing_and_pins() -> Result<()> {
    let b = spawn_bank().await?;

    // 1. Upload session bounds & OCI Content-Range validation.
    let bad_size = b
        .client
        .post(format!(
            "{}/_api/v1/blobs/public/uploads?size=-5",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .send()
        .await?;
    assert_eq!(bad_size.status(), StatusCode::BAD_REQUEST);

    let oci_start = b
        .client
        .post(format!("{}/v2/public/team/app/blobs/uploads/", b.base_url))
        .bearer_auth(&b.rw_token)
        .send()
        .await?;
    assert_eq!(oci_start.status(), StatusCode::ACCEPTED);
    let loc = oci_start.headers()["location"].to_str()?.to_owned();

    let bad_range = b
        .client
        .patch(format!("{}{}", b.base_url, loc))
        .bearer_auth(&b.rw_token)
        .header("Content-Range", "10-19")
        .body(b"0123456789".to_vec())
        .send()
        .await?;
    assert_eq!(bad_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Double DELETE of upload session: first 204, second 404.
    assert_eq!(
        b.client
            .delete(format!("{}{}", b.base_url, loc))
            .bearer_auth(&b.rw_token)
            .send()
            .await?
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        b.client
            .delete(format!("{}{}", b.base_url, loc))
            .bearer_auth(&b.rw_token)
            .send()
            .await?
            .status(),
        StatusCode::NOT_FOUND
    );

    // 2. OCI manifest rejects non-object JSON and invalid Content-Type.
    assert_eq!(
        b.client
            .put(format!("{}/v2/public/team/app/manifests/bad1", b.base_url))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body("[]")
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        b.client
            .put(format!("{}/v2/public/team/app/manifests/bad2", b.base_url))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "text/html")
            .body("{}")
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 3. Batch array caps (>1000 items -> 400).
    let too_many: Vec<String> = (0..1001).map(|_| "a".repeat(64)).collect();
    assert_eq!(
        b.client
            .post(format!("{}/_api/v1/blobs/missing", b.base_url))
            .bearer_auth(&b.rw_token)
            .json(&json!({ "cache": "public", "sha256": too_many }))
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 4. SQL LIKE escaping: `_` must NOT act as wildcard.
    assert_eq!(
        b.client
            .put(format!("{}/public/files/dir_a/one.txt", b.base_url))
            .bearer_auth(&b.rw_token)
            .body(b"one".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        b.client
            .put(format!("{}/public/files/dirXa/two.txt", b.base_url))
            .bearer_auth(&b.rw_token)
            .body(b"two".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let listed: Vec<Value> = b
        .client
        .get(format!("{}/public/artifacts?prefix=dir_a/", b.base_url))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["path"], "dir_a/one.txt");

    // 5. Release shadowing prevented both ways.
    assert_eq!(
        b.client
            .put(format!("{}/public/files/shadow/fake", b.base_url))
            .bearer_auth(&b.rw_token)
            .header("X-Bank-Kind", "release")
            .body(b"fake".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        b.client
            .put(format!(
                "{}/public/files/releases/team/app/v1/bin",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(b"fake".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 6. Release `?redirect=true` returns safe relative Location header.
    assert_eq!(
        b.client
            .put(format!("{}/public/releases/team/app/v1.0/tool", b.base_url))
            .bearer_auth(&b.rw_token)
            .body(b"bin".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        b.client
            .put(format!(
                "{}/public/releases/team/app/-/refs/latest",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .json(&json!({ "target": "v1.0" }))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let redir = b
        .client
        .get(format!(
            "{}/public/releases/team/app/latest/tool?redirect=true",
            b.base_url
        ))
        .send()
        .await?;
    assert_eq!(redir.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        redir.headers()["location"],
        "/public/releases/team/app/v1.0/tool"
    );

    // 7. Pin validation rejects malformed /nix/store paths.
    assert_eq!(
        b.client
            .put(format!("{}/public/-/pins/bad", b.base_url))
            .bearer_auth(&b.rw_token)
            .body("/nix/store/not-a-valid-32-char-nixbase32-hash")
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    Ok(())
}

#[tokio::test]
async fn gc_pin_transitive_closure_matches_basename_references() -> Result<()> {
    let b = spawn_bank().await?;
    let db = Database::connect(&b.config.database.url).await?;
    let old_ts = (Utc::now() - ChronoDuration::hours(48)).to_rfc3339();

    let top_base = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-top-1.0";
    let dep1_base = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-dep1-1.0";
    let dep2_base = "cccccccccccccccccccccccccccccccc-dep2-1.0";
    let old_base = "dddddddddddddddddddddddddddddddd-unpinned-1.0";
    let top_sp = format!("/nix/store/{top_base}");
    let dep1_sp = format!("/nix/store/{dep1_base}");
    let dep2_sp = format!("/nix/store/{dep2_base}");
    let old_sp = format!("/nix/store/{old_base}");

    db.execute_unprepared(&format!(
        "INSERT INTO nar (id, state, nar_hash, nar_size, compression, num_chunks, holders_count, created_at) VALUES \
         (1, 'V', 'sha256:01', 10, 'zstd', 0, 0, '{old_ts}'), \
         (2, 'V', 'sha256:02', 10, 'zstd', 0, 0, '{old_ts}'), \
         (3, 'V', 'sha256:03', 10, 'zstd', 0, 0, '{old_ts}'), \
         (4, 'V', 'sha256:04', 10, 'zstd', 0, 0, '{old_ts}');"
    ))
    .await?;
    // References are stored as basenames, matching real upload_path rows.
    db.execute_unprepared(&format!(
        "INSERT INTO object (id, cache_id, nar_id, store_path_hash, store_path, \"references\", system, sigs, created_at) VALUES \
         (1, 1, 1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '{top_sp}', '[\"{dep1_base}\"]', 'x86_64-linux', '[]', '{old_ts}'), \
         (2, 1, 2, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '{dep1_sp}', '[\"{dep2_base}\"]', 'x86_64-linux', '[]', '{old_ts}'), \
         (3, 1, 3, 'cccccccccccccccccccccccccccccccc', '{dep2_sp}', '[]', 'x86_64-linux', '[]', '{old_ts}'), \
         (4, 1, 4, 'dddddddddddddddddddddddddddddddd', '{old_sp}', '[]', 'x86_64-linux', '[]', '{old_ts}');"
    ))
    .await?;

    let pin_res = b
        .client
        .put(format!("{}/public/-/pins/release-closure", b.base_url))
        .bearer_auth(&b.rw_token)
        .body(top_sp.clone())
        .send()
        .await?;
    assert_eq!(pin_res.status(), StatusCode::OK);

    run_garbage_collection_once(b.config.clone()).await?;

    let remaining: Vec<String> = Object::find()
        .all(&db)
        .await?
        .into_iter()
        .map(|o| o.store_path)
        .collect();
    assert!(remaining.contains(&top_sp));
    assert!(remaining.contains(&dep1_sp));
    assert!(remaining.contains(&dep2_sp));
    assert!(!remaining.contains(&old_sp));
    Ok(())
}

#[tokio::test]
async fn release_ref_immutability_and_url_percent_encoding() -> Result<()> {
    let b = spawn_bank().await?;

    assert_eq!(
        b.client
            .put(format!(
                "{}/public/releases/team/app/v1.0.0/bin",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(b"good-v1".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        b.client
            .put(format!("{}/public/releases/team/app/evil/bin", b.base_url))
            .bearer_auth(&b.rw_token)
            .body(b"evil-payload".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    // Push-only user cannot shadow existing release tag v1.0.0 via /-/refs/v1.0.0.
    let shadow = b
        .client
        .put(format!(
            "{}/public/releases/team/app/-/refs/v1.0.0",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .json(&json!({ "target": "evil" }))
        .send()
        .await?;
    assert_eq!(shadow.status(), StatusCode::CONFLICT);

    let got = b
        .client
        .get(format!(
            "{}/public/releases/team/app/v1.0.0/bin",
            b.base_url
        ))
        .send()
        .await?;
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(got.bytes().await?.as_ref(), b"good-v1");

    // Existing channel ref cannot be collided with by a new release tag of the same name.
    assert_eq!(
        b.client
            .put(format!(
                "{}/public/releases/team/app/-/refs/stable",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .json(&json!({ "target": "v1.0.0" }))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );
    let collide_tag = b
        .client
        .put(format!(
            "{}/public/releases/team/app/stable/bin",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .body(b"hijack".to_vec())
        .send()
        .await?;
    assert_eq!(collide_tag.status(), StatusCode::CONFLICT);

    // Percent-encoding for spaces in artifact URLs.
    let space_res = b
        .client
        .put(format!(
            "{}/public/files/my%20dir/hello%20world.txt",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .body(b"spaced".to_vec())
        .send()
        .await?;
    assert_eq!(space_res.status(), StatusCode::CREATED);
    let space_json: Value = space_res.json().await?;
    assert!(
        space_json["url"]
            .as_str()
            .unwrap()
            .ends_with("/public/files/my%20dir/hello%20world.txt")
    );
    Ok(())
}

#[tokio::test]
async fn migration_m20261210_000004_backfills_oci_manifest_and_cache_blobs() -> Result<()> {
    let db = Database::connect("sqlite::memory:").await?;
    Migrator::up(&db, None).await?;
    Migrator::down(&db, Some(4)).await?;

    let kp = NixKeypair::generate("mig")?;
    let now = Utc::now().to_rfc3339();
    db.execute_unprepared(&format!(
        "INSERT INTO cache (id, name, keypair, is_public, store_dir, priority, upstream_cache_key_names, created_at) \
         VALUES (1, 'mig', '{}', 1, '/nix/store', 40, '[]', '{now}');",
        kp.export_keypair()
    ))
    .await?;
    let sha1 = "1".repeat(64);
    let sha2 = "2".repeat(64);
    db.execute_unprepared(&format!(
        "INSERT INTO blob (id, state, sha256, blake3, size, compression, num_chunks, holders_count, created_at) VALUES \
         (10, 'V', '{sha1}', '{sha1}', 50, 'none', 1, 0, '{now}'), \
         (20, 'V', '{sha2}', '{sha2}', 100, 'none', 1, 0, '{now}');"
    ))
    .await?;
    db.execute_unprepared(&format!(
        "INSERT INTO oci_manifest (id, cache_id, repository, digest, media_type, blob_id, referenced_blob_ids_json, created_at) \
         VALUES (1, 1, 'team/app', 'sha256:{sha1}', 'application/vnd.oci.image.manifest.v1+json', 10, '[20, 999999]', '{now}');"
    ))
    .await?;

    Migrator::up(&db, None).await?;

    let mb_rows = OciManifestBlob::find().all(&db).await?;
    assert_eq!(mb_rows.len(), 1);
    assert_eq!(mb_rows[0].manifest_id, 1);
    assert_eq!(mb_rows[0].blob_id, 20);

    let cb_rows = CacheBlob::find().all(&db).await?;
    let cb_ids: Vec<i64> = cb_rows.into_iter().map(|r| r.blob_id).collect();
    assert!(cb_ids.contains(&10));
    assert!(cb_ids.contains(&20));
    assert!(!cb_ids.contains(&999999));
    Ok(())
}

#[tokio::test]
async fn zstd_vary_etag_negotiation_empty_upload_range_replace_and_dedup_oracle() -> Result<()> {
    let b = spawn_bank().await?;
    let payload = b"compressible repeated content ".repeat(64);
    let sha = hex::encode(Sha256::digest(&payload));

    // 1. Cross-tenant dedup oracle closed: upload to private first, then public reports deduplicated=false.
    let priv_put: Value = b
        .client
        .put(format!(
            "{}/private/files/secret/doc.txt?compression=zstd",
            b.base_url
        ))
        .bearer_auth(&b.admin_token)
        .body(payload.clone())
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(priv_put["deduplicated"], false);

    let pub_put1: Value = b
        .client
        .put(format!(
            "{}/public/files/pub/doc.txt?compression=zstd",
            b.base_url
        ))
        .bearer_auth(&b.public_rw_token)
        .body(payload.clone())
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(pub_put1["deduplicated"], false);

    let pub_put2: Value = b
        .client
        .put(format!(
            "{}/public/files/pub/doc2.txt?compression=zstd",
            b.base_url
        ))
        .bearer_auth(&b.public_rw_token)
        .body(payload.clone())
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(pub_put2["deduplicated"], true);

    // 2. H4: Vary: Accept-Encoding + distinct ETag for zstd vs uncompressed representations.
    let raw_get = b
        .client
        .get(format!("{}/public/files/pub/doc.txt", b.base_url))
        .send()
        .await?;
    assert_eq!(raw_get.status(), StatusCode::OK);
    assert_eq!(raw_get.headers()["vary"], "Accept-Encoding");
    let raw_etag = raw_get.headers()["etag"].to_str()?.to_owned();
    assert_eq!(raw_etag, format!("\"sha256:{sha}\""));
    assert!(raw_get.headers().get("content-encoding").is_none());
    assert_eq!(raw_get.bytes().await?.as_ref(), payload.as_slice());

    let zstd_get = b
        .client
        .get(format!("{}/public/files/pub/doc.txt", b.base_url))
        .header("Accept-Encoding", "zstd")
        .send()
        .await?;
    assert_eq!(zstd_get.status(), StatusCode::OK);
    assert_eq!(zstd_get.headers()["vary"], "Accept-Encoding");
    assert_eq!(zstd_get.headers()["content-encoding"], "zstd");
    let zstd_etag = zstd_get.headers()["etag"].to_str()?.to_owned();
    assert_eq!(zstd_etag, format!("\"sha256:{sha}-zstd\""));

    // Cross-representation If-None-Match must NOT return 304.
    let mismatch = b
        .client
        .get(format!("{}/public/files/pub/doc.txt", b.base_url))
        .header("If-None-Match", &zstd_etag)
        .send()
        .await?;
    assert_eq!(mismatch.status(), StatusCode::OK);

    let match_zstd = b
        .client
        .get(format!("{}/public/files/pub/doc.txt", b.base_url))
        .header("Accept-Encoding", "zstd")
        .header("If-None-Match", &zstd_etag)
        .send()
        .await?;
    assert_eq!(match_zstd.status(), StatusCode::NOT_MODIFIED);

    let match_raw = b
        .client
        .get(format!("{}/public/files/pub/doc.txt", b.base_url))
        .header("If-None-Match", &raw_etag)
        .send()
        .await?;
    assert_eq!(match_raw.status(), StatusCode::NOT_MODIFIED);

    // 3. M5: Empty 0-byte zstd resumable upload stores valid zstd chunk.
    let start_empty: Value = b
        .client
        .post(format!(
            "{}/_api/v1/blobs/public/uploads?compression=zstd",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .send()
        .await?
        .json()
        .await?;
    let empty_loc = start_empty["location"].as_str().unwrap();
    let fin_empty = b
        .client
        .put(format!("{}{}?path=empty-zstd.txt", b.base_url, empty_loc))
        .bearer_auth(&b.rw_token)
        .body(Vec::<u8>::new())
        .send()
        .await?;
    assert_eq!(fin_empty.status(), StatusCode::CREATED);
    let get_empty = b
        .client
        .get(format!("{}/public/files/empty-zstd.txt", b.base_url))
        .send()
        .await?;
    assert_eq!(get_empty.status(), StatusCode::OK);
    assert!(get_empty.bytes().await?.is_empty());

    // 4. M7: Chunk-selective Range on multi-chunk zstd blob.
    let mut big = Vec::with_capacity(400_000);
    for i in 0u32..100_000 {
        big.extend_from_slice(&i.to_le_bytes());
    }
    assert_eq!(
        b.client
            .put(format!(
                "{}/public/files/big/range.bin?compression=zstd",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(big.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let partial = b
        .client
        .get(format!("{}/public/files/big/range.bin", b.base_url))
        .header("Range", "bytes=240000-310000")
        .send()
        .await?;
    assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        partial.headers()["content-range"],
        format!("bytes 240000-310000/{}", big.len())
    );
    assert_eq!(partial.bytes().await?.as_ref(), &big[240_000..=310_000]);

    // 5. L2: finalize_upload requires explicit replace=true to overwrite immutable artifacts.
    assert_eq!(
        b.client
            .put(format!("{}/public/files/imm/file.bin", b.base_url))
            .bearer_auth(&b.admin_token)
            .header("X-Bank-Immutable", "true")
            .body(b"v1".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let u1: Value = b
        .client
        .post(format!("{}/_api/v1/blobs/public/uploads", b.base_url))
        .bearer_auth(&b.admin_token)
        .send()
        .await?
        .json()
        .await?;
    let conflict_fin = b
        .client
        .put(format!(
            "{}{}?path=imm/file.bin",
            b.base_url,
            u1["location"].as_str().unwrap()
        ))
        .bearer_auth(&b.admin_token)
        .body(b"v2".to_vec())
        .send()
        .await?;
    assert_eq!(conflict_fin.status(), StatusCode::CONFLICT);

    let u2: Value = b
        .client
        .post(format!("{}/_api/v1/blobs/public/uploads", b.base_url))
        .bearer_auth(&b.admin_token)
        .send()
        .await?
        .json()
        .await?;
    let replace_fin = b
        .client
        .put(format!(
            "{}{}?path=imm/file.bin&replace=true",
            b.base_url,
            u2["location"].as_str().unwrap()
        ))
        .bearer_auth(&b.admin_token)
        .body(b"v2".to_vec())
        .send()
        .await?;
    assert_eq!(replace_fin.status(), StatusCode::CREATED);
    Ok(())
}

#[tokio::test]
async fn upload_path_metadata_validation_and_get_missing_paths_bounds() -> Result<()> {
    let b = spawn_bank().await?;
    let nar_bytes = b"dummy-nar-data".to_vec();
    let nar_hash = format!("sha256:{}", hex::encode(Sha256::digest(&nar_bytes)));
    let valid_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let bad_payloads = [
        // Wrong store_dir / mismatched store_path
        json!({
            "cache": "public",
            "store_path_hash": valid_hash,
            "store_path": format!("/etc/passwd/{valid_hash}-evil"),
            "references": [],
            "system": null,
            "deriver": null,
            "sigs": [],
            "ca": null,
            "nar_hash": nar_hash,
            "nar_size": nar_bytes.len(),
        }),
        // Semicolon injection in store_path
        json!({
            "cache": "public",
            "store_path_hash": valid_hash,
            "store_path": format!("/nix/store/{valid_hash}-a;b"),
            "references": [],
            "system": null,
            "deriver": null,
            "sigs": [],
            "ca": null,
            "nar_hash": nar_hash,
            "nar_size": nar_bytes.len(),
        }),
        // Invalid reference entry
        json!({
            "cache": "public",
            "store_path_hash": valid_hash,
            "store_path": format!("/nix/store/{valid_hash}-pkg"),
            "references": ["bad ref with spaces"],
            "system": null,
            "deriver": null,
            "sigs": [],
            "ca": null,
            "nar_hash": nar_hash,
            "nar_size": nar_bytes.len(),
        }),
        // Newline injection in deriver
        json!({
            "cache": "public",
            "store_path_hash": valid_hash,
            "store_path": format!("/nix/store/{valid_hash}-pkg"),
            "references": [],
            "system": null,
            "deriver": "foo.drv\nSig: forged:key",
            "sigs": [],
            "ca": null,
            "nar_hash": nar_hash,
            "nar_size": nar_bytes.len(),
        }),
        // CR/LF injection in ca
        json!({
            "cache": "public",
            "store_path_hash": valid_hash,
            "store_path": format!("/nix/store/{valid_hash}-pkg"),
            "references": [],
            "system": null,
            "deriver": null,
            "sigs": [],
            "ca": "fixed:sha256:abc\r\nSig: forged",
            "nar_hash": nar_hash,
            "nar_size": nar_bytes.len(),
        }),
    ];

    for bad in bad_payloads {
        let info_bytes = serde_json::to_vec(&bad)?;
        let mut body = info_bytes.clone();
        body.extend_from_slice(&nar_bytes);
        let res = b
            .client
            .put(format!("{}/_api/v1/upload-path", b.base_url))
            .bearer_auth(&b.rw_token)
            .header("X-Bank-Nar-Info-Preamble-Size", info_bytes.len())
            .body(body)
            .send()
            .await?;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "failed on {bad}");
    }

    // M8: get_missing_paths rejects >10,000 hashes and batches >500 cleanly.
    let alphabet = b"0123456789abcdfghijklmnpqrsvwxyz";
    let make_hash = |i: usize| -> String {
        let mut s = String::with_capacity(32);
        let mut v = i;
        for _ in 0..32 {
            s.push(alphabet[v % alphabet.len()] as char);
            v /= alphabet.len();
        }
        s
    };

    let too_many: Vec<String> = (0..10_001).map(make_hash).collect();
    let res_too_many = b
        .client
        .post(format!("{}/_api/v1/get-missing-paths", b.base_url))
        .bearer_auth(&b.rw_token)
        .json(&json!({ "cache": "public", "store_path_hashes": too_many }))
        .send()
        .await?;
    assert_eq!(res_too_many.status(), StatusCode::BAD_REQUEST);

    let batch_600: Vec<String> = (0..600).map(make_hash).collect();
    let res_600 = b
        .client
        .post(format!("{}/_api/v1/get-missing-paths", b.base_url))
        .bearer_auth(&b.rw_token)
        .json(&json!({ "cache": "public", "store_path_hashes": batch_600 }))
        .send()
        .await?;
    assert_eq!(res_600.status(), StatusCode::OK);
    let body_600: Value = res_600.json().await?;
    assert_eq!(body_600["missing_paths"].as_array().unwrap().len(), 600);
    Ok(())
}

#[tokio::test]
async fn oci_round2_digest_strictness_zstd_reject_index_protection_session_and_referrers()
-> Result<()> {
    let b = spawn_bank().await?;
    let db = Database::connect(&b.config.database.url).await?;

    // M1: Strict digest references & forbid ':' in tags.
    let hex_a = "a".repeat(64);
    let hex_upper = "A".repeat(64);
    for bad_ref in [
        format!("SHA256:{hex_a}"),
        format!("sha256:{hex_upper}"),
        format!("sha512:{hex_a}"),
        "bad:tag".to_owned(),
    ] {
        let res = b
            .client
            .put(format!(
                "{}/v2/public/team/app/manifests/{bad_ref}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body("{}")
            .send()
            .await?;
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "should reject OCI ref {bad_ref}"
        );
    }

    // M2: Zstd-compressed blob cannot be referenced by OCI manifest.
    let zstd_blob = b"zstd only blob for oci check".to_vec();
    let zstd_sha = hex::encode(Sha256::digest(&zstd_blob));
    assert_eq!(
        b.client
            .put(format!(
                "{}/_api/v1/blobs/public/{zstd_sha}?compression=zstd",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(zstd_blob.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let zstd_manifest = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{zstd_sha}"), "size": zstd_blob.len() },
        "layers": []
    });
    assert_eq!(
        b.client
            .put(format!(
                "{}/v2/public/team/app/manifests/zstd-test",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body(serde_json::to_vec(&zstd_manifest)?)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    // M4: Zstd upload session from /_api/v1/blobs cannot be patched or finalized via OCI.
    let zstd_sess: Value = b
        .client
        .post(format!(
            "{}/_api/v1/blobs/public/uploads?compression=zstd",
            b.base_url
        ))
        .bearer_auth(&b.rw_token)
        .send()
        .await?
        .json()
        .await?;
    let zstd_uid = zstd_sess["upload_id"].as_str().unwrap();
    assert_eq!(
        b.client
            .patch(format!(
                "{}/v2/public/team/app/blobs/uploads/{zstd_uid}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(b"part".to_vec())
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        b.client
            .put(format!(
                "{}/v2/public/team/app/blobs/uploads/{zstd_uid}?digest=sha256:{hex_a}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(Vec::<u8>::new())
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    // M3: Image index child manifest verification, transitive GC protection, and delete protection.
    let cfg_bytes = br#"{"os":"linux"}"#.to_vec();
    let cfg_digest = format!("sha256:{}", hex::encode(Sha256::digest(&cfg_bytes)));
    assert_eq!(
        b.client
            .post(format!(
                "{}/v2/public/team/idx/blobs/uploads/?digest={cfg_digest}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(cfg_bytes.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let layer_bytes = b"child-layer-data-protected-by-index".to_vec();
    let layer_digest = format!("sha256:{}", hex::encode(Sha256::digest(&layer_bytes)));
    assert_eq!(
        b.client
            .post(format!(
                "{}/v2/public/team/idx/blobs/uploads/?digest={layer_digest}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .body(layer_bytes.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    // Index referencing missing child manifest fails with 400.
    let bad_index = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{ "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": format!("sha256:{hex_a}"), "size": 10 }]
    });
    assert_eq!(
        b.client
            .put(format!(
                "{}/v2/public/team/idx/manifests/latest",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.index.v1+json")
            .body(serde_json::to_vec(&bad_index)?)
            .send()
            .await?
            .status(),
        StatusCode::BAD_REQUEST
    );

    // Push valid child manifest, then parent index.
    let child_man = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_digest, "size": cfg_bytes.len() },
        "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": layer_digest, "size": layer_bytes.len() }]
    });
    let child_bytes = serde_json::to_vec(&child_man)?;
    let child_digest = format!("sha256:{}", hex::encode(Sha256::digest(&child_bytes)));
    assert_eq!(
        b.client
            .put(format!(
                "{}/v2/public/team/idx/manifests/{child_digest}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body(child_bytes.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    let index_man = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{ "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": child_digest, "size": child_bytes.len() }]
    });
    let index_bytes = serde_json::to_vec(&index_man)?;
    let index_digest = format!("sha256:{}", hex::encode(Sha256::digest(&index_bytes)));
    assert_eq!(
        b.client
            .put(format!("{}/v2/public/team/idx/manifests/v1", b.base_url))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.index.v1+json")
            .body(index_bytes)
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    // Deleting child while parent index is live returns 409 Conflict.
    assert_eq!(
        b.client
            .delete(format!(
                "{}/v2/public/team/idx/manifests/{child_digest}",
                b.base_url
            ))
            .bearer_auth(&b.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::CONFLICT
    );

    // M11: Referrers extract artifactType (with config.mediaType fallback) and annotations.
    let ref1 = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": "application/vnd.example.sbom.v1+json",
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": cfg_digest, "size": cfg_bytes.len() },
        "layers": [],
        "subject": { "mediaType": "application/vnd.oci.image.index.v1+json", "digest": index_digest, "size": 10 },
        "annotations": { "org.example.tool": "syft" }
    });
    let ref1_bytes = serde_json::to_vec(&ref1)?;
    let ref1_digest = format!("sha256:{}", hex::encode(Sha256::digest(&ref1_bytes)));
    assert_eq!(
        b.client
            .put(format!(
                "{}/v2/public/team/idx/manifests/{ref1_digest}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body(ref1_bytes)
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    let ref2 = json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.example.sig.v1+json", "digest": cfg_digest, "size": cfg_bytes.len() },
        "layers": [],
        "subject": { "mediaType": "application/vnd.oci.image.index.v1+json", "digest": index_digest, "size": 10 }
    });
    let ref2_bytes = serde_json::to_vec(&ref2)?;
    let ref2_digest = format!("sha256:{}", hex::encode(Sha256::digest(&ref2_bytes)));
    assert_eq!(
        b.client
            .put(format!(
                "{}/v2/public/team/idx/manifests/{ref2_digest}",
                b.base_url
            ))
            .bearer_auth(&b.rw_token)
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body(ref2_bytes)
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );

    let all_refs: Value = b
        .client
        .get(format!(
            "{}/v2/public/team/idx/referrers/{index_digest}",
            b.base_url
        ))
        .send()
        .await?
        .json()
        .await?;
    let ref_arr = all_refs["manifests"].as_array().unwrap();
    assert_eq!(ref_arr.len(), 2);
    let r1 = ref_arr.iter().find(|m| m["digest"] == ref1_digest).unwrap();
    assert_eq!(r1["artifactType"], "application/vnd.example.sbom.v1+json");
    assert_eq!(r1["annotations"]["org.example.tool"], "syft");
    let r2 = ref_arr.iter().find(|m| m["digest"] == ref2_digest).unwrap();
    assert_eq!(r2["artifactType"], "application/vnd.example.sig.v1+json");

    let filtered_resp = b
        .client
        .get(format!(
            "{}/v2/public/team/idx/referrers/{index_digest}?artifactType=application/vnd.example.sbom.v1%2Bjson",
            b.base_url
        ))
        .send()
        .await?;
    assert_eq!(
        filtered_resp.headers()["oci-filters-applied"],
        "artifactType"
    );
    let filtered: Value = filtered_resp.json().await?;
    assert_eq!(filtered["manifests"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["manifests"][0]["digest"], ref1_digest);

    // Backdate blobs and run GC: child layer survives via parent index oci_manifest_blob.
    let old_ts = (Utc::now() - ChronoDuration::hours(48)).to_rfc3339();
    db.execute_unprepared(&format!("UPDATE blob SET created_at = '{old_ts}';"))
        .await?;
    run_garbage_collection_once(b.config.clone()).await?;
    assert_eq!(
        b.client
            .get(format!(
                "{}/v2/public/team/idx/blobs/{layer_digest}",
                b.base_url
            ))
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    // After deleting parent index, deleting child succeeds.
    assert_eq!(
        b.client
            .delete(format!(
                "{}/v2/public/team/idx/manifests/{index_digest}",
                b.base_url
            ))
            .bearer_auth(&b.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        b.client
            .delete(format!(
                "{}/v2/public/team/idx/manifests/{child_digest}",
                b.base_url
            ))
            .bearer_auth(&b.admin_token)
            .send()
            .await?
            .status(),
        StatusCode::ACCEPTED
    );
    Ok(())
}

#[tokio::test]
async fn multi_segment_lfs_and_releases_e2e() -> Result<()> {
    let b = spawn_bank().await?;
    let payload = b"multi-segment-artifact-bytes".to_vec();
    let oid = hex::encode(Sha256::digest(&payload));

    let up: Value = b
        .client
        .post(format!(
            "{}/public/lfs/alice/team/sub/app/objects/batch",
            b.base_url
        ))
        .bearer_auth(&b.public_rw_token)
        .json(&json!({
            "operation": "upload",
            "objects": [{ "oid": oid, "size": payload.len() }]
        }))
        .send()
        .await?
        .json()
        .await?;
    let up_href = up["objects"][0]["actions"]["upload"]["href"]
        .as_str()
        .unwrap();
    assert_eq!(
        b.client
            .put(up_href)
            .bearer_auth(&b.public_rw_token)
            .body(payload.clone())
            .send()
            .await?
            .status(),
        StatusCode::OK
    );

    let dl: Value = b
        .client
        .post(format!(
            "{}/public/lfs/alice/team/sub/app/objects/batch",
            b.base_url
        ))
        .json(&json!({
            "operation": "download",
            "objects": [{ "oid": oid, "size": payload.len() }]
        }))
        .send()
        .await?
        .json()
        .await?;
    let dl_href = dl["objects"][0]["actions"]["download"]["href"]
        .as_str()
        .unwrap();
    let got = b.client.get(dl_href).send().await?.bytes().await?;
    assert_eq!(got.as_ref(), payload.as_slice());

    assert_eq!(
        b.client
            .put(format!(
                "{}/public/releases/alice/team/sub/app/v2.0.0/bin.tar.zst",
                b.base_url
            ))
            .bearer_auth(&b.public_rw_token)
            .body(payload.clone())
            .send()
            .await?
            .status(),
        StatusCode::CREATED
    );
    let got_rel = b
        .client
        .get(format!(
            "{}/public/releases/alice/team/sub/app/v2.0.0/bin.tar.zst",
            b.base_url
        ))
        .send()
        .await?
        .bytes()
        .await?;
    assert_eq!(got_rel.as_ref(), payload.as_slice());

    Ok(())
}
