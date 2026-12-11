//! Guided out-of-box experience.
//!
//! This performs automatic setup for people running `bank serve`
//! directly without specifying any configurations. The goal is
//! to let them quickly have a taste of Bank with a config
//! template that provide guidance for them to achieve a more
//! permanent setup.
//!
//! Paths:
//! - Config: `~/.config/bank/server.toml`
//! - SQLite: `~/.local/share/bank/server.db`
//! - NARs: `~/.local/share/bank/storage`

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{Months, Utc};
use rsa::pkcs1::EncodeRsaPrivateKey;
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::server::access::{SignatureType, Token, decode_token_rs256_secret_base64};
use crate::server::config;
use crate::server::core::cache::CacheNamePattern;

const CONFIG_TEMPLATE: &str = include_str!("config-template.toml");

pub async fn run_oobe() -> Result<()> {
    let config_path = config::get_xdg_config_path()?;

    if config_path.exists() {
        return Ok(());
    }

    let data_path = config::get_xdg_data_path()?;

    // Generate a simple config
    let database_path = data_path.join("server.db");
    let database_url = format!("sqlite://{}", database_path.to_str().unwrap());
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&database_path)
        .await?;

    let storage_path = data_path.join("storage");
    fs::create_dir_all(&storage_path).await?;

    let rs256_secret_base64 = {
        let mut rng = rand::rng();
        let private_key = rsa::RsaPrivateKey::new(&mut rng, 4096)?;
        let pkcs1_pem = private_key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)?;

        BASE64_STANDARD.encode(pkcs1_pem.as_bytes())
    };

    let config_content = CONFIG_TEMPLATE
        .replace("%database_url%", &database_url)
        .replace("%storage_path%", storage_path.to_str().unwrap())
        .replace("%token_rs256_secret_base64%", &rs256_secret_base64);

    let tmp_path = config_path.with_file_name(format!("server.toml.tmp-{}", Uuid::new_v4()));
    {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp_path).await?;
        f.write_all(config_content.as_bytes()).await?;
        f.sync_all().await?;
    }
    fs::rename(&tmp_path, &config_path).await?;

    // Generate a JWT token
    let root_token = {
        let in_two_years = Utc::now().checked_add_months(Months::new(24)).unwrap();
        let mut token = Token::new("root".to_string(), &in_two_years);
        let any_cache = CacheNamePattern::new("*".to_string()).unwrap();
        let perm = token.get_or_insert_permission_mut(any_cache);
        perm.pull = true;
        perm.push = true;
        perm.delete = true;
        perm.create_cache = true;
        perm.configure_cache = true;
        perm.configure_cache_retention = true;
        perm.destroy_cache = true;

        let key = decode_token_rs256_secret_base64(&rs256_secret_base64).unwrap();
        token.encode(&SignatureType::RS256(Box::new(key)), &None, &None)?
    };

    eprintln!();
    eprintln!("-----------------");
    eprintln!("Welcome to Bank!");
    eprintln!();
    eprintln!("A simple setup using SQLite and local storage has been configured for you in:");
    eprintln!();
    eprintln!("    {}", config_path.to_str().unwrap());
    eprintln!();
    eprintln!("Run the following command to log into this server:");
    eprintln!();
    eprintln!("    bank login local http://localhost:8080 {root_token}");
    eprintln!();
    eprintln!("Documentations and guides:");
    eprintln!();
    eprintln!("    https://docs.bank.rs");
    eprintln!();
    eprintln!("Enjoy!");
    eprintln!("-----------------");
    eprintln!();

    Ok(())
}
