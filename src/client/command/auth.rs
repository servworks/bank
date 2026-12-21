use std::fs;
use std::io::{self, Read};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, AuthProfileCommand, GlobalArgs, Table, emit_output, print_kv,
};
use oath::client::{
    OathSessionStore, ServerProfile, ServiceDirectory, resolve_direct_token, run_device_login,
    run_ssh_login, run_web_login,
};
use oath::credentials::{CredentialStore, MigrationReport, legacy_config_sessions_path};
use oath::token::unix_now;
use reqwest::Url;
use serde_json::{Value, json};

use crate::client::api::ApiClient;
use crate::client::command::ssh_key::{self, SshKeyAction};
use crate::client::command::token::{self, TokenAction};
use crate::client::config::{BANK_APP, Config, api_client_for_global, resolve_config_path};
use crate::server::access::ssh_auth::SSH_LOGIN_NAMESPACE;

#[derive(Debug, Clone, Args)]
pub struct BankLoginArgs {
    #[command(flatten)]
    pub base: AuthLoginArgs,
    /// Read bearer token from standard input
    #[arg(long, conflicts_with_all = ["web", "ssh", "device"])]
    pub token_stdin: bool,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Authenticate and store a server profile and credential
    Login(BankLoginArgs),
    /// Remove stored credentials for a server profile
    Logout(AuthLogoutArgs),
    /// Show the authenticated identity and granted cache permissions
    Whoami,
    /// Show active profile, credential store, and connectivity status
    Status,
    /// Manage saved server profiles
    Profile {
        #[command(subcommand)]
        command: AuthProfileCommand,
    },
    /// Manage registered SSH public keys for `--ssh` login
    SshKey {
        #[command(subcommand)]
        action: SshKeyAction,
    },
    /// Manage Bank API tokens via `/api/v1/tokens` (admin)
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Migrate legacy plaintext tokens out of `~/.config/` into `$XDG_STATE_HOME/oath/tokens.toml`
    MigrateSecrets,
}

pub async fn run(global: &GlobalArgs, command: AuthCommand) -> Result<()> {
    match command {
        AuthCommand::Login(args) => run_login(global, &args).await,
        AuthCommand::Logout(args) => run_logout(global, &args).await,
        AuthCommand::Whoami => run_whoami(global).await,
        AuthCommand::Status => run_status(global).await,
        AuthCommand::Profile { command } => run_profile(global, &command),
        AuthCommand::SshKey { action } => ssh_key::run_action(global, action).await,
        AuthCommand::Token { action } => token::run_action(global, action).await,
        AuthCommand::MigrateSecrets => run_migrate_secrets(global),
    }
}

pub async fn run_login(global: &GlobalArgs, args: &BankLoginArgs) -> Result<()> {
    let base_args = &args.base;
    let profile_name = base_args
        .name
        .clone()
        .unwrap_or_else(|| "default".to_owned());
    let raw_url = match base_args.url.as_deref() {
        Some(u) => u.to_owned(),
        None => {
            let dir = ServiceDirectory::load_default().unwrap_or_default();
            dir.url_for(BANK_APP.name)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    anyhow!("server URL required; pass `bank auth login <name> <url>`")
                })?
        }
    };
    let url = Url::parse(&raw_url).with_context(|| format!("invalid URL {raw_url:?}"))?;
    let base_url = url.as_str().trim_end_matches('/');

    let token = if base_args.web {
        Some(run_web_login(&url).await?)
    } else if base_args.ssh {
        Some(run_ssh_login(&url, SSH_LOGIN_NAMESPACE, base_args.identity.as_deref()).await?)
    } else if base_args.device {
        let dev_url = Url::parse(&format!("{base_url}/oauth2/device_authorization"))?;
        let tok_url = Url::parse(&format!("{base_url}/oauth2/token"))?;
        Some(run_device_login(&dev_url, &tok_url, BANK_APP.name, Some("openid profile")).await?)
    } else if args.token_stdin {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        let trimmed = buf.trim().to_owned();
        if trimmed.is_empty() {
            bail!("no token read from stdin");
        }
        Some(trimmed)
    } else {
        resolve_direct_token(BANK_APP, base_args.token.as_deref())?
    };

    let cfg_path = resolve_config_path(global.config.as_deref())?;
    let legacy_cfg = Config::load_from(Some(&cfg_path))?;
    let mut cfg = legacy_cfg.to_oath_client_config()?;
    let mut profile = ServerProfile::new(url.clone(), None, base_args.insecure_http)?;
    let effective_issuer = base_args
        .issuer
        .clone()
        .or_else(|| ServiceDirectory::load_default().ok().and_then(|d| d.issuer));
    profile.issuer = effective_issuer.clone();
    let store = CredentialStore::new(cfg.credential_helper.as_ref());

    if let Some(ref tok) = token {
        store.set_profile_token(BANK_APP.name, &profile_name, None, tok, Some(base_url))?;
        if let Some(ref iss) = base_args.issuer {
            store.set_issuer_session(iss, tok)?;
            OathSessionStore::save_default_jwt(iss, tok)?;
        }
    }

    let make_default = base_args.set_default || cfg.default_server.is_none();
    cfg.servers.insert(profile_name.clone(), profile);
    if make_default {
        cfg.default_server = Some(profile_name.clone());
    }
    cfg.save(&cfg_path)?;

    let out = json!({
        "profile": profile_name,
        "url": base_url,
        "default": make_default,
        "authenticated": token.is_some(),
        "credential_store": store.helper_name(),
        "config": cfg_path.display().to_string(),
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("Profile", profile_name.clone()),
                ("URL", base_url.to_owned()),
                ("Store", store.helper_name().to_owned()),
                ("Config", cfg_path.display().to_string()),
            ],
            fmt,
        );
    })
}

pub async fn run_logout(global: &GlobalArgs, args: &AuthLogoutArgs) -> Result<()> {
    let cfg_path = resolve_config_path(global.config.as_deref())?;
    let legacy_cfg = Config::load_from(Some(&cfg_path))?;
    let cfg = legacy_cfg.to_oath_client_config()?;
    let name = args
        .name
        .clone()
        .or_else(|| global.server.clone())
        .or_else(|| cfg.default_server.clone())
        .unwrap_or_else(|| "default".to_owned());
    let prof = cfg.servers.get(&name);
    let helper = prof
        .and_then(|p| p.credential_helper.as_ref())
        .or(cfg.credential_helper.as_ref());
    let store = CredentialStore::new(helper);

    let mut revoked = false;
    if args.revoke
        && let Some(p) = prof
        && let Ok(api) = ApiClient::from_oath_profile_async(&name, p).await
        && let Ok(who) = api.whoami().await
        && let Some(jti) = who.jti
    {
        revoked = api
            .delete_segments(&["api", "v1", "tokens", &jti])
            .await
            .is_ok();
    }

    let removed_profile = store.delete_profile_token(
        BANK_APP.name,
        &name,
        prof.and_then(|p| p.credential_key.as_deref()),
    )?;
    let mut removed_sso = false;
    if args.sso
        && let Some(iss) = prof.and_then(|p| p.issuer.as_deref())
    {
        removed_sso = store.delete_issuer_session(iss)?;
        let _ = OathSessionStore::remove_default(iss);
    }

    let out = json!({
        "profile": name,
        "token_removed": removed_profile,
        "sso_removed": removed_sso,
        "revoked": revoked,
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("Profile", name.clone()),
                ("Token removed", removed_profile.to_string()),
                ("SSO cleared", removed_sso.to_string()),
                ("Revoked", revoked.to_string()),
            ],
            fmt,
        );
    })
}

pub async fn run_whoami(global: &GlobalArgs) -> Result<()> {
    let (_, api) = api_client_for_global(global).await?;
    let info = api.whoami().await?;
    let val = serde_json::to_value(&info)?;
    emit_output(global, &val, |fmt| {
        let mut rows = vec![
            ("Subject", info.sub.clone()),
            ("Admin", info.admin.to_string()),
            ("Method", info.auth_method.clone()),
            ("Service", info.service.clone()),
        ];
        if let Some(ref jti) = info.jti {
            rows.push(("JTI", jti.clone()));
        }
        if let Some(exp) = info.exp {
            rows.push(("Expires", exp.to_string()));
        }
        if !info.groups.is_empty() {
            rows.push(("Groups", info.groups.join(", ")));
        }
        if !info.caches.is_empty() {
            let summary = info
                .caches
                .iter()
                .map(|(pat, perm)| {
                    let mut flags = Vec::new();
                    if perm.admin {
                        flags.push("admin");
                    } else {
                        if perm.read {
                            flags.push("r");
                        }
                        if perm.write {
                            flags.push("w");
                        }
                        if perm.delete {
                            flags.push("d");
                        }
                        if perm.create_cache {
                            flags.push("cc");
                        }
                        if perm.configure_cache {
                            flags.push("cr");
                        }
                        if perm.configure_cache_retention {
                            flags.push("cq");
                        }
                        if perm.destroy_cache {
                            flags.push("cd");
                        }
                    }
                    format!("{}:{}", pat.as_str(), flags.join(","))
                })
                .collect::<Vec<_>>()
                .join(" ");
            rows.push(("Caches", summary));
        }
        print_kv(&rows, fmt);
    })
}

fn decode_jwt_exp_sub(token: &str) -> (u64, Option<String>) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let Some(payload_b64) = token.split('.').nth(1) else {
        return (unix_now().saturating_add(86_400), None);
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return (unix_now().saturating_add(86_400), None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return (unix_now().saturating_add(86_400), None);
    };
    let exp = val
        .get("exp")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| unix_now().saturating_add(86_400));
    let sub = val
        .get("sub")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    (exp, sub)
}

async fn run_status(global: &GlobalArgs) -> Result<()> {
    let cfg_path = resolve_config_path(global.config.as_deref())?;
    let cfg = Config::load_from(Some(&cfg_path))?;
    let (name, prof) = cfg.resolve_profile_global(global, None)?;
    let store = CredentialStore::new(prof.credential_helper.as_ref());
    let token = prof
        .resolved_token_async(BANK_APP, name.as_str(), "bank")
        .await?;
    let mut subject = None;
    let mut expires_in: Option<i64> = None;
    let mut reachable = false;
    if let Some(ref tok) = token {
        let (exp, sub) = decode_jwt_exp_sub(tok);
        subject = sub;
        expires_in = Some((exp as i64) - (unix_now() as i64));
    }
    if let Ok(api) = ApiClient::from_oath_profile_async(name.as_str(), &prof).await {
        reachable = api.whoami().await.is_ok() || api.get_json_segments(&["healthz"]).await.is_ok();
    }
    let out = json!({
        "app": BANK_APP.name,
        "profile": name.as_str(),
        "url": prof.url.as_str(),
        "issuer": prof.issuer,
        "credential_store": store.helper_name(),
        "config": cfg_path.display().to_string(),
        "authenticated": token.is_some(),
        "subject": subject,
        "expires_in_secs": expires_in,
        "reachable": reachable,
    });
    emit_output(global, &out, |fmt| {
        print_kv(
            &[
                ("App", BANK_APP.name.to_owned()),
                ("Profile", name.as_str().to_owned()),
                ("URL", prof.url.as_str().to_owned()),
                ("Issuer", prof.issuer.unwrap_or_else(|| "-".into())),
                ("Store", store.helper_name().to_owned()),
                ("Subject", subject.unwrap_or_else(|| "anonymous".into())),
                (
                    "Expires",
                    expires_in
                        .map(|s| format!("{s}s"))
                        .unwrap_or_else(|| "-".into()),
                ),
                ("Reachable", reachable.to_string()),
            ],
            fmt,
        );
    })
}

fn run_profile(global: &GlobalArgs, cmd: &AuthProfileCommand) -> Result<()> {
    let cfg_path = resolve_config_path(global.config.as_deref())?;
    let legacy_cfg = Config::load_from(Some(&cfg_path))?;
    let mut cfg = legacy_cfg.to_oath_client_config()?;
    match cmd {
        AuthProfileCommand::Ls => {
            let items: Vec<Value> = cfg
                .servers
                .iter()
                .map(|(name, p)| {
                    json!({
                        "name": name,
                        "url": p.url.as_str(),
                        "default": cfg.default_server.as_deref() == Some(name.as_str()),
                        "issuer": p.issuer,
                    })
                })
                .collect();
            emit_output(global, &items, |fmt| {
                let mut t = Table::new(&["NAME", "URL", "DEFAULT", "ISSUER"]);
                for (name, p) in &cfg.servers {
                    t.row([
                        name.as_str(),
                        p.url.as_str(),
                        if cfg.default_server.as_deref() == Some(name.as_str()) {
                            "*"
                        } else {
                            ""
                        },
                        p.issuer.as_deref().unwrap_or("-"),
                    ]);
                }
                t.print(fmt);
            })
        }
        AuthProfileCommand::Show { name } => {
            let key = name
                .as_deref()
                .or(global.server.as_deref())
                .or(cfg.default_server.as_deref())
                .ok_or_else(|| anyhow!("no profile specified and no default configured"))?;
            let p = cfg
                .servers
                .get(key)
                .ok_or_else(|| anyhow!("server profile {key:?} not found"))?;
            let out = json!({
                "name": key,
                "url": p.url.as_str(),
                "default": cfg.default_server.as_deref() == Some(key),
                "issuer": p.issuer,
                "insecure_http": p.insecure_http,
            });
            emit_output(global, &out, |fmt| {
                print_kv(
                    &[
                        ("Name", key.to_owned()),
                        ("URL", p.url.as_str().to_owned()),
                        (
                            "Default",
                            (cfg.default_server.as_deref() == Some(key)).to_string(),
                        ),
                        ("Issuer", p.issuer.clone().unwrap_or_else(|| "-".into())),
                    ],
                    fmt,
                );
            })
        }
        AuthProfileCommand::Use { name } => {
            cfg.set_default(name)?;
            cfg.save(&cfg_path)?;
            let out = json!({ "default_server": name });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Default profile", name.clone())], fmt);
            })
        }
        AuthProfileCommand::Rm { name } => {
            let prof = cfg.servers.get(name).cloned();
            if !cfg.remove_profile(name) {
                bail!("server profile {name:?} not found");
            }
            cfg.save(&cfg_path)?;
            let store = CredentialStore::new(
                prof.as_ref()
                    .and_then(|p| p.credential_helper.as_ref())
                    .or(cfg.credential_helper.as_ref()),
            );
            let _ = store.delete_profile_token(
                BANK_APP.name,
                name,
                prof.as_ref().and_then(|p| p.credential_key.as_deref()),
            );
            let out = json!({ "removed": name });
            emit_output(global, &out, |fmt| {
                print_kv(&[("Removed profile", name.clone())], fmt);
            })
        }
    }
}

fn run_migrate_secrets(global: &GlobalArgs) -> Result<()> {
    let cfg_path = resolve_config_path(global.config.as_deref())?;
    let mut report = MigrationReport::default();

    let legacy_cfg = Config::load_from(Some(&cfg_path))?;
    let mut oath_cfg = legacy_cfg.to_oath_client_config()?;
    let store = CredentialStore::new(oath_cfg.credential_helper.as_ref());

    if cfg_path.exists() {
        let mut changed = false;
        for (name, prof) in &mut oath_cfg.servers {
            if let Some(tok) = prof.token.take()
                && !tok.trim().is_empty()
            {
                store.set_profile_token(
                    BANK_APP.name,
                    name,
                    prof.credential_key.as_deref(),
                    tok.trim(),
                    Some(prof.url.as_str()),
                )?;
                report.migrated_profiles.push(name.clone());
                changed = true;
            }
        }
        if changed {
            oath_cfg.save(&cfg_path)?;
            report.config_rewritten = true;
        }
    }

    if let Ok(legacy_sess) = legacy_config_sessions_path()
        && legacy_sess.exists()
        && let Ok(sess_store) = OathSessionStore::load(&legacy_sess)
    {
        for (iss, entry) in &sess_store.issuers {
            if !entry.token.trim().is_empty() {
                store.set_issuer_session(iss, entry.token.trim())?;
                report.migrated_issuers.push(iss.clone());
            }
        }
        if fs::remove_file(&legacy_sess).is_ok() {
            report.legacy_sessions_removed = true;
        }
    }

    emit_output(global, &report, |fmt| {
        print_kv(
            &[
                (
                    "Migrated profiles",
                    if report.migrated_profiles.is_empty() {
                        "none".into()
                    } else {
                        report.migrated_profiles.join(", ")
                    },
                ),
                (
                    "Migrated SSO issuers",
                    if report.migrated_issuers.is_empty() {
                        "none".into()
                    } else {
                        report.migrated_issuers.join(", ")
                    },
                ),
                ("Config cleaned", report.config_rewritten.to_string()),
                (
                    "Legacy sessions removed",
                    report.legacy_sessions_removed.to_string(),
                ),
            ],
            fmt,
        );
    })
}
