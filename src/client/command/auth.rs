use anyhow::{Context, Result, anyhow, bail};
use clap::Subcommand;
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, AuthProfileCommand, GlobalArgs, Table, emit_output, print_kv,
};
use oath::client::{
    ServerProfile, ServiceDirectory, TokenExchanger, resolve_direct_token, run_gate_device_login,
    run_ssh_login, run_web_login, validate_server_url,
};
use oath::credentials::{CredentialStore, MigrationReport};
use oath::token::unix_now;
use reqwest::Url;
use serde_json::{Value, json};

use crate::client::api::ApiClient;
use crate::client::command::ssh_key::{self, SshKeyAction};
use crate::client::command::token::{self, TokenAction};
use crate::client::config::{BANK_APP, Config, api_client_for_global, resolve_config_path};
use crate::client::decode_jwt_exp_sub;
use crate::server::access::ssh_auth::SSH_LOGIN_NAMESPACE;

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Authenticate and store a server profile and credential
    Login(AuthLoginArgs),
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

pub async fn run_login(global: &GlobalArgs, args: &AuthLoginArgs) -> Result<()> {
    let env_server = std::env::var(BANK_APP.env_server())
        .ok()
        .filter(|s| !s.trim().is_empty());
    let profile_name = args
        .name
        .clone()
        .or_else(|| global.server.clone())
        .or(env_server)
        .unwrap_or_else(|| "default".to_owned());
    let env_url = std::env::var(BANK_APP.env_url())
        .ok()
        .filter(|s| !s.trim().is_empty());
    let raw_url = match args
        .url
        .as_deref()
        .or(global.url.as_deref())
        .or(env_url.as_deref())
    {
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
    validate_server_url(&url, args.insecure_http)?;
    let base_url = url.as_str().trim_end_matches('/');

    let mut device_issuer_session: Option<(String, String)> = None;
    let token = if args.web {
        Some(run_web_login(&url).await?)
    } else if args.ssh {
        Some(run_ssh_login(&url, SSH_LOGIN_NAMESPACE, args.identity.as_deref()).await?)
    } else if args.device {
        let issuer_raw = args
            .issuer
            .clone()
            .or_else(|| {
                std::env::var("GATE_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| ServiceDirectory::load_default().ok().and_then(|d| d.issuer))
            .ok_or_else(|| {
                anyhow!(
                    "--device requires a Gate issuer URL; run `gate auth login default <gate-url> --device && gate auth service sync` or pass `--issuer <gate-url>`"
                )
            })?;
        let issuer_url = Url::parse(&issuer_raw)
            .with_context(|| format!("invalid Gate issuer URL {issuer_raw:?}"))?;
        validate_server_url(&issuer_url, args.insecure_http)?;
        let issuer_base = issuer_url.as_str().trim_end_matches('/').to_owned();
        let gate_tok = run_gate_device_login(&issuer_url, BANK_APP.name).await?;
        let exchange_url = format!("{issuer_base}/api/v1/auth/token-exchange");
        let exchanged = TokenExchanger::new(exchange_url, gate_tok.clone(), BANK_APP.name, None)?
            .get_token()
            .await?;
        device_issuer_session = Some((issuer_base, gate_tok));
        Some(exchanged)
    } else if args.token_stdin {
        if args.token.is_some() {
            bail!("--token-stdin cannot be combined with a positional token argument");
        }
        resolve_direct_token(BANK_APP, Some("-"))?
    } else if args.token.is_some() {
        resolve_direct_token(BANK_APP, args.token.as_deref())?
    } else if let Some(ref gtok) = global.token
        && !gtok.trim().is_empty()
    {
        Some(gtok.trim().to_owned())
    } else {
        resolve_direct_token(BANK_APP, None)?
    };

    let cfg_path = resolve_config_path(global.config.as_deref())?;
    let legacy_cfg = Config::load_from(Some(&cfg_path))?;
    let mut cfg = legacy_cfg.to_oath_client_config()?;
    let mut profile = ServerProfile::new(url.clone(), None, args.insecure_http)?;
    let effective_issuer = args
        .issuer
        .clone()
        .or_else(|| device_issuer_session.as_ref().map(|(iss, _)| iss.clone()))
        .or_else(|| ServiceDirectory::load_default().ok().and_then(|d| d.issuer));
    profile.issuer = effective_issuer;
    let store = CredentialStore::new(cfg.credential_helper.as_ref());

    if let Some((ref iss, ref gate_tok)) = device_issuer_session {
        store.set_issuer_session(iss, gate_tok)?;
    }
    if let Some(ref tok) = token {
        store.set_profile_token(BANK_APP.name, &profile_name, None, tok, Some(base_url))?;
    }

    let make_default = args.set_default || cfg.default_server.is_none();
    cfg.servers.insert(profile_name.clone(), profile);
    if make_default {
        cfg.default_server = Some(profile_name.clone());
    }
    cfg.save_for(BANK_APP, &cfg_path)?;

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
        expires_in = exp.map(|e| (e as i64) - (unix_now() as i64));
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
            cfg.save_for(BANK_APP, &cfg_path)?;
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
            cfg.save_for(BANK_APP, &cfg_path)?;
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
            oath_cfg.save_for(BANK_APP, &cfg_path)?;
            report.config_rewritten = true;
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
                ("Config cleaned", report.config_rewritten.to_string()),
            ],
            fmt,
        );
    })
}
