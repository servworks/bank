use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use oath::client::{ServerProfile, resolve_direct_token, run_ssh_login, run_web_login};

use crate::client::api::validate_server_url;
use crate::client::cache::ServerName;
use crate::client::cli::Opts;
use crate::client::config::{BANK_APP, Config, ServerConfig, ServerTokenConfig};
use crate::server::access::ssh_auth::SSH_LOGIN_NAMESPACE;

/// Log into a Bank server.
#[derive(Debug, Parser)]
pub struct Login {
    /// Name of the server.
    pub name: ServerName,

    /// Endpoint URL of the server.
    pub endpoint: String,

    /// Access token, or `-` to read a single line from stdin.
    pub token: Option<String>,

    /// Authenticate via browser (`--web` loopback exchange).
    #[clap(long, conflicts_with_all = ["ssh", "token"])]
    pub web: bool,

    /// Authenticate via registered SSH key (`--ssh` challenge/SSHSIG).
    #[clap(long, conflicts_with_all = ["web", "token"])]
    pub ssh: bool,

    /// Path to SSH private key identity for `--ssh` login.
    #[clap(long, requires = "ssh")]
    pub identity: Option<PathBuf>,

    /// Allow plain `http://` for non-loopback endpoints.
    #[clap(long)]
    pub insecure_http: bool,

    /// Set the server as the default.
    #[clap(long)]
    pub set_default: bool,
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_login().unwrap();
    let validated_url = validate_server_url(&sub.endpoint, sub.insecure_http)?;

    let token = if sub.web {
        Some(run_web_login(&validated_url).await?)
    } else if sub.ssh {
        Some(run_ssh_login(&validated_url, SSH_LOGIN_NAMESPACE, sub.identity.as_deref()).await?)
    } else {
        resolve_direct_token(BANK_APP, sub.token.as_deref())?
    };

    let profile = ServerProfile::new(validated_url.clone(), token.clone(), sub.insecure_http)?;

    let mut config = Config::load_from(opts.config.as_deref())?;
    let mut config_m = config.as_mut();

    if let Some(server) = config_m.servers.get_mut(&sub.name) {
        eprintln!("Overwriting server \"{}\"", sub.name.as_str());
        server.endpoint = profile.url.to_string();
        server.insecure_http = profile.insecure_http;
        if let Some(token) = token {
            server.token = Some(ServerTokenConfig::Raw { token });
        }
    } else {
        eprintln!("Configuring server \"{}\"", sub.name.as_str());
        config_m.servers.insert(
            sub.name.to_owned(),
            ServerConfig::from_oath_profile(&profile),
        );
    }

    if sub.set_default || config_m.servers.len() == 1 {
        config_m.default_server = Some(sub.name.to_owned());
    }

    Ok(())
}
