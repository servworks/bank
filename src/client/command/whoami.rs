use anyhow::Result;
use clap::Parser;

use crate::client::api::ApiClient;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Print the authenticated identity on the active Bank server.
#[derive(Debug, Parser)]
pub struct Whoami {
    /// Print raw JSON response.
    #[clap(long)]
    pub json: bool,
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_whoami().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let (_, server) = config.resolve_server(opts.server.as_ref())?;
    let api = ApiClient::from_server_config(server)?;
    let info = api.whoami().await?;

    if sub.json {
        println!("{}", serde_json::to_string(&info)?);
    } else {
        println!(
            "sub={}\tadmin={}\tauth_method={}\tservice={}",
            info.sub, info.admin, info.auth_method, info.service
        );
    }

    Ok(())
}
