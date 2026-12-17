use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::client::api::ApiClient;
use crate::client::cli::Opts;
use crate::client::config::Config;

/// Inspect the Bank HTTP API schema.
#[derive(Debug, Parser)]
pub struct ApiCmd {
    #[clap(subcommand)]
    command: ApiAction,
}

#[derive(Debug, Subcommand)]
enum ApiAction {
    /// Print the OpenAPI 3.1 schema JSON from `/api/v1/schema`.
    Schema,
}

pub async fn run(opts: Opts) -> Result<()> {
    let sub = opts.command.as_api().unwrap();
    let config = Config::load_from(opts.config.as_deref())?;
    let (_, server) = config.resolve_server(opts.server.as_ref())?;
    let api = ApiClient::from_server_config(server)?;

    match &sub.command {
        ApiAction::Schema => {
            let schema = api.get_schema().await?;
            println!("{}", serde_json::to_string_pretty(&schema)?);
        }
    }
    Ok(())
}
