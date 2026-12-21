use anyhow::Result;
use clap::Subcommand;
use oath::cli::GlobalArgs;

use crate::client::command::lfs::{self, LfsAction};
use crate::client::command::oci::{self, OciAction};

#[derive(Debug, Subcommand)]
pub enum RegistryCommand {
    /// Browse and manage OCI Distribution v1.1 repositories, manifests, and attestations.
    Oci {
        #[command(subcommand)]
        action: OciAction,
    },
    /// Browse and manage Git LFS repositories and objects.
    Lfs {
        #[command(subcommand)]
        action: LfsAction,
    },
}

pub async fn run(global: &GlobalArgs, command: RegistryCommand) -> Result<()> {
    match command {
        RegistryCommand::Oci { action } => oci::run_action(global, action).await,
        RegistryCommand::Lfs { action } => lfs::run_action(global, action).await,
    }
}
