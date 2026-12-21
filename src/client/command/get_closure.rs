use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use oath::cli::{GlobalArgs, emit_output};
use serde_json::json;

use crate::server::core::nix_store::NixStore;

/// Returns the closure of a store path.
#[derive(Debug, Parser)]
pub struct GetClosure {
    pub store_path: PathBuf,

    /// For derivations, include their outputs.
    #[clap(long)]
    pub include_outputs: bool,
}

pub async fn run_args(global: &GlobalArgs, sub: GetClosure) -> Result<()> {
    let store = NixStore::connect()?;
    let store_path = store.follow_store_path(&sub.store_path)?;
    let closure = store
        .compute_fs_closure(store_path, false, sub.include_outputs, false)
        .await?;

    let paths: Vec<String> = closure
        .iter()
        .map(|p| store.get_full_path(p).to_string_lossy().into_owned())
        .collect();

    let out = json!({ "paths": paths });
    emit_output(global, &out, |_| {
        for p in &paths {
            println!("{p}");
        }
    })
}
