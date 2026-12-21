pub mod api;
pub mod cache;
pub mod cli;
pub mod command;
pub mod config;
pub mod nix_config;
pub mod nix_netrc;
pub mod push;
pub mod version;

use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;

pub fn init_logging() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .try_init();
    Ok(())
}

/// Decodes unverified `exp` and `sub` claims from a JWT payload for CLI display and warnings.
pub(crate) fn decode_jwt_exp_sub(token: &str) -> (Option<u64>, Option<String>) {
    let Some(payload_b64) = token.split('.').nth(1) else {
        return (None, None);
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return (None, None);
    };
    let exp = val.get("exp").and_then(Value::as_u64);
    let sub = val
        .get("sub")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    (exp, sub)
}
