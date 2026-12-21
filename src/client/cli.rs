//! Shared client CLI helpers and exit code mapping.

use oath::cli::{
    EXIT_CONFLICT, EXIT_ERROR, EXIT_FORBIDDEN, EXIT_NOT_FOUND, EXIT_UNAUTHORIZED, EXIT_USAGE,
    exit_code_for_error,
};
use reqwest::StatusCode;

use crate::client::api::ApiError;

pub fn bank_exit_code(err: &anyhow::Error) -> i32 {
    if let Some(api_err) = err.downcast_ref::<ApiError>() {
        return match api_err.status_code() {
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => EXIT_USAGE,
            StatusCode::UNAUTHORIZED => EXIT_UNAUTHORIZED,
            StatusCode::FORBIDDEN => EXIT_FORBIDDEN,
            StatusCode::NOT_FOUND => EXIT_NOT_FOUND,
            StatusCode::CONFLICT => EXIT_CONFLICT,
            _ => EXIT_ERROR,
        };
    }
    exit_code_for_error(err)
}
