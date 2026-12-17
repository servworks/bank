//! Error handling.

use std::error::Error as StdError;
use std::fmt;

use anyhow::Error as AnyError;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use displaydoc::Display;
use serde::Serialize;
use tracing_error::SpanTrace;

use crate::server::core::error::BankError;

pub type ServerResult<T> = Result<T, ServerError>;

/// A server error.
#[derive(Debug)]
pub struct ServerError {
    /// The kind of the error.
    kind: ErrorKind,

    /// Whether the client that caused the error has discovery permissions.
    discovery_permission: bool,

    /// Context of where the error occurred.
    context: SpanTrace,
}

/// The kind of an error.
#[derive(Debug, Display)]
pub enum ErrorKind {
    // Generic responses
    /// The URL you requested was not found.
    NotFound,

    /// Unauthorized.
    Unauthorized,

    /// The server encountered an internal error or misconfiguration.
    InternalServerError,

    // Specialized responses
    /// The requested cache does not exist.
    NoSuchCache,

    /// The cache already exists.
    CacheAlreadyExists,

    /// The requested object does not exist.
    NoSuchObject,

    /// The requested artifact does not exist.
    NoSuchArtifact,

    /// Conflict: {0}
    Conflict(String),

    /// Too many requests: {0}
    TooManyRequests(String),

    /// Payload exceeds maximum allowed size: {0}
    PayloadTooLarge(String),

    /// Storage quota exceeded: {0}
    QuotaExceeded(String),

    /// Requested byte range is not satisfiable (total size {total}).
    RangeNotSatisfiable { total: u64 },

    /// This feature is disabled on this server.
    FeatureDisabled,

    /// Invalid compression type "{name}".
    InvalidCompressionType { name: String },

    /// The requested NAR has missing chunks and needs to be repaired.
    IncompleteNar,

    /// Database error: {0:#}
    DatabaseError(AnyError),

    /// Storage error: {0:#}
    StorageError(AnyError),

    /// Manifest serialization error: {0}
    ManifestSerializationError(super::nix_manifest::Error),

    /// Access error: {0}
    AccessError(super::access::Error),

    /// General request error: {0:#}
    RequestError(AnyError),

    /// Error from the common components.
    BankError(BankError),
}

#[derive(Serialize)]
pub struct ErrorResponse {
    code: u16,
    error: String,
    message: String,
}

impl ServerError {
    pub fn database_error(error: impl StdError + Send + Sync + 'static) -> Self {
        ErrorKind::DatabaseError(AnyError::new(error)).into()
    }

    pub fn storage_error(error: impl StdError + Send + Sync + 'static) -> Self {
        ErrorKind::StorageError(AnyError::new(error)).into()
    }

    pub fn request_error(error: impl StdError + Send + Sync + 'static) -> Self {
        ErrorKind::RequestError(AnyError::new(error)).into()
    }

    pub fn set_discovery_permission(&mut self, perm: bool) {
        self.discovery_permission = perm;
    }

    pub fn into_status_and_details(self) -> (StatusCode, &'static str, String) {
        let kind = if self.discovery_permission {
            self.kind
        } else {
            self.kind.into_no_discovery_permissions()
        };
        let sanitized = kind.into_clients();
        (
            sanitized.http_status_code(),
            sanitized.name(),
            sanitized.to_string(),
        )
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.kind)?;
        self.context.fmt(f)?;
        Ok(())
    }
}

impl From<ErrorKind> for ServerError {
    fn from(kind: ErrorKind) -> Self {
        Self {
            kind,
            discovery_permission: true,
            context: SpanTrace::capture(),
        }
    }
}

impl ServerError {
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }
}

impl From<BankError> for ServerError {
    fn from(error: BankError) -> Self {
        ErrorKind::BankError(error).into()
    }
}

impl From<super::access::Error> for ServerError {
    fn from(error: super::access::Error) -> Self {
        ErrorKind::AccessError(error).into()
    }
}

impl StdError for ServerError {}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        // TODO: Better logging control
        if matches!(
            self.kind,
            ErrorKind::DatabaseError(_)
                | ErrorKind::StorageError(_)
                | ErrorKind::ManifestSerializationError(_)
                | ErrorKind::BankError(_)
        ) {
            tracing::error!("{}", self);
        }

        let kind = if self.discovery_permission {
            self.kind
        } else {
            self.kind.into_no_discovery_permissions()
        };

        // TODO: don't sanitize in dev mode
        let sanitized = kind.into_clients();

        let status_code = sanitized.http_status_code();
        let mut extra_range: Option<String> = None;
        if let ErrorKind::RangeNotSatisfiable { total } = &sanitized {
            extra_range = Some(format!("bytes */{total}"));
        }
        let error_response = ErrorResponse {
            code: status_code.as_u16(),
            message: sanitized.to_string(),
            error: sanitized.name().to_string(),
        };

        let mut response = (status_code, Json(error_response)).into_response();
        if let Some(range) = extra_range
            && let Ok(val) = axum::http::HeaderValue::from_str(&range)
        {
            response
                .headers_mut()
                .insert(axum::http::header::CONTENT_RANGE, val);
        }
        response
    }
}

impl ErrorKind {
    fn name(&self) -> &'static str {
        match self {
            Self::NotFound => "NotFound",
            Self::Unauthorized => "Unauthorized",
            Self::InternalServerError => "InternalServerError",

            Self::NoSuchObject => "NoSuchObject",
            Self::NoSuchArtifact => "NoSuchArtifact",
            Self::Conflict(_) => "Conflict",
            Self::TooManyRequests(_) => "TooManyRequests",
            Self::PayloadTooLarge(_) => "PayloadTooLarge",
            Self::QuotaExceeded(_) => "QuotaExceeded",
            Self::RangeNotSatisfiable { .. } => "RangeNotSatisfiable",
            Self::FeatureDisabled => "FeatureDisabled",
            Self::NoSuchCache => "NoSuchCache",
            Self::CacheAlreadyExists => "CacheAlreadyExists",
            Self::InvalidCompressionType { .. } => "InvalidCompressionType",
            Self::IncompleteNar => "IncompleteNar",
            Self::BankError(e) => e.name(),
            Self::DatabaseError(_) => "DatabaseError",
            Self::StorageError(_) => "StorageError",
            Self::ManifestSerializationError(_) => "ManifestSerializationError",
            Self::AccessError(_) => "AccessError",
            Self::RequestError(_) => "RequestError",
        }
    }

    /// Returns a more restricted version of this error for a client without discovery
    /// permissions.
    fn into_no_discovery_permissions(self) -> Self {
        match self {
            Self::NoSuchCache => Self::Unauthorized,
            Self::NoSuchObject => Self::Unauthorized,
            Self::NoSuchArtifact => Self::Unauthorized,
            Self::AccessError(_) => Self::Unauthorized,

            _ => self,
        }
    }

    /// Returns a version of this error for clients.
    fn into_clients(self) -> Self {
        match self {
            Self::AccessError(super::access::Error::NoDiscoveryPermission) => Self::Unauthorized,

            Self::DatabaseError(_) => Self::InternalServerError,
            Self::StorageError(_) => Self::InternalServerError,
            Self::ManifestSerializationError(_) => Self::InternalServerError,

            _ => self,
        }
    }

    fn http_status_code(&self) -> StatusCode {
        match self {
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::InternalServerError => StatusCode::INTERNAL_SERVER_ERROR,

            Self::AccessError(_) => StatusCode::FORBIDDEN,
            Self::NoSuchCache => StatusCode::NOT_FOUND,
            Self::NoSuchObject => StatusCode::NOT_FOUND,
            Self::NoSuchArtifact => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::QuotaExceeded(_) => StatusCode::INSUFFICIENT_STORAGE,
            Self::RangeNotSatisfiable { .. } => StatusCode::RANGE_NOT_SATISFIABLE,
            Self::FeatureDisabled => StatusCode::NOT_FOUND,
            Self::CacheAlreadyExists => StatusCode::CONFLICT,
            Self::IncompleteNar => StatusCode::SERVICE_UNAVAILABLE,
            Self::ManifestSerializationError(_) => StatusCode::BAD_REQUEST,
            Self::RequestError(_) => StatusCode::BAD_REQUEST,
            Self::InvalidCompressionType { .. } => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}
