use serde::Deserialize;
use std::fmt;

/// Returned by every failing Fox Login SDK call. `code` is a stable, machine-readable string
/// meant for programs; `message` is for people.
#[derive(Debug, Clone, Default)]
pub struct Error {
    /// HTTP status code, or 0 for errors that never reached the server (a network failure, or
    /// a locally rejected publishable/API key).
    pub status: u16,
    /// A stable, machine-readable error code such as `"invalid_token"` or `"rate_limited"`.
    pub code: String,
    /// A human-readable description of the error.
    pub message: String,
    /// Whether retrying the same request might succeed.
    pub retryable: bool,
    /// Seconds to wait before retrying, from the `Retry-After` header, when the server sent
    /// one.
    pub retry_after: Option<u64>,
    /// The region the server reported, when it sent one.
    pub region: Option<String>,
    /// Any extra structured data the server attached to the error (for example
    /// `details["user_id"]` on a 409 `email_exists`).
    pub details: serde_json::Map<String, serde_json::Value>,
}

impl Error {
    pub(crate) fn local(code: &str, message: impl Into<String>) -> Self {
        Error {
            status: 0,
            code: code.to_string(),
            message: message.into(),
            retryable: false,
            retry_after: None,
            region: None,
            details: Default::default(),
        }
    }

    pub(crate) fn network(message: impl Into<String>) -> Self {
        Error {
            status: 0,
            code: "network_error".to_string(),
            message: message.into(),
            retryable: true,
            retry_after: None,
            region: None,
            details: Default::default(),
        }
    }

    /// A convenience accessor for a string field in [`Error::details`].
    pub fn details_str(&self, key: &str) -> Option<&str> {
        self.details.get(key).and_then(|v| v.as_str())
    }

    pub(crate) fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.code.is_empty() {
            write!(f, "{}", self.message)
        } else {
            write!(f, "foxlogin: {} ({})", self.message, self.code)
        }
    }
}

impl std::error::Error for Error {}

/// Mirrors the wire format: `{"error": {"code", "message", "region", "retryable", "details"}}`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct ErrorEnvelope {
    #[serde(default)]
    pub error: ErrorBody,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ErrorBody {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    pub details: serde_json::Map<String, serde_json::Value>,
}
