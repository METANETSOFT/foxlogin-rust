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

    /// The strings of a list field in [`Error::details`] (for example `details["factors"]` of
    /// a `403 strong_factor_required`, or `details["requirements"]` of a `403
    /// requirements_pending`); empty when there is none.
    pub fn details_strings(&self, key: &str) -> Vec<String> {
        match self.details.get(key) {
            Some(serde_json::Value::Array(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
            _ => Vec::new(),
        }
    }

    /// Whether [`Error::code`] is `code` (one of [`error_codes`] or any other).
    pub fn is(&self, code: &str) -> bool {
        self.code == code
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

/// Stable error codes of the API that programs often branch on, for [`Error::code`] /
/// [`Error::is`]. The server may send other codes too.
pub mod error_codes {
    /// `403`: adding, changing or deleting an identifier needs an authenticator app, a passkey
    /// or recovery codes first; `details["factors"]` lists what the user can enable.
    pub const STRONG_FACTOR_REQUIRED: &str = "strong_factor_required";
    /// `410`: a link (magic link, reset, verification, invitation, dispute) was sent to a value
    /// the account no longer has, or the account is gone. Ask for a new one.
    pub const LINK_STALE: &str = "link_stale";
    /// `400`: the magic link was opened where it was not asked for. Nobody is signed in and the
    /// link stays usable: open it in the browser or app that asked, or enter the code from the
    /// same email there.
    pub const LINK_OTHER_BROWSER: &str = "link_other_browser";
    /// Status `0`, nothing was sent: this client has no live magic-link verifier. It did not ask
    /// for a link, or asked more than 15 minutes ago.
    pub const MAGIC_LINK_NOT_STARTED: &str = "magic_link_not_started";
    /// `403`: the token is a restricted `requirements` token (claim `req`); it is not a sign-in.
    /// `details["requirements"]` says what is still owed.
    pub const REQUIREMENTS_PENDING: &str = "requirements_pending";
    /// `409`: the value belongs to another account.
    pub const IDENTIFIER_TAKEN: &str = "identifier_taken";
    /// `409` (Management API, `PATCH /v1/applications/{app}/users/{user}`): email, phone and
    /// username are changed with the user identifier calls
    /// (`FoxLoginServer::add_user_identifier`, ...; no codes, no 2FA), not with a user update.
    pub const IDENTIFIER_CHANGE_REQUIRED: &str = "identifier_change_required";
    /// `409` (end user, `update_profile`): email, phone and username change through the
    /// identifier change calls with a strong second factor. `details`: `field` (`"email"`,
    /// `"phone"`, `"username"`), `factors` (the strong factors the account has, e.g. `"totp"`,
    /// `"passkey"`, `"recovery_code"`; empty: set one up first) and `steps`
    /// (`["factor", "new_code"]`).
    pub const IDENTIFIER_CHANGE_2FA_REQUIRED: &str = "identifier_change_2fa_required";
    /// `409`: the user's last identifier cannot be deleted.
    pub const LAST_IDENTIFIER: &str = "last_identifier";
    /// `409`: the last value of a kind the application requires cannot be deleted.
    pub const REQUIRED_IDENTIFIER: &str = "required_identifier";
    /// `423`: the account's identifiers are frozen after a disputed change.
    pub const IDENTIFIERS_FROZEN: &str = "identifiers_frozen";
    /// `400`: end users cannot pick labels at sign-up; set them from your backend
    /// (`FoxLoginServer::set_labels`).
    pub const LABELS_NOT_ALLOWED: &str = "labels_not_allowed";
    /// `400`: give at least one identifier (email, phone or username).
    pub const MISSING_IDENTIFIER: &str = "missing_identifier";
    /// `402`: the feature or the number needs a higher plan.
    pub const PLAN_LIMIT: &str = "plan_limit";
    /// `422`: a custom field can be deleted only after it has been off for 30 days.
    pub const CUSTOM_FIELD_NOT_DELETABLE: &str = "custom_field_not_deletable";
    /// `400`: not a valid email address.
    pub const INVALID_EMAIL: &str = "invalid_email";
    /// `400`: not an international phone number such as `+905321234567`.
    pub const INVALID_PHONE: &str = "invalid_phone";
    /// `400`: not a valid username (3 to 32 letters, digits, `_`, `.`, `-`).
    pub const INVALID_USERNAME: &str = "invalid_username";
    /// `401`: `VerifyOptions::application_id` (or `VerifyOptions::multi_app`) was not set
    /// before calling [`crate::verify_token`]. Every application in a region signs with the
    /// same region key, so a valid signature alone never says which application issued a
    /// token (fox-operations#3960).
    pub const MISSING_APPLICATION_ID: &str = "missing_application_id";
}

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
