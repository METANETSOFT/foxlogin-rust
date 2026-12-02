use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A Fox Login end user, as returned by the client and admin APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub region: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub country: String,
    pub status: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub created_at: String,
    pub last_sign_in_at: Option<String>,
}

/// The access/refresh token pair returned by sign-in, sign-up verification and refresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenPair {
    pub session_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: i64,
}

/// A [`TokenPair`] plus the signed-in [`User`], as returned by sign-in and sign-up
/// verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub user: User,
    #[serde(flatten)]
    pub token: TokenPair,
}

/// The result of a sign-in step ([`Client::sign_in`], [`Client::verify_sign_up`],
/// [`Client::sign_in_with_code`], [`Client::confirm_password_reset`]): either the user is
/// signed in, or the account has two-factor authentication on and a second factor is needed —
/// nothing is stored for that case. Finish it with [`Client::verify_mfa`].
///
/// [`Client::sign_in`]: crate::Client::sign_in
/// [`Client::verify_sign_up`]: crate::Client::verify_sign_up
/// [`Client::sign_in_with_code`]: crate::Client::sign_in_with_code
/// [`Client::confirm_password_reset`]: crate::Client::confirm_password_reset
/// [`Client::verify_mfa`]: crate::Client::verify_mfa
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignInResult {
    /// The user is signed in; the session has been stored.
    SignedIn { user: User },
    /// The account has two-factor authentication on. Nothing was stored; call
    /// [`Client::verify_mfa`](crate::Client::verify_mfa) with `mfa_token` and the user's code.
    MfaRequired { mfa_token: String },
}

/// The raw wire shape of a sign-in response: either a [`Session`], or
/// `{"status":"mfa_required","mfa_token":...}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum SignInResponse {
    MfaRequired {
        #[allow(dead_code)]
        status: MfaRequiredStatus,
        mfa_token: String,
    },
    Session(Session),
}

/// Deserializes only from the literal string `"mfa_required"`, so the untagged
/// [`SignInResponse`] enum does not accidentally match a session body.
#[derive(Debug, Clone)]
pub(crate) struct MfaRequiredStatus;

impl<'de> Deserialize<'de> for MfaRequiredStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        if s == "mfa_required" {
            Ok(MfaRequiredStatus)
        } else {
            Err(serde::de::Error::custom("expected status \"mfa_required\""))
        }
    }
}

/// `{"status": "code_sent"}`, returned by [`Client::send_sign_in_code`] and
/// [`Client::start_password_reset`].
///
/// [`Client::send_sign_in_code`]: crate::Client::send_sign_in_code
/// [`Client::start_password_reset`]: crate::Client::start_password_reset
#[derive(Debug, Clone, Deserialize)]
pub struct CodeSentResult {
    pub status: String,
}
