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
