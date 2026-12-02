//! The management API client: applications and users, authenticated with a secret key
//! (`sk_live_...`, one application) or an organization API key (`fk_live_...`, all applications).
//! Use it only on the server.

use crate::error::Error;
use crate::transport::{get_json, post_json};
use crate::types::User;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// The default host for the management API.
pub const ADMIN_BASE_URL: &str = "https://api.foxlogin.app";

/// A Fox Login application (tenant project), as returned by the management API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Application {
    pub id: String,
    pub name: String,
    pub region: String,
    pub multi_region: bool,
    pub block: String,
    pub sector: Option<String>,
    #[serde(default)]
    pub user_countries: Vec<String>,
    pub country_restriction: CountryRestriction,
    pub publishable_key: String,
    pub created_at: String,
}

/// Limits which countries may sign up to an application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountryRestriction {
    pub mode: String, // "all" or "only_listed"
    #[serde(default)]
    pub countries: Vec<String>,
}

/// Builds an [`AdminClient`]. Created with [`AdminClient::builder`].
pub struct AdminClientBuilder {
    api_key: String,
    base_url: Option<String>,
    http_client: Option<reqwest::Client>,
}

impl AdminClientBuilder {
    fn new(api_key: impl Into<String>) -> Self {
        Self { api_key: api_key.into(), base_url: None, http_client: None }
    }

    /// Overrides the management API host. Used for tests and self-hosting.
    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Overrides the `reqwest::Client` used for requests.
    pub fn http_client(mut self, http_client: reqwest::Client) -> Self {
        self.http_client = Some(http_client);
        self
    }

    /// Builds the client. Fails with `invalid_api_key` if the key starts with neither `"sk_"`
    /// nor `"fk_"`.
    pub fn build(self) -> Result<AdminClient, Error> {
        if !(self.api_key.starts_with("sk_") || self.api_key.starts_with("fk_")) {
            return Err(Error::local(
                "invalid_api_key",
                "Use a secret key (sk_live_…) or an organization API key (fk_live_…).",
            ));
        }
        let base = self.base_url.unwrap_or_else(|| ADMIN_BASE_URL.to_string());
        let base = base.trim_end_matches('/').to_string();
        Ok(AdminClient { base, key: self.api_key, http: self.http_client.unwrap_or_default() })
    }
}

/// The management API client: applications and users. Pass a secret key (`sk_live_...`) for one
/// application, or an organization API key (`fk_live_...`) for all applications. Creating
/// applications needs an organization key. Keep the key on the server; never ship it to a
/// client.
pub struct AdminClient {
    base: String,
    key: String,
    http: reqwest::Client,
}

impl AdminClient {
    /// Starts building an admin client with a secret key (`sk_live_...`) or an organization API
    /// key (`fk_live_...`).
    pub fn builder(api_key: impl Into<String>) -> AdminClientBuilder {
        AdminClientBuilder::new(api_key)
    }

    /// Creates the client with default settings. Equivalent to
    /// `AdminClient::builder(key).build()`.
    pub fn new(api_key: impl Into<String>) -> Result<Self, Error> {
        Self::builder(api_key).build()
    }

    fn headers(&self) -> [(&'static str, String); 1] {
        [("Authorization", format!("Bearer {}", self.key))]
    }

    /// Creates a new application.
    pub async fn create_application(&self, input: CreateApplicationInput) -> Result<Application, Error> {
        post_json(
            &self.http,
            &format!("{}/v1/applications", self.base),
            &self.headers(),
            &json!({
                "name": input.name,
                "region": input.region,
                "sector": input.sector,
                "user_countries": input.user_countries,
                "country_restriction": input.country_restriction,
            }),
        )
        .await
    }

    /// Lists the applications the key reaches: all of them with an organization API key, only its
    /// own application with a secret key.
    pub async fn list_applications(&self) -> Result<Vec<Application>, Error> {
        #[derive(Deserialize)]
        struct Listing {
            data: Vec<Application>,
        }
        let listing: Listing = get_json(&self.http, &format!("{}/v1/applications", self.base), &self.headers()).await?;
        Ok(listing.data)
    }

    /// Fetches one application by id.
    pub async fn get_application(&self, app_id: &str) -> Result<Application, Error> {
        get_json(&self.http, &format!("{}/v1/applications/{}", self.base, encode_path(app_id)), &self.headers()).await
    }

    /// Creates a user directly (no verification email). On a duplicate email, returns an
    /// [`Error`] with `code == "email_exists"` and `details["user_id"]` set to the existing
    /// user's id.
    pub async fn create_user(&self, app_id: &str, input: CreateUserInput) -> Result<User, Error> {
        post_json(
            &self.http,
            &format!("{}/v1/applications/{}/users", self.base, encode_path(app_id)),
            &self.headers(),
            &json!({
                "email": input.email,
                "country": input.country,
                "name": input.name,
                "labels": input.labels,
                "password": input.password,
                "email_verified": input.email_verified,
            }),
        )
        .await
    }

    /// Fetches one user by id.
    pub async fn get_user(&self, app_id: &str, user_id: &str) -> Result<User, Error> {
        get_json(
            &self.http,
            &format!("{}/v1/applications/{}/users/{}", self.base, encode_path(app_id), encode_path(user_id)),
            &self.headers(),
        )
        .await
    }
}

/// Percent-encodes a URL path segment (just enough to safely embed an application or user id),
/// without pulling in the `percent-encoding` crate for one function.
fn encode_path(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// The payload for [`AdminClient::create_application`].
#[derive(Debug, Clone)]
pub struct CreateApplicationInput {
    pub name: String,
    pub region: String, // "EU" or "TR"
    pub sector: Option<String>,
    pub user_countries: Vec<String>,
    pub country_restriction: Option<CountryRestriction>,
}

/// The payload for [`AdminClient::create_user`].
#[derive(Debug, Clone, Default)]
pub struct CreateUserInput {
    pub email: String,
    pub country: String,
    pub name: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub password: Option<String>,
    pub email_verified: bool,
}
