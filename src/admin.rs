//! The management API client: applications and users, authenticated with a secret key
//! (`sk_live_...`, one application) or an organization API key (`fk_live_...`, all applications).
//! Use it only on the server.

use crate::error::Error;
use crate::transport::{call_json, call_no_content, get_json, post_json};
use crate::types::{CountryRestriction, Passkey, User};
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
    /// The signature algorithm of the application's session tokens: `"EdDSA"` or `"ML-DSA-44"`.
    /// Pin it with [`VerifyOptions::algorithm`](crate::VerifyOptions::algorithm) (feature
    /// `server`). Missing on older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_alg: Option<String>,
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

    fn app_url(&self, app_id: &str, rest: &str) -> String {
        format!("{}/v1/applications/{}{rest}", self.base, encode_path(app_id))
    }

    /// Fetches up to 100 users by id in one call, across regions. Ids that belong to no user of
    /// the application are in `not_found`; `partial` is true when a region could not be asked
    /// (`regions_unavailable`).
    pub async fn batch_users(&self, app_id: &str, ids: &[&str]) -> Result<UserBatch, Error> {
        post_json(&self.http, &self.app_url(app_id, "/users/batch"), &self.headers(), &json!({ "ids": ids })).await
    }

    /// The passkeys of a user.
    pub async fn list_user_passkeys(&self, app_id: &str, user_id: &str) -> Result<Vec<Passkey>, Error> {
        #[derive(Deserialize)]
        struct Listing {
            #[serde(default)]
            data: Vec<Passkey>,
        }
        let listing: Listing =
            get_json(&self.http, &self.app_url(app_id, &format!("/users/{}/passkeys", encode_path(user_id))), &self.headers()).await?;
        Ok(listing.data)
    }

    /// Removes a passkey of a user.
    pub async fn delete_user_passkey(&self, app_id: &str, user_id: &str, passkey_id: &str) -> Result<(), Error> {
        let path = format!("/users/{}/passkeys/{}", encode_path(user_id), encode_path(passkey_id));
        call_no_content(&self.http, reqwest::Method::DELETE, &self.app_url(app_id, &path), &self.headers(), None).await
    }

    /// Invites one person; Fox Login emails the link.
    pub async fn create_invitation(&self, app_id: &str, input: CreateInvitationInput) -> Result<UserInvitation, Error> {
        let mut body = json!({ "email": input.email, "country": input.country });
        set_opt(&mut body, "name", input.name);
        set_opt(&mut body, "profile", input.profile);
        set_opt(&mut body, "labels", input.labels);
        set_opt(&mut body, "redirect_url", input.redirect_url);
        set_opt(&mut body, "expires_in_days", input.expires_in_days);
        set_opt(&mut body, "inviter_name", input.inviter_name);
        post_json(&self.http, &self.app_url(app_id, "/invitations"), &self.headers(), &body).await
    }

    /// Invites many addresses with the same settings. One address failing does not fail the
    /// call: see each item's `status`.
    pub async fn bulk_invitations(&self, app_id: &str, input: BulkInvitationsInput) -> Result<BulkInvitationsResult, Error> {
        let mut body = json!({ "emails": input.emails, "country": input.country });
        set_opt(&mut body, "labels", input.labels);
        set_opt(&mut body, "redirect_url", input.redirect_url);
        set_opt(&mut body, "expires_in_days", input.expires_in_days);
        set_opt(&mut body, "inviter_name", input.inviter_name);
        post_json(&self.http, &self.app_url(app_id, "/invitations/bulk"), &self.headers(), &body).await
    }

    /// Lists the application's invitations, newest first.
    pub async fn list_invitations(&self, app_id: &str, input: ListInvitationsInput) -> Result<InvitationList, Error> {
        let mut url = reqwest::Url::parse(&self.app_url(app_id, "/invitations"))
            .map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
        {
            let mut q = url.query_pairs_mut();
            if let Some(status) = &input.status {
                q.append_pair("status", status);
            }
            if let Some(email) = &input.email {
                q.append_pair("email", email);
            }
            if let Some(limit) = input.limit {
                q.append_pair("limit", &limit.to_string());
            }
            if let Some(cursor) = &input.cursor {
                q.append_pair("cursor", cursor);
            }
        }
        let mut url = String::from(url);
        if url.ends_with('?') {
            url.pop();
        }
        get_json(&self.http, &url, &self.headers()).await
    }

    /// Fetches one invitation.
    pub async fn get_invitation(&self, app_id: &str, invitation_id: &str) -> Result<UserInvitation, Error> {
        get_json(&self.http, &self.app_url(app_id, &format!("/invitations/{}", encode_path(invitation_id))), &self.headers()).await
    }

    /// Revokes a pending invitation: its link stops working.
    pub async fn revoke_invitation(&self, app_id: &str, invitation_id: &str) -> Result<UserInvitation, Error> {
        let url = self.app_url(app_id, &format!("/invitations/{}/revoke", encode_path(invitation_id)));
        call_json(&self.http, reqwest::Method::POST, &url, &self.headers(), None).await
    }

    /// Sends the invitation email again.
    pub async fn resend_invitation(&self, app_id: &str, invitation_id: &str) -> Result<UserInvitation, Error> {
        let url = self.app_url(app_id, &format!("/invitations/{}/resend", encode_path(invitation_id)));
        call_json(&self.http, reqwest::Method::POST, &url, &self.headers(), None).await
    }

    /// The social login providers of an application and their state.
    pub async fn list_providers(&self, app_id: &str) -> Result<Vec<Provider>, Error> {
        #[derive(Deserialize)]
        struct Listing {
            #[serde(default)]
            data: Vec<Provider>,
        }
        let listing: Listing = get_json(&self.http, &self.app_url(app_id, "/providers"), &self.headers()).await?;
        Ok(listing.data)
    }

    /// One provider: `"google"`, `"microsoft"`, `"github"` or `"apple"`.
    pub async fn get_provider(&self, app_id: &str, provider: &str) -> Result<Provider, Error> {
        get_json(&self.http, &self.app_url(app_id, &format!("/providers/{}", encode_path(provider))), &self.headers()).await
    }

    /// Turns a provider on or off and sets its mode (`"platform"`: Fox Login's own app,
    /// `"custom"`: yours, with `credentials`). Secrets are write-only: they are never returned.
    pub async fn update_provider(&self, app_id: &str, provider: &str, input: UpdateProviderInput) -> Result<Provider, Error> {
        let mut body = json!({});
        set_opt(&mut body, "enabled", input.enabled);
        set_opt(&mut body, "mode", input.mode);
        if let Some(c) = input.credentials {
            let mut creds = json!({});
            set_opt(&mut creds, "client_id", c.client_id);
            set_opt(&mut creds, "client_secret", c.client_secret);
            set_opt(&mut creds, "services_id", c.services_id);
            set_opt(&mut creds, "team_id", c.team_id);
            set_opt(&mut creds, "key_id", c.key_id);
            set_opt(&mut creds, "private_key", c.private_key);
            body["credentials"] = creds;
        }
        let url = self.app_url(app_id, &format!("/providers/{}", encode_path(provider)));
        call_json(&self.http, reqwest::Method::PUT, &url, &self.headers(), Some(&body)).await
    }
}

fn set_opt<T: Serialize>(body: &mut serde_json::Value, key: &str, value: Option<T>) {
    if let Some(v) = value {
        body[key] = json!(v);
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

/// The answer of [`AdminClient::batch_users`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserBatch {
    #[serde(default)]
    pub data: Vec<User>,
    /// Ids that belong to no user of the application.
    #[serde(default)]
    pub not_found: Vec<String>,
    /// Regions that could not be asked; `partial` is true then.
    #[serde(default)]
    pub regions_unavailable: Vec<String>,
    #[serde(default)]
    pub partial: bool,
}

/// An invitation for a person to become a user of an application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInvitation {
    pub id: String,
    #[serde(default)]
    pub region: String,
    pub email: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    pub redirect_url: Option<String>,
    #[serde(default)]
    pub inviter_name: Option<String>,
    #[serde(default)]
    pub invited_by: Option<String>,
    /// `"pending"`, `"accepted"`, `"revoked"` or `"expired"`.
    pub status: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub sent_at: Option<String>,
    #[serde(default)]
    pub send_count: i64,
    #[serde(default)]
    pub accepted_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
}

/// The payload for [`AdminClient::create_invitation`]. Only `email` and `country` are
/// required.
#[derive(Debug, Clone, Default)]
pub struct CreateInvitationInput {
    pub email: String,
    pub country: String,
    pub name: Option<String>,
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
    pub labels: Option<BTreeMap<String, String>>,
    /// The page of yours the invitation link opens; it gets the `fit_…` token.
    pub redirect_url: Option<String>,
    pub expires_in_days: Option<u32>,
    pub inviter_name: Option<String>,
}

/// The payload for [`AdminClient::bulk_invitations`].
#[derive(Debug, Clone, Default)]
pub struct BulkInvitationsInput {
    pub emails: Vec<String>,
    pub country: String,
    pub labels: Option<BTreeMap<String, String>>,
    pub redirect_url: Option<String>,
    pub expires_in_days: Option<u32>,
    pub inviter_name: Option<String>,
}

/// Why one address of a bulk invitation failed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkInvitationError {
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub details: serde_json::Map<String, serde_json::Value>,
}

/// The outcome for one address of a bulk invitation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkInvitationItem {
    pub email: String,
    /// `"created"` or `"failed"`.
    pub status: String,
    #[serde(default)]
    pub invitation: Option<UserInvitation>,
    #[serde(default)]
    pub error: Option<BulkInvitationError>,
}

/// The answer of [`AdminClient::bulk_invitations`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkInvitationsResult {
    #[serde(default)]
    pub data: Vec<BulkInvitationItem>,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub failed: i64,
}

/// Filters for [`AdminClient::list_invitations`]. All optional.
#[derive(Debug, Clone, Default)]
pub struct ListInvitationsInput {
    /// `"pending"`, `"accepted"`, `"revoked"` or `"expired"`.
    pub status: Option<String>,
    pub email: Option<String>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// One page of invitations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvitationList {
    #[serde(default)]
    pub data: Vec<UserInvitation>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub regions_unavailable: Vec<String>,
    /// `pending`, `accepted`, `revoked`, `expired`.
    #[serde(default)]
    pub counts: BTreeMap<String, i64>,
}

/// A social login provider of an application. Secrets are never returned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provider {
    /// `"google"`, `"microsoft"`, `"github"` or `"apple"`.
    pub provider: String,
    pub enabled: bool,
    /// `"platform"` or `"custom"`.
    pub mode: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub secret_set: bool,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub key_id: Option<String>,
    /// `"ready"` or `"not_configured"`.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub redirect_url: Option<String>,
    #[serde(default)]
    pub shown_name: Option<String>,
}

/// The credentials of your own app at a provider (mode `"custom"`). Write-only. Apple uses
/// `services_id`, `team_id`, `key_id` and `private_key`; the others `client_id` and
/// `client_secret`.
#[derive(Debug, Clone, Default)]
pub struct ProviderCredentials {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub services_id: Option<String>,
    pub team_id: Option<String>,
    pub key_id: Option<String>,
    pub private_key: Option<String>,
}

/// The payload for [`AdminClient::update_provider`]. `None` leaves a value as it is.
#[derive(Debug, Clone, Default)]
pub struct UpdateProviderInput {
    pub enabled: Option<bool>,
    /// `"platform"` or `"custom"`.
    pub mode: Option<String>,
    pub credentials: Option<ProviderCredentials>,
}
