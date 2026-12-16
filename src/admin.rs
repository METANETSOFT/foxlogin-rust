//! The management API client: applications and users, authenticated with a secret key
//! (`sk_live_...`, one application) or an organization API key (`fk_live_...`, all applications).
//! Use it only on the server.

use crate::discovery::{self, Discovery, DiscoveryDocument, RequestOptions, Trust};
use crate::error::Error;
use crate::transport::{call_bytes, decode_json, decode_optional, method_of};
use crate::types::{CountryRestriction, Identifier, IdentifierKind, Labels, Passkey, User};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;

/// The name of [`FoxLoginServer`] in earlier versions; still works.
pub type AdminClient = FoxLoginServer;

/// The name of [`FoxLoginServerBuilder`] in earlier versions; still works.
pub type AdminClientBuilder = FoxLoginServerBuilder;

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

/// Builds an [`FoxLoginServer`]. Created with [`FoxLoginServer::builder`].
pub struct FoxLoginServerBuilder {
    api_key: String,
    base_url: Option<String>,
    discovery_url: Option<String>,
    allowed_hosts: Vec<String>,
    http_client: Option<reqwest::Client>,
}

impl FoxLoginServerBuilder {
    fn new(api_key: impl Into<String>) -> Self {
        Self { api_key: api_key.into(), base_url: None, discovery_url: None, allowed_hosts: Vec::new(), http_client: None }
    }

    /// Overrides the management API host the client starts from (the discovery document is
    /// fetched there, and it is the host used until one is). Used for tests and self-hosting;
    /// its host is trusted in the document. Default: the `FOXLOGIN_BASE_URL` environment
    /// variable when set (and no [`FoxLoginServerBuilder::discovery_url`]), else
    /// `https://api.foxlogin.app`.
    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Where the discovery document is fetched: a base URL (`/.well-known/foxlogin-configuration`
    /// is appended) or the full URL of the document. Default: the base URL.
    pub fn discovery_url(mut self, url: impl Into<String>) -> Self {
        self.discovery_url = Some(url.into());
        self
    }

    /// Lets the discovery document name a host outside `foxlogin.app`: `"api.example.com"`
    /// (https, also names under it) or `"http://localhost"` (plain http only for `localhost` and
    /// `127.0.0.1`, and only when named with `http://`). A document naming any other host is
    /// not used.
    pub fn allowed_host(mut self, entry: impl Into<String>) -> Self {
        self.allowed_hosts.push(entry.into());
        self
    }

    /// Overrides the `reqwest::Client` used for requests.
    pub fn http_client(mut self, http_client: reqwest::Client) -> Self {
        self.http_client = Some(http_client);
        self
    }

    /// Builds the client. Fails with `invalid_api_key` if the key starts with neither `"sk_"`
    /// nor `"fk_"`.
    pub fn build(self) -> Result<FoxLoginServer, Error> {
        if !(self.api_key.starts_with("sk_") || self.api_key.starts_with("fk_")) {
            return Err(Error::local(
                "invalid_api_key",
                "Use a secret key (sk_live_…) or an organization API key (fk_live_…).",
            ));
        }
        // Explicit options win; then FOXLOGIN_BASE_URL (discovery and management calls); then the
        // built-in host.
        let base_url = match self.base_url {
            Some(url) => Some(url),
            None if self.discovery_url.is_none() => discovery::env_base_url(),
            None => None,
        };
        let mut trust = Trust::default();
        if let Some(url) = &base_url {
            trust.allow(url);
        }
        if let Some(url) = &self.discovery_url {
            trust.allow(url);
        }
        for entry in &self.allowed_hosts {
            trust.allow(entry);
        }
        let base = base_url.unwrap_or_else(|| ADMIN_BASE_URL.to_string());
        let base = base.trim_end_matches('/').to_string();
        let http = self.http_client.unwrap_or_default();
        let discovery = Discovery::new(discovery::document_url(self.discovery_url.as_deref().unwrap_or(&base)), http.clone(), trust);
        Ok(FoxLoginServer { base, key: self.api_key, http, discovery })
    }
}

/// The management API client: applications and users. Pass a secret key (`sk_live_...`) for one
/// application, or an organization API key (`fk_live_...`) for all applications. Creating
/// applications needs an organization key. Keep the key on the server; never ship it to a
/// client.
///
/// `FoxLoginServer` is the primary name (in [`crate::server`]); [`AdminClient`] is the name of
/// earlier versions and stays as an alias.
pub struct FoxLoginServer {
    base: String,
    key: String,
    http: reqwest::Client,
    discovery: Discovery,
}

impl FoxLoginServer {
    /// Starts building an admin client with a secret key (`sk_live_...`) or an organization API
    /// key (`fk_live_...`).
    pub fn builder(api_key: impl Into<String>) -> FoxLoginServerBuilder {
        FoxLoginServerBuilder::new(api_key)
    }

    /// Creates the client with default settings. Equivalent to
    /// `FoxLoginServer::builder(key).build()`.
    pub fn new(api_key: impl Into<String>) -> Result<Self, Error> {
        Self::builder(api_key).build()
    }

    fn headers(&self) -> [(&'static str, String); 1] {
        [("Authorization", format!("Bearer {}", self.key))]
    }

    /// The discovery document in use (fetched now if none is held yet). `None` when none could
    /// be fetched; the client then uses its built-in host and paths.
    pub async fn discovery_document(&self) -> Option<DiscoveryDocument> {
        self.discovery.current().await.map(|d| (*d).clone())
    }

    /// Fetches the discovery document now (revalidating the held copy with its `ETag`) and
    /// returns the document in use afterwards.
    pub async fn refresh_discovery(&self) -> Option<DiscoveryDocument> {
        self.discovery.refresh(false).await;
        self.discovery.peek().map(|d| (*d).clone())
    }

    /// The Management API host: the document's `management_api`, else the configured base URL.
    fn host_of(&self, doc: Option<&Arc<DiscoveryDocument>>) -> String {
        doc.map(|d| d.management_api.clone()).unwrap_or_else(|| self.base.clone())
    }

    /// Method and full URL of a management operation.
    async fn url(&self, name: &str, params: &[(&str, &str)]) -> Result<(reqwest::Method, String), Error> {
        let doc = self.discovery.current().await;
        let (op, path) = discovery::resolve(doc.as_deref(), name, params)?;
        Ok((method_of(&op.method), format!("{}{path}", self.host_of(doc.as_ref()))))
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
    ) -> Result<T, Error> {
        let (method, url) = self.url(name, params).await?;
        decode_json(&call_bytes(&self.http, method, &url, &self.headers(), body).await?)
    }

    /// Sends any operation of the discovery document by its `operationId`
    /// (`"users.sessions.revoke_all"`, `"webhooks.list"`, …), also operations newer than this
    /// SDK, with the key as Bearer token. Returns the JSON answer, `None` for an empty one
    /// (`204`). Errors: `unknown_operation`, `operation_not_callable` (an operation of another
    /// server than the Management API), `invalid_request` (a missing path parameter), and every
    /// error the server answers.
    ///
    /// ```no_run
    /// # async fn run(admin: &foxlogin::FoxLoginServer) -> Result<(), foxlogin::Error> {
    /// let sessions = admin
    ///     .request("users.sessions.list", foxlogin::RequestOptions::new().param("app_id", "app_1").param("user_id", "usr_eu_1"))
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn request(&self, operation: &str, options: RequestOptions) -> Result<Option<serde_json::Value>, Error> {
        let doc = self.discovery.current().await;
        let (op, path) = discovery::resolve(doc.as_deref(), operation, &options.param_refs())?;
        if op.server != "management" {
            return Err(discovery::not_callable(operation, &op.server, "the management client"));
        }
        let url = discovery::with_query(&format!("{}{path}", self.host_of(doc.as_ref())), &options.query)?;
        let bytes = call_bytes(&self.http, method_of(&op.method), &url, &self.headers(), options.body.as_ref()).await?;
        decode_optional(&bytes)
    }

    /// Creates a new application. `token_alg` (`"EdDSA"`, the default, or `"ML-DSA-44"`) is
    /// sent only when set.
    pub async fn create_application(&self, input: CreateApplicationInput) -> Result<Application, Error> {
        let mut body = json!({
            "name": input.name,
            "region": input.region,
            "sector": input.sector,
            "user_countries": input.user_countries,
            "country_restriction": input.country_restriction,
        });
        set_opt(&mut body, "token_alg", input.token_alg);
        self.call(op!("applications.create"), &[], Some(&body)).await
    }

    /// Changes an application's settings (`PATCH /v1/applications/{app_id}`); only the fields
    /// you set are sent. Turning `sign_in.username` on needs the `username` user field on,
    /// else the API answers `400 username_field_off`.
    ///
    /// ```no_run
    /// # async fn run(admin: &foxlogin::FoxLoginServer) -> Result<(), foxlogin::Error> {
    /// admin
    ///     .update_application("app_123", foxlogin::UpdateApplicationInput {
    ///         sign_in: Some(foxlogin::UpdateSignInSettings { username: Some(true), ..Default::default() }),
    ///         block_disposable_email: Some(true),
    ///         ..Default::default()
    ///     })
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn update_application(&self, app_id: &str, input: UpdateApplicationInput) -> Result<Application, Error> {
        let body = serde_json::to_value(&input).unwrap_or_else(|_| json!({}));
        self.call(op!("applications.update"), &[("app_id", app_id)], Some(&body)).await
    }

    /// Asks Fox Login to verify a session token of the application
    /// (`POST /v1/applications/{app_id}/tokens/verify`, scope `users:read`): `Ok` with the
    /// algorithm and the claims when it is valid, an [`Error`] with `status == 401` when it is
    /// not.
    ///
    /// **Server only.** The API refuses it with `403 secret_key_in_browser` when the request
    /// carries `Origin` or `Sec-Fetch-Site`; never call it from a browser or app. Local
    /// [`verify_token`](crate::verify_token) (feature `server`, EdDSA and ML-DSA-44) stays the
    /// default: this is a fallback for platforms that cannot check an algorithm themselves. It
    /// does not check session revocation, same as local verification.
    pub async fn verify_token(&self, app_id: &str, token: &str) -> Result<TokenVerification, Error> {
        self.call(op!("applications.tokens.verify"), &[("app_id", app_id)], Some(&json!({ "token": token }))).await
    }

    /// The claim link of an organization an AI agent opened over MCP (organization API key
    /// only): give `claim_url` to the person who should own it. `409 already_claimed` once
    /// claimed, `404 not_agent_account` for other organizations.
    pub async fn organization_claim_link(&self) -> Result<ClaimLink, Error> {
        self.call(op!("organization.claim_link"), &[], None).await
    }

    /// Lists the applications the key reaches: all of them with an organization API key, only its
    /// own application with a secret key.
    pub async fn list_applications(&self) -> Result<Vec<Application>, Error> {
        #[derive(Deserialize)]
        struct Listing {
            data: Vec<Application>,
        }
        let listing: Listing = self.call(op!("applications.list"), &[], None).await?;
        Ok(listing.data)
    }

    /// Fetches one application by id.
    pub async fn get_application(&self, app_id: &str) -> Result<Application, Error> {
        self.call(op!("applications.get"), &[("app_id", app_id)], None).await
    }

    /// Creates a user directly (no verification email) with at least one identifier: `email`,
    /// `phone` (E.164) and/or `username`, of the kinds the application uses. On a duplicate
    /// email, returns an [`Error`] with `code == "email_exists"` and `details["user_id"]` set to
    /// the existing user's id; a taken phone or username answers `409 identifier_taken` (also
    /// with `details["user_id"]`). Without any identifier: `400 missing_identifier`.
    pub async fn create_user(&self, app_id: &str, input: CreateUserInput) -> Result<User, Error> {
        let mut body = json!({
            "country": input.country,
            "name": input.name,
            "labels": input.labels,
            "password": input.password,
            "email_verified": input.email_verified,
        });
        set_opt(&mut body, "email", input.email);
        set_opt(&mut body, "phone", input.phone);
        set_opt(&mut body, "username", input.username);
        if input.phone_verified {
            body["phone_verified"] = json!(true);
        }
        set_opt(&mut body, "profile", input.profile);
        self.call(op!("users.create"), &[("app_id", app_id)], Some(&body)).await
    }

    /// Lists the application's users, newest first (`GET /v1/applications/{app_id}/users`),
    /// with the filters set in `input` (for example `email_verified: Some(false)` or
    /// `phone_verified: Some(false)` for users who have not verified their email / phone).
    pub async fn list_users(&self, app_id: &str, input: ListUsersInput) -> Result<UserList, Error> {
        let mut query: Vec<(String, String)> = Vec::new();
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                query.push((k.to_string(), v));
            }
        };
        put("q", input.q);
        put("email", input.email);
        put("status", input.status);
        put("region", input.region);
        put("country", input.country);
        put("mfa", input.mfa);
        put("email_verified", input.email_verified.map(|b| b.to_string()));
        put("phone_verified", input.phone_verified.map(|b| b.to_string()));
        put("active_since", input.active_since);
        put("created_since", input.created_since);
        put("sort", input.sort);
        put("count", input.count.then(|| "true".to_string()));
        put("limit", input.limit.map(|l| l.to_string()));
        put("cursor", input.cursor);
        for label in input.labels {
            query.push(("label".to_string(), label));
        }
        let (method, url) = self.url(op!("users.list"), &[("app_id", app_id)]).await?;
        let url = discovery::with_query(&url, &query)?;
        decode_json(&call_bytes(&self.http, method, &url, &self.headers(), None).await?)
    }

    /// Replaces all of a user's labels (`PUT …/users/{user_id}/labels`; `{}` removes them) and
    /// returns the labels as stored. End users cannot pick labels at sign-up any more: to let
    /// them choose, show the choices in your app and call this from your backend.
    pub async fn set_labels(&self, app_id: &str, user_id: &str, labels: &Labels) -> Result<Labels, Error> {
        let answer: serde_json::Value =
            self.call(op!("users.labels.set"), &[("app_id", app_id), ("user_id", user_id)], Some(&json!(labels))).await?;
        // The stored labels; a user (or `{labels: …}`) holding them is read too.
        if let Ok(labels) = serde_json::from_value::<Labels>(answer.clone()) {
            return Ok(labels);
        }
        serde_json::from_value(answer.get("labels").cloned().unwrap_or_default())
            .map_err(|e| Error::local("invalid_response", format!("could not decode response: {e}")))
    }

    /// A user's identifiers (email, phone, username), primary first.
    pub async fn list_user_identifiers(&self, app_id: &str, user_id: &str) -> Result<Vec<Identifier>, Error> {
        #[derive(Deserialize)]
        struct Listing {
            #[serde(default, alias = "data")]
            identifiers: Vec<Identifier>,
        }
        let listing: Listing = self.call(op!("users.identifiers.list"), &[("app_id", app_id), ("user_id", user_id)], None).await?;
        Ok(listing.identifiers)
    }

    /// Adds an identifier to a user. Owner-set values start unverified (`source: "owner"`);
    /// the user's existing channels are notified. A dashboard Support member's key gets
    /// [`IdentifierWriteResult::ApprovalRequested`] (`202`) instead. Errors: `409
    /// identifier_taken`, `402 plan_limit`, `400 invalid_email` / `invalid_phone` /
    /// `invalid_username`.
    pub async fn add_user_identifier(
        &self,
        app_id: &str,
        user_id: &str,
        input: AddIdentifierInput,
    ) -> Result<IdentifierWriteResult, Error> {
        let mut body = json!({ "kind": input.kind, "value": input.value });
        set_opt(&mut body, "verified", input.verified);
        set_opt(&mut body, "primary", input.primary);
        self.identifier_write(op!("users.identifiers.create"), &[("app_id", app_id), ("user_id", user_id)], Some(&body)).await
    }

    /// Changes an identifier of a user (its value, or makes it primary). Like
    /// [`FoxLoginServer::add_user_identifier`].
    pub async fn update_user_identifier(
        &self,
        app_id: &str,
        user_id: &str,
        identifier_id: &str,
        input: UpdateIdentifierInput,
    ) -> Result<IdentifierWriteResult, Error> {
        let mut body = json!({});
        set_opt(&mut body, "value", input.value);
        set_opt(&mut body, "verified", input.verified);
        set_opt(&mut body, "primary", input.primary);
        let params = [("app_id", app_id), ("user_id", user_id), ("identifier_id", identifier_id)];
        self.identifier_write(op!("users.identifiers.update"), &params, Some(&body)).await
    }

    /// Removes an identifier of a user. `409 last_identifier` / `required_identifier` when it is
    /// the last one (of a required kind).
    pub async fn delete_user_identifier(&self, app_id: &str, user_id: &str, identifier_id: &str) -> Result<IdentifierWriteResult, Error> {
        let params = [("app_id", app_id), ("user_id", user_id), ("identifier_id", identifier_id)];
        self.identifier_write(op!("users.identifiers.delete"), &params, None).await
    }

    /// Unfreezes a user's identifiers after a dispute.
    pub async fn unfreeze_user(&self, app_id: &str, user_id: &str) -> Result<IdentifierWriteResult, Error> {
        self.identifier_write(op!("users.unfreeze"), &[("app_id", app_id), ("user_id", user_id)], Some(&json!({}))).await
    }

    async fn identifier_write(
        &self,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
    ) -> Result<IdentifierWriteResult, Error> {
        let (method, url) = self.url(name, params).await?;
        let answer = decode_optional(&call_bytes(&self.http, method, &url, &self.headers(), body).await?)?;
        IdentifierWriteResult::from_answer(answer)
    }

    /// Checks a link token your backend received (magic link, password reset, verification,
    /// invitation) against the account it was sent for (`POST /v1/links/verify`, secret key
    /// only): `valid`, the `user_id` and the `identifier` it was sent to. A link sent to a value
    /// the account no longer has, or to a deleted user, fails with `410 link_stale`; with
    /// `expect_email` / `expect_user_id`, a link of another value or user too.
    pub async fn verify_link(&self, token: &str, options: VerifyLinkOptions) -> Result<LinkVerification, Error> {
        let mut body = json!({ "token": token });
        set_opt(&mut body, "expect_email", options.expect_email);
        set_opt(&mut body, "expect_user_id", options.expect_user_id);
        self.call(op!("links.verify"), &[], Some(&body)).await
    }

    /// Fetches one user by id.
    pub async fn get_user(&self, app_id: &str, user_id: &str) -> Result<User, Error> {
        self.call(op!("users.get"), &[("app_id", app_id), ("user_id", user_id)], None).await
    }

    /// Fetches up to 100 users by id in one call, across regions. Ids that belong to no user of
    /// the application are in `not_found`; `partial` is true when a region could not be asked
    /// (`regions_unavailable`).
    pub async fn batch_users(&self, app_id: &str, ids: &[&str]) -> Result<UserBatch, Error> {
        self.call(op!("users.batch"), &[("app_id", app_id)], Some(&json!({ "ids": ids }))).await
    }

    /// The passkeys of a user.
    pub async fn list_user_passkeys(&self, app_id: &str, user_id: &str) -> Result<Vec<Passkey>, Error> {
        #[derive(Deserialize)]
        struct Listing {
            #[serde(default)]
            data: Vec<Passkey>,
        }
        let listing: Listing =
            self.call(op!("users.passkeys.list"), &[("app_id", app_id), ("user_id", user_id)], None).await?;
        Ok(listing.data)
    }

    /// Removes a passkey of a user.
    pub async fn delete_user_passkey(&self, app_id: &str, user_id: &str, passkey_id: &str) -> Result<(), Error> {
        let params = [("app_id", app_id), ("user_id", user_id), ("passkey_id", passkey_id)];
        let (method, url) = self.url(op!("users.passkeys.delete"), &params).await?;
        call_bytes(&self.http, method, &url, &self.headers(), None).await.map(|_| ())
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
        self.call(op!("invitations.create"), &[("app_id", app_id)], Some(&body)).await
    }

    /// Invites many addresses with the same settings. One address failing does not fail the
    /// call: see each item's `status`.
    pub async fn bulk_invitations(&self, app_id: &str, input: BulkInvitationsInput) -> Result<BulkInvitationsResult, Error> {
        let mut body = json!({ "emails": input.emails, "country": input.country });
        set_opt(&mut body, "labels", input.labels);
        set_opt(&mut body, "redirect_url", input.redirect_url);
        set_opt(&mut body, "expires_in_days", input.expires_in_days);
        set_opt(&mut body, "inviter_name", input.inviter_name);
        self.call(op!("invitations.create_bulk"), &[("app_id", app_id)], Some(&body)).await
    }

    /// Lists the application's invitations, newest first.
    pub async fn list_invitations(&self, app_id: &str, input: ListInvitationsInput) -> Result<InvitationList, Error> {
        let (method, url) = self.url(op!("invitations.list"), &[("app_id", app_id)]).await?;
        let mut url = reqwest::Url::parse(&url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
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
        decode_json(&call_bytes(&self.http, method, &url, &self.headers(), None).await?)
    }

    /// Fetches one invitation.
    pub async fn get_invitation(&self, app_id: &str, invitation_id: &str) -> Result<UserInvitation, Error> {
        self.call(op!("invitations.get"), &[("app_id", app_id), ("invitation_id", invitation_id)], None).await
    }

    /// Revokes a pending invitation: its link stops working.
    pub async fn revoke_invitation(&self, app_id: &str, invitation_id: &str) -> Result<UserInvitation, Error> {
        self.call(op!("invitations.revoke"), &[("app_id", app_id), ("invitation_id", invitation_id)], None).await
    }

    /// Sends the invitation email again.
    pub async fn resend_invitation(&self, app_id: &str, invitation_id: &str) -> Result<UserInvitation, Error> {
        self.call(op!("invitations.resend"), &[("app_id", app_id), ("invitation_id", invitation_id)], None).await
    }

    /// The social login providers of an application and their state.
    pub async fn list_providers(&self, app_id: &str) -> Result<Vec<Provider>, Error> {
        #[derive(Deserialize)]
        struct Listing {
            #[serde(default)]
            data: Vec<Provider>,
        }
        let listing: Listing = self.call(op!("applications.providers.list"), &[("app_id", app_id)], None).await?;
        Ok(listing.data)
    }

    /// One provider: `"google"`, `"microsoft"`, `"github"` or `"apple"`.
    pub async fn get_provider(&self, app_id: &str, provider: &str) -> Result<Provider, Error> {
        self.call(op!("applications.providers.get"), &[("app_id", app_id), ("provider", provider)], None).await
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
        self.call(op!("applications.providers.set"), &[("app_id", app_id), ("provider", provider)], Some(&body)).await
    }
}

fn set_opt<T: Serialize>(body: &mut serde_json::Value, key: &str, value: Option<T>) {
    if let Some(v) = value {
        body[key] = json!(v);
    }
}

/// The payload for [`FoxLoginServer::create_application`].
#[derive(Debug, Clone, Default)]
pub struct CreateApplicationInput {
    pub name: String,
    pub region: String, // "EU" or "TR"
    pub sector: Option<String>,
    pub user_countries: Vec<String>,
    pub country_restriction: Option<CountryRestriction>,
    /// The signature algorithm of the application's session tokens: `"EdDSA"` (the default
    /// when `None`) or `"ML-DSA-44"`.
    pub token_alg: Option<String>,
}

/// The payload for [`FoxLoginServer::update_application`] (`ApplicationUpdateInput` of the
/// API): only the fields set are sent. `Option<Option<T>>` fields send `null` for `Some(None)`.
/// The [`serde_json::Value`] fields are sent as given, under the API's names (see the API
/// reference for their keys).
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateApplicationInput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Shown on the application's card; an empty string removes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Must equal the application's entry region (`422 region_immutable`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sector: Option<String>,
    /// `"EdDSA"` or `"ML-DSA-44"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_alg: Option<String>,
    /// `UserFieldsInput`: `{"fields": {...}, "custom": [...]}`; replaces the stored value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_fields: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifiers: Option<UpdateIdentifierSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<UpdateSignInSettings>,
    /// The password policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<UpdatePasswordRules>,
    /// The automatic lock of password sign-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lockout: Option<UpdateLockout>,
    /// How long sessions last.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<UpdateSessionRules>,
    /// Refuse addresses of disposable e-mail services (`400 disposable_email`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_disposable_email: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_reset: Option<UpdatePasswordReset>,
    /// `{"default": url, "providers": {"google": url, ...}}`; `null` or `""` clears one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_in_redirects: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_up: Option<UpdateSignUp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mfa: Option<UpdateMfaSettings>,
    /// Replaces the whole list (at most 20).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_urls: Option<Vec<String>>,
    /// The browser origins allowed to use the publishable key (at most 20). Replaces the list;
    /// an empty list allows every origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_origins: Option<Vec<String>>,
    /// `AppSmsSettings`, merged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sms: Option<serde_json::Value>,
    /// The look of the hosted sign-in pages (`display_name`, `logo_url`, `brand_color`, `theme`,
    /// `terms_url`, `privacy_url`, `support_url`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosted: Option<serde_json::Value>,
    /// `{"mode", "countries", "ip_check"}`; replaces the stored restriction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_restriction: Option<serde_json::Value>,
    /// `{"google": {"enabled", "mode", "client_id", "client_secret"}}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub providers: Option<serde_json::Value>,
    /// `CaptchaInput`, merged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub captcha: Option<serde_json::Value>,
    /// Passkey settings (`enabled`, `rp_id`, `origins`, `hosted_pages`, `android_apps`,
    /// `apple_apps`), merged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<serde_json::Value>,
}

/// Sign-in settings for [`UpdateApplicationInput`], merged into the stored value. At least one
/// way to sign in must stay on (`422 no_sign_in_method`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateSignInSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_code: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_link: Option<bool>,
    /// Let people sign in with their username (needs the `username` user field on).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<bool>,
    /// Chosen when the application is created; another value is `400 immutable_setting`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merge_same_email: Option<bool>,
    /// `"foxlogin"` or `"api"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_delivery: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sms: Option<bool>,
    /// `"foxlogin"` or `"api"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sms_delivery: Option<String>,
}

/// Identifier settings for [`UpdateApplicationInput`]. The `multi_*` options need Pro or higher.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateIdentifierSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multi_email: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multi_phone: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub multi_username: Option<bool>,
    /// Country calling code (digits, e.g. `"90"`); `Some(None)` removes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_calling_code: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_optional: Option<bool>,
}

/// The password policy for [`UpdateApplicationInput`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdatePasswordRules {
    /// 8 to 128.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_digit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_mixed_case: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_symbol: Option<bool>,
    /// Refuse passwords that appeared in a known data breach.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaked_check: Option<bool>,
}

/// The automatic lock of password sign-in for [`UpdateApplicationInput`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateLockout {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// 3 to 20.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u32>,
    /// 1 to 1440.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_minutes: Option<u32>,
    /// 1 to 1440.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_minutes: Option<u32>,
}

/// How long sessions last, for [`UpdateApplicationInput`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateSessionRules {
    /// 60 to 129600.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifetime_minutes: Option<u32>,
    /// 5 to 43200; `Some(None)` sends `null`: no idle timeout.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_timeout_minutes: Option<Option<u32>>,
}

/// Password reset settings for [`UpdateApplicationInput`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdatePasswordReset {
    /// `"code"` or `"link"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// One of `redirect_urls`; `Some(None)` removes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<Option<String>>,
}

/// Sign-up settings for [`UpdateApplicationInput`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateSignUp {
    /// `"public"` or `"invitation_only"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// Two-factor settings for [`UpdateApplicationInput`], merged into the stored value.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateMfaSettings {
    /// `"off"`, `"optional"` or `"required"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_codes: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sms: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<bool>,
}

/// The answer of [`FoxLoginServer::verify_token`] for a valid token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenVerification {
    pub valid: bool,
    /// `"EdDSA"` or `"ML-DSA-44"`.
    pub alg: String,
    /// The token's claims (`iss`, `sub`, `rgn`, `app`, `sid`, `labels`, `iat`, `exp`, ...), as
    /// sent by the API.
    pub claims: serde_json::Value,
}

/// The answer of [`FoxLoginServer::organization_claim_link`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimLink {
    pub claim_url: String,
}

/// The payload for [`FoxLoginServer::create_user`]: at least one of `email`, `phone` and
/// `username`, and the country.
#[derive(Debug, Clone, Default)]
pub struct CreateUserInput {
    pub email: Option<String>,
    /// International format (E.164), e.g. `"+905321234567"`.
    pub phone: Option<String>,
    pub username: Option<String>,
    pub country: String,
    pub name: Option<String>,
    pub labels: Labels,
    pub password: Option<String>,
    /// You proved the email address yourself.
    pub email_verified: bool,
    /// You proved the phone number yourself.
    pub phone_verified: bool,
    /// Values of the application's user fields.
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
}

/// Filters for [`FoxLoginServer::list_users`]. All optional.
#[derive(Debug, Clone, Default)]
pub struct ListUsersInput {
    /// Part of an email or name, or a full user id.
    pub q: Option<String>,
    /// Exact email (case and accents ignored).
    pub email: Option<String>,
    /// `"active"`, `"locked"` or `"banned"`.
    pub status: Option<String>,
    /// `key:value` labels the user must have (each one is a `label` parameter).
    pub labels: Vec<String>,
    /// Regions, comma-separated (`"EU,TR"`).
    pub region: Option<String>,
    /// Countries, comma-separated.
    pub country: Option<String>,
    /// `"enabled"` or `"disabled"`.
    pub mfa: Option<String>,
    pub email_verified: Option<bool>,
    pub phone_verified: Option<bool>,
    pub active_since: Option<String>,
    pub created_since: Option<String>,
    /// `created_at`, `-created_at` (default), `last_sign_in_at`, `-last_sign_in_at`, `name`, `-name`.
    pub sort: Option<String>,
    /// Also return `total`.
    pub count: bool,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// One page of [`FoxLoginServer::list_users`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserList {
    #[serde(default)]
    pub data: Vec<User>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub total: Option<i64>,
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub regions_unavailable: Vec<String>,
}

/// The payload for [`FoxLoginServer::add_user_identifier`].
#[derive(Debug, Clone)]
pub struct AddIdentifierInput {
    pub kind: IdentifierKind,
    pub value: String,
    /// Sent only when set.
    pub verified: Option<bool>,
    /// Make it the user's primary value of its kind. Sent only when set.
    pub primary: Option<bool>,
}

/// The payload for [`FoxLoginServer::update_user_identifier`]: only the fields set are sent.
#[derive(Debug, Clone, Default)]
pub struct UpdateIdentifierInput {
    pub value: Option<String>,
    pub verified: Option<bool>,
    pub primary: Option<bool>,
}

/// What an owner identifier call did.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum IdentifierWriteResult {
    /// Done; what the server sent back (fields it did not send are empty).
    Applied(ManagedIdentifierUpdate),
    /// `202 {status: "approval_requested", request}`: a dashboard Support member's call waits for
    /// an owner or admin to approve it.
    ApprovalRequested(ApprovalRequest),
}

impl IdentifierWriteResult {
    fn from_answer(answer: Option<serde_json::Value>) -> Result<Self, Error> {
        let decode_err = |e: serde_json::Error| Error::local("invalid_response", format!("could not decode response: {e}"));
        let Some(mut v) = answer else { return Ok(Self::Applied(ManagedIdentifierUpdate::default())) };
        if v.get("status").and_then(|s| s.as_str()) == Some("approval_requested") {
            let request = v.get_mut("request").map(serde_json::Value::take).unwrap_or_else(|| json!({}));
            return serde_json::from_value(request).map(Self::ApprovalRequested).map_err(decode_err);
        }
        // A bare identifier or a bare user is read into its field.
        if v.get("kind").is_some() && v.get("value").is_some() {
            return serde_json::from_value(v)
                .map(|i| Self::Applied(ManagedIdentifierUpdate { identifier: Some(i), ..Default::default() }))
                .map_err(decode_err);
        }
        if v.get("id").is_some() && v.get("country").is_some() {
            return serde_json::from_value(v)
                .map(|u| Self::Applied(ManagedIdentifierUpdate { user: Some(u), ..Default::default() }))
                .map_err(decode_err);
        }
        serde_json::from_value(v).map(Self::Applied).map_err(decode_err)
    }
}

/// The answer of an applied owner identifier call.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManagedIdentifierUpdate {
    #[serde(default)]
    pub user: Option<User>,
    #[serde(default)]
    pub identifier: Option<Identifier>,
    #[serde(default)]
    pub identifiers: Vec<Identifier>,
}

/// An approval request created by a dashboard Support member's call: owners and admins approve
/// or reject it (expires after 7 days).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApprovalRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub status: String,
    /// Every other field the server sent (action, user, expiry, ...).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Options of [`FoxLoginServer::verify_link`].
#[derive(Debug, Clone, Default)]
pub struct VerifyLinkOptions {
    /// The link must have been sent to this email address.
    pub expect_email: Option<String>,
    /// The link must belong to this user.
    pub expect_user_id: Option<String>,
}

/// The answer of [`FoxLoginServer::verify_link`] for a usable link.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkVerification {
    pub valid: bool,
    #[serde(default)]
    pub user_id: Option<String>,
    /// The identifier the link was sent to, as the server describes it.
    #[serde(default)]
    pub identifier: Option<serde_json::Value>,
}

/// The answer of [`FoxLoginServer::batch_users`].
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
    pub labels: Labels,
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

/// The payload for [`FoxLoginServer::create_invitation`]. Only `email` and `country` are
/// required.
#[derive(Debug, Clone, Default)]
pub struct CreateInvitationInput {
    pub email: String,
    pub country: String,
    pub name: Option<String>,
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
    pub labels: Option<Labels>,
    /// The page of yours the invitation link opens; it gets the `fit_…` token.
    pub redirect_url: Option<String>,
    pub expires_in_days: Option<u32>,
    pub inviter_name: Option<String>,
}

/// The payload for [`FoxLoginServer::bulk_invitations`].
#[derive(Debug, Clone, Default)]
pub struct BulkInvitationsInput {
    pub emails: Vec<String>,
    pub country: String,
    pub labels: Option<Labels>,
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

/// The answer of [`FoxLoginServer::bulk_invitations`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkInvitationsResult {
    #[serde(default)]
    pub data: Vec<BulkInvitationItem>,
    #[serde(default)]
    pub created: i64,
    #[serde(default)]
    pub failed: i64,
}

/// Filters for [`FoxLoginServer::list_invitations`]. All optional.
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

/// The payload for [`FoxLoginServer::update_provider`]. `None` leaves a value as it is.
#[derive(Debug, Clone, Default)]
pub struct UpdateProviderInput {
    pub enabled: Option<bool>,
    /// `"platform"` or `"custom"`.
    pub mode: Option<String>,
    pub credentials: Option<ProviderCredentials>,
}
