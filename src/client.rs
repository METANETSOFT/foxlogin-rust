//! The all-in-one end-user client of earlier versions (cargo feature `client`, on by default):
//! the core [`FoxLoginFrontend`] with every feature unit as a method. New code can import only
//! what it uses from [`crate::frontend`] instead.

use crate::error::Error;
use crate::frontend::hosted::{self, HostedRedirectInput, HostedSignInUrlInput};
use crate::frontend::invitations::{self, AcceptInvitationInput};
use crate::frontend::magic_link;
use crate::frontend::mfa::{self, StepUpInput};
use crate::frontend::passkeys;
use crate::frontend::sms;
use crate::frontend::social::{self, CompleteGoogleSignUpInput, OAuthSignInUrlInput};
use crate::frontend::{FoxLoginFrontend, FoxLoginFrontendBuilder, MemoryStorage, SessionStorage};
use crate::types::{
    CodeSentResult, GoogleRedirect, InvitationInfo, Passkey, PasskeyChallenge, SignInResult, SmsMfaEnabled, StepUpResult,
    TotpEnabled, TotpSetup, User,
};
use serde_json::Value;
use std::collections::HashMap;
use std::ops::Deref;

/// Builds a [`Client`]. Created with [`Client::builder`]. The same options as
/// [`FoxLoginFrontendBuilder`].
pub struct ClientBuilder<S: SessionStorage = MemoryStorage>(FoxLoginFrontendBuilder<S>);

impl<S: SessionStorage> ClientBuilder<S> {
    /// See [`FoxLoginFrontendBuilder::base_url`].
    pub fn base_url(self, base_url: impl Into<String>) -> Self {
        Self(self.0.base_url(base_url))
    }

    /// See [`FoxLoginFrontendBuilder::region_host`].
    pub fn region_host(self, region: impl AsRef<str>, host: impl AsRef<str>) -> Self {
        Self(self.0.region_host(region, host))
    }

    /// See [`FoxLoginFrontendBuilder::discovery_url`].
    pub fn discovery_url(self, url: impl Into<String>) -> Self {
        Self(self.0.discovery_url(url))
    }

    /// See [`FoxLoginFrontendBuilder::allowed_host`].
    pub fn allowed_host(self, entry: impl Into<String>) -> Self {
        Self(self.0.allowed_host(entry))
    }

    /// Overrides the `reqwest::Client` used for requests.
    pub fn http_client(self, http_client: reqwest::Client) -> Self {
        Self(self.0.http_client(http_client))
    }

    /// Overrides where the session is persisted. Defaults to [`MemoryStorage`].
    pub fn storage<S2: SessionStorage>(self, storage: S2) -> ClientBuilder<S2> {
        ClientBuilder(self.0.storage(storage))
    }

    /// Builds the client. Fails if the publishable key does not look like
    /// `pk_live_<region>_...`.
    pub fn build(self) -> Result<Client<S>, Error> {
        self.0.build().map(Client)
    }
}

/// The end-user client with every feature: sign-up, sign-in, sessions (the core,
/// [`FoxLoginFrontend`], reached through `Deref`) plus social sign-in, magic links, passkeys,
/// MFA, SMS, hosted pages and invitations as methods. One instance per application.
///
/// ```no_run
/// # async fn run() -> Result<(), foxlogin::Error> {
/// let client = foxlogin::Client::builder("pk_live_eu_abc123").build()?;
/// client.sign_up(foxlogin::SignUpInput {
///     email: Some("a@b.com".into()), password: Some("s3cret!".into()), country: "DE".into(), ..Default::default()
/// }).await?;
/// match client.verify_sign_up("a@b.com", "123456").await? {
///     foxlogin::SignInResult::SignedIn { user } => println!("signed in as {}", user.id),
///     foxlogin::SignInResult::MfaRequired { mfa_token, .. } => {
///         // ask the user for a TOTP code, then:
///         client.verify_mfa(&mfa_token, "123456").await?;
///     }
///     foxlogin::SignInResult::MfaSetupRequired { mfa_token, .. } => {
///         // show the QR code from client.setup_totp(Some(&mfa_token)), then:
///         client.enable_totp("123456", Some(&mfa_token)).await?;
///     }
///     foxlogin::SignInResult::Requirements(req) => {
///         // fill req.details (profile, identifiers), then:
///         client.complete_requirements().await?;
///     }
/// }
/// let token = client.get_token().await?; // send to your backend as Bearer
/// # Ok(())
/// # }
/// ```
pub struct Client<S: SessionStorage = MemoryStorage>(FoxLoginFrontend<S>);

impl Client<MemoryStorage> {
    /// Starts building a client with in-memory storage.
    pub fn builder(publishable_key: impl Into<String>) -> ClientBuilder<MemoryStorage> {
        ClientBuilder(FoxLoginFrontend::builder(publishable_key))
    }

    /// Creates a client with the default (in-memory) storage. Equivalent to
    /// `Client::builder(key).build()`.
    pub fn new(publishable_key: impl Into<String>) -> Result<Self, Error> {
        Self::builder(publishable_key).build()
    }
}

impl<S: SessionStorage> Deref for Client<S> {
    type Target = FoxLoginFrontend<S>;

    fn deref(&self) -> &FoxLoginFrontend<S> {
        &self.0
    }
}

impl<S: SessionStorage> AsRef<FoxLoginFrontend<S>> for Client<S> {
    fn as_ref(&self) -> &FoxLoginFrontend<S> {
        &self.0
    }
}

impl<S: SessionStorage> From<FoxLoginFrontend<S>> for Client<S> {
    fn from(core: FoxLoginFrontend<S>) -> Self {
        Self(core)
    }
}

impl<S: SessionStorage> Client<S> {
    /// The core client, for the feature functions of [`crate::frontend`].
    pub fn frontend(&self) -> &FoxLoginFrontend<S> {
        &self.0
    }

    /// Unwraps the core client.
    pub fn into_frontend(self) -> FoxLoginFrontend<S> {
        self.0
    }

    // ---- social ----

    /// See [`social::google_sign_in_url`].
    pub fn google_sign_in_url(&self, redirect_uri: &str, state: Option<&str>, country: Option<&str>) -> String {
        social::google_sign_in_url(&self.0, redirect_uri, state, country)
    }

    /// See [`social::oauth_sign_in_url`].
    pub fn oauth_sign_in_url(&self, input: &OAuthSignInUrlInput) -> Result<String, Error> {
        social::oauth_sign_in_url(&self.0, input)
    }

    /// See [`social::google_sign_in_url_with_challenge`].
    pub fn google_sign_in_url_with_challenge(&self, redirect_uri: &str, state: &str, code_challenge: &str, country: Option<&str>) -> String {
        social::google_sign_in_url_with_challenge(&self.0, redirect_uri, state, code_challenge, country)
    }

    /// See [`social::oauth_sign_in_url_with_challenge`].
    pub fn oauth_sign_in_url_with_challenge(&self, input: &OAuthSignInUrlInput, code_challenge: &str) -> Result<String, Error> {
        social::oauth_sign_in_url_with_challenge(&self.0, input, code_challenge)
    }

    /// See [`social::exchange_google_code_with_verifier`].
    pub async fn exchange_google_code_with_verifier(&self, code: &str, region: Option<&str>, code_verifier: &str) -> Result<SignInResult, Error> {
        social::exchange_google_code_with_verifier(&self.0, code, region, code_verifier).await
    }

    /// See [`social::handle_redirect_with_verifier`]; a magic link's return is handled as by
    /// [`magic_link::handle_magic_link_redirect`].
    pub async fn handle_redirect_with_verifier(&self, url: &str, expected_state: &str, code_verifier: &str) -> Result<Option<GoogleRedirect>, Error> {
        let u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
        if u.query_pairs().any(|(k, v)| k == "fox_magic" && !v.is_empty()) {
            return Ok(magic_link::handle_magic_link_redirect(&self.0, url).await?.map(GoogleRedirect::SignIn));
        }
        social::handle_redirect_with_verifier(&self.0, url, expected_state, code_verifier).await
    }

    /// See [`social::exchange_google_code`].
    pub async fn exchange_google_code(&self, code: &str, region: Option<&str>) -> Result<SignInResult, Error> {
        social::exchange_google_code(&self.0, code, region).await
    }

    /// Call on the page a social sign-in or a magic link returns to, with its full URL: a magic
    /// link (`fox_magic`) signs in like [`magic_link::handle_magic_link_redirect`], with the
    /// verifier [`Client::send_magic_link`] stored (`expected_state` is not used), everything else
    /// is handled like [`social::handle_redirect`]. `Ok(None)` when the URL is neither. An
    /// application that keeps the verifier itself calls
    /// [`Client::handle_magic_link_redirect_with_verifier`].
    pub async fn handle_redirect(&self, url: &str, expected_state: Option<&str>) -> Result<Option<GoogleRedirect>, Error> {
        let u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        if q.get("fox_magic").is_some_and(|m| !m.is_empty()) {
            return Ok(magic_link::handle_magic_link_redirect(&self.0, url).await?.map(GoogleRedirect::SignIn));
        }
        social::handle_redirect(&self.0, url, expected_state).await
    }

    /// See [`social::complete_google_sign_up`].
    pub async fn complete_google_sign_up(&self, input: CompleteGoogleSignUpInput) -> Result<SignInResult, Error> {
        social::complete_google_sign_up(&self.0, input).await
    }

    // ---- magic links ----

    /// See [`magic_link::send_magic_link`].
    pub async fn send_magic_link(&self, email: &str, redirect_uri: &str) -> Result<CodeSentResult, Error> {
        magic_link::send_magic_link(&self.0, email, redirect_uri).await
    }

    /// See [`magic_link::send_magic_link_with_challenge`].
    pub async fn send_magic_link_with_challenge(&self, email: &str, redirect_uri: &str, code_challenge: &str) -> Result<CodeSentResult, Error> {
        magic_link::send_magic_link_with_challenge(&self.0, email, redirect_uri, code_challenge).await
    }

    /// See [`magic_link::sign_in_with_magic_link`].
    pub async fn sign_in_with_magic_link(&self, token: &str, region: Option<&str>) -> Result<SignInResult, Error> {
        magic_link::sign_in_with_magic_link(&self.0, token, region).await
    }

    /// See [`magic_link::sign_in_with_magic_link_with_verifier`].
    pub async fn sign_in_with_magic_link_with_verifier(&self, token: &str, region: Option<&str>, code_verifier: &str) -> Result<SignInResult, Error> {
        magic_link::sign_in_with_magic_link_with_verifier(&self.0, token, region, code_verifier).await
    }

    /// See [`magic_link::sign_in_with_magic_link_code`].
    pub async fn sign_in_with_magic_link_code(&self, email: &str, code: &str) -> Result<SignInResult, Error> {
        magic_link::sign_in_with_magic_link_code(&self.0, email, code).await
    }

    /// See [`magic_link::sign_in_with_magic_link_code_with_verifier`].
    pub async fn sign_in_with_magic_link_code_with_verifier(&self, email: &str, code: &str, code_verifier: &str) -> Result<SignInResult, Error> {
        magic_link::sign_in_with_magic_link_code_with_verifier(&self.0, email, code, code_verifier).await
    }

    /// See [`magic_link::handle_magic_link_redirect`].
    pub async fn handle_magic_link_redirect(&self, url: &str) -> Result<Option<SignInResult>, Error> {
        magic_link::handle_magic_link_redirect(&self.0, url).await
    }

    /// See [`magic_link::handle_magic_link_redirect_with_verifier`].
    pub async fn handle_magic_link_redirect_with_verifier(&self, url: &str, code_verifier: &str) -> Result<Option<SignInResult>, Error> {
        magic_link::handle_magic_link_redirect_with_verifier(&self.0, url, code_verifier).await
    }

    // ---- passkeys ----

    /// See [`passkeys::start_passkey_registration`].
    pub async fn start_passkey_registration(&self) -> Result<PasskeyChallenge, Error> {
        passkeys::start_passkey_registration(&self.0).await
    }

    /// See [`passkeys::finish_passkey_registration`].
    pub async fn finish_passkey_registration(&self, passkey_token: &str, credential: Value, name: Option<&str>) -> Result<Passkey, Error> {
        passkeys::finish_passkey_registration(&self.0, passkey_token, credential, name).await
    }

    /// See [`passkeys::list_passkeys`].
    pub async fn list_passkeys(&self) -> Result<Vec<Passkey>, Error> {
        passkeys::list_passkeys(&self.0).await
    }

    /// See [`passkeys::rename_passkey`].
    pub async fn rename_passkey(&self, id: &str, name: &str) -> Result<Passkey, Error> {
        passkeys::rename_passkey(&self.0, id, name).await
    }

    /// See [`passkeys::delete_passkey`].
    pub async fn delete_passkey(&self, id: &str) -> Result<(), Error> {
        passkeys::delete_passkey(&self.0, id).await
    }

    /// See [`passkeys::start_passkey_sign_in`].
    pub async fn start_passkey_sign_in(&self) -> Result<PasskeyChallenge, Error> {
        passkeys::start_passkey_sign_in(&self.0).await
    }

    /// See [`passkeys::finish_passkey_sign_in`].
    pub async fn finish_passkey_sign_in(&self, passkey_token: &str, credential: Value) -> Result<SignInResult, Error> {
        passkeys::finish_passkey_sign_in(&self.0, passkey_token, credential).await
    }

    /// See [`passkeys::start_passkey_mfa`].
    pub async fn start_passkey_mfa(&self, mfa_token: &str) -> Result<PasskeyChallenge, Error> {
        passkeys::start_passkey_mfa(&self.0, mfa_token).await
    }

    /// See [`passkeys::finish_passkey_mfa`].
    pub async fn finish_passkey_mfa(&self, mfa_token: &str, passkey_token: &str, credential: Value) -> Result<User, Error> {
        passkeys::finish_passkey_mfa(&self.0, mfa_token, passkey_token, credential).await
    }

    // ---- MFA and step-up ----

    /// See [`mfa::setup_totp`].
    pub async fn setup_totp(&self, mfa_token: Option<&str>) -> Result<TotpSetup, Error> {
        mfa::setup_totp(&self.0, mfa_token).await
    }

    /// See [`mfa::enable_totp`].
    pub async fn enable_totp(&self, code: &str, mfa_token: Option<&str>) -> Result<TotpEnabled, Error> {
        mfa::enable_totp(&self.0, code, mfa_token).await
    }

    /// See [`mfa::disable_totp`].
    pub async fn disable_totp(&self, code: &str) -> Result<(), Error> {
        mfa::disable_totp(&self.0, code).await
    }

    /// See [`mfa::send_mfa_sms_code`].
    pub async fn send_mfa_sms_code(&self, mfa_token: &str) -> Result<CodeSentResult, Error> {
        mfa::send_mfa_sms_code(&self.0, mfa_token).await
    }

    /// See [`mfa::setup_sms_mfa`].
    pub async fn setup_sms_mfa(&self, phone: &str, mfa_token: Option<&str>) -> Result<CodeSentResult, Error> {
        mfa::setup_sms_mfa(&self.0, phone, mfa_token).await
    }

    /// See [`mfa::enable_sms_mfa`].
    pub async fn enable_sms_mfa(&self, code: &str, mfa_token: Option<&str>) -> Result<SmsMfaEnabled, Error> {
        mfa::enable_sms_mfa(&self.0, code, mfa_token).await
    }

    /// See [`mfa::send_sms_mfa_code`].
    pub async fn send_sms_mfa_code(&self) -> Result<CodeSentResult, Error> {
        mfa::send_sms_mfa_code(&self.0).await
    }

    /// See [`mfa::remove_sms_mfa`].
    pub async fn remove_sms_mfa(&self, code: &str) -> Result<(), Error> {
        mfa::remove_sms_mfa(&self.0, code).await
    }

    /// See [`mfa::step_up`].
    pub async fn step_up(&self, input: StepUpInput) -> Result<StepUpResult, Error> {
        mfa::step_up(&self.0, input).await
    }

    // ---- SMS sign-in ----

    /// See [`sms::send_sms_code`].
    pub async fn send_sms_code(&self, phone: &str) -> Result<CodeSentResult, Error> {
        sms::send_sms_code(&self.0, phone).await
    }

    /// See [`sms::sign_in_with_sms`].
    pub async fn sign_in_with_sms(&self, phone: &str, code: &str) -> Result<SignInResult, Error> {
        sms::sign_in_with_sms(&self.0, phone, code).await
    }

    // ---- hosted pages ----

    /// See [`hosted::hosted_sign_in_url`].
    pub fn hosted_sign_in_url(&self, input: &HostedSignInUrlInput) -> Result<String, Error> {
        hosted::hosted_sign_in_url(&self.0, input)
    }

    /// See [`hosted::exchange_hosted_code`].
    pub async fn exchange_hosted_code(&self, code: &str, code_verifier: &str, redirect_uri: &str, region: Option<&str>) -> Result<SignInResult, Error> {
        hosted::exchange_hosted_code(&self.0, code, code_verifier, redirect_uri, region).await
    }

    /// See [`hosted::handle_hosted_redirect`].
    pub async fn handle_hosted_redirect(&self, url: &str, kept: &HostedRedirectInput) -> Result<Option<SignInResult>, Error> {
        hosted::handle_hosted_redirect(&self.0, url, kept).await
    }

    /// See [`hosted::hosted_sign_out_url`].
    pub async fn hosted_sign_out_url(&self, redirect_uri: &str, state: Option<&str>, locale: Option<&str>) -> Result<Option<String>, Error> {
        hosted::hosted_sign_out_url(&self.0, redirect_uri, state, locale).await
    }

    // ---- invitations ----

    /// See [`invitations::lookup_invitation`].
    pub async fn lookup_invitation(&self, token: &str) -> Result<InvitationInfo, Error> {
        invitations::lookup_invitation(&self.0, token).await
    }

    /// See [`invitations::accept_invitation`].
    pub async fn accept_invitation(&self, input: AcceptInvitationInput) -> Result<SignInResult, Error> {
        invitations::accept_invitation(&self.0, input).await
    }
}
