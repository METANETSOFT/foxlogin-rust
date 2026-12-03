//! The end-user part of the SDK: sign-up, sign-in and session management, authenticated with a
//! publishable key.

use crate::error::Error;
use crate::transport::{get_json, post_json, post_json_no_content};
use crate::types::{AppConfig, CodeSentResult, Session, SignInResponse, SignInResult, TokenPair, User};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// Extracts the region from a publishable key such as `"pk_live_eu_abc123"` (`"eu"`). Returns
/// an [`Error`] (code `"invalid_publishable_key"`) when the key does not match
/// `pk_(live|test)_<2 lowercase letters>_...`.
pub fn region_from_publishable_key(key: &str) -> Result<String, Error> {
    let after_prefix = key
        .strip_prefix("pk_live_")
        .or_else(|| key.strip_prefix("pk_test_"))
        .ok_or_else(invalid_publishable_key)?;

    let mut chars = after_prefix.chars();
    let region: String = chars.by_ref().take(2).collect();
    let separator = chars.next();

    if region.chars().count() == 2 && region.chars().all(|c| c.is_ascii_lowercase()) && separator == Some('_') {
        Ok(region)
    } else {
        Err(invalid_publishable_key())
    }
}

fn invalid_publishable_key() -> Error {
    Error::local("invalid_publishable_key", "the publishable key must look like pk_live_<region>_...")
}

/// Where the [`Client`] keeps the session (refresh token and user) between runs.
/// Implementations must be safe to share across threads.
#[allow(async_fn_in_trait)]
pub trait SessionStorage: Send + Sync + 'static {
    /// Reads a stored value, or `Ok(None)` when absent.
    async fn get(&self, key: &str) -> Result<Option<String>, Error>;
    /// Writes a value.
    async fn set(&self, key: &str, value: &str) -> Result<(), Error>;
    /// Removes a value. A missing key is not an error.
    async fn remove(&self, key: &str) -> Result<(), Error>;
}

/// Keeps the session in memory only: it is lost when the process exits. The default, and the
/// right choice unless the platform offers durable secure storage (Keychain, Android Keystore,
/// an encrypted file, ...).
#[derive(Debug, Default)]
pub struct MemoryStorage(Mutex<HashMap<String, String>>);

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SessionStorage for MemoryStorage {
    async fn get(&self, key: &str) -> Result<Option<String>, Error> {
        Ok(self.0.lock().await.get(key).cloned())
    }

    async fn set(&self, key: &str, value: &str) -> Result<(), Error> {
        self.0.lock().await.insert(key.to_string(), value.to_string());
        Ok(())
    }

    async fn remove(&self, key: &str) -> Result<(), Error> {
        self.0.lock().await.remove(key);
        Ok(())
    }
}

/// Whether the client is signed in, and as whom. Passed to every listener registered with
/// [`Client::on_change`].
#[derive(Debug, Clone)]
pub struct AuthState {
    pub signed_in: bool,
    pub user: Option<User>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct StoredSession {
    user: User,
    access_token: String,
    refresh_token: String,
    expires_at_unix_ms: i64,
}

fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64
}

type Listener = Box<dyn Fn(AuthState) + Send + Sync>;

/// Builds a [`Client`]. Created with [`Client::builder`].
pub struct ClientBuilder<S: SessionStorage = MemoryStorage> {
    publishable_key: String,
    base_url: Option<String>,
    storage: S,
    http_client: Option<reqwest::Client>,
}

impl ClientBuilder<MemoryStorage> {
    fn new(publishable_key: impl Into<String>) -> Self {
        Self { publishable_key: publishable_key.into(), base_url: None, storage: MemoryStorage::new(), http_client: None }
    }
}

impl<S: SessionStorage> ClientBuilder<S> {
    /// Overrides the region host derived from the publishable key. Used for tests and
    /// self-hosting.
    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Overrides the `reqwest::Client` used for requests.
    pub fn http_client(mut self, http_client: reqwest::Client) -> Self {
        self.http_client = Some(http_client);
        self
    }

    /// Overrides where the session is persisted. Defaults to [`MemoryStorage`].
    pub fn storage<S2: SessionStorage>(self, storage: S2) -> ClientBuilder<S2> {
        ClientBuilder { publishable_key: self.publishable_key, base_url: self.base_url, storage, http_client: self.http_client }
    }

    /// Builds the client. Fails if the publishable key does not look like
    /// `pk_live_<region>_...`.
    pub fn build(self) -> Result<Client<S>, Error> {
        let region = region_from_publishable_key(&self.publishable_key)?;
        let base_url = self
            .base_url
            .unwrap_or_else(|| format!("https://{region}.auth.foxlogin.app"))
            .trim_end_matches('/')
            .to_string();
        let storage_key = format!("foxlogin:{}", self.publishable_key);

        Ok(Client {
            base_url,
            key: self.publishable_key,
            storage: self.storage,
            http: self.http_client.unwrap_or_default(),
            storage_key,
            session: Mutex::new(None),
            loaded: Mutex::new(false),
            refresh_gate: Mutex::new(()),
            listeners: Mutex::new(HashMap::new()),
            next_listener_id: AtomicU64::new(0),
        })
    }
}

/// The end-user client: sign-up, sign-in, sessions. One instance per application.
///
/// ```no_run
/// # async fn run() -> Result<(), foxlogin::Error> {
/// let client = foxlogin::Client::builder("pk_live_eu_abc123").build()?;
/// client.sign_up(foxlogin::SignUpInput {
///     email: "a@b.com".into(), password: "s3cret!".into(), country: "DE".into(), name: None, profile: None,
/// }).await?;
/// match client.verify_sign_up("a@b.com", "123456").await? {
///     foxlogin::SignInResult::SignedIn { user } => println!("signed in as {}", user.email),
///     foxlogin::SignInResult::MfaRequired { mfa_token } => {
///         // ask the user for a TOTP code, then:
///         client.verify_mfa(&mfa_token, "123456").await?;
///     }
/// }
/// let token = client.get_token().await?; // send to your backend as Bearer
/// # Ok(())
/// # }
/// ```
pub struct Client<S: SessionStorage = MemoryStorage> {
    base_url: String,
    key: String,
    storage: S,
    http: reqwest::Client,
    storage_key: String,
    session: Mutex<Option<StoredSession>>,
    loaded: Mutex<bool>,
    /// Gate ensuring at most one refresh HTTP call runs at a time. Concurrent callers queue on
    /// this `tokio::sync::Mutex`; once a caller acquires it, it re-checks whether another
    /// caller already completed the refresh while it waited and, if so, reuses that result
    /// instead of making a second call.
    refresh_gate: Mutex<()>,
    listeners: Mutex<HashMap<u64, Listener>>,
    next_listener_id: AtomicU64,
}

impl Client<MemoryStorage> {
    /// Starts building a client with in-memory storage.
    pub fn builder(publishable_key: impl Into<String>) -> ClientBuilder<MemoryStorage> {
        ClientBuilder::new(publishable_key)
    }

    /// Creates a client with the default (in-memory) storage. Equivalent to
    /// `Client::builder(key).build()`.
    pub fn new(publishable_key: impl Into<String>) -> Result<Self, Error> {
        Self::builder(publishable_key).build()
    }
}

impl<S: SessionStorage> Client<S> {
    /// The region host this client talks to.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The current auth state. Call [`Client::ready`] first after creating the client if the
    /// storage backend may need to load a previously persisted session.
    pub async fn state(&self) -> AuthState {
        self.ensure_loaded().await;
        self.state_locked().await
    }

    async fn state_locked(&self) -> AuthState {
        match &*self.session.lock().await {
            Some(s) => AuthState { signed_in: true, user: Some(s.user.clone()) },
            None => AuthState { signed_in: false, user: None },
        }
    }

    /// Reads the stored session (if any) into memory. Safe to call more than once; later calls
    /// are no-ops.
    pub async fn ready(&self) -> Result<(), Error> {
        self.ensure_loaded().await;
        Ok(())
    }

    async fn ensure_loaded(&self) {
        let mut loaded = self.loaded.lock().await;
        if *loaded {
            return;
        }
        if let Ok(Some(raw)) = self.storage.get(&self.storage_key).await {
            if let Ok(stored) = serde_json::from_str::<StoredSession>(&raw) {
                *self.session.lock().await = Some(stored);
            }
        }
        *loaded = true;
    }

    /// Registers a listener invoked on sign-in, sign-up verification, refresh and sign-out.
    /// Returns an id that can be passed to [`Client::remove_listener`] to unsubscribe.
    pub async fn on_change<F>(&self, listener: F) -> u64
    where
        F: Fn(AuthState) + Send + Sync + 'static,
    {
        let id = self.next_listener_id.fetch_add(1, Ordering::Relaxed);
        self.listeners.lock().await.insert(id, Box::new(listener));
        id
    }

    /// Unsubscribes a listener previously registered with [`Client::on_change`].
    pub async fn remove_listener(&self, id: u64) {
        self.listeners.lock().await.remove(&id);
    }

    async fn emit(&self, state: AuthState) {
        let listeners = self.listeners.lock().await;
        for listener in listeners.values() {
            listener(state.clone());
        }
    }

    fn post_headers(&self) -> [(&'static str, String); 1] {
        [("X-Fox-Publishable-Key", self.key.clone())]
    }

    async fn save(&self, user: User, token: TokenPair) -> Result<(), Error> {
        let stored = StoredSession {
            user: user.clone(),
            access_token: token.access_token.clone(),
            refresh_token: token.refresh_token,
            expires_at_unix_ms: now_unix_ms() + token.expires_in * 1000,
        };
        let raw = serde_json::to_string(&stored)
            .map_err(|e| Error::local("storage_error", format!("could not encode session: {e}")))?;
        self.storage.set(&self.storage_key, &raw).await?;

        *self.session.lock().await = Some(stored);
        *self.loaded.lock().await = true;

        self.emit(AuthState { signed_in: true, user: Some(user) }).await;
        Ok(())
    }

    async fn clear(&self) -> Result<(), Error> {
        let had_session = { self.session.lock().await.take().is_some() };
        *self.loaded.lock().await = true;
        self.storage.remove(&self.storage_key).await?;
        if had_session {
            self.emit(AuthState { signed_in: false, user: None }).await;
        }
        Ok(())
    }

    /// Registers a new user. Always resolves to `"verification_sent"`, including when the
    /// email address already has an account, so sign-up cannot be used to enumerate accounts.
    /// `input.profile` holds the values of the application's user fields (see
    /// [`Client::get_app_config`]).
    pub async fn sign_up(&self, input: SignUpInput) -> Result<SignUpResult, Error> {
        let mut body = json!({
            "email": input.email,
            "password": input.password,
            "country": input.country,
            "name": input.name,
        });
        if let Some(profile) = input.profile {
            body["profile"] = json!(profile);
        }
        post_json(&self.http, &format!("{}/v1/client/sign_up", self.base_url), &self.post_headers(), &body).await
    }

    /// The application's public configuration: name, region, which sign-in methods are on, the
    /// providers and the user fields the sign-up form should show (off / optional / required).
    pub async fn get_app_config(&self) -> Result<AppConfig, Error> {
        get_json(&self.http, &format!("{}/v1/client/app", self.base_url), &self.post_headers()).await
    }

    /// The URL that starts Google sign-in; redirect the browser to it. `redirect_uri` must be one
    /// of the application's redirect URLs. Fox Login picks the Google app itself (its own, or the
    /// application's own when set up in the dashboard), so the URL is the same in both modes.
    /// Keep `state` in the user's session and compare it on return; `country` is used when
    /// Google sign-in creates a new user.
    pub fn google_sign_in_url(&self, redirect_uri: &str, state: Option<&str>, country: Option<&str>) -> String {
        let mut url = reqwest::Url::parse(&format!("{}/v1/oauth/google/start", self.base_url))
            .unwrap_or_else(|_| reqwest::Url::parse("https://invalid.foxlogin.app/v1/oauth/google/start").expect("static URL"));
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("publishable_key", &self.key).append_pair("redirect_uri", redirect_uri);
            if let Some(state) = state.filter(|s| !s.is_empty()) {
                query.append_pair("state", state);
            }
            if let Some(country) = country.filter(|c| !c.is_empty()) {
                query.append_pair("country", country);
            }
        }
        url.into()
    }

    /// On the redirect URI: exchanges the `fox_code` query parameter for a session, with the
    /// same result as [`Client::sign_in`]. When the return carries
    /// `fox_status=country_required` and `fox_ticket` instead, ask the user's country and call
    /// [`Client::complete_google_sign_up`]; `fox_error` means the sign-in did not finish.
    pub async fn exchange_google_code(&self, code: &str) -> Result<SignInResult, Error> {
        self.complete_sign_in("/v1/client/oauth/token", json!({ "code": code })).await
    }

    /// New Google user: creates the account in the chosen country and signs in.
    pub async fn complete_google_sign_up(&self, ticket: &str, country: &str) -> Result<SignInResult, Error> {
        self.complete_sign_in("/v1/client/oauth/complete", json!({ "ticket": ticket, "country": country })).await
    }

    /// Posts to a sign-in-shaped endpoint and either stores the resulting session or, when the
    /// account has two-factor authentication on, returns the MFA token without storing
    /// anything.
    async fn complete_sign_in(&self, path: &str, body: serde_json::Value) -> Result<SignInResult, Error> {
        let response: SignInResponse =
            post_json(&self.http, &format!("{}{}", self.base_url, path), &self.post_headers(), &body).await?;
        match response {
            SignInResponse::MfaRequired { mfa_token, .. } => Ok(SignInResult::MfaRequired { mfa_token }),
            SignInResponse::Session(session) => {
                self.save(session.user.clone(), session.token).await?;
                Ok(SignInResult::SignedIn { user: session.user })
            }
        }
    }

    /// Confirms the verification code sent by [`Client::sign_up`]. Resolves to
    /// [`SignInResult::SignedIn`] (the session is stored) or, when the account has two-factor
    /// authentication on, [`SignInResult::MfaRequired`] — finish with [`Client::verify_mfa`].
    pub async fn verify_sign_up(&self, email: &str, code: &str) -> Result<SignInResult, Error> {
        self.complete_sign_in("/v1/client/sign_up/verify", json!({ "email": email, "code": code })).await
    }

    /// Authenticates a user. Resolves to [`SignInResult::SignedIn`] (the session is stored) or,
    /// when the account has two-factor authentication on, [`SignInResult::MfaRequired`] —
    /// finish with [`Client::verify_mfa`].
    pub async fn sign_in(&self, email: &str, password: &str) -> Result<SignInResult, Error> {
        self.complete_sign_in("/v1/client/sign_in", json!({ "email": email, "password": password })).await
    }

    /// Finishes a sign-in that returned [`SignInResult::MfaRequired`]: a 6-digit TOTP code or a
    /// recovery code. Stores the new session and returns the signed-in user.
    pub async fn verify_mfa(&self, mfa_token: &str, code: &str) -> Result<User, Error> {
        let session: Session = post_json(
            &self.http,
            &format!("{}/v1/client/sign_in/mfa", self.base_url),
            &self.post_headers(),
            &json!({ "mfa_token": mfa_token, "code": code }),
        )
        .await?;
        self.save(session.user.clone(), session.token).await?;
        Ok(session.user)
    }

    /// Emails a one-time sign-in code. Always resolves to `{status: "code_sent"}`.
    pub async fn send_sign_in_code(&self, email: &str) -> Result<CodeSentResult, Error> {
        post_json(
            &self.http,
            &format!("{}/v1/client/sign_in/email_code", self.base_url),
            &self.post_headers(),
            &json!({ "email": email }),
        )
        .await
    }

    /// Signs in with the code emailed by [`Client::send_sign_in_code`] (passwordless).
    /// Resolves to [`SignInResult::SignedIn`] or [`SignInResult::MfaRequired`], like
    /// [`Client::sign_in`].
    pub async fn sign_in_with_code(&self, email: &str, code: &str) -> Result<SignInResult, Error> {
        self.complete_sign_in("/v1/client/sign_in/email_code/verify", json!({ "email": email, "code": code })).await
    }

    /// Emails a password reset code. Always resolves to `{status: "code_sent"}`.
    pub async fn start_password_reset(&self, email: &str) -> Result<CodeSentResult, Error> {
        post_json(
            &self.http,
            &format!("{}/v1/client/password_reset", self.base_url),
            &self.post_headers(),
            &json!({ "email": email }),
        )
        .await
    }

    /// Sets a new password with the code emailed by [`Client::start_password_reset`], ends all
    /// other sessions and signs in. Resolves to [`SignInResult::SignedIn`] or
    /// [`SignInResult::MfaRequired`], like [`Client::sign_in`].
    pub async fn confirm_password_reset(&self, email: &str, code: &str, password: &str) -> Result<SignInResult, Error> {
        self.complete_sign_in(
            "/v1/client/password_reset/confirm",
            json!({ "email": email, "code": code, "password": password }),
        )
        .await
    }

    /// Returns a valid access token, refreshing first when the stored one expires within 60
    /// seconds. Returns `Ok(None)` when signed out. Concurrent calls share a single in-flight
    /// refresh: refresh tokens rotate, so two parallel refreshes would otherwise be detected by
    /// the server as token reuse and end the session.
    pub async fn get_token(&self) -> Result<Option<String>, Error> {
        self.ensure_loaded().await;
        let snapshot = self.session.lock().await.clone();
        let Some(s) = snapshot else { return Ok(None) };

        if s.expires_at_unix_ms - now_unix_ms() > 60_000 {
            return Ok(Some(s.access_token));
        }
        self.refresh().await
    }

    /// Forces a token refresh, sharing a single in-flight request with any concurrent caller
    /// (see [`Client::get_token`]). Clears the session and returns `Ok(None)` when the server
    /// reports the refresh token as invalid (HTTP 401).
    pub async fn refresh(&self) -> Result<Option<String>, Error> {
        self.ensure_loaded().await;

        // Snapshot the refresh token we have *before* waiting for the gate. If, by the time we
        // get the gate, the stored refresh token has changed, another concurrent caller already
        // performed the refresh we were about to do; we just reuse its result.
        let seen_refresh_token = self.session.lock().await.as_ref().map(|s| s.refresh_token.clone());

        let _permit = self.refresh_gate.lock().await;

        let current = self.session.lock().await.clone();
        let Some(current) = current else { return Ok(None) };

        if Some(&current.refresh_token) != seen_refresh_token.as_ref() {
            // Someone else refreshed while we were queued on the gate.
            return Ok(Some(current.access_token));
        }

        match post_json::<_, TokenPair>(
            &self.http,
            &format!("{}/v1/client/token", self.base_url),
            &self.post_headers(),
            &json!({ "refresh_token": current.refresh_token }),
        )
        .await
        {
            Ok(token) => {
                let access_token = token.access_token.clone();
                self.save(current.user, token).await?;
                Ok(Some(access_token))
            }
            Err(e) if e.status == 401 => {
                self.clear().await?;
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Ends the session on the server, then clears it locally regardless of whether the server
    /// call succeeds (a network failure should not leave the device unable to sign out).
    pub async fn sign_out(&self) -> Result<(), Error> {
        self.ensure_loaded().await;
        let refresh_token = self.session.lock().await.as_ref().map(|s| s.refresh_token.clone());
        self.clear().await?;
        if let Some(refresh_token) = refresh_token {
            let _ = post_json_no_content(
                &self.http,
                &format!("{}/v1/client/sign_out", self.base_url),
                &self.post_headers(),
                &json!({ "refresh_token": refresh_token }),
            )
            .await;
        }
        Ok(())
    }
}

/// The payload for [`Client::sign_up`].
#[derive(Debug, Clone, Default)]
pub struct SignUpInput {
    pub email: String,
    pub password: String,
    /// An ISO 3166-1 alpha-2 code. Required.
    pub country: String,
    pub name: Option<String>,
    /// Values of the application's user fields (see [`Client::get_app_config`]). Optional.
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
}

/// The result of [`Client::sign_up`]: always `{status: "verification_sent"}`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SignUpResult {
    pub status: String,
}
