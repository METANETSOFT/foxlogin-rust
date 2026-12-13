//! The end-user part of the SDK: sign-up, sign-in and session management, authenticated with a
//! publishable key.

use crate::discovery::{self, Discovery, DiscoveryDocument, Persisted, RequestOptions, Trust};
use crate::error::Error;
use crate::transport::{call_bytes, decode_json, decode_optional, method_of};
use crate::types::{
    AppConfig, Availability, CodeSentResult, GoogleRedirect, IpCheck, MfaStatus, Session, SignInResponse, SignInResult,
    TokenPair, TotpEnabled, TotpSetup, User,
};
use crate::validate::{is_valid_email, normalize_phone};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

mod flows;

pub use flows::{
    create_pkce, AcceptInvitationInput, CompleteSignUpInput, HostedRedirectInput, HostedSignInUrlInput, OAuthSignInUrlInput,
    StepUpInput,
};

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
    /// A host a region named for this account with `409 wrong_region` (`host_region` is set
    /// then). Without `host_region` it is the host the sign-in went to, kept by older versions
    /// and not used: calls after sign-in go to the host of the account's region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    /// The region that named `host` with `409 wrong_region` (`"?"` when it named none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_region: Option<String>,
    user: User,
    access_token: String,
    refresh_token: String,
    expires_at_unix_ms: i64,
    /// Id of the server session (for the hosted sign-out page). Missing in sessions stored by
    /// versions before 0.10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_id: Option<String>,
}

/// The region the signed-in account lives in: the user's `region`, else the `rgn` claim of the
/// access token, else the region in the user id (`usr_tr_…`). `None` when none names one.
fn account_region(s: &StoredSession) -> Option<String> {
    let region = s.user.region.trim();
    if !region.is_empty() {
        return Some(region.to_ascii_uppercase());
    }
    if let Some(rgn) = rgn_of_token(&s.access_token) {
        return Some(rgn);
    }
    let rest = s.user.id.strip_prefix("usr_")?;
    let (r, _) = rest.split_once('_')?;
    (r.len() == 2 && r.bytes().all(|b| b.is_ascii_lowercase())).then(|| r.to_ascii_uppercase())
}

/// The `rgn` claim of a JWT (read, not verified); `None` when it has none.
fn rgn_of_token(token: &str) -> Option<String> {
    use base64::Engine as _;
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let rgn = claims.get("rgn")?.as_str()?.trim();
    (!rgn.is_empty()).then(|| rgn.to_ascii_uppercase())
}

fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64
}

type Listener = Box<dyn Fn(AuthState) + Send + Sync>;

/// Builds a [`Client`]. Created with [`Client::builder`].
pub struct ClientBuilder<S: SessionStorage = MemoryStorage> {
    publishable_key: String,
    base_url: Option<String>,
    region_hosts: HashMap<String, String>,
    discovery_url: Option<String>,
    allowed_hosts: Vec<String>,
    storage: S,
    http_client: Option<reqwest::Client>,
}

impl ClientBuilder<MemoryStorage> {
    fn new(publishable_key: impl Into<String>) -> Self {
        Self {
            publishable_key: publishable_key.into(),
            base_url: None,
            region_hosts: HashMap::new(),
            discovery_url: None,
            allowed_hosts: Vec::new(),
            storage: MemoryStorage::new(),
            http_client: None,
        }
    }
}

impl<S: SessionStorage> ClientBuilder<S> {
    /// Overrides the entry host derived from the publishable key (the host of the key's region).
    /// Used for tests and self-hosting.
    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Overrides the host of one region, e.g. `.region_host("TR", "http://localhost:8082")`.
    /// Used for tests and self-hosting; an override wins over the hosts the server reports.
    pub fn region_host(mut self, region: impl AsRef<str>, host: impl AsRef<str>) -> Self {
        self.region_hosts
            .insert(region.as_ref().trim().to_ascii_uppercase(), host.as_ref().trim_end_matches('/').to_string());
        self
    }

    /// Where the discovery document is fetched: a base URL (`/.well-known/foxlogin-configuration`
    /// is appended) or the full URL of the document. Default: the entry host given with
    /// [`ClientBuilder::base_url`], else the `FOXLOGIN_BASE_URL` environment variable (the
    /// deployment root, e.g. `https://api-staging.foxlogin.app`; region hosts then come from the
    /// document), else the built-in host of the key's region. Its host is trusted (see
    /// [`ClientBuilder::allowed_host`]).
    pub fn discovery_url(mut self, url: impl Into<String>) -> Self {
        self.discovery_url = Some(url.into());
        self
    }

    /// Lets the discovery document name hosts outside `foxlogin.app` (self-hosting, tests):
    /// `"auth.example.com"` (https, also names under it) or `"http://localhost"` (plain http is
    /// accepted only for `localhost` and `127.0.0.1`, and only when named with `http://`).
    /// The hosts of [`ClientBuilder::base_url`], [`ClientBuilder::region_host`] and
    /// [`ClientBuilder::discovery_url`] are trusted without this. A document naming any other
    /// host is not used.
    pub fn allowed_host(mut self, entry: impl Into<String>) -> Self {
        self.allowed_hosts.push(entry.into());
        self
    }

    /// Overrides the `reqwest::Client` used for requests.
    pub fn http_client(mut self, http_client: reqwest::Client) -> Self {
        self.http_client = Some(http_client);
        self
    }

    /// Overrides where the session is persisted. Defaults to [`MemoryStorage`].
    pub fn storage<S2: SessionStorage>(self, storage: S2) -> ClientBuilder<S2> {
        ClientBuilder {
            publishable_key: self.publishable_key,
            base_url: self.base_url,
            region_hosts: self.region_hosts,
            discovery_url: self.discovery_url,
            allowed_hosts: self.allowed_hosts,
            storage,
            http_client: self.http_client,
        }
    }

    /// Builds the client. Fails if the publishable key does not look like
    /// `pk_live_<region>_...`.
    pub fn build(self) -> Result<Client<S>, Error> {
        let region = region_from_publishable_key(&self.publishable_key)?;
        let entry_region = region.to_ascii_uppercase();
        let mut host_overrides = self.region_hosts;
        let mut trust = Trust::default();
        for host in host_overrides.values() {
            trust.allow(host);
        }
        let explicit_base = self.base_url.is_some();
        let base_url = match self.base_url {
            Some(url) => {
                let url = url.trim_end_matches('/').to_string();
                trust.allow(&url);
                // An explicit entry host is also the host of the key's region, unless that
                // region has its own override.
                host_overrides.entry(entry_region.clone()).or_insert_with(|| url.clone());
                url
            }
            None => host_overrides.get(&entry_region).cloned().unwrap_or_else(|| format!("https://{region}.auth.foxlogin.app")),
        };
        if let Some(url) = &self.discovery_url {
            trust.allow(url);
        }
        // FOXLOGIN_BASE_URL names the deployment root where the document is read; region hosts
        // then come from the document (it is not the entry host). Explicit options win.
        let env = if explicit_base || self.discovery_url.is_some() { None } else { discovery::env_base_url() };
        if let Some(url) = &env {
            trust.allow(url);
        }
        for entry in &self.allowed_hosts {
            trust.allow(entry);
        }
        let storage_key = format!("foxlogin:{}", self.publishable_key);
        let http = self.http_client.unwrap_or_default();
        let discovery_url = discovery::document_url(self.discovery_url.as_deref().or(env.as_deref()).unwrap_or(&base_url));
        let discovery_storage_key = format!("foxlogin:discovery:{discovery_url}");
        let discovery = Discovery::new(discovery_url, http.clone(), trust);

        Ok(Client {
            base_url,
            entry_region,
            discovery,
            discovery_storage_key,
            discovery_loaded: Mutex::new(false),
            discovery_persisted: Mutex::new(None),
            host_overrides,
            config: Mutex::new(None),
            email_hosts: Mutex::new(HashMap::new()),
            mfa_hosts: Mutex::new(HashMap::new()),
            key: self.publishable_key,
            storage: self.storage,
            http,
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
///     foxlogin::SignInResult::MfaRequired { mfa_token, .. } => {
///         // ask the user for a TOTP code, then:
///         client.verify_mfa(&mfa_token, "123456").await?;
///     }
///     foxlogin::SignInResult::MfaSetupRequired { mfa_token, .. } => {
///         // show the QR code from client.setup_totp(Some(&mfa_token)), then:
///         client.enable_totp("123456", Some(&mfa_token)).await?;
///     }
/// }
/// let token = client.get_token().await?; // send to your backend as Bearer
/// # Ok(())
/// # }
/// ```
pub struct Client<S: SessionStorage = MemoryStorage> {
    base_url: String,
    /// Upper-case region of the publishable key.
    entry_region: String,
    /// The deployment's discovery document (hosts and paths).
    discovery: Discovery,
    /// Where the discovery document is kept in `storage`.
    discovery_storage_key: String,
    /// Whether a stored discovery document was read from `storage`.
    discovery_loaded: Mutex<bool>,
    /// Generation of the discovery copy last written to `storage`.
    discovery_persisted: Mutex<Option<u64>>,
    /// Region (upper case) → host, from [`ClientBuilder::region_host`] / [`ClientBuilder::base_url`].
    host_overrides: HashMap<String, String>,
    /// The application's config once fetched successfully (failures are not cached).
    config: Mutex<Option<AppConfig>>,
    /// Lower-cased email → host of its region (from sign-up or `locate`), so codes are checked
    /// where they were sent.
    email_hosts: Mutex<HashMap<String, String>>,
    /// MFA token → host that issued it.
    mfa_hosts: Mutex<HashMap<String, String>>,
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
    /// The host the client starts from: the built-in host of the publishable key's region, or
    /// [`ClientBuilder::base_url`]. The discovery document is fetched there; calls before
    /// sign-in go to the host the document names for the key's region (an explicit base URL
    /// wins), calls for a user to the host of that user's region.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The discovery document in use (fetched now if none is held yet): which hosts exist and
    /// which host serves which operation. `None` when none could be fetched; the client then
    /// uses its built-in hosts and paths.
    pub async fn discovery_document(&self) -> Option<DiscoveryDocument> {
        self.doc().await.map(|d| (*d).clone())
    }

    /// Fetches the discovery document now (revalidating the held copy with its `ETag`) and
    /// returns the document in use afterwards. A failed fetch keeps the held copy.
    pub async fn refresh_discovery(&self) -> Option<DiscoveryDocument> {
        self.load_stored_discovery().await;
        self.discovery.refresh(false).await;
        self.persist_discovery().await;
        self.discovery.peek().map(|d| (*d).clone())
    }

    /// Reads a discovery document kept in `storage` by an earlier run, once.
    async fn load_stored_discovery(&self) {
        let mut loaded = self.discovery_loaded.lock().await;
        if *loaded {
            return;
        }
        *loaded = true;
        if let Ok(Some(raw)) = self.storage.get(&self.discovery_storage_key).await {
            if let Ok(stored) = serde_json::from_str::<Persisted>(&raw) {
                self.discovery.seed(stored);
            }
        }
    }

    /// Writes the discovery copy to `storage` when it changed since the last write. Storage
    /// errors are ignored: the copy in memory is still used.
    async fn persist_discovery(&self) {
        let Some((generation, copy)) = self.discovery.snapshot() else { return };
        let mut persisted = self.discovery_persisted.lock().await;
        if *persisted == Some(generation) {
            return;
        }
        if let Ok(raw) = serde_json::to_string(&copy) {
            if self.storage.set(&self.discovery_storage_key, &raw).await.is_ok() {
                *persisted = Some(generation);
            }
        }
    }

    /// The discovery document to use for a call (see [`Discovery::current`]).
    async fn doc(&self) -> Option<Arc<DiscoveryDocument>> {
        self.load_stored_discovery().await;
        let doc = self.discovery.current().await;
        self.persist_discovery().await;
        doc
    }

    /// Method and filled-in path of an operation, from the discovery document, else from the
    /// built-in table.
    async fn route(&self, name: &str, params: &[(&str, &str)]) -> Result<(reqwest::Method, String), Error> {
        let doc = self.doc().await;
        let (op, path) = discovery::resolve(doc.as_deref(), name, params)?;
        Ok((method_of(&op.method), path))
    }

    /// Sends an operation to `host` with the publishable key, as a client call before sign-in.
    async fn send<T: serde::de::DeserializeOwned>(
        &self,
        host: &str,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
    ) -> Result<T, Error> {
        let (method, path) = self.route(name, params).await?;
        let bytes = call_bytes(&self.http, method, &format!("{host}{path}"), &self.post_headers(), body).await?;
        decode_json(&bytes)
    }

    /// [`Client::send`] for an answer without a body.
    async fn send_no_content(
        &self,
        host: &str,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
    ) -> Result<(), Error> {
        let (method, path) = self.route(name, params).await?;
        call_bytes(&self.http, method, &format!("{host}{path}"), &self.post_headers(), body).await.map(|_| ())
    }

    /// Sends any operation of the discovery document by its `operationId` (`"client.sign_up"`,
    /// `"client.passkeys.list"`, …), also operations newer than this SDK. Path placeholders
    /// come from `options.params`, the query from `options.query`. `region` operations go to
    /// the signed-in account's region with its access token (following one `409 wrong_region`),
    /// before sign-in to the entry host with the publishable key only. Returns the JSON answer,
    /// `None` for an empty one (`204`). Errors: `unknown_operation` (in neither the document nor
    /// the SDK), `operation_not_callable` (a `management`, `hosted` or `callback` operation;
    /// use [`Client::operation_url`] for `hosted` pages), `invalid_request` (a missing path
    /// parameter), and every error the server answers.
    ///
    /// ```no_run
    /// # async fn run(client: &foxlogin::Client) -> Result<(), foxlogin::Error> {
    /// let sessions = client.request("client.sessions.list", foxlogin::RequestOptions::new()).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn request(&self, operation: &str, options: RequestOptions) -> Result<Option<serde_json::Value>, Error> {
        let doc = self.doc().await;
        let (op, path) = discovery::resolve(doc.as_deref(), operation, &options.param_refs())?;
        if op.server != "region" {
            return Err(discovery::not_callable(operation, &op.server, "the end-user client"));
        }
        let method = method_of(&op.method);
        let token = self.get_token().await?;
        let bytes = match token {
            Some(token) => {
                self.at_account_host_bytes(method, &path, &options.query, options.body.as_ref(), Some(&token)).await?
            }
            None => {
                let url = discovery::with_query(&format!("{}{path}", self.entry_host().await), &options.query)?;
                call_bytes(&self.http, method, &url, &self.post_headers(), options.body.as_ref()).await?
            }
        };
        decode_optional(&bytes)
    }

    /// The full URL of an operation, for pages the browser opens (`hosted` operations such as
    /// `"hosted.sign_in"`) or your own calls: `hosted` and `region` operations at the entry host
    /// (the signed-in account's region for `region` ones), `management` ones at the Management
    /// API. Fails with `unknown_operation`, `operation_not_callable` (`callback`) or
    /// `invalid_request` (a missing path parameter).
    pub async fn operation_url(&self, operation: &str, options: RequestOptions) -> Result<String, Error> {
        let doc = self.doc().await;
        let (op, path) = discovery::resolve(doc.as_deref(), operation, &options.param_refs())?;
        let host = match op.server.as_str() {
            "hosted" => self.entry_host().await,
            "region" => self.session_host().await,
            "management" => doc
                .as_ref()
                .map(|d| d.management_api.clone())
                .unwrap_or_else(|| discovery::DEFAULT_MANAGEMENT_API.to_string()),
            other => return Err(discovery::not_callable(operation, other, "the end-user client")),
        };
        discovery::with_query(&format!("{host}{path}"), &options.query)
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

    async fn save(&self, user: User, token: TokenPair, host: Option<String>) -> Result<(), Error> {
        let (previous_host, previous_session_id, previous_host_region) = match self.session.lock().await.as_ref() {
            Some(s) => (s.host.clone(), s.session_id.clone(), s.host_region.clone()),
            None => (None, None, None),
        };
        // A new sign-in (host given) drops a host learned from wrong_region.
        let host_region = if host.is_some() { None } else { previous_host_region };
        let host = host.or(previous_host);
        let session_id = Some(token.session_id.clone()).filter(|s| !s.is_empty()).or(previous_session_id);
        let stored = StoredSession {
            session_id,
            host,
            host_region,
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

    /// Host of a region: an override, the discovery document, the application's map, or
    /// `https://<region>.auth.foxlogin.app`.
    async fn host_of(&self, region: &str) -> String {
        let r = region.trim().to_ascii_uppercase();
        if let Some(h) = self.host_overrides.get(&r) {
            return h.clone();
        }
        if let Some(info) = self.doc().await.and_then(|d| d.regions.get(&r).cloned()) {
            return info.host;
        }
        if let Ok(cfg) = self.get_app_config().await {
            if let Some(h) = cfg.regions.as_ref().and_then(|g| g.hosts.get(&r)) {
                return h.trim_end_matches('/').to_string();
            }
        }
        format!("https://{}.auth.foxlogin.app", r.to_ascii_lowercase())
    }

    /// Host for a NEW sign-in or sign-up in a region: [`Client::host_of`], except that a region
    /// the discovery document lists with a status other than `active` takes no new sign-ins
    /// (the entry host instead).
    async fn host_for_new_account(&self, region: &str) -> String {
        let r = region.trim().to_ascii_uppercase();
        if !self.host_overrides.contains_key(&r) {
            if let Some(info) = self.doc().await.and_then(|d| d.regions.get(&r).cloned()) {
                if info.status != "active" {
                    return self.entry_host().await;
                }
            }
        }
        self.host_of(&r).await
    }

    /// The host of the publishable key's region, for calls before sign-in: an explicit base
    /// URL or override, else the host the discovery document names for the region, else the
    /// built-in host ([`Client::base_url`]).
    async fn entry_host(&self) -> String {
        if let Some(h) = self.host_overrides.get(&self.entry_region) {
            return h.clone();
        }
        match self.doc().await.and_then(|d| d.regions.get(&self.entry_region).map(|r| r.host.clone())) {
            Some(host) => host,
            None => self.base_url.clone(),
        }
    }

    /// [`Client::entry_host`] or the host of a region, from the copy held now (no fetch): for
    /// the URL builders, which are not async.
    fn host_now(&self, region: Option<&str>) -> String {
        let r = region.map(|r| r.trim().to_ascii_uppercase()).unwrap_or_else(|| self.entry_region.clone());
        if let Some(h) = self.host_overrides.get(&r) {
            return h.clone();
        }
        if let Some(info) = self.discovery.peek().and_then(|d| d.regions.get(&r).cloned()) {
            return info.host;
        }
        if r == self.entry_region {
            self.base_url.clone()
        } else {
            format!("https://{}.auth.foxlogin.app", r.to_ascii_lowercase())
        }
    }

    /// Path of an operation from the copy held now (no fetch), for the URL builders.
    fn path_now(&self, name: &str, params: &[(&str, &str)]) -> Result<String, Error> {
        let doc = self.discovery.peek();
        discovery::resolve(doc.as_deref(), name, params).map(|(_, path)| path)
    }

    /// The override for a region the server named, or the host it reported.
    fn override_or(&self, region: Option<&str>, host: &str) -> String {
        region
            .and_then(|r| self.host_overrides.get(&r.trim().to_ascii_uppercase()))
            .cloned()
            .unwrap_or_else(|| host.trim_end_matches('/').to_string())
    }

    /// Which region a country's users are stored in, from the application's map (see
    /// [`AppConfig::regions`]); without one, `"TR"` for Türkiye and `"EU"` for every other
    /// country.
    pub async fn region_for_country(&self, country: &str) -> String {
        let c = country.trim().to_ascii_uppercase();
        if let Ok(cfg) = self.get_app_config().await {
            if let Some(regions) = cfg.regions {
                if let Some(r) = regions.countries.get(&c) {
                    return r.clone();
                }
                if !regions.default.is_empty() {
                    return regions.default;
                }
            }
        }
        if c == "TR" { "TR".to_string() } else { "EU".to_string() }
    }

    /// The region host where this address signs in: asks Fox Login (`/v1/client/locate`) once
    /// per address and caches it. Fox Login answers without telling whether the address has an
    /// account. Older single-region servers: the entry host.
    async fn host_for_email(&self, email: &str) -> Result<String, Error> {
        let k = email.trim().to_lowercase();
        if let Some(h) = self.email_hosts.lock().await.get(&k) {
            return Ok(h.clone());
        }
        let entry = self.entry_host().await;
        let located: Result<LocateResult, Error> =
            self.send(&entry, op!("client.locate"), &[], Some(&json!({ "email": email }))).await;
        match located {
            Ok(r) => {
                let host = self.override_or(Some(&r.region), &r.host);
                self.email_hosts.lock().await.insert(k, host.clone());
                Ok(host)
            }
            Err(e) if e.code == "rate_limited" || e.code == "invalid_publishable_key" => Err(e),
            Err(_) => Ok(entry),
        }
    }

    /// The region host of the user with this username (applications with `sign_in.username`
    /// on): asks `/v1/client/locate` once per username and caches it; the entry host when that
    /// fails. Like an email, the answer does not tell whether the username exists.
    async fn host_for_username(&self, username: &str) -> Result<String, Error> {
        let k = format!("username:{}", username.trim().to_lowercase());
        if let Some(h) = self.email_hosts.lock().await.get(&k) {
            return Ok(h.clone());
        }
        let entry = self.entry_host().await;
        let located: Result<LocateResult, Error> =
            self.send(&entry, op!("client.locate"), &[], Some(&json!({ "username": username }))).await;
        match located {
            Ok(r) => {
                let host = self.override_or(Some(&r.region), &r.host);
                self.email_hosts.lock().await.insert(k, host.clone());
                Ok(host)
            }
            Err(e) if e.code == "rate_limited" || e.code == "invalid_publishable_key" => Err(e),
            Err(_) => Ok(entry),
        }
    }

    /// The region host of the user with this phone number (SMS sign-in): asks
    /// `/v1/client/locate` once per number and caches it; the entry host when that fails.
    async fn host_for_phone(&self, phone: &str) -> Result<String, Error> {
        let k = format!("phone:{}", normalize_phone(phone).unwrap_or_else(|| phone.trim().to_string()));
        if let Some(h) = self.email_hosts.lock().await.get(&k) {
            return Ok(h.clone());
        }
        let entry = self.entry_host().await;
        let located: Result<LocateResult, Error> =
            self.send(&entry, op!("client.locate"), &[], Some(&json!({ "phone": phone }))).await;
        match located {
            Ok(r) => {
                let host = self.override_or(Some(&r.region), &r.host);
                self.email_hosts.lock().await.insert(k, host.clone());
                Ok(host)
            }
            Err(e) if e.code == "rate_limited" || e.code == "invalid_publishable_key" => Err(e),
            Err(_) => Ok(entry),
        }
    }

    /// Host of the region the signed-in account lives in: every call after sign-in (refresh,
    /// sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
    /// host the sign-in went to. A host learned from `409 wrong_region` wins. The entry host
    /// when signed out.
    async fn session_host(&self) -> String {
        self.ensure_loaded().await;
        let s = self.session.lock().await.clone();
        let Some(s) = s else { return self.entry_host().await };
        if let (Some(host), Some(_)) = (&s.host, &s.host_region) {
            return host.clone();
        }
        match account_region(&s) {
            // The key's region maps to `base_url` through the overrides when it was given.
            Some(region) => self.host_of(&region).await,
            None => match s.host {
                Some(host) => host,
                None => self.entry_host().await,
            },
        }
    }

    /// The host of the region the signed-in user's account lives in (the entry host when
    /// signed out). For your own calls to the end-user API with [`Client::get_token`].
    pub async fn account_host(&self) -> String {
        self.session_host().await
    }

    /// Headers of a call after sign-in: the publishable key, and the access token if given.
    fn account_headers(&self, token: Option<&str>) -> Vec<(&'static str, String)> {
        let mut headers = vec![("X-Fox-Publishable-Key", self.key.clone())];
        if let Some(t) = token {
            headers.push(("Authorization", format!("Bearer {t}")));
        }
        headers
    }

    /// For a `409 wrong_region` answer to a call after sign-in: stores the host it names with
    /// the session and returns it; `None` for any other error.
    async fn learn_account_host(&self, err: &Error) -> Result<Option<String>, Error> {
        if err.code != "wrong_region" {
            return Ok(None);
        }
        let Some(host) = err.details_str("host").filter(|h| !h.is_empty()) else { return Ok(None) };
        let region = err.details_str("region").unwrap_or_default().trim().to_ascii_uppercase();
        let next = self.override_or(Some(&region).filter(|r| !r.is_empty()).map(String::as_str), host);
        let raw = {
            let mut session = self.session.lock().await;
            match session.as_mut() {
                Some(s) => {
                    s.host = Some(next.clone());
                    s.host_region = Some(if region.is_empty() { "?".to_string() } else { region });
                    Some(
                        serde_json::to_string(&*s)
                            .map_err(|e| Error::local("storage_error", format!("could not encode session: {e}")))?,
                    )
                }
                None => None,
            }
        };
        if let Some(raw) = raw {
            self.storage.set(&self.storage_key, &raw).await?;
        }
        Ok(Some(next))
    }

    /// A call after sign-in at the account's host; follows one `409 wrong_region` and remembers
    /// the host it names. Returns the raw answer body.
    async fn at_account_host_bytes(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(String, String)],
        body: Option<&serde_json::Value>,
        token: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        let headers = self.account_headers(token);
        let host = self.session_host().await;
        let url = discovery::with_query(&format!("{host}{path}"), query)?;
        match call_bytes(&self.http, method.clone(), &url, &headers, body).await {
            Ok(v) => Ok(v),
            Err(e) => match self.learn_account_host(&e).await? {
                Some(next) => {
                    let url = discovery::with_query(&format!("{next}{path}"), query)?;
                    call_bytes(&self.http, method, &url, &headers, body).await
                }
                None => Err(e),
            },
        }
    }

    /// An operation after sign-in at the account's host (see
    /// [`Client::at_account_host_bytes`]), decoding the JSON answer.
    async fn at_account_host<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
        token: Option<&str>,
    ) -> Result<T, Error> {
        let (method, path) = self.route(name, params).await?;
        decode_json(&self.at_account_host_bytes(method, &path, &[], body, token).await?)
    }

    /// [`Client::at_account_host`] for an answer without a body.
    async fn at_account_host_no_content(
        &self,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
        token: Option<&str>,
    ) -> Result<(), Error> {
        let (method, path) = self.route(name, params).await?;
        self.at_account_host_bytes(method, &path, &[], body, token).await.map(|_| ())
    }

    /// Registers a new user. Always resolves to `"verification_sent"`, including when the
    /// email address already has an account, so sign-up cannot be used to enumerate accounts.
    /// `input.profile` holds the values of the application's user fields (see
    /// [`Client::get_app_config`]).
    ///
    /// The user is stored in the region of `input.country`, so the request goes to that
    /// region's host. A malformed email fails with code `invalid_email`, and a `phone` in
    /// `input.profile` that is not an international number fails with `invalid_field`
    /// (`details["field"] == "phone"`), both with status 0 and before anything is sent.
    pub async fn sign_up(&self, input: SignUpInput) -> Result<SignUpResult, Error> {
        if !is_valid_email(&input.email) {
            let mut err = Error::local("invalid_email", "Enter a valid email address.");
            err.details.insert("field".into(), json!("email"));
            return Err(err);
        }
        if let Some(serde_json::Value::String(phone)) = input.profile.as_ref().and_then(|p| p.get("phone")) {
            if !phone.trim().is_empty() && normalize_phone(phone).is_none() {
                return Err(invalid_phone());
            }
        }
        let email_key = input.email.trim().to_lowercase();
        let mut body = json!({
            "email": input.email,
            "password": input.password,
            "country": input.country,
            "name": input.name,
        });
        if let Some(profile) = input.profile {
            body["profile"] = json!(profile);
        }
        // The user is stored in their country's region: send the sign-up to that region's host.
        let mut host = self.host_for_new_account(&self.region_for_country(&input.country).await).await;
        let result = match self.send::<SignUpResult>(&host, op!("client.sign_up"), &[], Some(&body)).await {
            Err(e) if e.code == "wrong_region" && e.details_str("host").is_some() => {
                host = self.override_or(e.details_str("region"), e.details_str("host").unwrap_or_default());
                self.send(&host, op!("client.sign_up"), &[], Some(&body)).await?
            }
            other => other?,
        };
        self.email_hosts.lock().await.insert(email_key, host);
        Ok(result)
    }

    /// The application's public configuration: name, region, which sign-in methods are on, the
    /// providers, the user fields the sign-up form should show (off / optional / required) and
    /// the regions. Fetched once and cached; a failed fetch is not cached.
    pub async fn get_app_config(&self) -> Result<AppConfig, Error> {
        let mut cached = self.config.lock().await;
        if let Some(cfg) = cached.as_ref() {
            return Ok(cfg.clone());
        }
        let entry = self.entry_host().await;
        let cfg: AppConfig = self.send(&entry, op!("client.app"), &[], None).await?;
        *cached = Some(cfg.clone());
        Ok(cfg)
    }

    /// The visitor's IP country and whether the application lets them sign up / sign in from
    /// there (dashboard: Login settings › General › only listed countries + IP check). Use it to
    /// explain before the form; the server enforces it anyway (`ip_country_not_allowed`, 403).
    /// `country` is `None` when unknown.
    ///
    /// ```no_run
    /// # async fn run(client: &foxlogin::Client) -> Result<(), foxlogin::Error> {
    /// let ip = client.check_ip().await?;
    /// if !ip.sign_up_allowed { /* "Sign-up is not available in your country." */ }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn check_ip(&self) -> Result<IpCheck, Error> {
        self.send(&self.entry_host().await, op!("client.ip"), &[], None).await
    }

    /// Is this username or phone number valid and still free in the application (all
    /// regions)? `field` is `"username"` or `"phone"`; use it while the user types in a sign-up
    /// or profile form. Email addresses can't be checked (that would reveal which addresses have
    /// accounts). An unknown field fails with `invalid_field` (400).
    ///
    /// ```no_run
    /// # async fn run(client: &foxlogin::Client) -> Result<(), foxlogin::Error> {
    /// let check = client.check_availability("username", "ece").await?;
    /// if !check.available { /* show "taken" */ }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn check_availability(&self, field: &str, value: &str) -> Result<Availability, Error> {
        self.send(&self.entry_host().await, op!("client.check"), &[], Some(&json!({ "field": field, "value": value }))).await
    }

    /// The signed-in user, fresh from the server, with their profile. Fails with
    /// `signed_out` (status 401) when nobody is signed in.
    pub async fn get_profile(&self) -> Result<User, Error> {
        let token = self.get_token().await?.ok_or_else(signed_out)?;
        let user: User = self.at_account_host(op!("client.profile.get"), &[], None, Some(&token)).await?;
        self.update_stored_user(user.clone()).await?;
        Ok(user)
    }

    /// The signed-in user changes their own details: `name` and the application's user fields
    /// marked "user can edit". An empty name or a `null` profile value removes it unless the
    /// field is required. Errors: `field_not_editable`, `missing_field`, `invalid_field` (400),
    /// `field_taken` (409), with `details_str("field")` naming the field; `signed_out` (401)
    /// when nobody is signed in.
    ///
    /// ```no_run
    /// # async fn run(client: &foxlogin::Client) -> Result<(), foxlogin::Error> {
    /// let user = client.update_profile(foxlogin::UpdateProfileInput {
    ///     name: Some("Ece".into()),
    ///     profile: Some([("username".to_string(), serde_json::json!("ece"))].into_iter().collect()),
    /// }).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn update_profile(&self, input: UpdateProfileInput) -> Result<User, Error> {
        let token = self.get_token().await?.ok_or_else(signed_out)?;
        let mut body = json!({});
        if let Some(name) = input.name {
            body["name"] = json!(name);
        }
        if let Some(profile) = input.profile {
            body["profile"] = json!(profile);
        }
        let user: User =
            self.at_account_host(op!("client.profile.update"), &[], Some(&body), Some(&token)).await?;
        self.update_stored_user(user.clone()).await?;
        Ok(user)
    }

    async fn update_stored_user(&self, user: User) -> Result<(), Error> {
        let raw = {
            let mut session = self.session.lock().await;
            let Some(s) = session.as_mut() else { return Ok(()) };
            s.user = user.clone();
            serde_json::to_string(&*s)
                .map_err(|e| Error::local("storage_error", format!("could not encode session: {e}")))?
        };
        self.storage.set(&self.storage_key, &raw).await?;
        self.emit(AuthState { signed_in: true, user: Some(user) }).await;
        Ok(())
    }

    /// The URL that starts Google sign-in; redirect the browser to it. `redirect_uri` must be one
    /// of the application's redirect URLs. Fox Login picks the Google app itself (its own, or the
    /// application's own when set up in the dashboard), so the URL is the same in both modes.
    /// Keep `state` in the user's session and compare it on return; `country` is used when
    /// Google sign-in creates a new user.
    pub fn google_sign_in_url(&self, redirect_uri: &str, state: Option<&str>, country: Option<&str>) -> String {
        let path = self.path_now(op!("oauth.google.start"), &[]).unwrap_or_else(|_| "/v1/oauth/google/start".to_string());
        let mut url = reqwest::Url::parse(&format!("{}{path}", self.host_now(None)))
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
    /// same result as [`Client::sign_in`]. Pass the `fox_region` query parameter as `region`:
    /// the code was issued by the user's region, which may not be the entry one (`None` uses
    /// the entry host). [`Client::handle_redirect`] reads the whole redirect URL (codes, new
    /// users and errors) and calls this for you.
    pub async fn exchange_google_code(&self, code: &str, region: Option<&str>) -> Result<SignInResult, Error> {
        let host = match region.filter(|r| !r.trim().is_empty()) {
            Some(r) => self.host_of(r).await,
            None => self.entry_host().await,
        };
        self.complete_sign_in(op!("client.oauth.token"), json!({ "code": code }), host).await
    }

    /// Call on the page Google sign-in returns to, with its full URL. Returns `Ok(None)` when
    /// the URL is not a Fox Login return (no `fox_code`, `fox_status` or `fox_error`).
    /// Otherwise it signs in ([`GoogleRedirect::SignIn`]: signed in, `MfaRequired` or
    /// `MfaSetupRequired`), or, for a new user, asks first:
    /// [`GoogleRedirect::CountryRequired`] (the country) or [`GoogleRedirect::ProfileRequired`]
    /// (the application's required fields, plus the country when `country` is `None`). Then
    /// call [`Client::complete_google_sign_up`].
    ///
    /// Pass the `state` given to [`Client::google_sign_in_url`] (kept in the user's session) as
    /// `expected_state`: a different `state` fails with `invalid_state` (400). A `fox_error`
    /// (for example `access_denied`) fails with that code (400).
    pub async fn handle_redirect(&self, url: &str, expected_state: Option<&str>) -> Result<Option<GoogleRedirect>, Error> {
        let u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        if !q.contains_key("fox_code") && !q.contains_key("fox_status") && !q.contains_key("fox_error") && !q.contains_key("fox_magic") {
            return Ok(None);
        }
        // A magic link may be opened in another browser than the one that asked for it: no state.
        if let Some(magic) = q.get("fox_magic").filter(|m| !m.is_empty()) {
            let result = self.sign_in_with_magic_link(magic, q.get("fox_region").map(String::as_str)).await?;
            return Ok(Some(GoogleRedirect::SignIn(result)));
        }
        if let Some(expected) = expected_state.filter(|s| !s.is_empty()) {
            if q.get("state").map(String::as_str) != Some(expected) {
                return Err(Error::local("invalid_state", "The sign-in did not start in this browser. Start again.")
                    .with_status(400));
            }
        }
        if let Some(err) = q.get("fox_error").filter(|e| !e.is_empty()) {
            let mut e = Error::local(err, format!("The sign-in did not finish ({err}).")).with_status(400);
            e.retryable = err != "access_denied" && err != "email_not_verified";
            return Err(e);
        }
        let ticket = || q.get("fox_ticket").cloned().unwrap_or_default();
        match q.get("fox_status").map(String::as_str) {
            Some("country_required") => return Ok(Some(GoogleRedirect::CountryRequired { ticket: ticket() })),
            Some("profile_required") => {
                let fields = q
                    .get("fox_fields")
                    .map(|f| f.split(',').filter(|x| !x.is_empty()).map(str::to_string).collect())
                    .unwrap_or_default();
                return Ok(Some(GoogleRedirect::ProfileRequired {
                    ticket: ticket(),
                    fields,
                    country: q.get("fox_country").cloned(),
                }));
            }
            _ => {}
        }
        // The code was issued by the user's region (`fox_region`), which may not be the entry one.
        let code = q.get("fox_code").cloned().unwrap_or_default();
        let result = self.exchange_google_code(&code, q.get("fox_region").map(String::as_str)).await?;
        Ok(Some(GoogleRedirect::SignIn(result)))
    }

    /// New Google user: creates the account and signs in. `country` is needed unless the
    /// redirect carried one; `profile` holds the required fields from
    /// [`GoogleRedirect::ProfileRequired`] (and optional ones). A `phone` in `profile` that is
    /// not an international number fails with `invalid_field` (status 0) before sending. Field
    /// errors from the server (`missing_field`, `invalid_field`, `field_taken`) can be fixed
    /// and sent again with the same ticket.
    pub async fn complete_google_sign_up(&self, input: CompleteGoogleSignUpInput) -> Result<SignInResult, Error> {
        if let Some(serde_json::Value::String(phone)) = input.profile.as_ref().and_then(|p| p.get("phone")) {
            if !phone.trim().is_empty() && normalize_phone(phone).is_none() {
                return Err(invalid_phone());
            }
        }
        let mut body = json!({ "ticket": input.ticket });
        if let Some(country) = input.country {
            body["country"] = json!(country);
        }
        if let Some(profile) = input.profile {
            body["profile"] = json!(profile);
        }
        self.complete_sign_in(op!("client.oauth.complete"), body, self.entry_host().await).await
    }

    /// Posts to a sign-in-shaped endpoint and either stores the resulting session or, when the
    /// account has two-factor authentication on, returns the MFA token without storing
    /// anything.
    async fn complete_sign_in(&self, name: &str, body: serde_json::Value, host: String) -> Result<SignInResult, Error> {
        let response: SignInResponse = self.send(&host, name, &[], Some(&body)).await?;
        match response {
            SignInResponse::Mfa { status, mfa_token, factors } => {
                self.mfa_hosts.lock().await.insert(mfa_token.clone(), host);
                Ok(match status {
                    MfaStatus::MfaRequired => SignInResult::MfaRequired { mfa_token, factors },
                    MfaStatus::MfaSetupRequired => SignInResult::MfaSetupRequired { mfa_token, factors },
                })
            }
            SignInResponse::Session(session) => {
                // The session belongs to the user's region (a Google sign-up may be created
                // elsewhere).
                let session_host =
                    if session.user.region.is_empty() { host } else { self.host_of(&session.user.region).await };
                self.save(session.user.clone(), session.token, Some(session_host)).await?;
                Ok(SignInResult::SignedIn { user: session.user })
            }
        }
    }

    /// Confirms the verification code sent by [`Client::sign_up`]. Resolves to
    /// [`SignInResult::SignedIn`] (the session is stored) or, when the account has two-factor
    /// authentication on, [`SignInResult::MfaRequired`] — finish with [`Client::verify_mfa`].
    pub async fn verify_sign_up(&self, email: &str, code: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_email(email).await?;
        self.complete_sign_in(op!("client.sign_up.verify"), json!({ "email": email, "code": code }), host).await
    }

    /// Authenticates a user. Resolves to [`SignInResult::SignedIn`] (the session is stored) or,
    /// when the account has two-factor authentication on, [`SignInResult::MfaRequired`] —
    /// finish with [`Client::verify_mfa`].
    pub async fn sign_in(&self, email: &str, password: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_email(email).await?;
        self.complete_sign_in(op!("client.sign_in"), json!({ "email": email, "password": password }), host).await
    }

    /// Authenticates a user by email **or username** (SDK contract 0.11). The body is
    /// `{identifier, password}`. An identifier without `@` is located as a username when the
    /// application has `sign_in.username` on ([`SignInMethods::username`](crate::SignInMethods::username));
    /// otherwise it is located like an email. A wrong or unknown username answers like a wrong
    /// password (`401 invalid_credentials`). Same results as [`Client::sign_in`].
    ///
    /// ```no_run
    /// # async fn run(client: &foxlogin::Client) -> Result<(), foxlogin::Error> {
    /// let result = client.sign_in_with_identifier("ece", "s3cret!").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn sign_in_with_identifier(&self, identifier: &str, password: &str) -> Result<SignInResult, Error> {
        let id = identifier.trim();
        let by_username = !id.contains('@') && self.get_app_config().await.map(|c| c.sign_in.username).unwrap_or(false);
        let host = if by_username { self.host_for_username(id).await? } else { self.host_for_email(id).await? };
        self.complete_sign_in(op!("client.sign_in"), json!({ "identifier": identifier, "password": password }), host).await
    }

    /// Finishes a sign-in that returned [`SignInResult::MfaRequired`]: a 6-digit TOTP code or a
    /// recovery code. Stores the new session and returns the signed-in user.
    pub async fn verify_mfa(&self, mfa_token: &str, code: &str) -> Result<User, Error> {
        self.verify_mfa_with(mfa_token, code, None).await
    }

    /// Like [`Client::verify_mfa`], for the second factor `factor`: `"sms"` for the code texted
    /// by [`Client::send_mfa_sms_code`].
    pub async fn verify_mfa_with_factor(&self, mfa_token: &str, code: &str, factor: &str) -> Result<User, Error> {
        self.verify_mfa_with(mfa_token, code, Some(factor).filter(|f| !f.is_empty())).await
    }

    async fn verify_mfa_with(&self, mfa_token: &str, code: &str, factor: Option<&str>) -> Result<User, Error> {
        let host = self.mfa_host(mfa_token).await;
        let mut body = json!({ "mfa_token": mfa_token, "code": code });
        if let Some(factor) = factor {
            body["factor"] = json!(factor);
        }
        let session: Session = self.send(&host, op!("client.sign_in.mfa"), &[], Some(&body)).await?;
        self.mfa_hosts.lock().await.remove(mfa_token);
        self.save(session.user.clone(), session.token, Some(host)).await?;
        Ok(session.user)
    }

    /// Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code.
    /// For the signed-in user (`None`), or with the `mfa_token` of
    /// [`SignInResult::MfaSetupRequired`] during a sign-in in an application that requires 2FA.
    /// Not active until [`Client::enable_totp`].
    pub async fn setup_totp(&self, mfa_token: Option<&str>) -> Result<TotpSetup, Error> {
        self.mfa_post(op!("client.mfa.totp.setup"), json!({}), mfa_token).await
    }

    /// Turns 2FA on with the first code from the authenticator app. Returns the one-time
    /// recovery codes (empty when the application turned them off) — show them once. With
    /// `mfa_token` the waiting sign-in finishes too: the session is stored and `user` is the
    /// signed-in user.
    pub async fn enable_totp(&self, code: &str, mfa_token: Option<&str>) -> Result<TotpEnabled, Error> {
        let r: serde_json::Value = self.mfa_post(op!("client.mfa.totp.enable"), json!({ "code": code }), mfa_token).await?;
        let recovery_codes = r
            .get("recovery_codes")
            .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
            .unwrap_or_default();
        let mut user = None;
        if let Some(token) = mfa_token {
            if r.get("access_token").is_some() {
                if let Ok(session) = serde_json::from_value::<Session>(r) {
                    let host = match self.mfa_hosts.lock().await.remove(token) {
                        Some(h) => h,
                        None => self.entry_host().await,
                    };
                    self.save(session.user.clone(), session.token, Some(host)).await?;
                    user = Some(session.user);
                }
            }
        }
        Ok(TotpEnabled { recovery_codes, user })
    }

    /// Turns 2FA off for the signed-in user; needs a current code (or a recovery code). Fails
    /// with `signed_out` (401) when nobody is signed in.
    pub async fn disable_totp(&self, code: &str) -> Result<(), Error> {
        self.mfa_post_no_content(op!("client.mfa.totp.disable"), json!({ "code": code }), None).await
    }

    /// A 2FA call: with the access token at the account's region, or (during a sign-in) with
    /// `mfa_token` in the body, at the host that issued it.
    async fn mfa_post<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        mut body: serde_json::Value,
        mfa_token: Option<&str>,
    ) -> Result<T, Error> {
        if let Some(token) = mfa_token {
            body["mfa_token"] = json!(token);
            let host = self.mfa_host(token).await;
            return self.send(&host, name, &[], Some(&body)).await;
        }
        let token = self.get_token().await?.ok_or_else(signed_out)?;
        self.at_account_host(name, &[], Some(&body), Some(&token)).await
    }

    /// [`Client::mfa_post`] for an answer without a body.
    async fn mfa_post_no_content(
        &self,
        name: &str,
        mut body: serde_json::Value,
        mfa_token: Option<&str>,
    ) -> Result<(), Error> {
        if let Some(token) = mfa_token {
            body["mfa_token"] = json!(token);
            let host = self.mfa_host(token).await;
            return self.send_no_content(&host, name, &[], Some(&body)).await;
        }
        let token = self.get_token().await?.ok_or_else(signed_out)?;
        self.at_account_host_no_content(name, &[], Some(&body), Some(&token)).await
    }

    /// SMS sign-in, step 1: sends a 6-digit code to the user with this phone number
    /// (international format, e.g. `"+905321234567"`; spaces and dashes are fine). Always
    /// resolves to `{status: "code_sent"}`, also when no account has the number. A number that
    /// can't be international fails with `invalid_field` (status 0) before sending. Needs SMS
    /// sign-in turned on for the application.
    pub async fn send_sms_code(&self, phone: &str) -> Result<CodeSentResult, Error> {
        let phone = normalize_phone(phone).ok_or_else(invalid_phone)?;
        let host = self.host_for_phone(&phone).await?;
        self.send(&host, op!("client.sign_in.sms"), &[], Some(&json!({ "phone": phone }))).await
    }

    /// SMS sign-in, step 2: the code from the SMS signs the user in. Resolves like
    /// [`Client::sign_in`] (a second factor may be needed).
    pub async fn sign_in_with_sms(&self, phone: &str, code: &str) -> Result<SignInResult, Error> {
        let phone = normalize_phone(phone).unwrap_or_else(|| phone.to_string());
        let host = self.host_for_phone(&phone).await?;
        self.complete_sign_in(op!("client.sign_in.sms.verify"), json!({ "phone": phone, "code": code }), host).await
    }

    /// Emails a one-time sign-in code. Always resolves to `{status: "code_sent"}`.
    pub async fn send_sign_in_code(&self, email: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_for_email(email).await?;
        self.send(&host, op!("client.sign_in.email_code"), &[], Some(&json!({ "email": email }))).await
    }

    /// Signs in with the code emailed by [`Client::send_sign_in_code`] (passwordless).
    /// Resolves to [`SignInResult::SignedIn`] or [`SignInResult::MfaRequired`], like
    /// [`Client::sign_in`].
    pub async fn sign_in_with_code(&self, email: &str, code: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_email(email).await?;
        self.complete_sign_in(op!("client.sign_in.email_code.verify"), json!({ "email": email, "code": code }), host).await
    }

    /// Emails a password reset code, or a link when the application uses reset links. Always
    /// resolves to `{status: "code_sent"}` or `{status: "link_sent"}`.
    pub async fn start_password_reset(&self, email: &str) -> Result<CodeSentResult, Error> {
        self.start_password_reset_with(email, None).await
    }

    /// Like [`Client::start_password_reset`]; `redirect_url` is the page of yours a reset link
    /// opens (one of the application's redirect URLs), for applications that use reset links.
    /// It gets the `prt_…` token: see [`Client::check_password_reset_link`].
    pub async fn start_password_reset_with_redirect(&self, email: &str, redirect_url: &str) -> Result<CodeSentResult, Error> {
        self.start_password_reset_with(email, Some(redirect_url).filter(|u| !u.is_empty())).await
    }

    async fn start_password_reset_with(&self, email: &str, redirect_url: Option<&str>) -> Result<CodeSentResult, Error> {
        let host = self.host_for_email(email).await?;
        let mut body = json!({ "email": email });
        if let Some(url) = redirect_url {
            body["redirect_url"] = json!(url);
        }
        self.send(&host, op!("client.password_reset"), &[], Some(&body)).await
    }

    /// Sets a new password with the code emailed by [`Client::start_password_reset`], ends all
    /// other sessions and signs in. Resolves to [`SignInResult::SignedIn`] or
    /// [`SignInResult::MfaRequired`], like [`Client::sign_in`].
    pub async fn confirm_password_reset(&self, email: &str, code: &str, password: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_email(email).await?;
        self.complete_sign_in(
            op!("client.password_reset.confirm"),
            json!({ "email": email, "code": code, "password": password }),
            host,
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

        match self
            .at_account_host::<TokenPair>(
                op!("client.token.refresh"),
                &[],
                Some(&json!({ "refresh_token": current.refresh_token })),
                None,
            )
            .await
        {
            Ok(token) => {
                let access_token = token.access_token.clone();
                self.save(current.user, token, None).await?;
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
        let host = self.session_host().await;
        self.clear().await?;
        if let Some(refresh_token) = refresh_token {
            let _ = self
                .send_no_content(&host, op!("client.sign_out"), &[], Some(&json!({ "refresh_token": refresh_token })))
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

/// The payload for [`Client::complete_google_sign_up`].
#[derive(Debug, Clone, Default)]
pub struct CompleteGoogleSignUpInput {
    /// `fox_ticket` from the redirect ([`GoogleRedirect::CountryRequired`] /
    /// [`GoogleRedirect::ProfileRequired`]).
    pub ticket: String,
    /// An ISO 3166-1 alpha-2 code; needed unless the redirect carried one.
    pub country: Option<String>,
    /// Values of the application's user fields (the required ones from
    /// [`GoogleRedirect::ProfileRequired`]).
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
}

/// The result of [`Client::sign_up`]: always `{status: "verification_sent"}`.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SignUpResult {
    pub status: String,
}

/// The payload for [`Client::update_profile`]. `None` leaves a value unchanged.
#[derive(Debug, Clone, Default)]
pub struct UpdateProfileInput {
    /// The new name; `Some("")` removes it.
    pub name: Option<String>,
    /// Values of user fields marked "user can edit"; a `null` value removes it unless the
    /// field is required.
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, serde::Deserialize)]
struct LocateResult {
    region: String,
    host: String,
}

fn invalid_phone() -> Error {
    let mut err = Error::local("invalid_field", "phone: an international number such as +905321234567.");
    err.details.insert("field".into(), json!("phone"));
    err
}

fn signed_out() -> Error {
    Error::local("signed_out", "Sign in first.").with_status(401)
}
