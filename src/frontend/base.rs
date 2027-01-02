//! The end-user part of the SDK: sign-up, sign-in and session management, authenticated with a
//! publishable key.

use crate::discovery::{self, Discovery, DiscoveryDocument, Persisted, RequestOptions, Trust};
use crate::error::Error;
use crate::transport::{call_bytes, decode_json, decode_optional, method_of};
use crate::types::{
    AppConfig, Availability, CodeSentResult, IdentifierKind, IpCheck, MfaStatus, Requirements, SignInResponse,
    SignInResult, TokenPair, User,
};
use crate::validate::{is_valid_email, is_valid_username, normalize_phone, parse_identifier};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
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

/// Where the [`FoxLoginFrontend`] keeps the session (refresh token and user) between runs.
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
/// [`FoxLoginFrontend::on_change`].
#[derive(Debug, Clone)]
pub struct AuthState {
    pub signed_in: bool,
    pub user: Option<User>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct StoredSession {
    /// A host a region named for this account with `409 wrong_region` (`host_region` is set
    /// then). Without `host_region` it is the host the sign-in went to, kept by older versions
    /// and not used: calls after sign-in go to the host of the account's region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) host: Option<String>,
    /// The region that named `host` with `409 wrong_region` (`"?"` when it named none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) host_region: Option<String>,
    pub(crate) user: User,
    pub(crate) access_token: String,
    pub(crate) refresh_token: String,
    pub(crate) expires_at_unix_ms: i64,
    /// Id of the server session (for the hosted sign-out page). Missing in sessions stored by
    /// versions before 0.10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) session_id: Option<String>,
}

/// The region the signed-in account lives in: the user's `region`, else the `rgn` claim of the
/// access token, else the region in the user id (`usr_tr_…` or `usr_tr1_…`). `None` when none names one.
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
    region_of_segment(r).map(|r| r.to_ascii_uppercase())
}

/// The region in one id segment: `eu` (older servers) or `eu1` (newer servers add a cell
/// number after the region) both name `eu`. `None` for anything else.
pub(crate) fn region_of_segment(segment: &str) -> Option<&str> {
    let region = segment.get(..2)?;
    let cell = &segment[2..];
    (region.bytes().all(|b| b.is_ascii_lowercase()) && cell.bytes().all(|b| b.is_ascii_digit())).then_some(region)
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

/// The restricted token of a sign-in that answered `status: "requirements"`, and the host of the
/// account's region. Kept in memory only: it is not a session.
#[derive(Debug, Clone)]
pub(crate) struct PendingRequirements {
    pub(crate) token: String,
    pub(crate) host: String,
    pub(crate) expires_at_unix_ms: i64,
}

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as i64
}

type Listener = Box<dyn Fn(AuthState) + Send + Sync>;

/// Builds a [`FoxLoginFrontend`]. Created with [`FoxLoginFrontend::builder`].
pub struct FoxLoginFrontendBuilder<S: SessionStorage = MemoryStorage> {
    publishable_key: String,
    base_url: Option<String>,
    region_hosts: HashMap<String, String>,
    discovery_url: Option<String>,
    allowed_hosts: Vec<String>,
    storage: S,
    http_client: Option<reqwest::Client>,
}

impl FoxLoginFrontendBuilder<MemoryStorage> {
    pub(crate) fn new(publishable_key: impl Into<String>) -> Self {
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

impl<S: SessionStorage> FoxLoginFrontendBuilder<S> {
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
    /// [`FoxLoginFrontendBuilder::base_url`], else the `FOXLOGIN_BASE_URL` environment variable (the
    /// deployment root, e.g. `https://api-staging.foxlogin.app`; region hosts then come from the
    /// document), else the built-in host of the key's region. Its host is trusted (see
    /// [`FoxLoginFrontendBuilder::allowed_host`]).
    pub fn discovery_url(mut self, url: impl Into<String>) -> Self {
        self.discovery_url = Some(url.into());
        self
    }

    /// Lets the discovery document name hosts outside `foxlogin.app` (self-hosting, tests):
    /// `"auth.example.com"` (https, also names under it) or `"http://localhost"` (plain http is
    /// accepted only for `localhost` and `127.0.0.1`, and only when named with `http://`).
    /// The hosts of [`FoxLoginFrontendBuilder::base_url`], [`FoxLoginFrontendBuilder::region_host`] and
    /// [`FoxLoginFrontendBuilder::discovery_url`] are trusted without this. A document naming any other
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
    pub fn storage<S2: SessionStorage>(self, storage: S2) -> FoxLoginFrontendBuilder<S2> {
        FoxLoginFrontendBuilder {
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
    pub fn build(self) -> Result<FoxLoginFrontend<S>, Error> {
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

        Ok(FoxLoginFrontend {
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
            #[cfg(feature = "social")]
            social_pending: Default::default(),
            session: Mutex::new(None),
            requirements: Mutex::new(None),
            loaded: Mutex::new(false),
            refresh_gate: Mutex::new(()),
            #[cfg(feature = "magic-link")]
            magic_link_gate: Mutex::new(()),
            listeners: Mutex::new(HashMap::new()),
            next_listener_id: AtomicU64::new(0),
        })
    }
}

/// The core end-user client (frontend entry point): configuration, sign-up, password and
/// email-code sign-in, password reset, the second sign-in step with a code, tokens and refresh,
/// profile, sign-out, locate / availability / IP check and discovery. One instance per
/// application. Features such as social sign-in or passkeys are functions in the modules of
/// [`crate::frontend`] that take this client; the all-in-one `foxlogin::Client` has them as
/// methods.
///
/// ```no_run
/// # async fn run() -> Result<(), foxlogin::Error> {
/// use foxlogin::frontend::{FoxLoginFrontend, SignInResult, SignUpInput};
///
/// let fox = FoxLoginFrontend::new("pk_live_eu_abc123")?;
/// fox.sign_up(SignUpInput {
///     email: Some("a@b.com".into()), password: Some("s3cret!".into()), country: "DE".into(), ..Default::default()
/// }).await?;
/// match fox.verify_sign_up("a@b.com", "123456").await? {
///     SignInResult::SignedIn { user } => println!("signed in as {}", user.id),
///     SignInResult::MfaRequired { mfa_token, .. } => {
///         // ask the user for a TOTP code, then:
///         fox.verify_mfa(&mfa_token, "123456").await?;
///     }
///     SignInResult::MfaSetupRequired { .. } => {
///         // the application requires 2FA: set it up with the `mfa` feature
///         // (foxlogin::frontend::mfa::setup_totp / enable_totp).
///     }
///     SignInResult::Requirements(req) => {
///         // ask for what req.details names (missing fields, codes to verify), then:
///         fox.complete_requirements().await?;
///     }
/// }
/// let token = fox.get_token().await?; // send to your backend as Bearer
/// # Ok(())
/// # }
/// ```
pub struct FoxLoginFrontend<S: SessionStorage = MemoryStorage> {
    pub(crate) base_url: String,
    /// Upper-case region of the publishable key.
    pub(crate) entry_region: String,
    /// The deployment's discovery document (hosts and paths).
    pub(crate) discovery: Discovery,
    /// Where the discovery document is kept in `storage`.
    pub(crate) discovery_storage_key: String,
    /// Whether a stored discovery document was read from `storage`.
    pub(crate) discovery_loaded: Mutex<bool>,
    /// Generation of the discovery copy last written to `storage`.
    pub(crate) discovery_persisted: Mutex<Option<u64>>,
    /// Region (upper case) → host, from [`FoxLoginFrontendBuilder::region_host`] / [`FoxLoginFrontendBuilder::base_url`].
    pub(crate) host_overrides: HashMap<String, String>,
    /// The application's config once fetched successfully (failures are not cached).
    pub(crate) config: Mutex<Option<AppConfig>>,
    /// Lower-cased email → host of its region (from sign-up or `locate`), so codes are checked
    /// where they were sent.
    pub(crate) email_hosts: Mutex<HashMap<String, String>>,
    /// MFA token → host that issued it.
    pub(crate) mfa_hosts: Mutex<HashMap<String, String>>,
    pub(crate) key: String,
    pub(crate) storage: S,
    pub(crate) http: reqwest::Client,
    pub(crate) storage_key: String,
    /// The social sign-in started by a URL builder (see `social`).
    #[cfg(feature = "social")]
    pub(crate) social_pending: std::sync::Mutex<Option<super::social::Pending>>,
    pub(crate) session: Mutex<Option<StoredSession>>,
    /// The restricted token of the last sign-in that answered `requirements` (see
    /// [`FoxLoginFrontend::requirements_token`]).
    pub(crate) requirements: Mutex<Option<PendingRequirements>>,
    pub(crate) loaded: Mutex<bool>,
    /// Gate ensuring at most one refresh HTTP call runs at a time. Concurrent callers queue on
    /// this `tokio::sync::Mutex`; once a caller acquires it, it re-checks whether another
    /// caller already completed the refresh while it waited and, if so, reuses that result
    /// instead of making a second call.
    pub(crate) refresh_gate: Mutex<()>,
    /// Held while the magic-link verifier in `storage` is read and written, so links asked for at
    /// the same time share one verifier.
    #[cfg(feature = "magic-link")]
    pub(crate) magic_link_gate: Mutex<()>,
    pub(crate) listeners: Mutex<HashMap<u64, Listener>>,
    pub(crate) next_listener_id: AtomicU64,
}

impl FoxLoginFrontend<MemoryStorage> {
    /// Starts building a client with in-memory storage.
    pub fn builder(publishable_key: impl Into<String>) -> FoxLoginFrontendBuilder<MemoryStorage> {
        FoxLoginFrontendBuilder::new(publishable_key)
    }

    /// Creates a client with the default (in-memory) storage. Equivalent to
    /// `FoxLoginFrontend::builder(key).build()`.
    pub fn new(publishable_key: impl Into<String>) -> Result<Self, Error> {
        Self::builder(publishable_key).build()
    }
}

impl<S: SessionStorage> FoxLoginFrontend<S> {
    /// The host the client starts from: the built-in host of the publishable key's region, or
    /// [`FoxLoginFrontendBuilder::base_url`]. The discovery document is fetched there; calls before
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
    pub(crate) async fn load_stored_discovery(&self) {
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
    pub(crate) async fn persist_discovery(&self) {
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
    pub(crate) async fn doc(&self) -> Option<Arc<DiscoveryDocument>> {
        self.load_stored_discovery().await;
        let doc = self.discovery.current().await;
        self.persist_discovery().await;
        doc
    }

    /// Method and filled-in path of an operation, from the discovery document, else from the
    /// built-in table.
    pub(crate) async fn route(&self, name: &str, params: &[(&str, &str)]) -> Result<(reqwest::Method, String), Error> {
        let doc = self.doc().await;
        let (op, path) = discovery::resolve(doc.as_deref(), name, params)?;
        Ok((method_of(&op.method), path))
    }

    /// Sends an operation to `host` with the publishable key, as a client call before sign-in.
    pub(crate) async fn send<T: serde::de::DeserializeOwned>(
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

    /// [`FoxLoginFrontend::send`] for an answer without a body.
    pub(crate) async fn send_no_content(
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
    /// use [`FoxLoginFrontend::operation_url`] for `hosted` pages), `invalid_request` (a missing path
    /// parameter), and every error the server answers.
    ///
    /// ```no_run
    /// # async fn run(client: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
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

    /// The current auth state. Call [`FoxLoginFrontend::ready`] first after creating the client if the
    /// storage backend may need to load a previously persisted session.
    pub async fn state(&self) -> AuthState {
        self.ensure_loaded().await;
        self.state_locked().await
    }

    pub(crate) async fn state_locked(&self) -> AuthState {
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

    pub(crate) async fn ensure_loaded(&self) {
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
    /// Returns an id that can be passed to [`FoxLoginFrontend::remove_listener`] to unsubscribe.
    pub async fn on_change<F>(&self, listener: F) -> u64
    where
        F: Fn(AuthState) + Send + Sync + 'static,
    {
        let id = self.next_listener_id.fetch_add(1, Ordering::Relaxed);
        self.listeners.lock().await.insert(id, Box::new(listener));
        id
    }

    /// Unsubscribes a listener previously registered with [`FoxLoginFrontend::on_change`].
    pub async fn remove_listener(&self, id: u64) {
        self.listeners.lock().await.remove(&id);
    }

    pub(crate) async fn emit(&self, state: AuthState) {
        let listeners = self.listeners.lock().await;
        for listener in listeners.values() {
            listener(state.clone());
        }
    }

    pub(crate) fn post_headers(&self) -> [(&'static str, String); 1] {
        [("X-Fox-Publishable-Key", self.key.clone())]
    }

    pub(crate) async fn save(&self, user: User, token: TokenPair, host: Option<String>) -> Result<(), Error> {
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
        *self.requirements.lock().await = None;
        *self.loaded.lock().await = true;

        self.emit(AuthState { signed_in: true, user: Some(user) }).await;
        Ok(())
    }

    pub(crate) async fn clear(&self) -> Result<(), Error> {
        let had_session = { self.session.lock().await.take().is_some() };
        *self.requirements.lock().await = None;
        *self.loaded.lock().await = true;
        self.storage.remove(&self.storage_key).await?;
        if had_session {
            self.emit(AuthState { signed_in: false, user: None }).await;
        }
        Ok(())
    }

    /// Host of a region: an override, the discovery document, the application's map, or
    /// `https://<region>.auth.foxlogin.app`.
    pub(crate) async fn host_of(&self, region: &str) -> String {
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

    /// Host for a NEW sign-in or sign-up in a region: [`FoxLoginFrontend::host_of`], except that a region
    /// the discovery document lists with a status other than `active` takes no new sign-ins
    /// (the entry host instead).
    pub(crate) async fn host_for_new_account(&self, region: &str) -> String {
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
    /// built-in host ([`FoxLoginFrontend::base_url`]).
    pub(crate) async fn entry_host(&self) -> String {
        if let Some(h) = self.host_overrides.get(&self.entry_region) {
            return h.clone();
        }
        match self.doc().await.and_then(|d| d.regions.get(&self.entry_region).map(|r| r.host.clone())) {
            Some(host) => host,
            None => self.base_url.clone(),
        }
    }

    /// [`FoxLoginFrontend::entry_host`] or the host of a region, from the copy held now (no fetch): for
    /// the URL builders, which are not async.
    #[allow(dead_code)] // used by some feature units only
    pub(crate) fn host_now(&self, region: Option<&str>) -> String {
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
    #[allow(dead_code)] // used by some feature units only
    pub(crate) fn path_now(&self, name: &str, params: &[(&str, &str)]) -> Result<String, Error> {
        let doc = self.discovery.peek();
        discovery::resolve(doc.as_deref(), name, params).map(|(_, path)| path)
    }

    /// The override for a region the server named, or the host it reported.
    pub(crate) fn override_or(&self, region: Option<&str>, host: &str) -> String {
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
    pub(crate) async fn host_for_email(&self, email: &str) -> Result<String, Error> {
        self.locate_host("email", email, email.trim().to_lowercase()).await
    }

    /// The region host of the user with this username (applications with `sign_in.username`
    /// on): asks `/v1/client/locate` once per username and caches it; the entry host when that
    /// fails. Like an email, the answer does not tell whether the username exists.
    pub(crate) async fn host_for_username(&self, username: &str) -> Result<String, Error> {
        self.locate_host("username", username, format!("username:{}", username.trim().to_lowercase())).await
    }

    /// The region host of the user with this phone number (E.164), like
    /// [`FoxLoginFrontend::host_for_email`].
    pub(crate) async fn host_for_phone(&self, phone: &str) -> Result<String, Error> {
        let key = format!("phone:{}", normalize_phone(phone).unwrap_or_else(|| phone.trim().to_string()));
        self.locate_host("phone", phone, key).await
    }

    /// Asks `/v1/client/locate` with `{field: value}` once per `cache_key`; the entry host when
    /// that fails (except for rate limits and a bad key).
    async fn locate_host(&self, field: &str, value: &str, cache_key: String) -> Result<String, Error> {
        if let Some(h) = self.email_hosts.lock().await.get(&cache_key) {
            return Ok(h.clone());
        }
        let entry = self.entry_host().await;
        let mut body = json!({});
        body[field] = json!(value);
        let located: Result<LocateResult, Error> = self.send(&entry, op!("client.locate"), &[], Some(&body)).await;
        match located {
            Ok(r) => {
                let host = self.override_or(Some(&r.region), &r.host);
                self.email_hosts.lock().await.insert(cache_key, host.clone());
                Ok(host)
            }
            Err(e) if e.code == "rate_limited" || e.code == "invalid_publishable_key" => Err(e),
            Err(_) => Ok(entry),
        }
    }

    /// Reads a sign-in box value with the application's `default_calling_code` (see
    /// [`parse_identifier`](crate::parse_identifier)). Without the app info, no calling code.
    pub(crate) async fn classify_identifier(&self, identifier: &str) -> (IdentifierKind, String) {
        let calling_code = self.get_app_config().await.ok().and_then(|c| c.identifiers).and_then(|i| i.default_calling_code);
        parse_identifier(identifier, calling_code.as_deref())
    }

    /// The region host where the account with this sign-in identifier (email, phone or username,
    /// as typed in one box) signs in: read like the server reads it
    /// ([`parse_identifier`](crate::parse_identifier) with the application's
    /// `default_calling_code`), then located with `/v1/client/locate` (`email`, `phone` or
    /// `username`) once per value and cached. The answer does not tell whether an account has
    /// it; the entry host when locating fails.
    pub async fn host_for_identifier(&self, identifier: &str) -> Result<String, Error> {
        let (kind, value) = self.classify_identifier(identifier).await;
        match kind {
            IdentifierKind::Phone => self.host_for_phone(&value).await,
            IdentifierKind::Username => self.host_for_username(&value).await,
            IdentifierKind::Email | IdentifierKind::Other => self.host_for_email(&value).await,
        }
    }

    /// Host of the region the signed-in account lives in: every call after sign-in (refresh,
    /// sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes there, whichever
    /// host the sign-in went to. A host learned from `409 wrong_region` wins. The entry host
    /// when signed out.
    pub(crate) async fn session_host(&self) -> String {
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
    /// signed out). For your own calls to the end-user API with [`FoxLoginFrontend::get_token`].
    pub async fn account_host(&self) -> String {
        self.session_host().await
    }

    /// Headers of a call after sign-in: the publishable key, and the access token if given.
    pub(crate) fn account_headers(&self, token: Option<&str>) -> Vec<(&'static str, String)> {
        let mut headers = vec![("X-Fox-Publishable-Key", self.key.clone())];
        if let Some(t) = token {
            headers.push(("Authorization", format!("Bearer {t}")));
        }
        headers
    }

    /// For a `409 wrong_region` answer to a call after sign-in: stores the host it names with
    /// the session and returns it; `None` for any other error.
    pub(crate) async fn learn_account_host(&self, err: &Error) -> Result<Option<String>, Error> {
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
    pub(crate) async fn at_account_host_bytes(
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
    /// [`FoxLoginFrontend::at_account_host_bytes`]), decoding the JSON answer.
    pub(crate) async fn at_account_host<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
        token: Option<&str>,
    ) -> Result<T, Error> {
        let (method, path) = self.route(name, params).await?;
        decode_json(&self.at_account_host_bytes(method, &path, &[], body, token).await?)
    }

    /// [`FoxLoginFrontend::at_account_host`] for an answer without a body.
    #[allow(dead_code)] // used by some feature units only
    pub(crate) async fn at_account_host_no_content(
        &self,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
        token: Option<&str>,
    ) -> Result<(), Error> {
        let (method, path) = self.route(name, params).await?;
        self.at_account_host_bytes(method, &path, &[], body, token).await.map(|_| ())
    }

    /// Registers a new user with an email, a phone number (E.164) and/or a username (at least
    /// one; see [`AppConfig::identifiers`](crate::AppConfig::identifiers) for what the
    /// application takes), a password when the application uses passwords, and the country.
    /// `input.profile` holds the values of the application's user fields (see
    /// [`FoxLoginFrontend::get_app_config`]).
    ///
    /// With an email or a phone, a code is sent (to the email when both are given, else by SMS)
    /// and the answer is [`SignUpOutcome::VerificationSent`], also when the value already has an
    /// account (no enumeration); finish with [`FoxLoginFrontend::verify_sign_up`] /
    /// [`FoxLoginFrontend::verify_sign_up_identifier`]. With only a username the account is
    /// created at once: [`SignUpOutcome::Completed`] (signed in, or a second step / requirements).
    ///
    /// The user is stored in the region of `input.country`, so the request goes to that
    /// region's host. Checked before anything is sent (status 0): no identifier
    /// (`missing_identifier`), a malformed email (`invalid_email`), phone (`invalid_phone`) or
    /// username (`invalid_username`), and a `phone` in `input.profile` that is not an
    /// international number (`invalid_field`, `details["field"] == "phone"`). End users cannot
    /// pick labels: the server answers `400 labels_not_allowed`; set labels from your backend.
    pub async fn sign_up(&self, input: SignUpInput) -> Result<SignUpOutcome, Error> {
        let email = input.email.as_deref().map(str::trim).filter(|v| !v.is_empty());
        let phone = input.phone.as_deref().map(str::trim).filter(|v| !v.is_empty());
        let username = input.username.as_deref().map(str::trim).filter(|v| !v.is_empty());
        if email.is_none() && phone.is_none() && username.is_none() {
            return Err(local_field_error("missing_identifier", "email", "Enter an email address, a phone number or a username."));
        }
        if let Some(email) = email {
            if !is_valid_email(email) {
                return Err(local_field_error("invalid_email", "email", "Enter a valid email address."));
            }
        }
        let phone = match phone {
            Some(p) => Some(normalize_phone(p).ok_or_else(|| {
                local_field_error("invalid_phone", "phone", "Enter the phone number with its country code, such as +905321234567.")
            })?),
            None => None,
        };
        if let Some(username) = username {
            if !is_valid_username(username) {
                return Err(local_field_error(
                    "invalid_username",
                    "username",
                    "A username is 3 to 32 characters: letters, digits, _ . and -.",
                ));
            }
        }
        if let Some(serde_json::Value::String(p)) = input.profile.as_ref().and_then(|p| p.get("phone")) {
            if !p.trim().is_empty() && normalize_phone(p).is_none() {
                return Err(invalid_phone());
            }
        }
        let mut body = json!({ "country": input.country });
        if let Some(email) = email {
            body["email"] = json!(email);
        }
        if let Some(phone) = &phone {
            body["phone"] = json!(phone);
        }
        if let Some(username) = username {
            body["username"] = json!(username);
        }
        if let Some(password) = input.password.filter(|p| !p.is_empty()) {
            body["password"] = json!(password);
        }
        if let Some(name) = input.name {
            body["name"] = json!(name);
        }
        if let Some(profile) = input.profile {
            body["profile"] = json!(profile);
        }
        // The user is stored in their country's region: send the sign-up to that region's host.
        let mut host = self.host_for_new_account(&self.region_for_country(&input.country).await).await;
        let answer: serde_json::Value = match self.send(&host, op!("client.sign_up"), &[], Some(&body)).await {
            Err(e) if e.code == "wrong_region" && e.details_str("host").is_some() => {
                host = self.override_or(e.details_str("region"), e.details_str("host").unwrap_or_default());
                self.send(&host, op!("client.sign_up"), &[], Some(&body)).await?
            }
            other => other?,
        };
        // The code is checked where it was sent.
        if let Some(email) = email {
            self.email_hosts.lock().await.insert(email.to_lowercase(), host.clone());
        }
        if let Some(phone) = &phone {
            self.email_hosts.lock().await.insert(format!("phone:{phone}"), host.clone());
        }
        if let Some(username) = username {
            self.email_hosts.lock().await.insert(format!("username:{}", username.to_lowercase()), host.clone());
        }
        if answer.get("status").and_then(|v| v.as_str()) == Some("verification_sent") {
            let channel = answer.get("channel").and_then(|v| v.as_str()).map(str::to_string);
            let channel = channel.unwrap_or_else(|| if email.is_some() { "email".into() } else { "phone".into() });
            return Ok(SignUpOutcome::VerificationSent { channel });
        }
        let response: SignInResponse = serde_json::from_value(answer)
            .map_err(|e| Error::local("invalid_response", format!("could not decode response: {e}")))?;
        self.finish_sign_in_response(response, host).await.map(SignUpOutcome::Completed)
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
    /// # async fn run(client: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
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
    /// # async fn run(client: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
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
    ///
    /// While a sign-in waits on requirements ([`SignInResult::Requirements`]) and nobody is
    /// signed in, it uses the requirements token, so the form can show what is there.
    pub async fn get_profile(&self) -> Result<User, Error> {
        let user: User = self.restricted_call(op!("client.profile.get"), &[], None).await?;
        self.update_stored_user(user.clone()).await?;
        Ok(user)
    }

    /// A call that a requirements token may make too (profile, identifier changes): with the
    /// signed-in session when there is one, else with the held requirements token at its host,
    /// else `signed_out`.
    pub(crate) async fn restricted_call<T: serde::de::DeserializeOwned>(
        &self,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
    ) -> Result<T, Error> {
        decode_json(&self.restricted_call_bytes(name, params, body).await?)
    }

    pub(crate) async fn restricted_call_bytes(
        &self,
        name: &str,
        params: &[(&str, &str)],
        body: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, Error> {
        let (method, path) = self.route(name, params).await?;
        if let Some(token) = self.get_token().await? {
            return self.at_account_host_bytes(method, &path, &[], body, Some(&token)).await;
        }
        let pending = self.requirements.lock().await.clone().ok_or_else(signed_out)?;
        call_bytes(&self.http, method, &format!("{}{path}", pending.host), &self.account_headers(Some(&pending.token)), body).await
    }

    /// The signed-in user changes their own details: `name` and the application's user fields
    /// marked "user can edit". An empty name or a `null` profile value removes it unless the
    /// field is required. Errors: `field_not_editable`, `missing_field`, `invalid_field` (400),
    /// `field_taken` (409), with `details_str("field")` naming the field; `signed_out` (401)
    /// when nobody is signed in. Email, phone and username are identifiers: changing them here
    /// answers `409 identifier_change_2fa_required` with `details` `field`, `factors` (the strong
    /// factors the account has; empty: set one up first) and `steps` (`["factor", "new_code"]`)
    /// (use [`FoxLoginFrontend::start_identifier_change`]). Works with a requirements token too (fill
    /// in `data_required` fields, then [`FoxLoginFrontend::complete_requirements`]).
    ///
    /// ```no_run
    /// # async fn run(client: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
    /// let user = client.update_profile(foxlogin::UpdateProfileInput {
    ///     name: Some("Ece".into()),
    ///     profile: Some([("company".to_string(), serde_json::json!("Anka"))].into_iter().collect()),
    /// }).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn update_profile(&self, input: UpdateProfileInput) -> Result<User, Error> {
        let mut body = json!({});
        if let Some(name) = input.name {
            body["name"] = json!(name);
        }
        if let Some(profile) = input.profile {
            body["profile"] = json!(profile);
        }
        let user: User = self.restricted_call(op!("client.profile.update"), &[], Some(&body)).await?;
        self.update_stored_user(user.clone()).await?;
        Ok(user)
    }

    pub(crate) async fn update_stored_user(&self, user: User) -> Result<(), Error> {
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

    /// Posts to a sign-in-shaped endpoint and either stores the resulting session or, when the
    /// account has two-factor authentication on, returns the MFA token without storing
    /// anything (a `requirements` answer keeps the requirements token only).
    pub(crate) async fn complete_sign_in(&self, name: &str, body: serde_json::Value, host: String) -> Result<SignInResult, Error> {
        let response: SignInResponse = self.send(&host, name, &[], Some(&body)).await?;
        self.finish_sign_in_response(response, host).await
    }

    /// Stores what a sign-in-shaped answer means (see [`FoxLoginFrontend::complete_sign_in`]).
    pub(crate) async fn finish_sign_in_response(&self, response: SignInResponse, host: String) -> Result<SignInResult, Error> {
        match response {
            SignInResponse::Requirements { requirements, details, requirements_token, access_token, expires_in, user, .. } => {
                let held = self.hold_requirements(requirements_token.or(access_token), expires_in, user.as_ref(), host).await?;
                Ok(SignInResult::Requirements(Requirements {
                    requirements,
                    details: details.unwrap_or_default(),
                    requirements_token: held,
                    expires_in,
                    user,
                }))
            }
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

    /// Keeps the restricted token of a `requirements` answer (never as a session) and returns
    /// it. Its host is the user's region when the answer names one.
    async fn hold_requirements(&self, token: Option<String>, expires_in: i64, user: Option<&User>, host: String) -> Result<String, Error> {
        let token = token
            .filter(|t| !t.is_empty())
            .ok_or_else(|| Error::local("invalid_response", "a requirements answer without requirements_token"))?;
        let host = match user.map(|u| u.region.trim()).filter(|r| !r.is_empty()) {
            Some(region) => self.host_of(region).await,
            None => host,
        };
        let expires_in = if expires_in > 0 { expires_in } else { 600 };
        *self.requirements.lock().await =
            Some(PendingRequirements { token: token.clone(), host, expires_at_unix_ms: now_unix_ms() + expires_in * 1000 });
        Ok(token)
    }

    /// For a call that returns the signed-in user after a second factor: stores the session and
    /// returns the user. A `requirements` answer keeps the requirements token and fails with
    /// `requirements_pending` (status 403; `details` has `requirements`, `details` and
    /// `requirements_token`): continue with [`FoxLoginFrontend::complete_requirements`].
    pub(crate) async fn finish_second_factor(&self, response: SignInResponse, host: String) -> Result<User, Error> {
        match self.finish_sign_in_response(response, host).await? {
            SignInResult::SignedIn { user } => Ok(user),
            SignInResult::Requirements(r) => Err(requirements_error(&r)),
            SignInResult::MfaRequired { .. } | SignInResult::MfaSetupRequired { .. } => {
                Err(Error::local("invalid_response", "the server asked for another second factor"))
            }
        }
    }

    /// The restricted token of the last sign-in that answered [`SignInResult::Requirements`],
    /// while it is valid and nobody signed in since. Send it as Bearer to your own calls of the
    /// profile or identifier endpoints; the SDK uses it itself for
    /// [`FoxLoginFrontend::get_profile`], [`FoxLoginFrontend::update_profile`], the identifier
    /// calls and [`FoxLoginFrontend::complete_requirements`].
    pub async fn requirements_token(&self) -> Option<String> {
        let held = self.requirements.lock().await.clone()?;
        (held.expires_at_unix_ms > now_unix_ms()).then_some(held.token)
    }

    /// Once the user has given what a [`SignInResult::Requirements`] answer asked for (profile
    /// fields with [`FoxLoginFrontend::update_profile`], codes with the identifier calls), asks
    /// again (`POST /v1/client/requirements/complete` with the requirements token): a full
    /// session (stored, [`SignInResult::SignedIn`]), [`SignInResult::MfaSetupRequired`], or
    /// [`SignInResult::Requirements`] with what is still owed. Fails with `signed_out` (401)
    /// when no requirements token is held; see
    /// [`FoxLoginFrontend::complete_requirements_with_token`].
    pub async fn complete_requirements(&self) -> Result<SignInResult, Error> {
        let held = self.requirements.lock().await.clone().ok_or_else(signed_out)?;
        self.complete_requirements_at(&held.token, held.host).await
    }

    /// [`FoxLoginFrontend::complete_requirements`] with a requirements token you kept yourself
    /// (sent to the entry host, following one `wrong_region` answer).
    pub async fn complete_requirements_with_token(&self, requirements_token: &str) -> Result<SignInResult, Error> {
        let host = match self.requirements.lock().await.clone() {
            Some(held) if held.token == requirements_token => held.host,
            _ => self.entry_host().await,
        };
        self.complete_requirements_at(requirements_token, host).await
    }

    async fn complete_requirements_at(&self, token: &str, host: String) -> Result<SignInResult, Error> {
        let (method, path) = self.route(op!("client.requirements.complete"), &[]).await?;
        let headers = self.account_headers(Some(token));
        let empty = json!({});
        let (bytes, host) = match call_bytes(&self.http, method.clone(), &format!("{host}{path}"), &headers, Some(&empty)).await {
            Ok(b) => (b, host),
            Err(e) => match e.details_str("host").filter(|_| e.code == "wrong_region") {
                Some(h) => {
                    let next = self.override_or(e.details_str("region"), h);
                    (call_bytes(&self.http, method, &format!("{next}{path}"), &headers, Some(&empty)).await?, next)
                }
                None => return Err(e),
            },
        };
        let response: SignInResponse = decode_json(&bytes)?;
        self.finish_sign_in_response(response, host).await
    }

    /// Confirms the verification code sent by [`FoxLoginFrontend::sign_up`]. Resolves to
    /// [`SignInResult::SignedIn`] (the session is stored) or, when the account has two-factor
    /// authentication on, [`SignInResult::MfaRequired`] — finish with [`FoxLoginFrontend::verify_mfa`].
    pub async fn verify_sign_up(&self, email: &str, code: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_email(email).await?;
        self.complete_sign_in(op!("client.sign_up.verify"), json!({ "email": email, "code": code }), host).await
    }

    /// Confirms the code sent by [`FoxLoginFrontend::sign_up`] to an email **or a phone number**
    /// (`identifier` as typed: read with [`parse_identifier`](crate::parse_identifier); an
    /// email is sent as `email`, a phone as `phone`, anything else as `identifier`). Same
    /// results as [`FoxLoginFrontend::verify_sign_up`].
    pub async fn verify_sign_up_identifier(&self, identifier: &str, code: &str) -> Result<SignInResult, Error> {
        let (body, host) = self.identifier_body(identifier).await?;
        let mut body = body;
        body["code"] = json!(code);
        self.complete_sign_in(op!("client.sign_up.verify"), body, host).await
    }

    /// `{email}`, `{phone}` or `{identifier}` for a value typed in the sign-in box, and the host
    /// of its region.
    pub(crate) async fn identifier_body(&self, identifier: &str) -> Result<(serde_json::Value, String), Error> {
        let (kind, value) = self.classify_identifier(identifier).await;
        Ok(match kind {
            IdentifierKind::Email => (json!({ "email": value }), self.host_for_email(&value).await?),
            IdentifierKind::Phone => (json!({ "phone": value }), self.host_for_phone(&value).await?),
            IdentifierKind::Username => (json!({ "identifier": identifier.trim() }), self.host_for_username(&value).await?),
            IdentifierKind::Other => (json!({ "identifier": identifier.trim() }), self.entry_host().await),
        })
    }

    /// Authenticates a user. Resolves to [`SignInResult::SignedIn`] (the session is stored) or,
    /// when the account has two-factor authentication on, [`SignInResult::MfaRequired`] —
    /// finish with [`FoxLoginFrontend::verify_mfa`].
    pub async fn sign_in(&self, email: &str, password: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_email(email).await?;
        self.complete_sign_in(op!("client.sign_in"), json!({ "email": email, "password": password }), host).await
    }

    /// Authenticates a user by email, **phone number or username** typed in one box. The body is
    /// `{identifier, password}`. The value is read like the server reads it
    /// ([`parse_identifier`](crate::parse_identifier) with the application's
    /// `default_calling_code`) and located in its region ([`FoxLoginFrontend::host_for_identifier`]).
    /// A wrong or unknown identifier answers like a wrong password (`401 invalid_credentials`).
    /// Same results as [`FoxLoginFrontend::sign_in`], plus [`SignInResult::Requirements`].
    ///
    /// ```no_run
    /// # async fn run(client: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
    /// let result = client.sign_in_with_identifier("ece", "s3cret!").await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn sign_in_with_identifier(&self, identifier: &str, password: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_identifier(identifier).await?;
        self.complete_sign_in(op!("client.sign_in"), json!({ "identifier": identifier.trim(), "password": password }), host).await
    }

    /// Finishes a sign-in that returned [`SignInResult::MfaRequired`]: a 6-digit TOTP code or a
    /// recovery code. Stores the new session and returns the signed-in user. When the user still
    /// owes something, nothing is stored and the call fails with `requirements_pending` (403):
    /// the requirements token is held, continue with [`FoxLoginFrontend::complete_requirements`].
    pub async fn verify_mfa(&self, mfa_token: &str, code: &str) -> Result<User, Error> {
        self.verify_mfa_with(mfa_token, code, None).await
    }

    /// Like [`FoxLoginFrontend::verify_mfa`], for the second factor `factor`: `"sms"` for the code texted
    /// by `mfa::send_mfa_sms_code` (feature `mfa`).
    pub async fn verify_mfa_with_factor(&self, mfa_token: &str, code: &str, factor: &str) -> Result<User, Error> {
        self.verify_mfa_with(mfa_token, code, Some(factor).filter(|f| !f.is_empty())).await
    }

    pub(crate) async fn verify_mfa_with(&self, mfa_token: &str, code: &str, factor: Option<&str>) -> Result<User, Error> {
        let host = self.mfa_host(mfa_token).await;
        let mut body = json!({ "mfa_token": mfa_token, "code": code });
        if let Some(factor) = factor {
            body["factor"] = json!(factor);
        }
        let response: SignInResponse = self.send(&host, op!("client.sign_in.mfa"), &[], Some(&body)).await?;
        self.mfa_hosts.lock().await.remove(mfa_token);
        self.finish_second_factor(response, host).await
    }

    /// Emails a one-time sign-in code. Always resolves to `{status: "code_sent"}`.
    pub async fn send_sign_in_code(&self, email: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_for_email(email).await?;
        self.send(&host, op!("client.sign_in.email_code"), &[], Some(&json!({ "email": email }))).await
    }

    /// Signs in with the code emailed by [`FoxLoginFrontend::send_sign_in_code`] (passwordless).
    /// Resolves to [`SignInResult::SignedIn`] or [`SignInResult::MfaRequired`], like
    /// [`FoxLoginFrontend::sign_in`].
    pub async fn sign_in_with_code(&self, email: &str, code: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_email(email).await?;
        self.complete_sign_in(op!("client.sign_in.email_code.verify"), json!({ "email": email, "code": code }), host).await
    }

    /// Passwordless sign-in by email **or phone**, step 1: sends a one-time code to the value
    /// typed in the sign-in box (an email code, or an SMS for a phone number). Always resolves
    /// to `{status: "code_sent"}`, also when no account has the value.
    pub async fn send_identifier_code(&self, identifier: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_for_identifier(identifier).await?;
        self.send(&host, op!("client.sign_in.code"), &[], Some(&json!({ "identifier": identifier.trim() }))).await
    }

    /// Step 2: signs in with the code from [`FoxLoginFrontend::send_identifier_code`]. Same
    /// results as [`FoxLoginFrontend::sign_in`], plus [`SignInResult::Requirements`].
    pub async fn sign_in_with_identifier_code(&self, identifier: &str, code: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_identifier(identifier).await?;
        self.complete_sign_in(op!("client.sign_in.code.verify"), json!({ "identifier": identifier.trim(), "code": code }), host).await
    }

    /// Password reset for an email **or phone number** typed in the sign-in box (body
    /// `{identifier, redirect_url?}`): an email gets a code or a link as with
    /// [`FoxLoginFrontend::start_password_reset`]; a phone number gets an SMS code. Always
    /// resolves to `{status: "code_sent"}` or `{status: "link_sent"}`.
    pub async fn start_password_reset_for_identifier(&self, identifier: &str, redirect_url: Option<&str>) -> Result<CodeSentResult, Error> {
        let host = self.host_for_identifier(identifier).await?;
        let mut body = json!({ "identifier": identifier.trim() });
        if let Some(url) = redirect_url.filter(|u| !u.is_empty()) {
            body["redirect_url"] = json!(url);
        }
        self.send(&host, op!("client.password_reset"), &[], Some(&body)).await
    }

    /// Sets a new password with the code from
    /// [`FoxLoginFrontend::start_password_reset_for_identifier`] (body `{identifier, code,
    /// password}`) and signs in, like [`FoxLoginFrontend::confirm_password_reset`].
    pub async fn confirm_password_reset_for_identifier(&self, identifier: &str, code: &str, password: &str) -> Result<SignInResult, Error> {
        let host = self.host_for_identifier(identifier).await?;
        self.complete_sign_in(
            op!("client.password_reset.confirm"),
            json!({ "identifier": identifier.trim(), "code": code, "password": password }),
            host,
        )
        .await
    }

    /// Emails a password reset code, or a link when the application uses reset links. Always
    /// resolves to `{status: "code_sent"}` or `{status: "link_sent"}`.
    pub async fn start_password_reset(&self, email: &str) -> Result<CodeSentResult, Error> {
        self.start_password_reset_with(email, None).await
    }

    /// Like [`FoxLoginFrontend::start_password_reset`]; `redirect_url` is the page of yours a reset link
    /// opens (one of the application's redirect URLs), for applications that use reset links.
    /// It gets the `prt_…` token: see [`FoxLoginFrontend::check_password_reset_link`].
    pub async fn start_password_reset_with_redirect(&self, email: &str, redirect_url: &str) -> Result<CodeSentResult, Error> {
        self.start_password_reset_with(email, Some(redirect_url).filter(|u| !u.is_empty())).await
    }

    pub(crate) async fn start_password_reset_with(&self, email: &str, redirect_url: Option<&str>) -> Result<CodeSentResult, Error> {
        let host = self.host_for_email(email).await?;
        let mut body = json!({ "email": email });
        if let Some(url) = redirect_url {
            body["redirect_url"] = json!(url);
        }
        self.send(&host, op!("client.password_reset"), &[], Some(&body)).await
    }

    /// Sets a new password with the code emailed by [`FoxLoginFrontend::start_password_reset`], ends all
    /// other sessions and signs in. Resolves to [`SignInResult::SignedIn`] or
    /// [`SignInResult::MfaRequired`], like [`FoxLoginFrontend::sign_in`].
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
    /// (see [`FoxLoginFrontend::get_token`]). Clears the session and returns `Ok(None)` when the server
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

/// The payload for [`FoxLoginFrontend::sign_up`]: at least one of `email`, `phone` and
/// `username`, and the country. There is no `labels`: end users cannot pick labels (set them
/// from your backend with `FoxLoginServer::set_labels`).
#[derive(Debug, Clone, Default)]
pub struct SignUpInput {
    pub email: Option<String>,
    /// International format (E.164), e.g. `"+905321234567"`; spaces and dashes are fine.
    pub phone: Option<String>,
    pub username: Option<String>,
    /// Required when the application uses passwords.
    pub password: Option<String>,
    /// An ISO 3166-1 alpha-2 code. Required.
    pub country: String,
    pub name: Option<String>,
    /// Values of the application's user fields (see [`FoxLoginFrontend::get_app_config`]). Optional.
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
}

/// The answer of [`FoxLoginFrontend::sign_up`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SignUpOutcome {
    /// A code was sent (`channel` is `"email"` or `"phone"`): confirm it with
    /// [`FoxLoginFrontend::verify_sign_up`] / [`FoxLoginFrontend::verify_sign_up_identifier`].
    /// Also the answer when the value already has an account.
    VerificationSent { channel: String },
    /// A username-only sign-up: the account was created at once.
    Completed(SignInResult),
}

/// The result of [`FoxLoginFrontend::start_sign_up`]: `{status: "verification_sent"}` and, on
/// newer servers, the `channel` the code went to (`"email"` or `"phone"`).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SignUpResult {
    pub status: String,
    #[serde(default)]
    pub channel: Option<String>,
}

/// The payload for [`FoxLoginFrontend::update_profile`]. `None` leaves a value unchanged.
#[derive(Debug, Clone, Default)]
pub struct UpdateProfileInput {
    /// The new name; `Some("")` removes it.
    pub name: Option<String>,
    /// Values of user fields marked "user can edit"; a `null` value removes it unless the
    /// field is required.
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct LocateResult {
    pub(crate) region: String,
    pub(crate) host: String,
}

pub(crate) fn invalid_phone() -> Error {
    let mut err = Error::local("invalid_field", "phone: an international number such as +905321234567.");
    err.details.insert("field".into(), json!("phone"));
    err
}

/// A local (status 0) error about one input field.
pub(crate) fn local_field_error(code: &str, field: &str, message: &str) -> Error {
    let mut err = Error::local(code, message);
    err.details.insert("field".into(), json!(field));
    err
}

/// `requirements_pending` (403) for a second-factor call that ended in requirements.
pub(crate) fn requirements_error(r: &Requirements) -> Error {
    let mut err = Error::local("requirements_pending", "Finish what the account still needs, then complete the sign-in.").with_status(403);
    err.details.insert("requirements".into(), json!(r.requirements));
    err.details.insert("details".into(), serde_json::to_value(&r.details).unwrap_or_default());
    err.details.insert("requirements_token".into(), json!(r.requirements_token));
    err
}

pub(crate) fn signed_out() -> Error {
    Error::local("signed_out", "Sign in first.").with_status(401)
}

#[cfg(test)]
mod region_tests {
    use super::region_of_segment;

    #[test]
    fn region_of_segment_reads_old_and_new_user_ids() {
        // usr_eu_… (older servers) and usr_eu1_… (newer servers: region, then cell number).
        assert_eq!(region_of_segment("eu"), Some("eu"));
        assert_eq!(region_of_segment("eu1"), Some("eu"));
        assert_eq!(region_of_segment("tr12"), Some("tr"));
        assert_eq!(region_of_segment("e1"), None);
        assert_eq!(region_of_segment("eux"), None);
        assert_eq!(region_of_segment("8f2c91a7"), None);
        assert_eq!(region_of_segment("EU"), None);
        assert_eq!(region_of_segment("é"), None);
    }
}
