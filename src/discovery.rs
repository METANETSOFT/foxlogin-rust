//! The deployment's discovery document, `GET /.well-known/foxlogin-configuration`: which
//! servers exist and which server answers which operation (SDK contract 0.11).
//!
//! The SDK does not hard-code where an operation lives. It fetches the document on first use,
//! keeps it for the `max-age` of its `Cache-Control`, revalidates it in the background with
//! `If-None-Match`, and falls back to the last good copy and then to built-in defaults, so a
//! failed fetch never fails a call.

use crate::error::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as SyncMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Path of the discovery document on every Fox Login host.
pub const DISCOVERY_PATH: &str = "/.well-known/foxlogin-configuration";
/// The built-in Management API host, also the built-in issuer.
pub(crate) const DEFAULT_MANAGEMENT_API: &str = "https://api.foxlogin.app";
/// The environment variable naming the deployment root where the discovery document is served
/// (e.g. `https://api-staging.foxlogin.app`). Explicit builder options win over it; it wins over
/// the built-in hosts.
pub const BASE_URL_ENV: &str = "FOXLOGIN_BASE_URL";

/// `FOXLOGIN_BASE_URL` from the process environment: trimmed, trailing `/` removed; `None` when
/// unset, empty or not valid Unicode.
pub fn env_base_url() -> Option<String> {
    normalize_base_url(std::env::var(BASE_URL_ENV).ok().as_deref())
}

fn normalize_base_url(value: Option<&str>) -> Option<String> {
    let v = value?.trim().trim_end_matches('/');
    (!v.is_empty()).then(|| v.to_string())
}

/// Format version of the document this SDK understands.
const FORMAT_VERSION: u64 = 1;
/// Used when the answer has no `max-age`.
const DEFAULT_MAX_AGE: Duration = Duration::from_secs(300);
/// After a failed fetch, no new attempt for this long (calls use the last good copy or the
/// built-ins meanwhile).
const FAILURE_COOLDOWN: Duration = Duration::from_secs(30);
/// A discovery fetch that takes longer than this counts as failed.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// One operation of the API, as the document lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Operation {
    /// `GET`, `POST`, `PUT`, `PATCH` or `DELETE`.
    pub method: String,
    /// Full path with `{name}` placeholders, e.g. `/v1/applications/{app_id}`.
    pub path: String,
    /// The kind of server: `management`, `region`, `hosted` or `callback`.
    pub server: String,
    /// Other kinds of server that answer the same path.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<String>,
}

/// One region of the deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegionInfo {
    /// Base URL of the region's server, e.g. `https://eu.auth.foxlogin.app`.
    pub host: String,
    /// The region's key set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// `active` (the only status today). A region of another status gets no new sign-ins.
    #[serde(default = "active")]
    pub status: String,
}

fn active() -> String {
    "active".to_string()
}

/// The discovery document of a deployment: which servers exist and which does which job.
/// Unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub version: u64,
    /// The `iss` of the deployment's session tokens.
    #[serde(default = "default_issuer")]
    pub issuer: String,
    /// Base URL of the Management API (paths carry `/v1`).
    pub management_api: String,
    /// Where sign-in providers send the browser back. Never called by SDKs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback: Option<String>,
    /// Region of users whose country has no region of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_region: Option<String>,
    /// Every region with a server, by upper-case code.
    pub regions: BTreeMap<String, RegionInfo>,
    /// Every key set a session token of the deployment can be signed with.
    #[serde(default)]
    pub jwks_uris: Vec<String>,
    /// Every operation, by `operationId`.
    pub operations: BTreeMap<String, Operation>,
}

fn default_issuer() -> String {
    DEFAULT_MANAGEMENT_API.to_string()
}

impl DiscoveryDocument {
    /// Parses and checks a document: a JSON object of `version` 1 with `management_api`,
    /// `regions` and `operations` of the documented shapes. Hosts are normalised (no trailing
    /// `/`), region codes upper-cased, methods upper-cased; `jwks_uris` defaults to the regions'
    /// key sets.
    pub fn parse(json: &[u8]) -> Result<Self, String> {
        let raw: Value = serde_json::from_slice(json).map_err(|e| format!("not JSON: {e}"))?;
        Self::from_value(raw)
    }

    fn from_value(raw: Value) -> Result<Self, String> {
        let version = raw.get("version").and_then(Value::as_u64).ok_or("no version")?;
        if version != FORMAT_VERSION {
            return Err(format!("unknown version {version}"));
        }
        let mut doc: DiscoveryDocument = serde_json::from_value(raw).map_err(|e| format!("not a discovery document: {e}"))?;
        doc.management_api = trim_host(&doc.management_api);
        doc.callback = doc.callback.map(|c| trim_host(&c));
        doc.default_region = doc.default_region.map(|r| r.trim().to_ascii_uppercase());
        doc.regions = std::mem::take(&mut doc.regions)
            .into_iter()
            .map(|(code, mut info)| {
                info.host = trim_host(&info.host);
                (code.trim().to_ascii_uppercase(), info)
            })
            .collect();
        if doc.jwks_uris.is_empty() {
            doc.jwks_uris = doc.regions.values().filter_map(|r| r.jwks_uri.clone()).collect();
        }
        for (name, op) in doc.operations.iter_mut() {
            op.method = op.method.trim().to_ascii_uppercase();
            if !matches!(op.method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                return Err(format!("operation {name}: method {:?}", op.method));
            }
            if !op.path.starts_with('/') {
                return Err(format!("operation {name}: path {:?}", op.path));
            }
        }
        Ok(doc)
    }

    /// Every URL the host check covers: the Management API, each region's host and key set,
    /// each entry of `jwks_uris`. (`callback` is not checked: SDKs never call it.)
    fn checked_urls(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.management_api.as_str())
            .chain(self.regions.values().flat_map(|r| std::iter::once(r.host.as_str()).chain(r.jwks_uri.as_deref())))
            .chain(self.jwks_uris.iter().map(String::as_str))
    }
}

fn trim_host(h: &str) -> String {
    h.trim().trim_end_matches('/').to_string()
}

/// Which hosts a document may name. `https` under `foxlogin.app` always; anything else only
/// when the developer named it (an allowed host, or the origin of an explicit base URL).
#[derive(Debug, Clone, Default)]
pub(crate) struct Trust {
    /// (scheme, host) pairs; a URL matches when its scheme equals and its host equals or is a
    /// name under the entry's host.
    entries: Vec<(String, String)>,
}

impl Trust {
    /// Adds an entry: `host` (https) or `scheme://host[:port]`. Entries that do not parse are
    /// ignored.
    pub(crate) fn allow(&mut self, entry: &str) {
        let entry = entry.trim();
        if entry.is_empty() {
            return;
        }
        let with_scheme = if entry.contains("://") { entry.to_string() } else { format!("https://{entry}") };
        if let Ok(url) = reqwest::Url::parse(&with_scheme) {
            if let Some(host) = url.host_str() {
                self.entries.push((url.scheme().to_string(), host.to_ascii_lowercase()));
            }
        }
    }

    /// Whether a URL of a document may be used.
    pub(crate) fn allows(&self, url: &str) -> bool {
        let Ok(u) = reqwest::Url::parse(url) else { return false };
        if !u.username().is_empty() || u.password().is_some() {
            return false;
        }
        let Some(host) = u.host_str().map(str::to_ascii_lowercase) else { return false };
        let under = |base: &str| host == base || host.ends_with(&format!(".{base}"));
        match u.scheme() {
            "https" => under("foxlogin.app") || self.entries.iter().any(|(s, h)| s == "https" && under(h)),
            // Plain http only for the local machine, and only when the developer said so.
            "http" => (host == "localhost" || host == "127.0.0.1") && self.entries.iter().any(|(s, h)| s == "http" && *h == host),
            _ => false,
        }
    }
}

/// A copy of the document kept between runs (client storage).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Persisted {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    pub fetched_at_ms: u64,
    pub max_age: u64,
    pub document: Value,
}

#[derive(Debug, Clone)]
struct Copy {
    doc: Arc<DiscoveryDocument>,
    raw: Value,
    etag: Option<String>,
    fetched_at_ms: u64,
    max_age: Duration,
}

#[derive(Default)]
struct State {
    copy: Option<Copy>,
    last_failure_ms: Option<u64>,
    /// Bumped whenever the copy changes, so an owner with storage knows to persist it.
    generation: u64,
    refreshing: bool,
}

struct Inner {
    url: String,
    http: reqwest::Client,
    trust: Trust,
    state: SyncMutex<State>,
    fetch_gate: tokio::sync::Mutex<()>,
}

/// The discovery document of one deployment, fetched on first use and cached.
#[derive(Clone)]
pub(crate) struct Discovery {
    inner: Arc<Inner>,
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// The document URL for a configured value: a full document URL is kept, a base URL gets
/// [`DISCOVERY_PATH`].
pub(crate) fn document_url(base_or_url: &str) -> String {
    let s = base_or_url.trim().trim_end_matches('/');
    if s.contains("/.well-known/") {
        s.to_string()
    } else {
        format!("{s}{DISCOVERY_PATH}")
    }
}

/// `max-age` of a `Cache-Control` value: `no-store`/`no-cache` mean 0; absent means 300 s.
fn max_age_of(cache_control: Option<&str>) -> Duration {
    let Some(cc) = cache_control else { return DEFAULT_MAX_AGE };
    let mut max_age = None;
    for directive in cc.split(',').map(|d| d.trim().to_ascii_lowercase()) {
        if directive == "no-store" || directive == "no-cache" {
            return Duration::ZERO;
        }
        if let Some(v) = directive.strip_prefix("max-age=") {
            max_age = v.trim_matches('"').parse::<u64>().ok().map(Duration::from_secs);
        }
    }
    max_age.unwrap_or(DEFAULT_MAX_AGE)
}

enum Fetched {
    New(Copy),
    NotModified(Option<Duration>),
}

impl Discovery {
    pub(crate) fn new(url: String, http: reqwest::Client, trust: Trust) -> Self {
        Discovery {
            inner: Arc::new(Inner {
                url,
                http,
                trust,
                state: SyncMutex::new(State::default()),
                fetch_gate: tokio::sync::Mutex::new(()),
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The copy held right now, without fetching (for synchronous URL builders).
    pub(crate) fn peek(&self) -> Option<Arc<DiscoveryDocument>> {
        self.state().copy.as_ref().map(|c| c.doc.clone())
    }

    /// Seeds a copy loaded from storage. It is checked like a fetched one; a copy that fails
    /// is ignored, as is a seed when a copy is already held.
    pub(crate) fn seed(&self, stored: Persisted) {
        let Ok(doc) = DiscoveryDocument::from_value(stored.document.clone()) else { return };
        if !doc.checked_urls().all(|u| self.inner.trust.allows(u)) {
            return;
        }
        let mut st = self.state();
        if st.copy.is_none() {
            st.copy = Some(Copy {
                doc: Arc::new(doc),
                raw: stored.document,
                etag: stored.etag,
                fetched_at_ms: stored.fetched_at_ms,
                max_age: Duration::from_secs(stored.max_age),
            });
        }
    }

    /// The copy to persist and its generation, when there is one.
    pub(crate) fn snapshot(&self) -> Option<(u64, Persisted)> {
        let st = self.state();
        st.copy.as_ref().map(|c| {
            (
                st.generation,
                Persisted { etag: c.etag.clone(), fetched_at_ms: c.fetched_at_ms, max_age: c.max_age.as_secs(), document: c.raw.clone() },
            )
        })
    }

    /// The document to use for a call: a fresh copy as is; a stale copy now, revalidated in the
    /// background; without a copy one fetch (shared by concurrent callers). `None` means: use
    /// the built-ins.
    pub(crate) async fn current(&self) -> Option<Arc<DiscoveryDocument>> {
        let now = now_ms();
        let (copy, stale, cooling) = {
            let st = self.state();
            let cooling = st.last_failure_ms.is_some_and(|t| now.saturating_sub(t) < FAILURE_COOLDOWN.as_millis() as u64);
            match &st.copy {
                Some(c) => {
                    let stale = now >= c.fetched_at_ms + c.max_age.as_millis() as u64;
                    (Some(c.doc.clone()), stale && !st.refreshing, cooling)
                }
                None => (None, false, cooling),
            }
        };
        match copy {
            Some(doc) => {
                if stale && !cooling {
                    self.refresh_in_background().await;
                }
                Some(doc)
            }
            None if cooling => None,
            None => {
                let _ = self.fetch_shared().await;
                self.peek()
            }
        }
    }

    async fn refresh_in_background(&self) {
        {
            let mut st = self.state();
            if st.refreshing {
                return;
            }
            st.refreshing = true;
        }
        let this = self.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    let _ = this.fetch_shared().await;
                    this.state().refreshing = false;
                });
            }
            Err(_) => {
                let _ = this.fetch_shared().await;
                this.state().refreshing = false;
            }
        }
    }

    /// Fetches now (waiting for a fetch already running instead of starting a second one).
    /// Returns whether a usable copy is held afterwards. `respect_cooldown`: skip the fetch
    /// while a recent failure is cooling down.
    pub(crate) async fn refresh(&self, respect_cooldown: bool) -> bool {
        if respect_cooldown {
            let st = self.state();
            if st.last_failure_ms.is_some_and(|t| now_ms().saturating_sub(t) < FAILURE_COOLDOWN.as_millis() as u64) {
                return st.copy.is_some();
            }
        }
        self.fetch_now().await;
        self.state().copy.is_some()
    }

    /// One fetch at a time; a caller that waited for a fetch that just finished uses its result.
    async fn fetch_shared(&self) -> bool {
        let generation = self.state().generation;
        let failures = self.state().last_failure_ms;
        let _gate = self.inner.fetch_gate.lock().await;
        {
            let st = self.state();
            if st.generation != generation || st.last_failure_ms != failures {
                return st.copy.is_some();
            }
        }
        self.fetch_locked().await
    }

    async fn fetch_now(&self) {
        let _gate = self.inner.fetch_gate.lock().await;
        self.fetch_locked().await;
    }

    async fn fetch_locked(&self) -> bool {
        let etag = self.state().copy.as_ref().and_then(|c| c.etag.clone());
        match self.fetch(etag).await {
            Ok(Fetched::New(copy)) => {
                let mut st = self.state();
                st.copy = Some(copy);
                st.last_failure_ms = None;
                st.generation += 1;
                true
            }
            Ok(Fetched::NotModified(max_age)) => {
                let mut st = self.state();
                st.last_failure_ms = None;
                let changed = if let Some(c) = st.copy.as_mut() {
                    c.fetched_at_ms = now_ms();
                    if let Some(m) = max_age {
                        c.max_age = m;
                    }
                    true
                } else {
                    false
                };
                if changed {
                    st.generation += 1;
                }
                changed
            }
            Err(_) => {
                let mut st = self.state();
                st.last_failure_ms = Some(now_ms());
                st.copy.is_some()
            }
        }
    }

    async fn fetch(&self, etag: Option<String>) -> Result<Fetched, String> {
        let mut req = self.inner.http.get(&self.inner.url).header("Accept", "application/json").timeout(FETCH_TIMEOUT);
        if let Some(tag) = &etag {
            req = req.header("If-None-Match", tag.as_str());
        }
        let res = req.send().await.map_err(|e| e.to_string())?;
        let status = res.status().as_u16();
        let cache_control = res.headers().get("cache-control").and_then(|v| v.to_str().ok()).map(str::to_string);
        if status == 304 && etag.is_some() {
            return Ok(Fetched::NotModified(cache_control.as_deref().map(|cc| max_age_of(Some(cc)))));
        }
        if status != 200 {
            return Err(format!("HTTP {status}"));
        }
        let new_etag = res.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string);
        let bytes = res.bytes().await.map_err(|e| e.to_string())?;
        let raw: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let doc = DiscoveryDocument::from_value(raw.clone())?;
        if let Some(bad) = doc.checked_urls().find(|u| !self.inner.trust.allows(u)) {
            return Err(format!("host not allowed: {bad}"));
        }
        Ok(Fetched::New(Copy {
            doc: Arc::new(doc),
            raw,
            etag: new_etag,
            fetched_at_ms: now_ms(),
            max_age: max_age_of(cache_control.as_deref()),
        }))
    }
}

/// The SDK's own table of the operations it wraps (name, method, path, kind of server): the
/// same entries the document lists for them today. Used for an operation the document does not
/// list, and when no document could be fetched.
pub(crate) const BUILT_IN_OPERATIONS: &[(&str, &str, &str, &str)] = &[
    ("applications.create", "POST", "/v1/applications", "management"),
    ("applications.get", "GET", "/v1/applications/{app_id}", "management"),
    ("applications.list", "GET", "/v1/applications", "management"),
    ("applications.providers.get", "GET", "/v1/applications/{app_id}/providers/{provider}", "management"),
    ("applications.providers.list", "GET", "/v1/applications/{app_id}/providers", "management"),
    ("applications.providers.set", "PUT", "/v1/applications/{app_id}/providers/{provider}", "management"),
    ("applications.tokens.verify", "POST", "/v1/applications/{app_id}/tokens/verify", "management"),
    ("applications.update", "PATCH", "/v1/applications/{app_id}", "management"),
    ("client.app", "GET", "/v1/client/app", "region"),
    ("client.check", "POST", "/v1/client/check", "region"),
    ("client.hosted.token", "POST", "/v1/client/hosted/token", "region"),
    ("client.identifiers.changes.cancel", "DELETE", "/v1/client/identifiers/changes/{change_id}", "region"),
    ("client.identifiers.changes.confirm", "POST", "/v1/client/identifiers/changes/{change_id}/confirm", "region"),
    ("client.identifiers.changes.create", "POST", "/v1/client/identifiers/changes", "region"),
    ("client.identifiers.changes.factor", "POST", "/v1/client/identifiers/changes/{change_id}/factor", "region"),
    ("client.identifiers.changes.old_code", "POST", "/v1/client/identifiers/changes/{change_id}/old_code", "region"),
    ("client.identifiers.changes.passkey_options", "POST", "/v1/client/identifiers/changes/{change_id}/passkey/options", "region"),
    ("client.identifiers.changes.resend", "POST", "/v1/client/identifiers/changes/{change_id}/resend", "region"),
    ("client.identifiers.dispute", "POST", "/v1/client/identifiers/dispute", "region"),
    ("client.identifiers.disputes.restore", "POST", "/v1/client/identifiers/disputes/{dispute_id}/restore", "region"),
    ("client.identifiers.list", "GET", "/v1/client/identifiers", "region"),
    ("client.identifiers.primary", "POST", "/v1/client/identifiers/{identifier_id}/primary", "region"),
    ("client.invitations.accept", "POST", "/v1/client/invitations/accept", "region"),
    ("client.invitations.lookup", "POST", "/v1/client/invitations/lookup", "region"),
    ("client.ip", "GET", "/v1/client/ip", "region"),
    ("client.locate", "POST", "/v1/client/locate", "region"),
    ("client.mfa.sms.enable", "POST", "/v1/client/mfa/sms/enable", "region"),
    ("client.mfa.sms.remove", "POST", "/v1/client/mfa/sms/remove", "region"),
    ("client.mfa.sms.send", "POST", "/v1/client/mfa/sms/send", "region"),
    ("client.mfa.sms.setup", "POST", "/v1/client/mfa/sms/setup", "region"),
    ("client.mfa.totp.disable", "POST", "/v1/client/mfa/totp/disable", "region"),
    ("client.mfa.totp.enable", "POST", "/v1/client/mfa/totp/enable", "region"),
    ("client.mfa.totp.setup", "POST", "/v1/client/mfa/totp/setup", "region"),
    ("client.oauth.complete", "POST", "/v1/client/oauth/complete", "region"),
    ("client.oauth.token", "POST", "/v1/client/oauth/token", "region"),
    ("client.passkeys.delete", "DELETE", "/v1/client/passkeys/{passkey_id}", "region"),
    ("client.passkeys.list", "GET", "/v1/client/passkeys", "region"),
    ("client.passkeys.register.finish", "POST", "/v1/client/passkeys/register/finish", "region"),
    ("client.passkeys.register.start", "POST", "/v1/client/passkeys/register/start", "region"),
    ("client.passkeys.update", "PATCH", "/v1/client/passkeys/{passkey_id}", "region"),
    ("client.password_reset", "POST", "/v1/client/password_reset", "region"),
    ("client.password_reset.confirm", "POST", "/v1/client/password_reset/confirm", "region"),
    ("client.password_reset.link.check", "POST", "/v1/client/password_reset/link/check", "region"),
    ("client.password_reset.link.confirm", "POST", "/v1/client/password_reset/link/confirm", "region"),
    ("client.profile.get", "GET", "/v1/client/profile", "region"),
    ("client.profile.update", "PATCH", "/v1/client/profile", "region"),
    ("client.requirements.complete", "POST", "/v1/client/requirements/complete", "region"),
    ("client.sign_in", "POST", "/v1/client/sign_in", "region"),
    ("client.sign_in.code", "POST", "/v1/client/sign_in/code", "region"),
    ("client.sign_in.code.verify", "POST", "/v1/client/sign_in/code/verify", "region"),
    ("client.sign_in.email_code", "POST", "/v1/client/sign_in/email_code", "region"),
    ("client.sign_in.email_code.verify", "POST", "/v1/client/sign_in/email_code/verify", "region"),
    ("client.sign_in.magic_link", "POST", "/v1/client/sign_in/magic_link", "region"),
    ("client.sign_in.magic_link.verify", "POST", "/v1/client/sign_in/magic_link/verify", "region"),
    ("client.sign_in.mfa", "POST", "/v1/client/sign_in/mfa", "region"),
    ("client.sign_in.mfa.passkey", "POST", "/v1/client/sign_in/mfa/passkey", "region"),
    ("client.sign_in.mfa.passkey.verify", "POST", "/v1/client/sign_in/mfa/passkey/verify", "region"),
    ("client.sign_in.mfa.sms", "POST", "/v1/client/sign_in/mfa/sms", "region"),
    ("client.sign_in.passkey", "POST", "/v1/client/sign_in/passkey", "region"),
    ("client.sign_in.passkey.verify", "POST", "/v1/client/sign_in/passkey/verify", "region"),
    ("client.sign_in.sms", "POST", "/v1/client/sign_in/sms", "region"),
    ("client.sign_in.sms.verify", "POST", "/v1/client/sign_in/sms/verify", "region"),
    ("client.sign_out", "POST", "/v1/client/sign_out", "region"),
    ("client.sign_up", "POST", "/v1/client/sign_up", "region"),
    ("client.sign_up.code", "POST", "/v1/client/sign_up/code", "region"),
    ("client.sign_up.complete", "POST", "/v1/client/sign_up/complete", "region"),
    ("client.sign_up.guest", "POST", "/v1/client/sign_up/guest", "region"),
    ("client.sign_up.start", "POST", "/v1/client/sign_up/start", "region"),
    ("client.sign_up.verify", "POST", "/v1/client/sign_up/verify", "region"),
    ("client.step_up", "POST", "/v1/client/step_up", "region"),
    ("client.token.refresh", "POST", "/v1/client/token", "region"),
    ("discovery.get", "GET", "/.well-known/foxlogin-configuration", "management"),
    ("hosted.reset_password", "GET", "/hosted/reset-password", "hosted"),
    ("hosted.sign_in", "GET", "/hosted/sign-in", "hosted"),
    ("hosted.sign_out", "GET", "/hosted/sign-out", "hosted"),
    ("hosted.sign_up", "GET", "/hosted/sign-up", "hosted"),
    ("invitations.create", "POST", "/v1/applications/{app_id}/invitations", "management"),
    ("invitations.create_bulk", "POST", "/v1/applications/{app_id}/invitations/bulk", "management"),
    ("invitations.get", "GET", "/v1/applications/{app_id}/invitations/{invitation_id}", "management"),
    ("invitations.list", "GET", "/v1/applications/{app_id}/invitations", "management"),
    ("invitations.resend", "POST", "/v1/applications/{app_id}/invitations/{invitation_id}/resend", "management"),
    ("invitations.revoke", "POST", "/v1/applications/{app_id}/invitations/{invitation_id}/revoke", "management"),
    ("keys.jwks", "GET", "/.well-known/jwks.json", "management"),
    ("links.verify", "POST", "/v1/links/verify", "management"),
    ("oauth.google.start", "GET", "/v1/oauth/google/start", "hosted"),
    ("oauth.start", "GET", "/v1/oauth/{provider}/start", "hosted"),
    ("organization.claim_link", "POST", "/v1/claim-link", "management"),
    ("users.batch", "POST", "/v1/applications/{app_id}/users/batch", "management"),
    ("users.create", "POST", "/v1/applications/{app_id}/users", "management"),
    ("users.get", "GET", "/v1/applications/{app_id}/users/{user_id}", "management"),
    ("users.identifiers.create", "POST", "/v1/applications/{app_id}/users/{user_id}/identifiers", "management"),
    ("users.identifiers.delete", "DELETE", "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", "management"),
    ("users.identifiers.list", "GET", "/v1/applications/{app_id}/users/{user_id}/identifiers", "management"),
    ("users.identifiers.update", "PATCH", "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", "management"),
    ("users.labels.set", "PUT", "/v1/applications/{app_id}/users/{user_id}/labels", "management"),
    ("users.list", "GET", "/v1/applications/{app_id}/users", "management"),
    ("users.passkeys.delete", "DELETE", "/v1/applications/{app_id}/users/{user_id}/passkeys/{passkey_id}", "management"),
    ("users.passkeys.list", "GET", "/v1/applications/{app_id}/users/{user_id}/passkeys", "management"),
    ("users.unfreeze", "POST", "/v1/applications/{app_id}/users/{user_id}/unfreeze", "management"),
];

/// An operation by name: from the document, else from the built-in table.
pub(crate) fn operation(doc: Option<&DiscoveryDocument>, name: &str) -> Option<Operation> {
    if let Some(op) = doc.and_then(|d| d.operations.get(name)) {
        return Some(op.clone());
    }
    BUILT_IN_OPERATIONS.iter().find(|(n, ..)| *n == name).map(|(_, method, path, server)| Operation {
        method: method.to_string(),
        path: path.to_string(),
        server: server.to_string(),
        also: Vec::new(),
    })
}

/// An operation and its filled-in path, or the error a caller gets for it.
pub(crate) fn resolve(doc: Option<&DiscoveryDocument>, name: &str, params: &[(&str, &str)]) -> Result<(Operation, String), Error> {
    let op = operation(doc, name).ok_or_else(|| {
        Error::local("unknown_operation", format!("the operation {name:?} is not in the discovery document or the SDK"))
    })?;
    let path = fill_path(&op.path, params)?;
    Ok((op, path))
}

/// Replaces each `{name}` of a path with its value, percent-encoded as one path segment.
pub(crate) fn fill_path(template: &str, params: &[(&str, &str)]) -> Result<String, Error> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let Some(len) = rest[start..].find('}') else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let name = &rest[start + 1..start + len];
        let value = params
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| *v)
            .ok_or_else(|| Error::local("invalid_request", format!("missing path parameter {name:?}")))?;
        out.push_str(&encode_segment(value));
        rest = &rest[start + len + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Percent-encodes a URL path segment: only `A-Za-z0-9-._~` stay as they are.
pub(crate) fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// `url` with `query` appended (URL-encoded).
pub(crate) fn with_query(url: &str, query: &[(String, String)]) -> Result<String, Error> {
    if query.is_empty() {
        return Ok(url.to_string());
    }
    let mut u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in query {
            q.append_pair(k, v);
        }
    }
    Ok(u.into())
}

/// The input of `request(…)`: path parameters, query and JSON body of an operation.
#[derive(Debug, Clone, Default)]
pub struct RequestOptions {
    /// Values of the `{name}` placeholders of the operation's path.
    pub params: Vec<(String, String)>,
    /// Query parameters, appended in order.
    pub query: Vec<(String, String)>,
    /// The JSON body, if the operation takes one.
    pub body: Option<Value>,
}

impl RequestOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a `{name}` placeholder of the path.
    pub fn param(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.params.push((name.into(), value.into()));
        self
    }

    /// Appends a query parameter.
    pub fn query(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((name.into(), value.into()));
        self
    }

    /// Sets the JSON body.
    pub fn body(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }

    pub(crate) fn param_refs(&self) -> Vec<(&str, &str)> {
        self.params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
    }
}

pub(crate) fn not_callable(name: &str, server: &str, by: &str) -> Error {
    Error::local(
        "operation_not_callable",
        format!("the operation {name:?} is served by the {server:?} server, which {by} does not call"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_under_foxlogin_app_pass_and_others_need_an_entry() {
        let mut t = Trust::default();
        assert!(t.allows("https://api.foxlogin.app"));
        assert!(t.allows("https://us.auth.foxlogin.app/.well-known/jwks.json"));
        assert!(!t.allows("https://evilfoxlogin.app"));
        assert!(!t.allows("https://foxlogin.app.evil.com"));
        assert!(!t.allows("http://eu.auth.foxlogin.app"));
        assert!(!t.allows("https://user:pw@eu.auth.foxlogin.app"));
        assert!(!t.allows("http://localhost:8080"));
        assert!(!t.allows("https://auth.example.com"));
        t.allow("auth.example.com");
        t.allow("http://localhost");
        t.allow("http://10.0.0.5");
        assert!(t.allows("https://auth.example.com"));
        assert!(t.allows("https://eu.auth.example.com"));
        assert!(!t.allows("http://auth.example.com"));
        assert!(t.allows("http://localhost:9999"));
        assert!(!t.allows("http://127.0.0.1:9999"));
        // http only for the local machine, even when listed.
        assert!(!t.allows("http://10.0.0.5"));
    }

    #[test]
    fn paths_are_filled_and_encoded() {
        assert_eq!(fill_path("/v1/applications/{app_id}/users/{user_id}", &[("app_id", "a/b"), ("user_id", "u 1")]).unwrap(), "/v1/applications/a%2Fb/users/u%201");
        assert_eq!(fill_path("/v1/x/{a}", &[]).unwrap_err().code, "invalid_request");
    }

    #[test]
    fn max_age_is_read_from_cache_control() {
        assert_eq!(max_age_of(Some("public, max-age=300")), Duration::from_secs(300));
        assert_eq!(max_age_of(Some("max-age=5")), Duration::from_secs(5));
        assert_eq!(max_age_of(Some("no-cache")), Duration::ZERO);
        assert_eq!(max_age_of(None), DEFAULT_MAX_AGE);
    }

    #[test]
    fn documents_of_another_version_or_shape_are_refused() {
        assert!(DiscoveryDocument::parse(br#"{"version":2,"management_api":"https://api.foxlogin.app","regions":{},"operations":{}}"#).is_err());
        assert!(DiscoveryDocument::parse(br#"{"version":1,"regions":{},"operations":{}}"#).is_err());
        assert!(DiscoveryDocument::parse(br#"{"version":1,"management_api":"x","regions":{},"operations":{"a":{"method":"GET","path":"nope","server":"region"}}}"#).is_err());
        let ok = DiscoveryDocument::parse(br#"{"version":1,"management_api":"https://api.foxlogin.app/","regions":{"eu":{"host":"https://eu.auth.foxlogin.app/","jwks_uri":"https://eu.auth.foxlogin.app/.well-known/jwks.json"}},"operations":{},"extra":1}"#).unwrap();
        assert_eq!(ok.management_api, "https://api.foxlogin.app");
        assert_eq!(ok.regions["EU"].host, "https://eu.auth.foxlogin.app");
        assert_eq!(ok.regions["EU"].status, "active");
        assert_eq!(ok.jwks_uris, vec!["https://eu.auth.foxlogin.app/.well-known/jwks.json".to_string()]);
        assert_eq!(ok.issuer, "https://api.foxlogin.app");
    }

    /// The built-in table is the real document's entries for those operations, and every
    /// operation the SDK names in its source is in the table.
    #[test]
    fn base_url_env_value_is_normalized() {
        assert_eq!(normalize_base_url(None), None);
        assert_eq!(normalize_base_url(Some("")), None);
        assert_eq!(normalize_base_url(Some("   ")), None);
        assert_eq!(normalize_base_url(Some(" https://api-staging.foxlogin.app// ")), Some("https://api-staging.foxlogin.app".into()));
    }

    /// Operations of the flexible sign-in identifier contract (server design
    /// `flexible-identifier-progress.md`) that the published document does not list yet. Their
    /// paths are the design's; once the document lists them, they must match it.
    const NOT_YET_IN_DOCUMENT: &[&str] = &[
        "client.identifiers.changes.cancel",
        "client.identifiers.changes.confirm",
        "client.identifiers.changes.create",
        "client.identifiers.changes.factor",
        "client.identifiers.changes.old_code",
        "client.identifiers.changes.passkey_options",
        "client.identifiers.changes.resend",
        "client.identifiers.dispute",
        "client.identifiers.disputes.restore",
        "client.identifiers.list",
        "client.identifiers.primary",
        "client.requirements.complete",
        "client.sign_in.code",
        "client.sign_in.code.verify",
        "client.sign_up.guest",
        "links.verify",
        "users.identifiers.create",
        "users.identifiers.delete",
        "users.identifiers.list",
        "users.identifiers.update",
        "users.unfreeze",
    ];

    #[test]
    fn the_built_in_table_matches_the_document_and_covers_the_sdk() {
        let fixture = DiscoveryDocument::parse(include_bytes!("../tests/fixtures/foxlogin-configuration.json")).unwrap();
        for (name, method, path, server) in BUILT_IN_OPERATIONS {
            let Some(real) = fixture.operations.get(*name) else {
                assert!(NOT_YET_IN_DOCUMENT.contains(name), "{name} is not in the document");
                continue;
            };
            assert_eq!((real.method.as_str(), real.path.as_str(), real.server.as_str()), (*method, *path, *server), "{name}");
        }
        let sources = [
            include_str!("frontend/base.rs"),
            include_str!("frontend/steps.rs"),
            include_str!("frontend/identifiers.rs"),
            include_str!("frontend/social.rs"),
            include_str!("frontend/magic_link.rs"),
            include_str!("frontend/passkeys.rs"),
            include_str!("frontend/mfa.rs"),
            include_str!("frontend/sms.rs"),
            include_str!("frontend/hosted.rs"),
            include_str!("frontend/invitations.rs"),
            include_str!("admin.rs"),
            include_str!("verify.rs"),
        ];
        let mut named = 0;
        for src in sources {
            for (i, _) in src.match_indices("op!(\"") {
                let rest = &src[i + 5..];
                let name = &rest[..rest.find('"').unwrap()];
                assert!(BUILT_IN_OPERATIONS.iter().any(|(n, ..)| *n == name), "{name} is not in the built-in table");
                named += 1;
            }
        }
        assert!(named > 40, "only {named} operations named");
    }
}
