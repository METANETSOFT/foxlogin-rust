//! Server-side token verification, backed by Fox Login's JSON Web Key Set.

use crate::discovery::{self, Discovery, Trust, DEFAULT_MANAGEMENT_API};
use crate::error::{error_codes, Error};
use crate::types::LabelValue;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// The built-in issuer of Fox Login access tokens, used when the discovery document cannot be
/// fetched (the document's `issuer` wins, [`VerifyOptions::issuer`] over both).
pub const ISSUER: &str = "https://api.foxlogin.app";

/// The built-in JSON Web Key Set, used when the discovery document cannot be fetched (the key
/// sets are the document's `jwks_uris`).
pub const DEFAULT_JWKS_URL: &str = "https://api.foxlogin.app/.well-known/jwks.json";

/// Size of an encoded ML-DSA-44 public key (FIPS 204 `pkEncode`).
const ML_DSA_44_PUBLIC_KEY_BYTES: usize = 1312;
/// Size of an ML-DSA-44 signature.
const ML_DSA_44_SIGNATURE_BYTES: usize = 2420;
/// Clock skew allowed on `exp` and `nbf`.
const LEEWAY_SECS: i64 = 60;
/// The shortest time between two key set fetches caused by unknown key ids.
const JWKS_REFETCH_COOLDOWN: Duration = Duration::from_secs(30);

/// The claims carried by a Fox Login access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub iss: String,
    pub sub: String,
    pub rgn: String,
    pub app: String,
    /// The application the token is scoped to (`\"app\"` for tokens signed before
    /// fox-operations#3960; the server now also sends an `aud` claim equal to `app`).
    #[serde(default)]
    pub aud: Option<String>,
    pub sid: String,
    #[serde(default)]
    /// Each value is a string or a list of strings.
    pub labels: HashMap<String, LabelValue>,
    pub iat: i64,
    pub exp: i64,
    /// How the user authenticated in this session: `"pwd"`, `"otp"`, `"sms"`, `"google"`,
    /// `"passkey"`, `"totp"`, `"recovery"`, `"mfa"`, ... Empty on tokens from older servers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// When the user last authenticated (sign-in or step-up), in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    /// A second factor was passed in this session (missing = `false`).
    #[serde(default)]
    pub mfa: bool,
    /// When the second factor was passed, in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mfa_time: Option<i64>,
    /// Present only when the application turned email claims on and the user has an email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Present only when the application turned email claims on and the user has an email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    /// The primary phone number (E.164). Present only when the application turned identifier
    /// claims on and the user has a phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<String>,
    /// Present only with [`SessionClaims::phone_number`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_number_verified: Option<bool>,
    /// The primary username. Present only when the application turned identifier claims on and
    /// the user has a username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// The open requirements of a restricted `requirements` token. [`verify_token`] never
    /// returns claims with a non-empty `req` (it answers `403 requirements_pending`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub req: Vec<String>,
}

/// The token signature algorithms Fox Login issues. An application's tokens use one of them
/// (its `token_alg` setting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenAlgorithm {
    /// EdDSA with Ed25519 (JWK `OKP` / `Ed25519`).
    EdDSA,
    /// ML-DSA-44 (FIPS 204), JOSE per RFC 9964 (JWK `AKP`).
    MlDsa44,
}

impl TokenAlgorithm {
    /// The JOSE `alg` value: `"EdDSA"` or `"ML-DSA-44"`.
    pub fn as_str(self) -> &'static str {
        match self {
            TokenAlgorithm::EdDSA => "EdDSA",
            TokenAlgorithm::MlDsa44 => "ML-DSA-44",
        }
    }

    fn from_alg(alg: &str) -> Option<Self> {
        match alg {
            "EdDSA" => Some(TokenAlgorithm::EdDSA),
            "ML-DSA-44" => Some(TokenAlgorithm::MlDsa44),
            _ => None,
        }
    }
}

/// One published signing key. A token is verified only with the algorithm of the key its
/// `kid` names.
#[derive(Clone)]
pub enum VerificationKey {
    /// An Ed25519 key, for `EdDSA` tokens.
    EdDSA(DecodingKey),
    /// The 1,312-byte encoded ML-DSA-44 public key, for `ML-DSA-44` tokens.
    MlDsa44(Vec<u8>),
}

impl VerificationKey {
    /// The algorithm this key verifies.
    pub fn algorithm(&self) -> TokenAlgorithm {
        match self {
            VerificationKey::EdDSA(_) => TokenAlgorithm::EdDSA,
            VerificationKey::MlDsa44(_) => TokenAlgorithm::MlDsa44,
        }
    }
}

impl std::fmt::Debug for VerificationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VerificationKey({})", self.algorithm().as_str())
    }
}

/// Resolves a JWKS key id to a key. The default ([`JwksKeySource`]) fetches and caches
/// `https://api.foxlogin.app/.well-known/jwks.json`. Tests should inject a
/// [`StaticKeySource`] instead of talking to the network.
///
/// Implement [`KeySource::verification_key`] to serve ML-DSA-44 keys; a source that only
/// implements [`KeySource::public_key`] serves Ed25519 keys, so ML-DSA-44 tokens are refused
/// with it.
#[allow(async_fn_in_trait)]
pub trait KeySource: Send + Sync {
    /// The Ed25519 key with this id.
    async fn public_key(&self, kid: &str) -> Result<DecodingKey, Error>;

    /// The key with this id, of either algorithm. The default wraps
    /// [`KeySource::public_key`] as an Ed25519 key.
    async fn verification_key(&self, kid: &str) -> Result<VerificationKey, Error> {
        self.public_key(kid).await.map(VerificationKey::EdDSA)
    }

    /// The issuer this source knows for the deployment (the discovery document's `issuer`), or
    /// `None` to use [`ISSUER`]. [`VerifyOptions::issuer`] wins over it.
    async fn issuer(&self) -> Option<String> {
        None
    }
}

fn unknown_kid(kid: &str) -> Error {
    invalid_token(format!("unknown key id {kid:?}"))
}

fn ed25519_of(key: VerificationKey) -> Result<DecodingKey, Error> {
    match key {
        VerificationKey::EdDSA(k) => Ok(k),
        VerificationKey::MlDsa44(_) => Err(invalid_token("the key is not an Ed25519 key")),
    }
}

/// A [`KeySource`] backed by a fixed set of keys, keyed by `kid`. Use it in tests to inject
/// locally generated keys instead of fetching a JWKS over the network, or to verify tokens
/// without fetching the key set.
#[derive(Debug, Clone, Default)]
pub struct StaticKeySource {
    keys: HashMap<String, VerificationKey>,
}

impl StaticKeySource {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an Ed25519 key. `public_key_bytes` is the raw 32-byte Ed25519 public key.
    pub fn with_key(mut self, kid: impl Into<String>, public_key_bytes: &[u8]) -> Self {
        self.keys.insert(kid.into(), VerificationKey::EdDSA(DecodingKey::from_ed_der(public_key_bytes)));
        self
    }

    /// Adds an ML-DSA-44 key: the 1,312-byte encoded public key (the JWK's `pub`, decoded).
    pub fn with_ml_dsa_44_key(mut self, kid: impl Into<String>, public_key_bytes: &[u8]) -> Self {
        self.keys.insert(kid.into(), VerificationKey::MlDsa44(public_key_bytes.to_vec()));
        self
    }

    /// A key source with the keys of a JSON Web Key Set document (`{"keys": [...]}`): Ed25519
    /// (`OKP`) and ML-DSA-44 (`AKP`) signing keys. Other entries are skipped.
    pub fn from_jwks(jwks_json: &str) -> Result<Self, Error> {
        let doc: JwksDocument = serde_json::from_str(jwks_json)
            .map_err(|e| Error::local("invalid_jwks", format!("could not decode JWKS: {e}")))?;
        Ok(Self { keys: keys_of(doc) })
    }
}

impl KeySource for StaticKeySource {
    async fn public_key(&self, kid: &str) -> Result<DecodingKey, Error> {
        ed25519_of(self.verification_key(kid).await?)
    }

    async fn verification_key(&self, kid: &str) -> Result<VerificationKey, Error> {
        self.keys.get(kid).cloned().ok_or_else(|| unknown_kid(kid))
    }
}

/// One entry of a JSON Web Key Set, in the two shapes Fox Login publishes: Ed25519 (`kty`
/// `OKP`, `crv` `Ed25519`, `x`) and ML-DSA-44 (`kty` `AKP`, `alg` `ML-DSA-44`, `pub`).
#[derive(Debug, Deserialize)]
struct Jwk {
    #[serde(default)]
    kty: String,
    crv: Option<String>,
    x: Option<String>,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    key_use: Option<String>,
    #[serde(rename = "pub")]
    public: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<Jwk>,
}

impl Jwk {
    /// The key this entry publishes, or `None` when it is not a signing key of a supported type
    /// and algorithm (such entries are skipped).
    fn verification_key(&self) -> Option<VerificationKey> {
        if self.key_use.as_deref().is_some_and(|u| u != "sig") {
            return None;
        }
        let alg = self.alg.as_deref();
        if self.kty == "OKP" && self.crv.as_deref() == Some("Ed25519") && matches!(alg, None | Some("EdDSA") | Some("Ed25519")) {
            let x = self.x.as_deref()?;
            if URL_SAFE_NO_PAD.decode(x).ok()?.len() != 32 {
                return None;
            }
            return DecodingKey::from_ed_components(x).ok().map(VerificationKey::EdDSA);
        }
        if self.kty == "AKP" && alg == Some("ML-DSA-44") {
            let raw = URL_SAFE_NO_PAD.decode(self.public.as_deref()?).ok()?;
            if raw.len() != ML_DSA_44_PUBLIC_KEY_BYTES {
                return None;
            }
            return Some(VerificationKey::MlDsa44(raw));
        }
        None
    }
}

fn keys_of(doc: JwksDocument) -> HashMap<String, VerificationKey> {
    let mut keys = HashMap::with_capacity(doc.keys.len());
    for jwk in doc.keys {
        let Some(kid) = jwk.kid.clone().filter(|k| !k.is_empty()) else { continue };
        if let Some(key) = jwk.verification_key() {
            keys.insert(kid, key);
        }
    }
    keys
}

struct Cache {
    fetched_at: Instant,
    keys: HashMap<String, VerificationKey>,
}

/// Where a [`JwksKeySource`] finds its key sets.
enum Sets {
    /// One key set at a fixed URL ([`JwksKeySource::new`], [`VerifyOptions::jwks_url`]).
    Fixed(String),
    /// The `jwks_uris` of the deployment's discovery document.
    Discovered { discovery: Discovery, discovery_url: String, allowed: Vec<String> },
}

/// Fetches and caches the JSON Web Key Sets of Fox Login over HTTP. By default
/// ([`JwksKeySource::default`]) the key sets are the `jwks_uris` of the deployment's discovery
/// document (one per region; a region added later is found on the next refresh of the
/// document), and the document's `issuer` is the expected issuer. [`JwksKeySource::new`] uses
/// one fixed key set instead.
///
/// The keys are cached for `ttl` (default 1 hour); a `kid` that is not found in a fresh cache
/// triggers one refetch (after refreshing the discovery document), so a freshly rotated key or
/// a new region is picked up without waiting out the full TTL. Unknown kids refetch at most once
/// every 30 seconds. A key set that cannot be fetched does not fail verification while another
/// one answered.
pub struct JwksKeySource {
    sets: Sets,
    http: reqwest::Client,
    ttl: Duration,
    cache: Mutex<Option<Cache>>,
}

impl JwksKeySource {
    /// Creates a key source for one fixed key set at `url` (no discovery), with the default 1
    /// hour TTL and a default `reqwest` client.
    pub fn new(url: impl Into<String>) -> Self {
        Self { sets: Sets::Fixed(url.into()), http: reqwest::Client::new(), ttl: Duration::from_secs(3600), cache: Mutex::new(None) }
    }

    /// Creates a key source for the key sets of the discovery document at `discovery_url` (a
    /// base URL such as `https://api.foxlogin.app`, or the document's full URL).
    pub fn discovered(discovery_url: impl Into<String>) -> Self {
        let http = reqwest::Client::new();
        let discovery_url = discovery_url.into();
        let discovery = Self::make_discovery(&discovery_url, &[], &http);
        Self {
            sets: Sets::Discovered { discovery, discovery_url, allowed: Vec::new() },
            http,
            ttl: Duration::from_secs(3600),
            cache: Mutex::new(None),
        }
    }

    fn make_discovery(discovery_url: &str, allowed: &[String], http: &reqwest::Client) -> Discovery {
        let mut trust = Trust::default();
        trust.allow(discovery_url);
        for entry in allowed {
            trust.allow(entry);
        }
        Discovery::new(discovery::document_url(discovery_url), http.clone(), trust)
    }

    fn rebuild_discovery(&mut self) {
        if let Sets::Discovered { discovery, discovery_url, allowed } = &mut self.sets {
            *discovery = Self::make_discovery(discovery_url, allowed, &self.http);
        }
    }

    /// Lets the discovery document name key sets outside `foxlogin.app` (see
    /// [`ClientBuilder::allowed_host`](crate::ClientBuilder::allowed_host) for the format). No
    /// effect on a fixed key set.
    pub fn allowed_host(mut self, entry: impl Into<String>) -> Self {
        if let Sets::Discovered { allowed, .. } = &mut self.sets {
            allowed.push(entry.into());
        }
        self.rebuild_discovery();
        self
    }

    /// Overrides the cache TTL (default: 1 hour).
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Overrides the `reqwest::Client` used to fetch the key sets and the discovery document.
    pub fn http_client(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self.rebuild_discovery();
        self
    }

    /// The key set URLs to use now: the fixed one, or the document's `jwks_uris` (the built-in
    /// key set when no document could be fetched).
    async fn urls(&self) -> Vec<String> {
        match &self.sets {
            Sets::Fixed(url) => vec![url.clone()],
            Sets::Discovered { discovery, .. } => match discovery.current().await {
                Some(doc) if !doc.jwks_uris.is_empty() => doc.jwks_uris.clone(),
                Some(doc) => vec![format!("{}/.well-known/jwks.json", doc.management_api)],
                None => vec![format!("{DEFAULT_MANAGEMENT_API}/.well-known/jwks.json")],
            },
        }
    }

    /// Fetches every key set and merges their keys. Fails only when none could be fetched.
    async fn fetch(&self) -> Result<HashMap<String, VerificationKey>, Error> {
        let mut keys = HashMap::new();
        let mut first_error = None;
        let mut fetched_any = false;
        for url in self.urls().await {
            match self.fetch_one(&url).await {
                Ok(set) => {
                    fetched_any = true;
                    for (kid, key) in set {
                        keys.entry(kid).or_insert(key);
                    }
                }
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        match (fetched_any, first_error) {
            (false, Some(e)) => Err(e),
            _ => Ok(keys),
        }
    }

    async fn fetch_one(&self, url: &str) -> Result<HashMap<String, VerificationKey>, Error> {
        let res = self
            .http
            .get(url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| Error::network(format!("could not fetch JWKS: {e}")))
            .map_err(|mut e| {
                e.code = "jwks_fetch_failed".into();
                e
            })?;

        if !res.status().is_success() {
            let status = res.status().as_u16();
            return Err(Error::local("jwks_fetch_failed", format!("JWKS endpoint returned HTTP {status}")).with_status(status));
        }

        let doc: JwksDocument = res
            .json()
            .await
            .map_err(|e| Error::local("jwks_fetch_failed", format!("could not decode JWKS: {e}")))?;
        Ok(keys_of(doc))
    }
}

impl Default for JwksKeySource {
    /// The key sets of the discovery document at the `FOXLOGIN_BASE_URL` environment variable
    /// when set, else at `https://api.foxlogin.app`.
    fn default() -> Self {
        Self::discovered(discovery::env_base_url().unwrap_or_else(|| DEFAULT_MANAGEMENT_API.to_string()))
    }
}

impl KeySource for JwksKeySource {
    async fn public_key(&self, kid: &str) -> Result<DecodingKey, Error> {
        ed25519_of(self.verification_key(kid).await?)
    }

    async fn verification_key(&self, kid: &str) -> Result<VerificationKey, Error> {
        let mut cache = self.cache.lock().await;

        if let Some(c) = cache.as_ref() {
            let age = c.fetched_at.elapsed();
            if age < self.ttl {
                if let Some(key) = c.keys.get(kid) {
                    return Ok(key.clone());
                }
                if age < JWKS_REFETCH_COOLDOWN {
                    // Just fetched: an unknown kid is not a reason to ask again yet.
                    return Err(unknown_kid(kid));
                }
            }
            // An unknown kid may be a region the held document does not list yet.
            if let Sets::Discovered { discovery, .. } = &self.sets {
                if !c.keys.contains_key(kid) {
                    discovery.refresh(true).await;
                }
            }
        }

        let keys = self.fetch().await?;
        let key = keys.get(kid).cloned();
        *cache = Some(Cache { fetched_at: Instant::now(), keys });
        key.ok_or_else(|| unknown_kid(kid))
    }

    async fn issuer(&self) -> Option<String> {
        match &self.sets {
            Sets::Fixed(_) => None,
            Sets::Discovered { discovery, .. } => discovery.current().await.map(|d| d.issuer.clone()),
        }
    }
}

/// Configures [`verify_token`]. Created with [`VerifyOptions::new`] (or [`Default`]), which
/// uses [`JwksKeySource`] with the key sets and issuer of the discovery document of
/// `https://api.foxlogin.app`.
pub struct VerifyOptions<K: KeySource = JwksKeySource> {
    keys: K,
    application_id: Option<String>,
    multi_app: bool,
    algorithm: Option<TokenAlgorithm>,
    issuer: Option<String>,
}

impl VerifyOptions<JwksKeySource> {
    /// The default options: the key sets (`jwks_uris`) and issuer of the discovery document,
    /// no application id check. [`verify_token`] still requires [`VerifyOptions::application_id`]
    /// or [`VerifyOptions::multi_app`] to be set before it accepts a token.
    pub fn new() -> Self {
        Self { keys: JwksKeySource::default(), application_id: None, multi_app: false, algorithm: None, issuer: None }
    }

    /// Uses one fixed key set instead of the discovery document's (no discovery; the issuer is
    /// [`VerifyOptions::issuer`] or [`ISSUER`]).
    pub fn jwks_url(mut self, url: impl Into<String>) -> Self {
        self.keys = JwksKeySource::new(url);
        self
    }

    /// Where the discovery document is fetched (a base URL or the document's full URL).
    /// Default: the `FOXLOGIN_BASE_URL` environment variable when set, else
    /// `https://api.foxlogin.app`. Its host is trusted in the document.
    pub fn discovery_url(mut self, url: impl Into<String>) -> Self {
        self.keys = JwksKeySource::discovered(url);
        self
    }

    /// Lets the discovery document name key sets outside `foxlogin.app` (see
    /// [`JwksKeySource::allowed_host`]).
    pub fn allowed_host(mut self, entry: impl Into<String>) -> Self {
        self.keys = self.keys.allowed_host(entry);
        self
    }
}

impl Default for VerifyOptions<JwksKeySource> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: KeySource> VerifyOptions<K> {
    /// Rejects tokens whose `aud` (falling back to the legacy `app` claim) does not match
    /// (error code `"wrong_application"`). Required by default; see [`VerifyOptions::multi_app`]
    /// for the explicit opt-out.
    pub fn application_id(mut self, id: impl Into<String>) -> Self {
        self.application_id = Some(id.into());
        self
    }

    /// Opts out of the mandatory application id check (fox-operations#3960) for a backend that
    /// deliberately serves more than one of your own applications and checks
    /// [`SessionClaims::aud`] / [`SessionClaims::app`] itself. Without this or
    /// [`VerifyOptions::application_id`], [`verify_token`] refuses the token with
    /// `"missing_application_id"` instead of accepting any application's token by default.
    pub fn multi_app(mut self, multi_app: bool) -> Self {
        self.multi_app = multi_app;
        self
    }

    /// The `token_alg` of your application: a token signed with the other algorithm is refused,
    /// even with a key from the Fox Login key set. Set it to [`TokenAlgorithm::MlDsa44`] once
    /// your application signs with ML-DSA-44, so a token signed with the region's Ed25519 key
    /// (which the key set still publishes) is not accepted in its place. Not set: both
    /// algorithms are accepted.
    pub fn algorithm(mut self, algorithm: TokenAlgorithm) -> Self {
        self.algorithm = Some(algorithm);
        self
    }

    /// The expected `iss`: wins over the discovery document's `issuer` and [`ISSUER`]. Set it
    /// for a deployment under another name (its servers' `FOX_ISSUER`).
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Overrides the key source entirely. Inject a [`StaticKeySource`] in tests.
    pub fn keys<K2: KeySource>(self, keys: K2) -> VerifyOptions<K2> {
        VerifyOptions { keys, application_id: self.application_id, multi_app: self.multi_app, algorithm: self.algorithm, issuer: self.issuer }
    }
}

/// Verifies a Fox Login access token and returns its claims.
///
/// The key is chosen by the token's `kid` from the Fox Login key set, and the token is refused
/// unless its `alg` is the algorithm that key was published with: EdDSA (Ed25519), or ML-DSA-44
/// (FIPS 204, RFC 9964) for applications whose `token_alg` says so. A token cannot choose its
/// own algorithm; `none`, HS256, RS256 and everything else are refused. Then the issuer, the
/// expiry (60 second leeway) and, optionally, the application id are checked. Returns an
/// [`Error`] (status 401, code `"invalid_token"` or `"wrong_application"`) on failure. A
/// restricted `requirements` token (non-empty `req` claim: the sign-in still owes data, a
/// verification or 2FA setup) is never treated as signed in: status 403, code
/// `"requirements_pending"`, `details["requirements"]` listing what is owed.
pub async fn verify_token<K: KeySource>(token: &str, opts: &VerifyOptions<K>) -> Result<SessionClaims, Error> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(invalid_token("the token is not a signed JWT"));
    }
    let header_json = URL_SAFE_NO_PAD.decode(parts[0]).map_err(|_| invalid_token("the token's header is not base64url"))?;
    let header: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&header_json).map_err(|_| invalid_token("the token's header is not JSON"))?;
    let alg_name = header.get("alg").and_then(|v| v.as_str()).unwrap_or_default();
    let Some(alg) = TokenAlgorithm::from_alg(alg_name) else {
        return Err(invalid_token(format!("the token's algorithm {alg_name:?} is not accepted (EdDSA or ML-DSA-44 only)")));
    };
    if header.contains_key("crit") || header.contains_key("b64") {
        return Err(invalid_token("the token uses an extension that is not supported"));
    }
    let kid = header.get("kid").and_then(|v| v.as_str()).filter(|k| !k.is_empty());
    let Some(kid) = kid else { return Err(invalid_token("the token names no key (kid)")) };
    if let Some(expected) = opts.algorithm {
        if expected != alg {
            return Err(invalid_token(format!(
                "the application's tokens are signed with {}; this token uses {}",
                expected.as_str(),
                alg.as_str()
            )));
        }
    }

    let key = opts.keys.verification_key(kid).await?;
    let issuer = match &opts.issuer {
        Some(i) => i.clone(),
        None => opts.keys.issuer().await.unwrap_or_else(|| ISSUER.to_string()),
    };
    if key.algorithm() != alg {
        return Err(invalid_token("the token's algorithm is not the algorithm of its key"));
    }

    let claims: SessionClaims = match key {
        VerificationKey::EdDSA(key) => {
            let mut validation = Validation::new(Algorithm::EdDSA);
            validation.leeway = LEEWAY_SECS as u64;
            validation.validate_nbf = true;
            validation.set_required_spec_claims(&["exp", "iss", "sub"]);
            validation.set_issuer(&[issuer.as_str()]);
            validation.validate_aud = false;
            jsonwebtoken::decode::<SessionClaims>(token, &key, &validation)
                .map_err(|e| invalid_token(e.to_string()))?
                .claims
        }
        VerificationKey::MlDsa44(public_key) => {
            verify_ml_dsa_44(&public_key, &parts)?;
            let payload = URL_SAFE_NO_PAD.decode(parts[1]).map_err(|_| invalid_token("the token's payload is not base64url"))?;
            let raw: serde_json::Value =
                serde_json::from_slice(&payload).map_err(|_| invalid_token("the token's payload is not JSON"))?;
            check_registered_claims(&raw, &issuer)?;
            serde_json::from_value(raw).map_err(|e| invalid_token(format!("the token's claims are not valid: {e}")))?
        }
    };
    if claims.sub.is_empty() {
        return Err(invalid_token("the token has no subject"));
    }
    // A restricted token (sign-in waiting on requirements) is not a sign-in.
    if !claims.req.is_empty() {
        let mut e =
            Error::local("requirements_pending", "The sign-in is not finished: the account still owes requirements.").with_status(403);
        e.details.insert("requirements".into(), serde_json::json!(claims.req));
        return Err(e);
    }

    if let Some(application_id) = &opts.application_id {
        let audience = claims.aud.as_deref().unwrap_or(claims.app.as_str());
        if audience != application_id {
            return Err(Error::local("wrong_application", "the token belongs to another application").with_status(401));
        }
    } else if !opts.multi_app {
        return Err(Error::local(
            error_codes::MISSING_APPLICATION_ID,
            "Set VerifyOptions::application_id (or VerifyOptions::multi_app(true) if this backend deliberately serves more than one of your applications).",
        )
        .with_status(401));
    }

    Ok(claims)
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

/// `iss`, `exp` (60 s leeway), `nbf` and `sub` of a token checked without `jsonwebtoken`.
fn check_registered_claims(raw: &serde_json::Value, issuer: &str) -> Result<(), Error> {
    if raw.get("iss").and_then(|v| v.as_str()) != Some(issuer) {
        return Err(invalid_token("the token has the wrong issuer"));
    }
    let now = now_secs();
    let Some(exp) = raw.get("exp").and_then(|v| v.as_i64()) else {
        return Err(invalid_token("the token has no expiry"));
    };
    if now > exp + LEEWAY_SECS {
        return Err(invalid_token("the token has expired"));
    }
    if let Some(nbf) = raw.get("nbf") {
        match nbf.as_i64() {
            Some(nbf) if now + LEEWAY_SECS >= nbf => {}
            _ => return Err(invalid_token("the token is not valid yet")),
        }
    }
    if raw.get("sub").and_then(|v| v.as_str()).is_none_or(str::is_empty) {
        return Err(invalid_token("the token has no subject"));
    }
    Ok(())
}

/// Checks an RFC 9964 signature: pure ML-DSA-44 (FIPS 204) with an empty context over
/// `base64url(header).base64url(payload)`. The arithmetic is done by the RustCrypto `ml-dsa`
/// crate.
fn verify_ml_dsa_44(public_key: &[u8], parts: &[&str]) -> Result<(), Error> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};

    if public_key.len() != ML_DSA_44_PUBLIC_KEY_BYTES {
        return Err(invalid_token("the ML-DSA-44 key has the wrong length"));
    }
    let signature = URL_SAFE_NO_PAD.decode(parts[2]).map_err(|_| invalid_token("the token's signature is not base64url"))?;
    if signature.len() != ML_DSA_44_SIGNATURE_BYTES {
        return Err(invalid_token("the signature has the wrong length"));
    }
    let encoded_key = EncodedVerifyingKey::<MlDsa44>::try_from(public_key)
        .map_err(|_| invalid_token("the ML-DSA-44 key is not valid"))?;
    let key = VerifyingKey::<MlDsa44>::decode(&encoded_key);
    let encoded_signature = EncodedSignature::<MlDsa44>::try_from(signature.as_slice())
        .map_err(|_| invalid_token("the signature is not valid"))?;
    let signature = Signature::<MlDsa44>::decode(&encoded_signature).ok_or_else(|| invalid_token("the signature is not valid"))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    if !key.verify_with_context(signing_input.as_bytes(), &[], &signature) {
        return Err(invalid_token("the signature does not verify"));
    }
    Ok(())
}

/// How recently and how strongly the user must have authenticated, for
/// [`require_fresh_auth`].
#[derive(Debug, Clone, Default)]
pub struct FreshAuthOptions {
    /// The user must have authenticated (sign-in or step-up) within this time.
    pub max_age: Option<Duration>,
    /// A second factor must have been passed in this session.
    pub mfa: bool,
    /// The second factor must have been passed within this time (implies `mfa`).
    pub mfa_max_age: Option<Duration>,
}

/// Checks, before a sensitive action, the auth facts of verified claims. Returns an [`Error`]
/// with code `"step_up_required"` (status 403) and `details["factor"]` `"password"` or `"mfa"`
/// when they are not recent or strong enough; have the client call `step_up` and send the
/// request again with the new token. A token without `auth_time` is not fresh.
pub fn require_fresh_auth(claims: &SessionClaims, opts: &FreshAuthOptions) -> Result<(), Error> {
    let need = |factor: &str, message: &str| {
        let mut e = Error::local("step_up_required", message).with_status(403);
        e.details.insert("factor".into(), serde_json::json!(factor));
        e
    };
    let now = now_secs();
    let recent = |at: Option<i64>, limit: Duration| at.is_some_and(|at| at > 0 && now - at <= limit.as_secs() as i64);
    if let Some(max_age) = opts.max_age {
        if !recent(claims.auth_time, max_age) {
            return Err(need("password", "Confirm it is you to continue."));
        }
    }
    if opts.mfa || opts.mfa_max_age.is_some() {
        if !claims.mfa {
            return Err(need("mfa", "This action needs two-factor authentication."));
        }
        if let Some(limit) = opts.mfa_max_age {
            if !recent(claims.mfa_time, limit) {
                return Err(need("mfa", "Confirm your two-factor code to continue."));
            }
        }
    }
    Ok(())
}

fn invalid_token(message: impl Into<String>) -> Error {
    Error::local("invalid_token", message).with_status(401)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The RFC 9964 example: the ML-DSA-44 check accepts the published signature and refuses it
    /// once a byte of the signed text or of the signature changes.
    #[test]
    fn rfc9964_vector_verifies() {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/rfc9964-ml-dsa-44.json")).unwrap();
        let public_key = URL_SAFE_NO_PAD.decode(fixture["jwk"]["pub"].as_str().unwrap()).unwrap();
        assert_eq!(public_key.len(), ML_DSA_44_PUBLIC_KEY_BYTES);
        let jws = fixture["jws"].as_str().unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        verify_ml_dsa_44(&public_key, &parts).expect("RFC 9964 vector");

        let payload = format!("{}AA", &parts[1][..parts[1].len() - 2]);
        let tampered = [parts[0], payload.as_str(), parts[2]];
        assert_eq!(verify_ml_dsa_44(&public_key, &tampered).unwrap_err().code, "invalid_token");

        let mut signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        signature[10] ^= 1;
        let flipped = URL_SAFE_NO_PAD.encode(&signature);
        assert!(verify_ml_dsa_44(&public_key, &[parts[0], parts[1], &flipped]).is_err());
        let short = URL_SAFE_NO_PAD.encode(&signature[..100]);
        assert!(verify_ml_dsa_44(&public_key, &[parts[0], parts[1], &short]).is_err());
        assert!(verify_ml_dsa_44(&public_key[..100], &parts).is_err());
    }

    /// An unknown kid right after a fetch is refused without asking again; 30 seconds later it
    /// triggers one refetch. The URL answers nothing, so a refetch shows as `jwks_fetch_failed`.
    #[tokio::test]
    async fn unknown_kid_refetches_only_after_the_cooldown() {
        let source = JwksKeySource::new("http://127.0.0.1:9/jwks.json");
        *source.cache.lock().await = Some(Cache { fetched_at: Instant::now(), keys: HashMap::new() });
        assert_eq!(source.verification_key("new").await.unwrap_err().code, "invalid_token");

        let earlier = Instant::now().checked_sub(Duration::from_secs(31)).unwrap();
        *source.cache.lock().await = Some(Cache { fetched_at: earlier, keys: HashMap::new() });
        assert_eq!(source.verification_key("new").await.unwrap_err().code, "jwks_fetch_failed");
    }
}
