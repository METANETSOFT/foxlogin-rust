//! Server-side token verification, backed by Fox Login's JSON Web Key Set.

use crate::error::Error;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// The issuer every Fox Login access token carries.
pub const ISSUER: &str = "https://api.foxlogin.app";

/// The default JSON Web Key Set endpoint used to verify tokens.
pub const DEFAULT_JWKS_URL: &str = "https://api.foxlogin.app/.well-known/jwks.json";

/// The claims carried by a Fox Login access token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub iss: String,
    pub sub: String,
    pub rgn: String,
    pub app: String,
    pub sid: String,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    pub iat: i64,
    pub exp: i64,
}

/// Resolves a JWKS key id to a [`DecodingKey`]. The default ([`JwksKeySource`]) fetches and
/// caches `https://api.foxlogin.app/.well-known/jwks.json`. Tests should inject a
/// [`StaticKeySource`] instead of talking to the network.
#[allow(async_fn_in_trait)]
pub trait KeySource: Send + Sync {
    async fn public_key(&self, kid: &str) -> Result<DecodingKey, Error>;
}

fn unknown_kid(kid: &str) -> Error {
    Error::local("invalid_token", format!("unknown key id {kid:?}")).with_status(401)
}

/// A [`KeySource`] backed by a fixed set of keys, keyed by `kid`. Use it in tests to inject
/// locally generated Ed25519 keys instead of fetching a JWKS over the network.
#[derive(Debug, Clone, Default)]
pub struct StaticKeySource {
    keys: HashMap<String, DecodingKey>,
}

impl StaticKeySource {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a key. `public_key_bytes` is the raw 32-byte Ed25519 public key.
    pub fn with_key(mut self, kid: impl Into<String>, public_key_bytes: &[u8]) -> Self {
        self.keys.insert(kid.into(), DecodingKey::from_ed_der(public_key_bytes));
        self
    }
}

impl KeySource for StaticKeySource {
    async fn public_key(&self, kid: &str) -> Result<DecodingKey, Error> {
        self.keys.get(kid).cloned().ok_or_else(|| unknown_kid(kid))
    }
}

#[derive(Debug, Deserialize)]
struct Jwk {
    kty: String,
    crv: Option<String>,
    x: Option<String>,
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JwksDocument {
    keys: Vec<Jwk>,
}

struct Cache {
    fetched_at: Instant,
    keys: HashMap<String, DecodingKey>,
}

/// Fetches and caches a JSON Web Key Set over HTTP. The cache is valid for `ttl` (default 1
/// hour); a `kid` that is not found in a fresh cache triggers exactly one refetch, so a freshly
/// rotated key is picked up without waiting out the full TTL.
pub struct JwksKeySource {
    url: String,
    http: reqwest::Client,
    ttl: Duration,
    cache: Mutex<Option<Cache>>,
}

impl JwksKeySource {
    /// Creates a key source for `url` with the default 1 hour TTL and a default `reqwest`
    /// client.
    pub fn new(url: impl Into<String>) -> Self {
        Self { url: url.into(), http: reqwest::Client::new(), ttl: Duration::from_secs(3600), cache: Mutex::new(None) }
    }

    /// Overrides the cache TTL (default: 1 hour).
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Overrides the `reqwest::Client` used to fetch the JWKS.
    pub fn http_client(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self
    }

    async fn fetch(&self) -> Result<HashMap<String, DecodingKey>, Error> {
        let res = self
            .http
            .get(&self.url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| Error::local("jwks_fetch_failed", format!("could not fetch JWKS: {e}")))?;

        if !res.status().is_success() {
            let status = res.status().as_u16();
            return Err(Error { status, code: "jwks_fetch_failed".into(), ..Error::local("jwks_fetch_failed", format!("JWKS endpoint returned HTTP {status}")) });
        }

        let doc: JwksDocument = res
            .json()
            .await
            .map_err(|e| Error::local("jwks_fetch_failed", format!("could not decode JWKS: {e}")))?;

        let mut keys = HashMap::with_capacity(doc.keys.len());
        for jwk in doc.keys {
            let (Some(kid), Some(x)) = (jwk.kid, jwk.x) else { continue };
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                continue;
            }
            if let Ok(key) = DecodingKey::from_ed_components(&x) {
                keys.insert(kid, key);
            }
        }
        Ok(keys)
    }
}

impl Default for JwksKeySource {
    fn default() -> Self {
        Self::new(DEFAULT_JWKS_URL)
    }
}

impl KeySource for JwksKeySource {
    async fn public_key(&self, kid: &str) -> Result<DecodingKey, Error> {
        let mut cache = self.cache.lock().await;

        if let Some(c) = cache.as_ref() {
            if c.fetched_at.elapsed() < self.ttl {
                if let Some(key) = c.keys.get(kid) {
                    return Ok(key.clone());
                }
            }
        }

        let keys = self.fetch().await?;
        let key = keys.get(kid).cloned();
        *cache = Some(Cache { fetched_at: Instant::now(), keys });
        key.ok_or_else(|| unknown_kid(kid))
    }
}

/// Configures [`verify_token`]. Created with [`VerifyOptions::new`] (or [`Default`]), which
/// uses [`JwksKeySource`] against [`DEFAULT_JWKS_URL`].
pub struct VerifyOptions<K: KeySource = JwksKeySource> {
    keys: K,
    application_id: Option<String>,
}

impl VerifyOptions<JwksKeySource> {
    /// The default options: fetch from [`DEFAULT_JWKS_URL`], no application id check.
    pub fn new() -> Self {
        Self { keys: JwksKeySource::default(), application_id: None }
    }

    /// Overrides the JWKS endpoint.
    pub fn jwks_url(mut self, url: impl Into<String>) -> Self {
        self.keys = JwksKeySource::new(url);
        self
    }
}

impl Default for VerifyOptions<JwksKeySource> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: KeySource> VerifyOptions<K> {
    /// Rejects tokens whose `app` claim does not match (error code `"wrong_application"`).
    pub fn application_id(mut self, id: impl Into<String>) -> Self {
        self.application_id = Some(id.into());
        self
    }

    /// Overrides the key source entirely. Inject a [`StaticKeySource`] in tests.
    pub fn keys<K2: KeySource>(self, keys: K2) -> VerifyOptions<K2> {
        VerifyOptions { keys, application_id: self.application_id }
    }
}

/// Verifies a Fox Login access token: signature (EdDSA/Ed25519 only — `alg: none`, HS256,
/// RS256 and anything else are rejected), issuer, expiry (60 second leeway) and, optionally,
/// the application id. Returns the token's claims, or an [`Error`] (status 401, code
/// `"invalid_token"` or `"wrong_application"`) on failure.
pub async fn verify_token<K: KeySource>(token: &str, opts: &VerifyOptions<K>) -> Result<SessionClaims, Error> {
    let header = jsonwebtoken::decode_header(token).map_err(|e| invalid_token(e.to_string()))?;
    let kid = header.kid.ok_or_else(|| invalid_token("token has no kid header"))?;
    let key = opts.keys.public_key(&kid).await?;

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.leeway = 60;
    validation.set_required_spec_claims(&["exp", "iss", "sub"]);
    validation.set_issuer(&[ISSUER]);
    validation.validate_aud = false;

    let data = jsonwebtoken::decode::<SessionClaims>(token, &key, &validation).map_err(|e| invalid_token(e.to_string()))?;
    let claims = data.claims;

    if let Some(application_id) = &opts.application_id {
        if &claims.app != application_id {
            return Err(Error::local("wrong_application", "the token belongs to another application").with_status(401));
        }
    }

    Ok(claims)
}

fn invalid_token(message: impl Into<String>) -> Error {
    Error::local("invalid_token", message).with_status(401)
}
