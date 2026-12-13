//! `FOXLOGIN_BASE_URL`: the deployment root where the discovery document is read. Explicit
//! builder options win over it; it wins over the built-in hosts. Every server is a local axum
//! stub on `127.0.0.1`; nothing talks to the live service.
//!
//! The environment is process-wide, so every test here holds `ENV` while it runs (across
//! awaits on purpose: each test runs on its own current-thread runtime).
#![allow(clippy::await_holding_lock)]

use axum::body::Bytes;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use foxlogin::{AdminClient, Client, CreateApplicationInput, SignInResult, VerifyOptions};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header as JwtHeader};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const KEY: &str = "pk_live_eu_x";
const DISCOVERY: &str = "/.well-known/foxlogin-configuration";

static ENV: StdMutex<()> = StdMutex::new(());

/// Holds the environment lock with `FOXLOGIN_BASE_URL` set to `value` (`None`: removed).
fn with_env(value: Option<&str>) -> MutexGuard<'static, ()> {
    let guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
    match value {
        Some(v) => std::env::set_var(foxlogin::BASE_URL_ENV, v),
        None => std::env::remove_var(foxlogin::BASE_URL_ENV),
    }
    guard
}

struct StubState {
    doc: Option<Value>,
    routes: HashMap<String, (u16, Value)>,
    log: Vec<String>,
}

#[derive(Clone)]
struct Stub {
    url: String,
    state: Arc<Mutex<StubState>>,
}

impl Stub {
    async fn start() -> Stub {
        let state = Arc::new(Mutex::new(StubState { doc: None, routes: HashMap::new(), log: Vec::new() }));
        let s = state.clone();
        let router = Router::new().fallback(move |method: Method, uri: Uri, _body: Bytes| {
            let state = s.clone();
            async move { answer(state, method, uri).await }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.ok();
        });
        Stub { url: format!("http://{addr}"), state }
    }

    async fn serve_doc(&self, doc: Value) {
        self.state.lock().await.doc = Some(doc);
    }

    async fn route(&self, key: &str, status: u16, body: Value) {
        self.state.lock().await.routes.insert(key.to_string(), (status, body));
    }

    /// Every request, as `"METHOD /path"`.
    async fn log(&self) -> Vec<String> {
        self.state.lock().await.log.clone()
    }

    /// Requests other than the discovery document.
    async fn calls(&self) -> Vec<String> {
        self.log().await.into_iter().filter(|r| !r.ends_with(DISCOVERY)).collect()
    }

    async fn discovery_fetches(&self) -> usize {
        self.log().await.iter().filter(|r| r.ends_with(DISCOVERY)).count()
    }
}

async fn answer(state: Arc<Mutex<StubState>>, method: Method, uri: Uri) -> Response {
    let mut st = state.lock().await;
    st.log.push(format!("{} {}", method, uri.path()));
    if uri.path() == DISCOVERY {
        return match st.doc.clone() {
            Some(doc) => (StatusCode::OK, [("cache-control", "public, max-age=300")], axum::Json(doc)).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    match st.routes.get(&format!("{} {}", method, uri.path())).cloned() {
        Some((status, body)) => (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response(),
        None => (StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response(),
    }
}

/// The real document with EU at `eu` and the Management API at `management`.
fn document(management: &str, eu: &str) -> Value {
    let mut doc: Value = serde_json::from_str(include_str!("fixtures/foxlogin-configuration.json")).unwrap();
    doc["management_api"] = json!(management);
    doc["regions"] = json!({ "EU": { "host": eu, "jwks_uri": format!("{eu}/.well-known/jwks.json"), "status": "active" } });
    doc["jwks_uris"] = json!([format!("{eu}/.well-known/jwks.json")]);
    doc
}

fn session() -> Value {
    json!({
        "user": { "id": "usr_eu_1", "region": "EU", "email": "ada@example.com", "email_verified": true, "name": null,
            "country": "DE", "status": "active", "labels": {}, "created_at": "2026-12-02T00:00:00Z", "last_sign_in_at": null },
        "session_id": "ses_1", "access_token": "at_1", "refresh_token": "rt_1", "token_type": "Bearer", "expires_in": 600,
    })
}

fn application() -> Value {
    json!({ "id": "app_1", "name": "A", "region": "EU", "multi_region": false, "block": "eu", "sector": null,
        "user_countries": [], "country_restriction": { "mode": "off", "countries": [] }, "publishable_key": "pk_live_eu_1",
        "created_at": "2026-12-02T00:00:00Z" })
}

fn create_input() -> CreateApplicationInput {
    CreateApplicationInput { name: "A".into(), region: "EU".into(), sector: None, user_countries: vec![], country_restriction: None, token_alg: None }
}

#[test]
fn the_value_is_trimmed_and_empty_means_unset() {
    let _env = with_env(Some("  https://api-staging.foxlogin.app//  "));
    assert_eq!(foxlogin::env_base_url().as_deref(), Some("https://api-staging.foxlogin.app"));
    std::env::set_var(foxlogin::BASE_URL_ENV, "   ");
    assert_eq!(foxlogin::env_base_url(), None);
    std::env::remove_var(foxlogin::BASE_URL_ENV);
    assert_eq!(foxlogin::env_base_url(), None);
}

/// The client reads the document at FOXLOGIN_BASE_URL and takes the region hosts from it; the
/// variable is not the entry host.
#[tokio::test]
async fn the_client_reads_discovery_from_the_environment() {
    let root = Stub::start().await;
    let eu = Stub::start().await;
    root.serve_doc(document(&root.url, &eu.url)).await;
    eu.route("POST /v1/client/sign_in", 200, session()).await;
    let _env = with_env(Some(&format!("{}/", root.url)));

    let client = Client::builder(KEY).build().unwrap();
    assert_eq!(client.base_url(), "https://eu.auth.foxlogin.app");
    match client.sign_in("ada@example.com", "pw").await.unwrap() {
        SignInResult::SignedIn { .. } => {}
        other => panic!("not signed in: {other:?}"),
    }
    assert_eq!(root.discovery_fetches().await, 1);
    assert!(root.calls().await.is_empty(), "{:?}", root.calls().await);
    // Sign-in (and the address lookup before it) goes to the region host the document names.
    assert!(eu.calls().await.contains(&"POST /v1/client/sign_in".to_string()), "{:?}", eu.calls().await);
}

/// An explicit `base_url` or `discovery_url` wins over FOXLOGIN_BASE_URL.
#[tokio::test]
async fn an_explicit_option_wins_over_the_environment() {
    let env_root = Stub::start().await;
    let explicit = Stub::start().await;
    env_root.serve_doc(document(&env_root.url, &env_root.url)).await;
    explicit.serve_doc(document(&explicit.url, &explicit.url)).await;
    explicit.route("POST /v1/client/sign_in", 200, session()).await;
    explicit.route("POST /v1/applications", 201, application()).await;
    let _env = with_env(Some(&env_root.url));

    let client = Client::builder(KEY).base_url(&explicit.url).build().unwrap();
    client.sign_in("ada@example.com", "pw").await.unwrap();
    let client = Client::builder(KEY).discovery_url(&explicit.url).build().unwrap();
    client.refresh_discovery().await.unwrap();
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&explicit.url).build().unwrap();
    admin.create_application(create_input()).await.unwrap();
    let admin = AdminClient::builder("sk_live_eu_1").discovery_url(&explicit.url).build().unwrap();
    admin.create_application(create_input()).await.unwrap();

    assert!(env_root.log().await.is_empty(), "{:?}", env_root.log().await);
    let calls = explicit.calls().await;
    assert!(calls.contains(&"POST /v1/client/sign_in".to_string()), "{calls:?}");
    assert_eq!(calls.iter().filter(|c| *c == "POST /v1/applications").count(), 2, "{calls:?}");
}

/// The admin client uses FOXLOGIN_BASE_URL as its base: the document is read there and
/// management calls go there.
#[tokio::test]
async fn the_admin_client_uses_the_environment_as_its_base() {
    let api = Stub::start().await;
    api.serve_doc(document(&api.url, &api.url)).await;
    api.route("POST /v1/applications", 201, application()).await;
    let _env = with_env(Some(&api.url));

    let admin = AdminClient::new("sk_live_eu_1").unwrap();
    let app = admin.create_application(create_input()).await.unwrap();
    assert_eq!(app.id, "app_1");
    assert_eq!(api.discovery_fetches().await, 1);
    assert_eq!(api.calls().await, vec!["POST /v1/applications"]);
}

/// The admin client still reaches FOXLOGIN_BASE_URL before a document is held (none served).
#[tokio::test]
async fn the_admin_client_calls_the_environment_base_without_a_document() {
    let api = Stub::start().await;
    api.route("POST /v1/applications", 201, application()).await;
    let _env = with_env(Some(&api.url));

    let admin = AdminClient::new("sk_live_eu_1").unwrap();
    admin.create_application(create_input()).await.unwrap();
    assert_eq!(api.calls().await, vec!["POST /v1/applications"]);
}

/// An empty (or blank) FOXLOGIN_BASE_URL is ignored: the built-in hosts stay.
#[tokio::test]
async fn an_empty_variable_is_ignored() {
    let _env = with_env(Some("   "));
    let client = Client::builder(KEY).build().unwrap();
    assert_eq!(client.base_url(), "https://eu.auth.foxlogin.app");
    assert_eq!(foxlogin::env_base_url(), None);
}

fn sign(key: &SigningKey, kid: &str, iss: &str) -> String {
    let der = key.to_pkcs8_der().unwrap();
    let mut header = JwtHeader::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_string());
    let now = jsonwebtoken::get_current_timestamp() as i64;
    let claims = json!({ "iss": iss, "sub": "usr_eu_1", "rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": {}, "iat": now, "exp": now + 600 });
    encode(&header, &claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap()
}

/// Token verification reads the document (issuer and key sets) at FOXLOGIN_BASE_URL.
#[tokio::test]
async fn token_verification_reads_discovery_from_the_environment() {
    use base64::Engine as _;
    let api = Stub::start().await;
    let eu = Stub::start().await;
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
    eu.route("GET /.well-known/jwks.json", 200, json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": x, "kid": "eu-v1", "alg": "EdDSA", "use": "sig" }] }))
        .await;
    let mut doc = document(&api.url, &eu.url);
    doc["issuer"] = json!("https://id.staging.foxlogin.app");
    api.serve_doc(doc).await;
    let _env = with_env(Some(&api.url));

    let opts = VerifyOptions::new().multi_app(true);
    let claims = foxlogin::verify_token(&sign(&key, "eu-v1", "https://id.staging.foxlogin.app"), &opts).await.unwrap();
    assert_eq!(claims.sub, "usr_eu_1");
    assert_eq!(api.discovery_fetches().await, 1);
}
