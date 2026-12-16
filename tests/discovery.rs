//! The discovery document (SDK contract 0.11): hosts and paths come from
//! `/.well-known/foxlogin-configuration`, with the last good copy and then the built-ins as
//! fallback. Every server is a local axum stub on `127.0.0.1`; nothing talks to the live service.

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use foxlogin::{AdminClient, Client, CreateApplicationInput, RequestOptions, SessionStorage, SignInResult, VerifyOptions};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header as JwtHeader};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const KEY: &str = "pk_live_eu_x";
const DISCOVERY: &str = "/.well-known/foxlogin-configuration";

#[derive(Debug, Clone)]
struct Rec {
    method: String,
    path: String,
    query: String,
    headers: HeaderMap,
    body: Value,
}

struct StubState {
    /// The discovery document served, `None` for a 404.
    doc: Option<Value>,
    /// Status of the discovery answer when it is not 200/304 (e.g. 503).
    doc_status: u16,
    etag: Option<String>,
    max_age: u64,
    /// `"METHOD /path"` → answer. Anything else: 200 `{"ok": true}`.
    routes: HashMap<String, (u16, Value)>,
    log: Vec<Rec>,
}

/// One local server: serves the discovery document as configured and records every request.
#[derive(Clone)]
struct Stub {
    url: String,
    state: Arc<Mutex<StubState>>,
}

impl Stub {
    async fn start() -> Stub {
        let state = Arc::new(Mutex::new(StubState {
            doc: None,
            doc_status: 200,
            etag: None,
            max_age: 300,
            routes: HashMap::new(),
            log: Vec::new(),
        }));
        let s = state.clone();
        let router = Router::new().fallback(move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let state = s.clone();
            async move { answer(state, method, uri, headers, body).await }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.ok();
        });
        Stub { url: format!("http://{addr}"), state }
    }

    async fn serve_doc(&self, doc: Value, etag: Option<&str>, max_age: u64) {
        let mut st = self.state.lock().await;
        st.doc = Some(doc);
        st.doc_status = 200;
        st.etag = etag.map(str::to_string);
        st.max_age = max_age;
    }

    async fn fail_discovery(&self, status: u16) {
        self.state.lock().await.doc_status = status;
    }

    async fn route(&self, key: &str, status: u16, body: Value) {
        self.state.lock().await.routes.insert(key.to_string(), (status, body));
    }

    async fn log(&self) -> Vec<Rec> {
        self.state.lock().await.log.clone()
    }

    /// Requests other than the discovery document, as `"METHOD /path"`.
    async fn calls(&self) -> Vec<String> {
        self.log().await.into_iter().filter(|r| r.path != DISCOVERY).map(|r| format!("{} {}", r.method, r.path)).collect()
    }

    async fn discovery_fetches(&self) -> Vec<Rec> {
        self.log().await.into_iter().filter(|r| r.path == DISCOVERY).collect()
    }

    /// Waits (up to 3 s) until the discovery document was fetched `n` times.
    async fn wait_for_fetches(&self, n: usize) {
        for _ in 0..150 {
            if self.discovery_fetches().await.len() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("expected {n} discovery fetches, saw {}", self.discovery_fetches().await.len());
    }
}

async fn answer(state: Arc<Mutex<StubState>>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let mut st = state.lock().await;
    st.log.push(Rec {
        method: method.to_string(),
        path: uri.path().to_string(),
        query: uri.query().unwrap_or_default().to_string(),
        headers: headers.clone(),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    });
    if uri.path() == DISCOVERY {
        if st.doc_status != 200 {
            let status = StatusCode::from_u16(st.doc_status).unwrap();
            return (status, axum::Json(json!({ "error": { "code": "discovery_unavailable", "message": "down" } }))).into_response();
        }
        let Some(doc) = st.doc.clone() else { return StatusCode::NOT_FOUND.into_response() };
        let cache = format!("public, max-age={}", st.max_age);
        if let (Some(etag), Some(sent)) = (&st.etag, headers.get("if-none-match")) {
            if sent.to_str().unwrap_or_default() == etag {
                return (StatusCode::NOT_MODIFIED, [("etag", etag.clone()), ("cache-control", cache)]).into_response();
            }
        }
        let mut res = (StatusCode::OK, [("cache-control", cache)], axum::Json(doc)).into_response();
        if let Some(etag) = &st.etag {
            res.headers_mut().insert("etag", etag.parse().unwrap());
        }
        return res;
    }
    let key = format!("{} {}", method, uri.path());
    match st.routes.get(&key).cloned() {
        Some((204, _)) => StatusCode::NO_CONTENT.into_response(),
        Some((status, body)) => (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response(),
        None => (StatusCode::OK, axum::Json(json!({ "ok": true }))).into_response(),
    }
}

/// The real document (generated from `api/openapi.yaml`), with the hosts replaced.
fn real_document() -> Value {
    serde_json::from_str(include_str!("fixtures/foxlogin-configuration.json")).unwrap()
}

/// The real document with EU at `eu`, the Management API at `management`, and `extra` regions.
fn document(management: &str, eu: &str, extra: &[(&str, &str)]) -> Value {
    let mut doc = real_document();
    doc["management_api"] = json!(management);
    let mut regions = json!({ "EU": { "host": eu, "jwks_uri": format!("{eu}/.well-known/jwks.json"), "status": "active" } });
    let mut jwks = vec![json!(format!("{eu}/.well-known/jwks.json"))];
    for (code, host) in extra {
        regions[*code] = json!({ "host": host, "jwks_uri": format!("{host}/.well-known/jwks.json"), "status": "active" });
        jwks.push(json!(format!("{host}/.well-known/jwks.json")));
    }
    doc["regions"] = regions;
    doc["jwks_uris"] = Value::Array(jwks);
    doc
}

fn user(region: &str) -> Value {
    json!({
        "id": format!("usr_{}_1", region.to_lowercase()), "region": region, "email": "ada@example.com", "email_verified": true,
        "name": null, "country": "US", "status": "active", "labels": {}, "created_at": "2026-12-02T00:00:00Z", "last_sign_in_at": null,
    })
}

fn session(region: &str) -> Value {
    json!({ "user": user(region), "session_id": "ses_1", "access_token": "at_1", "refresh_token": "rt_1", "token_type": "Bearer", "expires_in": 600 })
}

async fn signed_in(client: &Client<impl SessionStorage>) {
    match client.sign_in("ada@example.com", "pw").await.unwrap() {
        SignInResult::SignedIn { .. } => {}
        other => panic!("not signed in: {other:?}"),
    }
}

/// Storage shared by several clients ("restarts").
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<HashMap<String, String>>>);

impl SessionStorage for Shared {
    async fn get(&self, key: &str) -> Result<Option<String>, foxlogin::Error> {
        Ok(self.0.lock().await.get(key).cloned())
    }
    async fn set(&self, key: &str, value: &str) -> Result<(), foxlogin::Error> {
        self.0.lock().await.insert(key.to_string(), value.to_string());
        Ok(())
    }
    async fn remove(&self, key: &str) -> Result<(), foxlogin::Error> {
        self.0.lock().await.remove(key);
        Ok(())
    }
}

// ---- hosts -------------------------------------------------------------------------------

/// An account in a region the SDK has never heard of (US): its calls after sign-in go to the
/// host the document names for US, with no code change.
#[tokio::test]
async fn a_region_only_in_the_document_is_used() {
    let eu = Stub::start().await;
    let us = Stub::start().await;
    eu.serve_doc(document(&eu.url, &eu.url, &[("US", &us.url)]), None, 300).await;
    eu.route("POST /v1/client/sign_in", 200, session("US")).await;
    us.route("GET /v1/client/profile", 200, user("US")).await;

    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    signed_in(&client).await;
    let profile = client.get_profile().await.unwrap();

    assert_eq!(profile.region, "US");
    assert_eq!(us.calls().await, vec!["GET /v1/client/profile"]);
    assert_eq!(client.account_host().await, us.url);
    let auth = us.log().await.into_iter().find(|r| r.path == "/v1/client/profile").unwrap();
    assert_eq!(auth.headers.get("authorization").unwrap(), "Bearer at_1");
}

/// A path the document moved is used by the typed method.
#[tokio::test]
async fn a_path_moved_in_the_document_is_used() {
    let eu = Stub::start().await;
    let mut doc = document(&eu.url, &eu.url, &[]);
    doc["operations"]["client.sign_in"]["path"] = json!("/v2/client/sessions");
    eu.serve_doc(doc, None, 300).await;
    eu.route("POST /v2/client/sessions", 200, session("EU")).await;

    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    signed_in(&client).await;

    assert!(eu.calls().await.contains(&"POST /v2/client/sessions".to_string()), "{:?}", eu.calls().await);
    assert!(!eu.calls().await.contains(&"POST /v1/client/sign_in".to_string()));
}

fn app_config() -> Value {
    json!({
        "id": "app_1", "name": "A", "region": "EU",
        "sign_in": { "password": true, "email_code": false },
        "providers": { "google": { "enabled": false } },
        "user_fields": { "fields": {}, "custom": [] },
        "country_restriction": { "mode": "all", "countries": [] },
        "regions": { "hosts": {}, "countries": { "US": "US" }, "default": "EU" },
    })
}

/// Sign-up for a country whose region is in the document but not `active` takes no new
/// accounts there: it goes to the entry host. The same document with US active sends it to US.
#[tokio::test]
async fn a_region_that_is_not_active_gets_no_new_sign_ups() {
    let eu = Stub::start().await;
    let us = Stub::start().await;
    let mut doc = document(&eu.url, &eu.url, &[("US", &us.url)]);
    doc["regions"]["US"]["status"] = json!("draining");
    eu.serve_doc(doc, None, 300).await;
    eu.route("GET /v1/client/app", 200, app_config()).await;
    eu.route("POST /v1/client/sign_up", 202, json!({ "status": "verification_sent" })).await;
    us.route("POST /v1/client/sign_up", 202, json!({ "status": "verification_sent" })).await;
    let input = || foxlogin::SignUpInput {
        email: Some("a@example.com".into()),
        password: Some("pw".into()),
        country: "US".into(),
        ..Default::default()
    };

    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    client.sign_up(input()).await.unwrap();
    assert!(eu.calls().await.contains(&"POST /v1/client/sign_up".to_string()));
    assert!(us.calls().await.is_empty());

    eu.serve_doc(document(&eu.url, &eu.url, &[("US", &us.url)]), None, 300).await;
    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    client.sign_up(input()).await.unwrap();
    assert_eq!(us.calls().await, vec!["POST /v1/client/sign_up"]);
}

/// The Management API host and paths come from the document too.
#[tokio::test]
async fn the_management_client_follows_the_document() {
    let start = Stub::start().await;
    let api = Stub::start().await;
    let mut doc = document(&api.url, &api.url, &[]);
    doc["operations"]["applications.create"]["path"] = json!("/v2/apps");
    start.serve_doc(doc, None, 300).await;
    api.route(
        "POST /v2/apps",
        201,
        json!({ "id": "app_1", "name": "A", "region": "EU", "multi_region": false, "block": "eu", "sector": null,
            "user_countries": [], "country_restriction": { "mode": "off", "countries": [] }, "publishable_key": "pk_live_eu_1",
            "created_at": "2026-12-02T00:00:00Z" }),
    )
    .await;

    let admin = AdminClient::builder("sk_live_eu_1").base_url(&start.url).build().unwrap();
    let app = admin
        .create_application(CreateApplicationInput {
            name: "A".into(),
            region: "EU".into(),
            sector: None,
            user_countries: vec![],
            country_restriction: None,
            token_alg: None,
        })
        .await
        .unwrap();
    assert_eq!(app.id, "app_1");
    assert_eq!(api.calls().await, vec!["POST /v2/apps"]);
    assert!(start.calls().await.is_empty());
}

// ---- request(…) --------------------------------------------------------------------------

/// `request` reaches an operation this SDK has no method for, with the same headers: the
/// publishable key before sign-in, the access token at the account's region after it.
#[tokio::test]
async fn request_reaches_an_operation_the_sdk_has_no_method_for() {
    let eu = Stub::start().await;
    let mut doc = document(&eu.url, &eu.url, &[]);
    doc["operations"]["client.favorites.add"] = json!({ "method": "PUT", "path": "/v1/client/favorites/{item_id}", "server": "region" });
    eu.serve_doc(doc, None, 300).await;
    eu.route("PUT /v1/client/favorites/a%2Fb%20c", 200, json!({ "added": true })).await;
    eu.route("POST /v1/client/sign_in", 200, session("EU")).await;

    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    let options = || RequestOptions::new().param("item_id", "a/b c").query("source", "x y").body(json!({ "note": "n" }));
    let answer = client.request("client.favorites.add", options()).await.unwrap();
    assert_eq!(answer, Some(json!({ "added": true })));
    let first = eu.log().await.into_iter().find(|r| r.path.starts_with("/v1/client/favorites")).unwrap();
    assert_eq!(first.method, "PUT");
    assert_eq!(first.query, "source=x+y");
    assert_eq!(first.body, json!({ "note": "n" }));
    assert_eq!(first.headers.get("x-fox-publishable-key").unwrap(), KEY);
    assert!(first.headers.get("authorization").is_none());

    signed_in(&client).await;
    client.request("client.favorites.add", options()).await.unwrap();
    let second = eu.log().await.into_iter().filter(|r| r.path.starts_with("/v1/client/favorites")).nth(1).unwrap();
    assert_eq!(second.headers.get("authorization").unwrap(), "Bearer at_1");

    // An operation of the SDK's own table works too; 204 is `None`.
    eu.route("POST /v1/client/sessions/revoke_others", 204, Value::Null).await;
    assert_eq!(client.request("client.sessions.revoke_others", RequestOptions::new()).await.unwrap(), None);

    let err = client.request("client.nothing", RequestOptions::new()).await.unwrap_err();
    assert_eq!(err.code, "unknown_operation");
    let err = client.request("users.get", RequestOptions::new().param("app_id", "a").param("user_id", "u")).await.unwrap_err();
    assert_eq!(err.code, "operation_not_callable");
    let err = client.request("client.favorites.add", RequestOptions::new()).await.unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // Hosted pages are opened, not fetched: their URL.
    let url = client.operation_url("hosted.sign_in", RequestOptions::new().query("publishable_key", KEY)).await.unwrap();
    assert_eq!(url, format!("{}/hosted/sign-in?publishable_key={KEY}", eu.url));
}

#[tokio::test]
async fn the_management_client_requests_any_management_operation() {
    let api = Stub::start().await;
    let mut doc = document(&api.url, &api.url, &[]);
    doc["operations"]["webhooks.pause"] = json!({ "method": "POST", "path": "/v1/applications/{app_id}/webhooks/{endpoint_id}/pause", "server": "management" });
    api.serve_doc(doc, None, 300).await;
    api.route("POST /v1/applications/app_1/webhooks/we_1/pause", 200, json!({ "paused": true })).await;

    let admin = AdminClient::builder("sk_live_eu_1").base_url(&api.url).build().unwrap();
    let answer = admin
        .request("webhooks.pause", RequestOptions::new().param("app_id", "app_1").param("endpoint_id", "we_1"))
        .await
        .unwrap();
    assert_eq!(answer, Some(json!({ "paused": true })));
    let rec = api.log().await.into_iter().find(|r| r.path.ends_with("/pause")).unwrap();
    assert_eq!(rec.headers.get("authorization").unwrap(), "Bearer sk_live_eu_1");

    let err = admin.request("client.sign_in", RequestOptions::new()).await.unwrap_err();
    assert_eq!(err.code, "operation_not_callable");
}

// ---- fallback ------------------------------------------------------------------------------

/// Discovery down and no copy: the built-in host and paths.
#[tokio::test]
async fn without_a_document_the_built_ins_are_used() {
    let eu = Stub::start().await;
    eu.fail_discovery(503).await;
    eu.route("POST /v1/client/sign_in", 200, session("EU")).await;

    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    signed_in(&client).await;
    assert!(eu.calls().await.contains(&"POST /v1/client/sign_in".to_string()));
    assert!(client.discovery_document().await.is_none());
    // A failed fetch is not retried on every call (30 s cool-down).
    client.get_profile().await.ok();
    assert_eq!(eu.discovery_fetches().await.len(), 1);
}

/// A copy held, expired, and the refresh failing: the copy is still used.
#[tokio::test]
async fn an_expired_copy_is_used_while_discovery_is_down() {
    let eu = Stub::start().await;
    let mut doc = document(&eu.url, &eu.url, &[]);
    doc["operations"]["client.sign_in"]["path"] = json!("/v2/client/sessions");
    eu.serve_doc(doc, Some("\"d1\""), 1).await;
    eu.route("POST /v2/client/sessions", 200, session("EU")).await;

    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    assert!(client.discovery_document().await.is_some());
    eu.fail_discovery(503).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    signed_in(&client).await;
    eu.wait_for_fetches(2).await;
    signed_in(&client).await;
    let sign_ins = eu.calls().await.into_iter().filter(|c| c == "POST /v2/client/sessions").count();
    assert_eq!(sign_ins, 2);
}

/// A new client (an app restart) with discovery down uses the copy kept in its storage.
#[tokio::test]
async fn a_stored_copy_is_used_after_a_restart() {
    let eu = Stub::start().await;
    let mut doc = document(&eu.url, &eu.url, &[]);
    doc["operations"]["client.sign_in"]["path"] = json!("/v2/client/sessions");
    eu.serve_doc(doc, Some("\"d1\""), 300).await;
    eu.route("POST /v2/client/sessions", 200, session("EU")).await;
    let storage = Shared::default();

    let first = Client::builder(KEY).base_url(&eu.url).storage(storage.clone()).build().unwrap();
    assert!(first.discovery_document().await.is_some());
    drop(first);
    eu.fail_discovery(503).await;

    let second = Client::builder(KEY).base_url(&eu.url).storage(storage).build().unwrap();
    signed_in(&second).await;
    assert!(eu.calls().await.contains(&"POST /v2/client/sessions".to_string()));
    assert_eq!(eu.discovery_fetches().await.len(), 1, "the stored copy is fresh: no fetch");
}

// ---- host check ----------------------------------------------------------------------------

/// A document naming a host outside foxlogin.app is not used: no copy → built-ins.
#[tokio::test]
async fn a_document_naming_a_foreign_host_is_refused() {
    let eu = Stub::start().await;
    let mut doc = document(&eu.url, &eu.url, &[("US", "https://auth.evil.example")]);
    doc["operations"]["client.sign_in"]["path"] = json!("/v2/client/sessions");
    eu.serve_doc(doc, None, 300).await;
    eu.route("POST /v1/client/sign_in", 200, session("US")).await;

    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    signed_in(&client).await;
    assert!(client.discovery_document().await.is_none());
    assert!(eu.calls().await.contains(&"POST /v1/client/sign_in".to_string()));
    // The US account's calls go to the built-in US host, never to the document's.
    assert_eq!(client.account_host().await, "https://us.auth.foxlogin.app");
}

/// A refused document keeps the previous copy.
#[tokio::test]
async fn a_refused_document_keeps_the_previous_copy() {
    let eu = Stub::start().await;
    let us = Stub::start().await;
    eu.serve_doc(document(&eu.url, &eu.url, &[("US", &us.url)]), None, 1).await;
    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    assert!(client.discovery_document().await.is_some());

    eu.serve_doc(document("https://api.evil.example", &eu.url, &[("US", "https://auth.evil.example")]), None, 1).await;
    let after = client.refresh_discovery().await.unwrap();
    assert_eq!(after.regions["US"].host, us.url);
    assert_eq!(after.management_api, eu.url);
}

/// Plain http is accepted only for localhost/127.0.0.1 named with `http://`, and other hosts
/// only when the developer allows them.
#[tokio::test]
async fn foreign_and_plain_http_hosts_need_an_explicit_allowance() {
    let eu = Stub::start().await;
    let doc = document(&eu.url, &eu.url, &[("US", "http://localhost:1"), ("CA", "https://auth.example.com")]);
    eu.serve_doc(doc, None, 300).await;

    let strict = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    assert!(strict.discovery_document().await.is_none());

    let allowed = Client::builder(KEY).base_url(&eu.url).allowed_host("http://localhost").allowed_host("auth.example.com").build().unwrap();
    let doc = allowed.discovery_document().await.unwrap();
    assert_eq!(doc.regions["US"].host, "http://localhost:1");
    assert_eq!(doc.regions["CA"].host, "https://auth.example.com");

    // http for any other host is refused even when listed.
    eu.serve_doc(document(&eu.url, &eu.url, &[("US", "http://10.0.0.5")]), None, 300).await;
    let listed = Client::builder(KEY).base_url(&eu.url).allowed_host("http://10.0.0.5").build().unwrap();
    assert!(listed.discovery_document().await.is_none());
}

// ---- cache ---------------------------------------------------------------------------------

/// Within `max-age` the copy is used without asking again.
#[tokio::test]
async fn the_copy_is_used_for_max_age() {
    let eu = Stub::start().await;
    eu.serve_doc(document(&eu.url, &eu.url, &[]), Some("\"d1\""), 300).await;
    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    for _ in 0..3 {
        client.check_ip().await.ok();
    }
    assert_eq!(eu.discovery_fetches().await.len(), 1);
}

/// After `max-age` the copy is revalidated with `If-None-Match`; a 304 keeps it, a 200 replaces
/// it (and the next call uses the new paths).
#[tokio::test]
async fn an_expired_copy_is_revalidated_with_its_etag() {
    let eu = Stub::start().await;
    eu.serve_doc(document(&eu.url, &eu.url, &[]), Some("\"d1\""), 1).await;
    let client = Client::builder(KEY).base_url(&eu.url).build().unwrap();
    client.check_ip().await.ok();
    assert!(eu.discovery_fetches().await[0].headers.get("if-none-match").is_none());

    tokio::time::sleep(Duration::from_millis(1100)).await;
    client.check_ip().await.ok();
    eu.wait_for_fetches(2).await;
    let revalidation = &eu.discovery_fetches().await[1];
    assert_eq!(revalidation.headers.get("if-none-match").unwrap(), "\"d1\"");
    // 304: the copy stays, fresh again.
    client.check_ip().await.ok();
    assert_eq!(eu.discovery_fetches().await.len(), 2);

    // A changed document: served after the next expiry, used once fetched.
    let mut moved = document(&eu.url, &eu.url, &[]);
    moved["operations"]["client.ip"]["path"] = json!("/v2/client/ip");
    eu.serve_doc(moved, Some("\"d2\""), 1).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    client.check_ip().await.ok();
    eu.wait_for_fetches(3).await;
    for _ in 0..50 {
        if client.discovery_document().await.unwrap().operations["client.ip"].path == "/v2/client/ip" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    client.check_ip().await.ok();
    assert_eq!(eu.calls().await.last().unwrap(), "GET /v2/client/ip");
}

// ---- token verification --------------------------------------------------------------------

fn sign(key: &SigningKey, kid: &str, iss: &str) -> String {
    let der = key.to_pkcs8_der().unwrap();
    let mut header = JwtHeader::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_string());
    let now = jsonwebtoken::get_current_timestamp() as i64;
    let claims = json!({ "iss": iss, "sub": "usr_us_1", "rgn": "US", "app": "app_1", "sid": "ses_1", "labels": {}, "iat": now, "exp": now + 600 });
    encode(&header, &claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap()
}

fn jwk(key: &SigningKey, kid: &str) -> Value {
    use base64::Engine as _;
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
    json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "x": x, "kid": kid, "alg": "EdDSA", "use": "sig" }] })
}

/// The key sets are the document's `jwks_uris` and the issuer is its `issuer`; a region added
/// to the document later is found when an unknown key id refreshes it.
#[tokio::test]
async fn token_verification_uses_the_documents_key_sets_and_issuer() {
    let api = Stub::start().await;
    let eu = Stub::start().await;
    let us = Stub::start().await;
    let eu_key = SigningKey::from_bytes(&[7u8; 32]);
    let us_key = SigningKey::from_bytes(&[9u8; 32]);
    eu.route("GET /.well-known/jwks.json", 200, jwk(&eu_key, "eu-v1")).await;
    us.route("GET /.well-known/jwks.json", 200, jwk(&us_key, "us-v1")).await;
    let mut doc = document(&api.url, &eu.url, &[]);
    doc["issuer"] = json!("https://id.staging.foxlogin.app");
    api.serve_doc(doc.clone(), None, 300).await;

    let opts = VerifyOptions::new().discovery_url(&api.url).multi_app(true);
    let claims = foxlogin::verify_token(&sign(&eu_key, "eu-v1", "https://id.staging.foxlogin.app"), &opts).await.unwrap();
    assert_eq!(claims.sub, "usr_us_1");
    // The built-in issuer is not this deployment's.
    let err = foxlogin::verify_token(&sign(&eu_key, "eu-v1", "https://api.foxlogin.app"), &opts).await.unwrap_err();
    assert_eq!(err.code, "invalid_token");
    // `issuer` wins over the document.
    let pinned = VerifyOptions::new().discovery_url(&api.url).issuer("https://api.foxlogin.app").multi_app(true);
    foxlogin::verify_token(&sign(&eu_key, "eu-v1", "https://api.foxlogin.app"), &pinned).await.unwrap();

    // US opens: only in the next document. A US token's unknown kid refreshes the document.
    let mut with_us = document(&api.url, &eu.url, &[("US", &us.url)]);
    with_us["issuer"] = json!("https://id.staging.foxlogin.app");
    api.serve_doc(with_us, None, 300).await;
    tokio::time::sleep(Duration::from_millis(31_000)).await; // the unknown-kid cool-down
    let claims = foxlogin::verify_token(&sign(&us_key, "us-v1", "https://id.staging.foxlogin.app"), &opts).await.unwrap();
    assert_eq!(claims.rgn, "US");
    assert!(api.log().await.iter().filter(|r| r.path == DISCOVERY).count() >= 2);
}

/// One key set down does not fail verification with a key of another.
#[tokio::test]
async fn one_key_set_down_does_not_fail_verification() {
    let api = Stub::start().await;
    let eu = Stub::start().await;
    let tr = Stub::start().await;
    let tr_key = SigningKey::from_bytes(&[5u8; 32]);
    eu.route("GET /.well-known/jwks.json", 503, json!({ "error": { "code": "unavailable", "message": "down" } })).await;
    tr.route("GET /.well-known/jwks.json", 200, jwk(&tr_key, "tr-v1")).await;
    api.serve_doc(document(&api.url, &eu.url, &[("TR", &tr.url)]), None, 300).await;

    let opts = VerifyOptions::new().discovery_url(&api.url).multi_app(true);
    foxlogin::verify_token(&sign(&tr_key, "tr-v1", "https://api.foxlogin.app"), &opts).await.unwrap();
}

/// An explicit `jwks_url` uses that key set only, without discovery.
#[tokio::test]
async fn an_explicit_jwks_url_skips_discovery() {
    let keys = Stub::start().await;
    let key = SigningKey::from_bytes(&[3u8; 32]);
    keys.route("GET /keys", 200, jwk(&key, "k1")).await;
    let opts = VerifyOptions::new().jwks_url(format!("{}/keys", keys.url)).multi_app(true);
    foxlogin::verify_token(&sign(&key, "k1", "https://api.foxlogin.app"), &opts).await.unwrap();
    assert!(keys.discovery_fetches().await.is_empty());
}
