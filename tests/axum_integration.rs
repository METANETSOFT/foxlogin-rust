//! `foxlogin::axum` (cargo feature `axum`): middleware and extractors, run in-process with
//! `tower::ServiceExt::oneshot`. Tokens are signed with a local Ed25519 key.
#![cfg(feature = "axum")]

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::middleware::from_fn;
use axum::routing::get;
use axum::{Extension, Json, Router};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use foxlogin::axum::{optional_auth, require_auth, require_role, FoxUser, OptionalFoxUser};
use foxlogin::server::{FoxAuth, SessionClaims, StaticKeySource, VerifyOptions};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header as JwtHeader};
use serde_json::{json, Value};
use tower::ServiceExt as _;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}

fn token(app: &str, labels: Value) -> String {
    let der = key().to_pkcs8_der().unwrap();
    let mut header = JwtHeader::new(Algorithm::EdDSA);
    header.kid = Some("k1".into());
    let now = jsonwebtoken::get_current_timestamp() as i64;
    let claims = json!({ "iss": foxlogin::server::ISSUER, "sub": "usr_eu_1", "rgn": "EU", "app": app, "aud": app, "sid": "ses_1", "labels": labels, "iat": now, "exp": now + 600 });
    encode(&header, &claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap()
}

fn auth() -> FoxAuth {
    let keys = StaticKeySource::new().with_key("k1", &key().verifying_key().to_bytes());
    FoxAuth::new(VerifyOptions::new().application_id("app_1").keys(keys))
}

async fn me(FoxUser(user): FoxUser) -> Json<Value> {
    Json(json!({ "sub": user.sub }))
}

fn app() -> Router {
    Router::new()
        .route("/me", get(me))
        .route("/claims", get(|Extension(c): Extension<SessionClaims>| async move { c.sub }))
        .route("/admin", get(|| async { "admin" }).layer(from_fn(require_role("admin"))))
        .layer(from_fn(require_auth(auth())))
}

async fn call(app: Router, auth_header: Option<String>, cookie: Option<String>, path: &str) -> (StatusCode, Value) {
    let mut req = Request::builder().uri(path);
    if let Some(h) = auth_header {
        req = req.header(header::AUTHORIZATION, h);
    }
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let res = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()));
    (status, body)
}

fn bearer(t: &str) -> Option<String> {
    Some(format!("Bearer {t}"))
}

#[tokio::test]
async fn a_valid_token_reaches_the_handler_with_the_claims() {
    let t = token("app_1", json!({}));
    assert_eq!(call(app(), bearer(&t), None, "/me").await, (StatusCode::OK, json!({ "sub": "usr_eu_1" })));
    assert_eq!(call(app(), bearer(&t), None, "/claims").await, (StatusCode::OK, json!("usr_eu_1")));
    // the cookie, when there is no Authorization header
    let cookie = Some(format!("theme=dark; foxlogin_token={t}"));
    assert_eq!(call(app(), None, cookie, "/me").await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_missing_or_invalid_token_is_401() {
    let (status, body) = call(app(), None, None, "/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": { "code": "signed_out", "message": "Sign in first." } }));

    let (status, body) = call(app(), bearer("not.a.token"), None, "/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "invalid_token");

    let (status, body) = call(app(), bearer(&token("app_other", json!({}))), None, "/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "wrong_application");
}

#[tokio::test]
async fn require_role_is_403_without_the_role() {
    let (status, body) = call(app(), bearer(&token("app_1", json!({ "roles": ["staff"] }))), None, "/admin").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "forbidden");
    let ok = call(app(), bearer(&token("app_1", json!({ "roles": ["staff", "admin"] }))), None, "/admin").await;
    assert_eq!(ok, (StatusCode::OK, json!("admin")));
    let single = call(app(), bearer(&token("app_1", json!({ "role": "admin" }))), None, "/admin").await;
    assert_eq!(single.0, StatusCode::OK);
    assert_eq!(call(app(), None, None, "/admin").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn optional_auth_goes_on_signed_out() {
    let app = Router::new()
        .route("/", get(|OptionalFoxUser(u): OptionalFoxUser| async move { u.map(|c| c.sub).unwrap_or_else(|| "guest".into()) }))
        .route("/strict", get(me))
        .layer(from_fn(optional_auth(auth())));
    assert_eq!(call(app.clone(), None, None, "/").await, (StatusCode::OK, json!("guest")));
    assert_eq!(call(app.clone(), bearer("bad"), None, "/").await, (StatusCode::OK, json!("guest")));
    assert_eq!(call(app.clone(), bearer(&token("app_1", json!({}))), None, "/").await, (StatusCode::OK, json!("usr_eu_1")));
    // FoxUser still answers 401 when the optional middleware found no valid token
    assert_eq!(call(app, None, None, "/strict").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_extractor_works_without_middleware_with_an_extension() {
    let app = Router::new().route("/me", get(me)).layer(Extension(auth()));
    assert_eq!(call(app.clone(), bearer(&token("app_1", json!({}))), None, "/me").await.0, StatusCode::OK);
    assert_eq!(call(app, None, None, "/me").await.0, StatusCode::UNAUTHORIZED);
    // and is a configuration error without either
    let bare = Router::new().route("/me", get(me));
    let (status, body) = call(bare, None, None, "/me").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"]["code"], "foxlogin_not_configured");
}
