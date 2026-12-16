//! Offline tests of the calls added with SDK contract 0.11 (sign-in by username, remote token
//! verification, `token_alg`, application update, organization claim link). Every HTTP call
//! goes to a local axum server on `127.0.0.1:0`.

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use foxlogin::{
    AdminClient, Client, CreateApplicationInput, SignInResult, UpdateApplicationInput, UpdateIdentifierSettings, UpdateLockout,
    UpdateMfaSettings, UpdatePasswordReset, UpdatePasswordRules, UpdateSessionRules, UpdateSignInSettings, UpdateSignUp,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
struct Call {
    method: String,
    path: String,
    headers: HeaderMap,
    body: Value,
}

type Routes = HashMap<String, (u16, Value)>;

#[derive(Clone, Default)]
struct Mock {
    routes: Arc<Mutex<Routes>>,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl Mock {
    async fn on(&self, route: &str, status: u16, body: Value) {
        self.routes.lock().await.insert(route.to_string(), (status, body));
    }

    async fn calls(&self, route: &str) -> Vec<Call> {
        self.calls.lock().await.iter().filter(|c| format!("{} {}", c.method, c.path) == route).cloned().collect()
    }

    async fn start(&self) -> String {
        let mock = self.clone();
        let router = Router::new().fallback(move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let mock = mock.clone();
            async move {
                let parsed: Value = if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap_or(Value::Null) };
                let key = format!("{} {}", method, uri.path());
                mock.calls.lock().await.push(Call {
                    method: method.to_string(),
                    path: uri.path().to_string(),
                    headers,
                    body: parsed,
                });
                let answer = mock.routes.lock().await.get(&key).cloned();
                match answer {
                    Some((204, _)) => StatusCode::NO_CONTENT.into_response(),
                    Some((status, body)) => {
                        (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
                    }
                    None => (StatusCode::NOT_FOUND, axum::Json(json!({ "error": { "code": "not_found", "message": key } })))
                        .into_response(),
                }
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.ok();
        });
        format!("http://{addr}")
    }
}

fn user(id: &str, region: &str) -> Value {
    json!({
        "id": id, "region": region, "email": "a@b.com", "email_verified": true, "name": null,
        "country": if region == "TR" { "TR" } else { "DE" }, "status": "active", "labels": {},
        "created_at": "2026-12-13T00:00:00Z", "last_sign_in_at": null,
    })
}

fn session(id: &str, region: &str) -> Value {
    json!({
        "user": user(id, region), "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
        "token_type": "Bearer", "expires_in": 600,
    })
}

fn app_info(username: Option<bool>) -> Value {
    let mut sign_in = json!({ "password": true, "email_code": false });
    if let Some(u) = username {
        sign_in["username"] = json!(u);
    }
    json!({
        "id": "app_1", "name": "A", "region": "EU", "sign_in": sign_in,
        "providers": { "google": { "enabled": false } },
        "user_fields": { "fields": { "username": { "mode": "required", "editable": true } }, "custom": [] },
        "country_restriction": { "mode": "all", "countries": [] },
    })
}

fn application(token_alg: &str) -> Value {
    json!({
        "id": "app_1", "name": "A", "region": "EU", "multi_region": false, "block": "eu", "sector": null,
        "user_countries": [], "country_restriction": { "mode": "all", "countries": [] },
        "publishable_key": "pk_live_eu_1", "created_at": "2026-12-13T00:00:00Z", "token_alg": token_alg,
    })
}

// ---------------------------------------------------------------------------------------------
// client: sign-in by identifier, locate by username, app info
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn app_info_exposes_sign_in_username_and_defaults_to_false() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("GET /v1/client/app", 200, app_info(Some(true))).await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).build().unwrap();
    assert!(client.get_app_config().await.unwrap().sign_in.username);

    let old = Mock::default();
    let base = old.start().await;
    old.on("GET /v1/client/app", 200, app_info(None)).await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).build().unwrap();
    assert!(!client.get_app_config().await.unwrap().sign_in.username);
}

#[tokio::test]
async fn sign_in_with_a_username_locates_by_username_and_sends_identifier() {
    let mock = Mock::default();
    let base = mock.start().await;
    let tr = Mock::default();
    let tr_base = tr.start().await;
    mock.on("GET /v1/client/app", 200, app_info(Some(true))).await;
    mock.on("POST /v1/client/locate", 200, json!({ "region": "TR", "host": tr_base })).await;
    tr.on("POST /v1/client/sign_in", 200, session("usr_tr_1", "TR")).await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).region_host("TR", &tr_base).build().unwrap();

    let result = client.sign_in_with_identifier("ece", "pw").await.unwrap();
    assert!(matches!(result, SignInResult::SignedIn { ref user } if user.id == "usr_tr_1"));
    let locate = mock.calls("POST /v1/client/locate").await;
    assert_eq!(locate.len(), 1);
    assert_eq!(locate[0].body, json!({ "username": "ece" }));
    let sign_in = tr.calls("POST /v1/client/sign_in").await;
    assert_eq!(sign_in[0].body, json!({ "identifier": "ece", "password": "pw" }));
    assert!(mock.calls("POST /v1/client/sign_in").await.is_empty());

    // the located host is cached per username
    client.sign_in_with_identifier("ECE", "pw").await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/locate").await.len(), 1);
}

#[tokio::test]
async fn sign_in_with_an_email_identifier_locates_by_email() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("GET /v1/client/app", 200, app_info(Some(true))).await;
    mock.on("POST /v1/client/locate", 200, json!({ "region": "EU", "host": base })).await;
    mock.on("POST /v1/client/sign_in", 200, session("usr_eu_1", "EU")).await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).region_host("EU", &base).build().unwrap();

    client.sign_in_with_identifier("a@b.com", "pw").await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/locate").await[0].body, json!({ "email": "a@b.com" }));
    assert_eq!(mock.calls("POST /v1/client/sign_in").await[0].body, json!({ "identifier": "a@b.com", "password": "pw" }));
}

#[tokio::test]
async fn an_identifier_is_located_by_the_sign_in_box_rule_whatever_the_app_flags() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("GET /v1/client/app", 200, app_info(Some(false))).await;
    mock.on("POST /v1/client/locate", 200, json!({ "region": "EU", "host": base })).await;
    mock.on("POST /v1/client/sign_in", 401, json!({ "error": { "code": "invalid_credentials", "message": "Wrong email or password." } }))
        .await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).region_host("EU", &base).build().unwrap();

    let err = client.sign_in_with_identifier("ece", "pw").await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (401, "invalid_credentials"));
    // the server reads the box by shape, not by the app's flags: "ece" is a username
    assert_eq!(mock.calls("POST /v1/client/locate").await[0].body, json!({ "username": "ece" }));
}

#[tokio::test]
async fn sign_in_with_email_still_sends_email() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("POST /v1/client/locate", 200, json!({ "region": "EU", "host": base })).await;
    mock.on("POST /v1/client/sign_in", 200, session("usr_eu_1", "EU")).await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).region_host("EU", &base).build().unwrap();

    client.sign_in("a@b.com", "pw").await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/sign_in").await[0].body, json!({ "email": "a@b.com", "password": "pw" }));
}

// ---------------------------------------------------------------------------------------------
// management: tokens verify, token_alg, update, claim link
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn verify_token_asks_the_api_with_the_key() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on(
        "POST /v1/applications/app_1/tokens/verify",
        200,
        json!({ "valid": true, "alg": "ML-DSA-44", "claims": { "sub": "usr_eu_1", "app": "app_1", "rgn": "EU" } }),
    )
    .await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();

    let ok = admin.verify_token("app_1", "eyJ.a.b").await.unwrap();
    assert!(ok.valid);
    assert_eq!(ok.alg, "ML-DSA-44");
    assert_eq!(ok.claims["sub"], "usr_eu_1");
    let calls = mock.calls("POST /v1/applications/app_1/tokens/verify").await;
    assert_eq!(calls[0].body, json!({ "token": "eyJ.a.b" }));
    assert_eq!(calls[0].headers.get("authorization").unwrap(), "Bearer sk_live_eu_1");
    assert!(calls[0].headers.get("origin").is_none());
    assert!(calls[0].headers.get("sec-fetch-site").is_none());

    mock.on(
        "POST /v1/applications/app_1/tokens/verify",
        401,
        json!({ "error": { "code": "invalid_token", "message": "The token is not valid." } }),
    )
    .await;
    let err = admin.verify_token("app_1", "bad").await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (401, "invalid_token"));

    mock.on(
        "POST /v1/applications/app_1/tokens/verify",
        403,
        json!({ "error": { "code": "secret_key_in_browser", "message": "Call this from your server." } }),
    )
    .await;
    assert_eq!(admin.verify_token("app_1", "t").await.unwrap_err().code, "secret_key_in_browser");
}

#[tokio::test]
async fn create_application_sends_token_alg_only_when_set() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("POST /v1/applications", 201, application("ML-DSA-44")).await;
    let admin = AdminClient::builder("fk_live_1").base_url(&base).build().unwrap();

    let app = admin
        .create_application(CreateApplicationInput {
            name: "A".into(),
            region: "EU".into(),
            token_alg: Some("ML-DSA-44".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(app.token_alg.as_deref(), Some("ML-DSA-44"));
    admin.create_application(CreateApplicationInput { name: "B".into(), region: "EU".into(), ..Default::default() }).await.unwrap();

    let calls = mock.calls("POST /v1/applications").await;
    assert_eq!(calls[0].body["token_alg"], "ML-DSA-44");
    assert!(calls[1].body.get("token_alg").is_none());
    assert_eq!(calls[1].body["name"], "B");
}

#[tokio::test]
async fn update_application_patches_sign_in_username() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("PATCH /v1/applications/app_1", 200, application("EdDSA")).await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();

    let app = admin
        .update_application("app_1", UpdateApplicationInput { sign_in: Some(UpdateSignInSettings { username: Some(true), ..Default::default() }), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(app.id, "app_1");
    assert_eq!(mock.calls("PATCH /v1/applications/app_1").await[0].body, json!({ "sign_in": { "username": true } }));

    mock.on(
        "PATCH /v1/applications/app_1",
        400,
        json!({ "error": { "code": "username_field_off", "message": "Turn the username field on first." } }),
    )
    .await;
    let err = admin
        .update_application("app_1", UpdateApplicationInput { sign_in: Some(UpdateSignInSettings { username: Some(true), ..Default::default() }), ..Default::default() })
        .await
        .unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (400, "username_field_off"));
}

#[tokio::test]
async fn update_application_sends_every_set_field_and_omits_unset_ones() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("PATCH /v1/applications/app_1", 200, application("EdDSA")).await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();

    admin
        .update_application(
            "app_1",
            UpdateApplicationInput {
                description: Some("Shop".into()),
                identifiers: Some(UpdateIdentifierSettings {
                    multi_email: Some(true),
                    default_calling_code: Some(None),
                    ..Default::default()
                }),
                sign_in: Some(UpdateSignInSettings { magic_link: Some(true), email_delivery: Some("api".into()), ..Default::default() }),
                password: Some(UpdatePasswordRules { min_length: Some(10), require_symbol: Some(true), leaked_check: Some(false), ..Default::default() }),
                lockout: Some(UpdateLockout { enabled: Some(true), max_attempts: Some(5), ..Default::default() }),
                session: Some(UpdateSessionRules { idle_timeout_minutes: Some(None), ..Default::default() }),
                block_disposable_email: Some(true),
                password_reset: Some(UpdatePasswordReset { method: Some("link".into()), ..Default::default() }),
                sign_up: Some(UpdateSignUp { mode: Some("invitation_only".into()) }),
                mfa: Some(UpdateMfaSettings { policy: Some("required".into()), email: Some(true), ..Default::default() }),
                redirect_urls: Some(vec!["https://a.example/cb".into()]),
                allowed_origins: Some(vec![]),
                hosted: Some(json!({ "theme": "dark" })),
                passkeys: Some(json!({ "enabled": false })),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    admin.update_application("app_1", UpdateApplicationInput::default()).await.unwrap();

    let calls = mock.calls("PATCH /v1/applications/app_1").await;
    assert_eq!(
        calls[0].body,
        json!({
            "description": "Shop",
            "identifiers": { "multi_email": true, "default_calling_code": null },
            "sign_in": { "magic_link": true, "email_delivery": "api" },
            "password": { "min_length": 10, "require_symbol": true, "leaked_check": false },
            "lockout": { "enabled": true, "max_attempts": 5 },
            "session": { "idle_timeout_minutes": null },
            "block_disposable_email": true,
            "password_reset": { "method": "link" },
            "sign_up": { "mode": "invitation_only" },
            "mfa": { "policy": "required", "email": true },
            "redirect_urls": ["https://a.example/cb"],
            "allowed_origins": [],
            "hosted": { "theme": "dark" },
            "passkeys": { "enabled": false }
        })
    );
    assert_eq!(calls[1].body, json!({}));
}

#[tokio::test]
async fn organization_claim_link_posts_and_passes_errors_through() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("POST /v1/claim-link", 200, json!({ "claim_url": "https://dashboard.foxlogin.app/claim/fcl_1" })).await;
    let admin = AdminClient::builder("fk_live_1").base_url(&base).build().unwrap();

    let link = admin.organization_claim_link().await.unwrap();
    assert_eq!(link.claim_url, "https://dashboard.foxlogin.app/claim/fcl_1");
    assert_eq!(mock.calls("POST /v1/claim-link").await[0].headers.get("authorization").unwrap(), "Bearer fk_live_1");

    mock.on("POST /v1/claim-link", 409, json!({ "error": { "code": "already_claimed", "message": "Already claimed." } })).await;
    let err = admin.organization_claim_link().await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (409, "already_claimed"));
}
