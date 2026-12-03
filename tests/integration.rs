//! Offline integration tests: every HTTP call goes to a local axum server bound to
//! `127.0.0.1:0`; token verification uses a locally generated Ed25519 key pair via
//! `foxlogin::StaticKeySource`. Nothing talks to the live service.

use axum::body::Bytes;
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header as JwtHeader};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use foxlogin::{Client, Error, StaticKeySource, VerifyOptions};

/// One recorded request, for assertions on headers/bodies the test server received.
#[derive(Debug, Clone)]
struct Recorded {
    path: String,
    headers: HeaderMap,
    body: Value,
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<Recorded>>>);

impl Recorder {
    async fn push(&self, path: &str, headers: HeaderMap, body: Value) {
        self.0.lock().await.push(Recorded { path: path.to_string(), headers, body });
    }

    async fn calls(&self, path: &str) -> Vec<Recorded> {
        self.0.lock().await.iter().filter(|r| r.path == path).cloned().collect()
    }
}

/// Starts `router` on an ephemeral local port and returns its base URL
/// ("http://127.0.0.1:PORT").
async fn spawn(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.ok();
    });
    format!("http://{addr}")
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (status, axum::Json(body)).into_response()
}

fn test_user() -> Value {
    json!({
        "id": "usr_eu_1", "region": "EU", "email": "a@b.com", "email_verified": true,
        "name": null, "country": "DE", "status": "active", "labels": {},
        "created_at": "2026-12-02T00:00:00Z", "last_sign_in_at": null,
    })
}

fn session_body(access: &str, refresh: &str, expires_in: i64) -> Value {
    json!({
        "user": test_user(), "session_id": "ses_1", "access_token": access,
        "refresh_token": refresh, "token_type": "Bearer", "expires_in": expires_in,
    })
}

// ---------------------------------------------------------------------------------------------
// region from the publishable key
// ---------------------------------------------------------------------------------------------

#[test]
fn region_comes_from_the_publishable_key() {
    assert_eq!(foxlogin::region_from_publishable_key("pk_live_tr_abc").unwrap(), "tr");

    let client = Client::new("pk_live_eu_x").unwrap();
    assert_eq!(client.base_url(), "https://eu.auth.foxlogin.app");

    let err = foxlogin::region_from_publishable_key("pk_live_abc").unwrap_err();
    assert_eq!(err.code, "invalid_publishable_key");
}

// ---------------------------------------------------------------------------------------------
// sign-in stores the session and sends the publishable key header
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn sign_in_stores_session_and_sends_publishable_key() {
    let recorder = Recorder::default();
    let rec = recorder.clone();
    let router = Router::new()
        .route(
            "/v1/client/sign_in",
            post(move |headers: HeaderMap, body: Bytes| {
                let rec = rec.clone();
                async move {
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    rec.push("/v1/client/sign_in", headers, parsed).await;
                    json_response(StatusCode::OK, session_body("at1", "rt1", 600))
                }
            }),
        );
    let base_url = spawn(router).await;

    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();

    let changes: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
    let changes_clone = changes.clone();
    client.on_change(move |s| {
        let changes_clone = changes_clone.clone();
        tokio::spawn(async move { changes_clone.lock().await.push(s.signed_in) });
    }).await;

    let result = client.sign_in("a@b.com", "pw").await.unwrap();
    let foxlogin::SignInResult::SignedIn { user } = result else { panic!("expected SignedIn") };
    assert_eq!(user.id, "usr_eu_1");

    let calls = recorder.calls("/v1/client/sign_in").await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].headers.get("x-fox-publishable-key").unwrap(), "pk_live_eu_x");
    assert_eq!(calls[0].body, json!({ "email": "a@b.com", "password": "pw" }));

    let token = client.get_token().await.unwrap();
    assert_eq!(token, Some("at1".to_string()));

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(*changes.lock().await, vec![true]);
}

// ---------------------------------------------------------------------------------------------
// concurrent getToken calls share one refresh
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_get_token_calls_share_one_refresh() {
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let next = Arc::new(AtomicUsize::new(1));

    let refresh_calls_clone = refresh_calls.clone();
    let next_clone = next.clone();
    let router = Router::new()
        .route(
            "/v1/client/sign_in",
            post(|| async { json_response(StatusCode::OK, session_body("at1", "rt1", 30)) }),
        )
        .route(
            "/v1/client/token",
            post(move || {
                let refresh_calls = refresh_calls_clone.clone();
                let next = next_clone.clone();
                async move {
                    refresh_calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let n = next.fetch_add(1, Ordering::SeqCst) + 1;
                    json_response(
                        StatusCode::OK,
                        json!({
                            "session_id": "ses_1", "access_token": format!("at{n}"),
                            "refresh_token": format!("rt{n}"), "token_type": "Bearer", "expires_in": 30,
                        }),
                    )
                }
            }),
        );
    let base_url = spawn(router).await;

    let client = Arc::new(Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap());
    client.sign_in("a@b.com", "pw").await.unwrap();

    let mut handles = Vec::new();
    for _ in 0..3 {
        let client = client.clone();
        handles.push(tokio::spawn(async move { client.get_token().await.unwrap() }));
    }
    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.unwrap());
    }

    assert_eq!(results, vec![Some("at2".to_string()); 3]);
    assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------------------------
// an invalid refresh token signs out
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn invalid_refresh_token_signs_out() {
    let router = Router::new()
        .route(
            "/v1/client/sign_in",
            post(|| async { json_response(StatusCode::OK, session_body("at1", "rt1", 1)) }),
        )
        .route(
            "/v1/client/token",
            post(|| async {
                json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": { "code": "invalid_refresh_token", "message": "x" } }),
                )
            }),
        );
    let base_url = spawn(router).await;

    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();
    client.sign_in("a@b.com", "pw").await.unwrap();

    let token = client.get_token().await.unwrap();
    assert_eq!(token, None);
    assert!(!client.state().await.signed_in);
}

// ---------------------------------------------------------------------------------------------
// errors carry code, status and Retry-After
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn errors_carry_code_status_and_retry_after() {
    let router = Router::new().route(
        "/v1/client/sign_in",
        post(|| async {
            let mut res = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "error": { "code": "rate_limited", "message": "slow", "retryable": true } }),
            );
            res.headers_mut().insert("retry-after", "60".parse().unwrap());
            res
        }),
    );
    let base_url = spawn(router).await;

    let client = Client::builder("pk_live_tr_x").base_url(base_url).build().unwrap();
    let err = client.sign_in("a@b.com", "pw").await.unwrap_err();

    assert_eq!(err.code, "rate_limited");
    assert_eq!(err.status, 429);
    assert_eq!(err.retry_after, Some(60));
    assert!(err.retryable);
}

// ---------------------------------------------------------------------------------------------
// verify_token: EdDSA accepted, wrong issuer / wrong application / alg none / HS256 rejected
// ---------------------------------------------------------------------------------------------

fn signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("getrandom");
    SigningKey::from_bytes(&seed)
}

fn sign_token(signing_key: &SigningKey, kid: &str, iss: &str, claims: &Value) -> String {
    let der = signing_key.to_pkcs8_der().expect("pkcs8");
    let encoding_key = EncodingKey::from_ed_der(der.as_bytes());
    let mut header = JwtHeader::new(Algorithm::EdDSA);
    header.kid = Some(kid.to_string());

    let mut full = claims.clone();
    full["iss"] = json!(iss);
    encode(&header, &full, &encoding_key).expect("sign")
}

fn base_claims(now: i64) -> Value {
    json!({ "sub": "usr_eu_1", "rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": {}, "iat": now, "exp": now + 600 })
}

#[tokio::test]
async fn verify_token_accepts_eddsa_and_rejects_others() {
    let key = signing_key();
    let verifying_bytes = key.verifying_key().to_bytes();
    let keys = StaticKeySource::new().with_key("eu-v1", &verifying_bytes);

    let now = jsonwebtoken::get_current_timestamp() as i64;
    let good = sign_token(&key, "eu-v1", "https://api.foxlogin.app", &base_claims(now));

    let opts = VerifyOptions::default().keys(keys.clone());
    let claims = foxlogin::verify_token(&good, &opts).await.unwrap();
    assert_eq!(claims.sub, "usr_eu_1");

    let wrong_app_opts = VerifyOptions::default().keys(keys.clone()).application_id("app_other");
    let err = foxlogin::verify_token(&good, &wrong_app_opts).await.unwrap_err();
    assert_eq!(err.code, "wrong_application");

    let wrong_issuer = sign_token(&key, "eu-v1", "https://evil.example", &base_claims(now));
    let err = foxlogin::verify_token(&wrong_issuer, &VerifyOptions::default().keys(keys.clone())).await.unwrap_err();
    assert_eq!(err.code, "invalid_token");

    // alg: none, forged by hand — the parser must reject the header before ever reaching
    // signature verification.
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine;
    let header = B64.encode(br#"{"alg":"none","kid":"eu-v1"}"#);
    let payload = B64.encode(br#"{"sub":"x","iss":"https://api.foxlogin.app","exp":9999999999}"#);
    let none_token = format!("{header}.{payload}.");
    let err = foxlogin::verify_token(&none_token, &VerifyOptions::default().keys(keys.clone())).await.unwrap_err();
    assert_eq!(err.code, "invalid_token");

    // HS256, signed with a shared secret: must be rejected outright since verification pins to
    // EdDSA only.
    #[derive(serde::Serialize)]
    struct HsClaims<'a> {
        sub: &'a str,
        iss: &'a str,
        exp: i64,
        iat: i64,
    }
    let mut hs_header = JwtHeader::new(Algorithm::HS256);
    hs_header.kid = Some("eu-v1".to_string());
    let hs_token = encode(
        &hs_header,
        &HsClaims { sub: "usr_eu_1", iss: "https://api.foxlogin.app", exp: now + 600, iat: now },
        &EncodingKey::from_secret(b"shared-secret").unwrap(),
    )
    .unwrap();
    let err = foxlogin::verify_token(&hs_token, &VerifyOptions::default().keys(keys)).await.unwrap_err();
    assert_eq!(err.code, "invalid_token");
}

#[tokio::test]
async fn verify_token_rejects_unknown_kid() {
    let key = signing_key();
    let keys = StaticKeySource::new().with_key("known", &key.verifying_key().to_bytes());

    let now = jsonwebtoken::get_current_timestamp() as i64;
    let token = sign_token(&key, "unknown-kid", "https://api.foxlogin.app", &base_claims(now));

    let err = foxlogin::verify_token(&token, &VerifyOptions::default().keys(keys)).await.unwrap_err();
    assert_eq!(err.code, "invalid_token");
    assert_eq!(err.status, 401);
}

// ---------------------------------------------------------------------------------------------
// passwordless sign-in and password reset hit the right paths and store the session
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn passwordless_and_reset_calls_hit_the_right_paths_and_store_the_session() {
    let router = Router::new()
        .route(
            "/v1/client/sign_in/email_code",
            post(|| async { json_response(StatusCode::ACCEPTED, json!({ "status": "code_sent" })) }),
        )
        .route(
            "/v1/client/sign_in/email_code/verify",
            post(|| async { json_response(StatusCode::OK, session_body("at7", "rt7", 600)) }),
        )
        .route(
            "/v1/client/password_reset",
            post(|| async { json_response(StatusCode::ACCEPTED, json!({ "status": "code_sent" })) }),
        )
        .route(
            "/v1/client/password_reset/confirm",
            post(|| async { json_response(StatusCode::OK, session_body("at8", "rt8", 600)) }),
        );
    let base_url = spawn(router).await;

    let client = Client::builder("pk_live_tr_x").base_url(base_url.clone()).build().unwrap();

    let sent = client.send_sign_in_code("a@b.com").await.unwrap();
    assert_eq!(sent.status, "code_sent");

    let result = client.sign_in_with_code("a@b.com", "123456").await.unwrap();
    assert!(matches!(result, foxlogin::SignInResult::SignedIn { .. }));
    assert_eq!(client.get_token().await.unwrap(), Some("at7".to_string()));

    let sent = client.start_password_reset("a@b.com").await.unwrap();
    assert_eq!(sent.status, "code_sent");

    let result = client.confirm_password_reset("a@b.com", "654321", "new-password").await.unwrap();
    assert!(matches!(result, foxlogin::SignInResult::SignedIn { .. }));
    assert_eq!(client.get_token().await.unwrap(), Some("at8".to_string()));
}

// ---------------------------------------------------------------------------------------------
// mfa_required is returned, nothing is stored, and verify_mfa finishes the sign-in
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn mfa_required_is_returned_and_verify_mfa_finishes_the_sign_in() {
    let router = Router::new()
        .route(
            "/v1/client/sign_in",
            post(|| async { json_response(StatusCode::OK, json!({ "status": "mfa_required", "mfa_token": "mfa_abc" })) }),
        )
        .route(
            "/v1/client/sign_in/mfa",
            post(|body: Bytes| async move {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                if parsed["mfa_token"] == "mfa_abc" && parsed["code"] == "123456" {
                    json_response(StatusCode::OK, session_body("at9", "rt9", 600))
                } else {
                    json_response(StatusCode::UNAUTHORIZED, json!({ "error": { "code": "invalid_mfa_code", "message": "no" } }))
                }
            }),
        );
    let base_url = spawn(router).await;

    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();

    let result = client.sign_in("a@b.com", "pw").await.unwrap();
    let foxlogin::SignInResult::MfaRequired { mfa_token } = result else { panic!("expected MfaRequired") };
    assert_eq!(mfa_token, "mfa_abc");
    assert!(!client.state().await.signed_in);

    let user = client.verify_mfa(&mfa_token, "123456").await.unwrap();
    assert_eq!(user.id, "usr_eu_1");
    assert_eq!(client.get_token().await.unwrap(), Some("at9".to_string()));
}

// ---------------------------------------------------------------------------------------------
// admin client sends the API key and maps a 409 email_exists
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn admin_sends_api_key_and_maps_409() {
    let router = Router::new().route(
        "/v1/applications/{app_id}/users",
        post(|Path(app_id): Path<String>, headers: HeaderMap, body: Bytes| async move {
            assert_eq!(app_id, "app_1");
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(headers.get("authorization").unwrap(), "Bearer fk_live_x");
            if parsed["email"] == "dup@b.com" {
                json_response(
                    StatusCode::CONFLICT,
                    json!({ "error": { "code": "email_exists", "message": "exists", "details": { "user_id": "usr_eu_9" } } }),
                )
            } else {
                json_response(StatusCode::CREATED, test_user())
            }
        }),
    );
    let base_url = spawn(router).await;

    let admin = foxlogin::AdminClient::builder("fk_live_x").base_url(base_url).build().unwrap();

    let user = admin
        .create_user("app_1", foxlogin::CreateUserInput { email: "a@b.com".into(), country: "DE".into(), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(user.id, "usr_eu_1");

    let err = admin
        .create_user("app_1", foxlogin::CreateUserInput { email: "dup@b.com".into(), country: "DE".into(), ..Default::default() })
        .await
        .unwrap_err();
    assert_eq!(err.code, "email_exists");
    assert_eq!(err.details_str("user_id"), Some("usr_eu_9"));
}

#[tokio::test]
async fn admin_accepts_secret_key_and_sends_it_as_bearer() {
    let router = Router::new().route(
        "/v1/applications/{app_id}/users/{user_id}",
        get(|headers: HeaderMap| async move {
            assert_eq!(headers.get("authorization").unwrap(), "Bearer sk_live_eu_x");
            json_response(StatusCode::OK, test_user())
        }),
    );
    let base_url = spawn(router).await;

    let admin = foxlogin::AdminClient::builder("sk_live_eu_x").base_url(base_url).build().unwrap();
    let user = admin.get_user("app_1", "usr_eu_1").await.unwrap();
    assert_eq!(user.id, "usr_eu_1");
}

#[test]
fn new_admin_client_rejects_keys_that_are_not_secret_or_organization_keys() {
    for key in ["pk_live_eu_x", "not_a_key", ""] {
        match foxlogin::AdminClient::new(key) {
            Ok(_) => panic!("expected an error for {key:?}"),
            Err(err) => {
                assert_eq!(err.code, "invalid_api_key");
                assert_eq!(err.message, "Use a secret key (sk_live_…) or an organization API key (fk_live_…).");
            }
        }
    }
}

#[allow(dead_code)]
fn unused_error_type_check(_: Error) {}

// ---------------------------------------------------------------------------------------------
// Google sign-in: start URL, code exchange, country step; app config
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn google_start_url_code_exchange_country_step_and_app_config() {
    let recorder = Recorder::default();
    let (rec1, rec2, rec3) = (recorder.clone(), recorder.clone(), recorder.clone());
    let router = Router::new()
        .route(
            "/v1/client/oauth/token",
            post(move |headers: HeaderMap, body: Bytes| {
                let rec = rec1.clone();
                async move {
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    let ok = parsed["code"] == "fx1";
                    rec.push("/v1/client/oauth/token", headers, parsed).await;
                    if ok {
                        json_response(StatusCode::OK, session_body("at7", "rt7", 600))
                    } else {
                        json_response(StatusCode::BAD_REQUEST, json!({ "error": { "code": "invalid_code", "message": "no" } }))
                    }
                }
            }),
        )
        .route(
            "/v1/client/oauth/complete",
            post(move |headers: HeaderMap, body: Bytes| {
                let rec = rec2.clone();
                async move {
                    rec.push("/v1/client/oauth/complete", headers, serde_json::from_slice(&body).unwrap()).await;
                    let mut out = session_body("at8", "rt8", 600);
                    out["user"]["country"] = json!("TR");
                    out["user"]["profile"] = json!({ "username": "ayse" });
                    json_response(StatusCode::OK, out)
                }
            }),
        )
        .route(
            "/v1/client/app",
            get(move |headers: HeaderMap| {
                let rec = rec3.clone();
                async move {
                    rec.push("/v1/client/app", headers, Value::Null).await;
                    json_response(StatusCode::OK, json!({
                        "id": "app_1", "name": "A", "region": "EU",
                        "sign_in": { "password": true, "email_code": false },
                        "providers": { "google": { "enabled": true } },
                        "user_fields": {
                            "fields": { "username": { "mode": "required", "editable": true } },
                            "custom": [{ "key": "plan", "label": "Plan", "type": "select", "mode": "optional", "editable": true, "options": ["free", "pro"] }],
                        },
                        "country_restriction": { "mode": "all", "countries": [] },
                    }))
                }
            }),
        );
    let base_url = spawn(router).await;

    let eu = Client::new("pk_live_eu_x").unwrap();
    assert_eq!(
        eu.google_sign_in_url("https://a.example/cb", Some("s1"), Some("TR")),
        "https://eu.auth.foxlogin.app/v1/oauth/google/start?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fa.example%2Fcb&state=s1&country=TR"
    );
    assert!(!eu.google_sign_in_url("https://a.example/cb", None, None).contains("state="));

    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();
    let result = client.exchange_google_code("fx1").await.unwrap();
    assert!(matches!(result, foxlogin::SignInResult::SignedIn { .. }));
    assert_eq!(client.get_token().await.unwrap(), Some("at7".to_string()));

    let result = client.complete_google_sign_up("fxc_1", "TR").await.unwrap();
    let foxlogin::SignInResult::SignedIn { user } = result else { panic!("expected SignedIn") };
    assert_eq!(user.country, "TR");
    assert_eq!(user.profile.unwrap()["username"], "ayse");
    let calls = recorder.calls("/v1/client/oauth/complete").await;
    assert_eq!(calls[0].body, json!({ "ticket": "fxc_1", "country": "TR" }));

    let app = client.get_app_config().await.unwrap();
    assert_eq!(recorder.calls("/v1/client/app").await[0].headers.get("x-fox-publishable-key").unwrap(), "pk_live_eu_x");
    assert!(!app.sign_in.email_code);
    assert!(app.providers.google.enabled);
    assert_eq!(app.user_fields.fields["username"].mode, "required");
    assert_eq!(app.user_fields.custom[0].options.as_deref(), Some(&["free".to_string(), "pro".to_string()][..]));
}

// ---------------------------------------------------------------------------------------------
// sign-up sends profile; field errors expose details
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn sign_up_sends_profile_and_field_errors_expose_details() {
    let recorder = Recorder::default();
    let rec = recorder.clone();
    let router = Router::new().route(
        "/v1/client/sign_up",
        post(move |headers: HeaderMap, body: Bytes| {
            let rec = rec.clone();
            async move {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                let ok = parsed["profile"]["username"] == "ayse";
                rec.push("/v1/client/sign_up", headers, parsed).await;
                if ok {
                    json_response(StatusCode::ACCEPTED, json!({ "status": "verification_sent" }))
                } else {
                    json_response(
                        StatusCode::CONFLICT,
                        json!({ "error": { "code": "field_taken", "message": "Taken", "details": { "field": "username" } } }),
                    )
                }
            }
        }),
    );
    let base_url = spawn(router).await;
    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();

    let profile = |username: &str| {
        Some([("username".to_string(), json!(username)), ("plan".to_string(), json!("pro"))].into_iter().collect())
    };
    client
        .sign_up(foxlogin::SignUpInput {
            email: "a@b.com".into(),
            password: "pw".into(),
            country: "TR".into(),
            profile: profile("ayse"),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(recorder.calls("/v1/client/sign_up").await[0].body["profile"], json!({ "username": "ayse", "plan": "pro" }));

    let err = client
        .sign_up(foxlogin::SignUpInput {
            email: "b@b.com".into(),
            password: "pw".into(),
            country: "TR".into(),
            profile: profile("taken"),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.status, 409);
    assert_eq!(err.code, "field_taken");
    assert_eq!(err.details_str("field"), Some("username"));
}
