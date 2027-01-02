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

    let opts = VerifyOptions::default().keys(keys.clone()).multi_app(true);
    let claims = foxlogin::verify_token(&good, &opts).await.unwrap();
    assert_eq!(claims.sub, "usr_eu_1");

    // fox-operations#3960: without application_id or multi_app, verification refuses to accept
    // any application's token by default (every application in a region signs with the same
    // region key, so a valid signature alone never says which application issued the token).
    let no_app_opts = VerifyOptions::default().keys(keys.clone());
    let err = foxlogin::verify_token(&good, &no_app_opts).await.unwrap_err();
    assert_eq!(err.code, "missing_application_id");

    // The right application id is accepted; a token with a different aud/app is not.
    let right_app_opts = VerifyOptions::default().keys(keys.clone()).application_id("app_1");
    assert_eq!(foxlogin::verify_token(&good, &right_app_opts).await.unwrap().sub, "usr_eu_1");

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
    let foxlogin::SignInResult::MfaRequired { mfa_token, .. } = result else { panic!("expected MfaRequired") };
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
        .create_user("app_1", foxlogin::CreateUserInput { email: Some("a@b.com".into()), country: "DE".into(), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(user.id, "usr_eu_1");

    let err = admin
        .create_user("app_1", foxlogin::CreateUserInput { email: Some("dup@b.com".into()), country: "DE".into(), ..Default::default() })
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
        eu.google_sign_in_url_with_challenge("https://a.example/cb", "s1", "c1", Some("TR")),
        "https://eu.auth.foxlogin.app/v1/oauth/google/start?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fa.example%2Fcb&state=s1&code_challenge=c1&code_challenge_method=S256&country=TR"
    );
    assert!(eu.google_sign_in_url("https://a.example/cb", None, None).contains("code_challenge_method=S256"));

    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();
    let result = client.exchange_google_code("fx1", None).await.unwrap();
    assert!(matches!(result, foxlogin::SignInResult::SignedIn { .. }));
    assert_eq!(client.get_token().await.unwrap(), Some("at7".to_string()));

    let result = client
        .complete_google_sign_up(foxlogin::CompleteGoogleSignUpInput {
            ticket: "fxc_1".into(),
            country: Some("TR".into()),
            ..Default::default()
        })
        .await
        .unwrap();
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
    // Country TR is stored in the TR region: point both regions at the test server.
    let client = Client::builder("pk_live_eu_x").base_url(base_url.clone()).region_host("TR", &base_url).build().unwrap();

    let profile = |username: &str| {
        Some([("username".to_string(), json!(username)), ("plan".to_string(), json!("pro"))].into_iter().collect())
    };
    client
        .sign_up(foxlogin::SignUpInput {
            email: Some("a@b.com".into()),
            password: Some("pw".into()),
            country: "TR".into(),
            profile: profile("ayse"),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(recorder.calls("/v1/client/sign_up").await[0].body["profile"], json!({ "username": "ayse", "plan": "pro" }));

    let err = client
        .sign_up(foxlogin::SignUpInput {
            email: Some("b@b.com".into()),
            password: Some("pw".into()),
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

// ---------------------------------------------------------------------------------------------
// profile: read and update with the access token
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn profile_read_and_update_with_the_access_token() {
    let recorder = Recorder::default();
    let rec = recorder.clone();
    let router = Router::new()
        .route("/v1/client/sign_in", post(|| async { json_response(StatusCode::OK, session_body("at1", "rt1", 600)) }))
        .route(
            "/v1/client/profile",
            get(|headers: HeaderMap| async move {
                assert_eq!(headers.get("authorization").unwrap(), "Bearer at1");
                let mut u = test_user();
                u["profile"] = json!({ "username": "a" });
                json_response(StatusCode::OK, u)
            })
            .patch(move |headers: HeaderMap, body: Bytes| {
                let rec = rec.clone();
                async move {
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    rec.push("/v1/client/profile", headers, parsed.clone()).await;
                    let mut u = test_user();
                    u["name"] = parsed["name"].clone();
                    u["profile"] = parsed["profile"].clone();
                    json_response(StatusCode::OK, u)
                }
            }),
        );
    let base_url = spawn(router).await;
    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();

    let err = client.get_profile().await.unwrap_err();
    assert_eq!(err.code, "signed_out");
    assert_eq!(err.status, 401);

    client.sign_in("a@b.com", "pw").await.unwrap();
    assert_eq!(client.get_profile().await.unwrap().profile.unwrap()["username"], "a");

    let user = client
        .update_profile(foxlogin::UpdateProfileInput {
            name: Some("Ece".into()),
            profile: Some([("username".to_string(), json!("ece"))].into_iter().collect()),
        })
        .await
        .unwrap();
    assert_eq!(user.name.as_deref(), Some("Ece"));
    let stored = client.state().await.user.unwrap();
    assert_eq!(stored.profile.unwrap()["username"], "ece");

    let calls = recorder.calls("/v1/client/profile").await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].headers.get("authorization").unwrap(), "Bearer at1");
    assert_eq!(calls[0].body, json!({ "name": "Ece", "profile": { "username": "ece" } }));
}

// ---------------------------------------------------------------------------------------------
// multi-region: sign-up goes to the country's region, sign-in to the address's region
// ---------------------------------------------------------------------------------------------

/// A mock region host: records "<region> <path>" for every request.
fn region_router(region: &'static str, hits: Arc<Mutex<Vec<String>>>) -> Router {
    let is_tr = region == "tr";
    let tr_user = || {
        let mut u = test_user();
        u["id"] = json!("usr_tr_1");
        u["region"] = json!("TR");
        u["country"] = json!("TR");
        u
    };
    let pair = |n: u32| {
        json!({
            "session_id": "ses_1", "access_token": format!("at{n}"), "refresh_token": format!("rt{n}"),
            "token_type": "Bearer", "expires_in": 600,
        })
    };
    Router::new().fallback(move |uri: axum::http::Uri, body: Bytes| {
        let hits = hits.clone();
        async move {
            let path = uri.path().to_string();
            hits.lock().await.push(format!("{region} {path}"));
            let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            match path.as_str() {
                "/v1/client/app" => json_response(StatusCode::OK, json!({
                    "id": "app_1", "name": "A", "region": "EU",
                    "sign_in": { "password": true, "email_code": true },
                    "providers": { "google": { "enabled": false } },
                    "user_fields": { "fields": {}, "custom": [] },
                    "country_restriction": { "mode": "all", "countries": [] },
                    "regions": {
                        "hosts": { "EU": "https://eu.auth.foxlogin.app", "TR": "https://tr.auth.foxlogin.app" },
                        "countries": { "TR": "TR" }, "default": "EU",
                    },
                })),
                "/v1/client/sign_up" if is_tr => json_response(StatusCode::ACCEPTED, json!({ "status": "verification_sent" })),
                "/v1/client/sign_up" => json_response(
                    StatusCode::CONFLICT,
                    json!({ "error": { "code": "wrong_region", "message": "x", "details": { "region": "TR", "host": "https://tr.auth.foxlogin.app" } } }),
                ),
                "/v1/client/sign_up/verify" | "/v1/client/sign_in" if is_tr => {
                    let mut s = pair(3);
                    s["user"] = tr_user();
                    json_response(StatusCode::OK, s)
                }
                "/v1/client/sign_up/verify" | "/v1/client/sign_in" => {
                    json_response(StatusCode::UNAUTHORIZED, json!({ "error": { "code": "invalid_credentials", "message": "x" } }))
                }
                "/v1/client/locate" => {
                    let tr = body["email"].as_str().unwrap_or_default().ends_with(".tr");
                    json_response(StatusCode::OK, json!({
                        "region": if tr { "TR" } else { "EU" },
                        "host": if tr { "https://tr.auth.foxlogin.app" } else { "https://eu.auth.foxlogin.app" },
                    }))
                }
                "/v1/client/token" => json_response(StatusCode::OK, pair(4)),
                "/v1/client/sign_out" => StatusCode::NO_CONTENT.into_response(),
                _ => json_response(StatusCode::NOT_FOUND, json!({ "error": { "code": "not_found", "message": "x" } })),
            }
        }
    })
}

#[tokio::test]
async fn multi_region_sign_up_goes_to_the_countrys_region_and_sign_in_to_the_addresss_region() {
    let hits: Arc<Mutex<Vec<String>>> = Arc::default();
    let eu = spawn(region_router("eu", hits.clone())).await;
    let tr = spawn(region_router("tr", hits.clone())).await;
    let build = || Client::builder("pk_live_eu_x").region_host("EU", &eu).region_host("tr", format!("{tr}/")).build().unwrap();
    let has = |hits: &[String], h: &str| hits.iter().any(|x| x == h);

    let client = build();
    assert_eq!(client.base_url(), eu);
    assert_eq!(client.region_for_country("tr").await, "TR");
    assert_eq!(client.region_for_country("DE").await, "EU");

    client
        .sign_up(foxlogin::SignUpInput {
            email: Some("ayse@anka.com.tr".into()),
            password: Some("correct horse battery".into()),
            country: "tr".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    {
        let h = hits.lock().await;
        assert!(has(&h, "tr /v1/client/sign_up"));
        assert!(!has(&h, "eu /v1/client/sign_up"), "never sent to the wrong region");
    }

    client.verify_sign_up("ayse@anka.com.tr", "123456").await.unwrap();
    assert_eq!(client.state().await.user.unwrap().region, "TR");
    assert!(!has(&hits.lock().await, "eu /v1/client/locate"), "the sign-up host is remembered");
    client.refresh().await.unwrap();
    assert!(has(&hits.lock().await, "tr /v1/client/token"), "refresh at the session's region");
    client.sign_out().await.unwrap();
    assert!(has(&hits.lock().await, "tr /v1/client/sign_out"));

    // A fresh client asks where the address lives, then signs in there.
    let fresh = build();
    fresh.sign_in("ayse@anka.com.tr", "correct horse battery").await.unwrap();
    assert!(has(&hits.lock().await, "eu /v1/client/locate"));
    assert_eq!(fresh.state().await.user.unwrap().id, "usr_tr_1");

    // A sign-up sent to the wrong region is retried once where the server says.
    hits.lock().await.clear();
    fresh
        .sign_up(foxlogin::SignUpInput {
            email: Some("mehmet@anka.com.tr".into()),
            password: Some("correct horse battery".into()),
            country: "DE".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        hits.lock().await.iter().filter(|h| h.ends_with("/v1/client/sign_up")).cloned().collect::<Vec<_>>(),
        vec!["eu /v1/client/sign_up".to_string(), "tr /v1/client/sign_up".to_string()]
    );

    // Input is checked before anything is sent.
    hits.lock().await.clear();
    let err = fresh
        .sign_up(foxlogin::SignUpInput {
            email: Some("not-an-email".into()),
            password: Some("x".repeat(10)),
            country: "DE".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!((err.code.as_str(), err.status, err.details_str("field")), ("invalid_email", 0, Some("email")));
    let err = fresh
        .sign_up(foxlogin::SignUpInput {
            email: Some("a@b.co".into()),
            password: Some("x".repeat(10)),
            country: "DE".into(),
            profile: Some([("phone".to_string(), json!("0532 123"))].into_iter().collect()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!((err.code.as_str(), err.status, err.details_str("field")), ("invalid_field", 0, Some("phone")));
    assert!(hits.lock().await.is_empty());
}

#[tokio::test]
async fn google_code_is_exchanged_at_fox_region_and_check_availability_posts_at_entry() {
    let hits: Arc<Mutex<Vec<String>>> = Arc::default();
    let eu_hits = hits.clone();
    let eu = spawn(Router::new().route(
        "/v1/client/check",
        post(move |body: Bytes| {
            let hits = eu_hits.clone();
            async move {
                hits.lock().await.push("eu /v1/client/check".into());
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(parsed, json!({ "field": "phone", "value": "+90 532 123 45 67" }));
                json_response(StatusCode::OK, json!({ "field": "phone", "value": "+905321234567", "available": true }))
            }
        }),
    ))
    .await;
    let tr_hits = hits.clone();
    let tr = spawn(Router::new().route(
        "/v1/client/oauth/token",
        post(move || {
            let hits = tr_hits.clone();
            async move {
                hits.lock().await.push("tr /v1/client/oauth/token".into());
                let mut s = session_body("at5", "rt5", 600);
                s["user"]["region"] = json!("TR");
                json_response(StatusCode::OK, s)
            }
        }),
    ))
    .await;

    let client = Client::builder("pk_live_eu_x").base_url(&eu).region_host("TR", &tr).build().unwrap();
    let check = client.check_availability("phone", "+90 532 123 45 67").await.unwrap();
    assert_eq!(check, foxlogin::Availability { field: "phone".into(), value: "+905321234567".into(), available: true });

    client.exchange_google_code("fx1", Some("tr")).await.unwrap();
    assert_eq!(*hits.lock().await, vec!["eu /v1/client/check".to_string(), "tr /v1/client/oauth/token".to_string()]);
}

#[test]
fn validators() {
    use foxlogin::{is_valid_email, is_valid_phone, is_valid_username, normalize_phone};
    assert!(is_valid_email("ayse@anka.com.tr"));
    assert!(!is_valid_email("ayse@anka"));
    assert!(!is_valid_email("a b@c.de"));
    assert!(!is_valid_email("a@b..co"));
    assert!(is_valid_email("  a@b.co  "));
    assert!(!is_valid_email("@b.co"));
    assert!(!is_valid_email("a@.b.co"));
    assert!(!is_valid_email(&format!("{}@b.co", "a".repeat(65))));
    assert_eq!(normalize_phone("+90 (532) 123-45-67").as_deref(), Some("+905321234567"));
    assert!(!is_valid_phone("05321234567"), "needs + and the country code");
    assert!(is_valid_phone("+1 415 555 2671"));
    assert!(!is_valid_phone("+0 415 555 2671"));
    assert!(is_valid_username("ece_k"));
    assert!(!is_valid_username("ec"));
    assert!(!is_valid_username("a@b"));
}

// ---------------------------------------------------------------------------------------------
// 0.7-0.9: 2FA setup, Google profile_required, IP check, SMS sign-in
// ---------------------------------------------------------------------------------------------

fn pair(n: u32) -> Value {
    json!({
        "session_id": "ses_1", "access_token": format!("at{n}"), "refresh_token": format!("rt{n}"),
        "token_type": "Bearer", "expires_in": 600,
    })
}

#[tokio::test]
async fn two_factor_required_by_the_application_setup_and_enable_with_the_mfa_token_finish_the_sign_in() {
    let recorder = Recorder::default();
    let rec = recorder.clone();
    let router = Router::new()
        .route(
            "/v1/client/sign_in",
            post(|| async { json_response(StatusCode::OK, json!({ "status": "mfa_setup_required", "mfa_token": "mfa_s1" })) }),
        )
        .route(
            "/v1/client/mfa/totp/setup",
            post(|body: Bytes| async move {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                let status = if parsed["mfa_token"] == "mfa_s1" { StatusCode::OK } else { StatusCode::UNAUTHORIZED };
                json_response(status, json!({ "secret": "ABC", "otpauth_url": "otpauth://totp/x" }))
            }),
        )
        .route(
            "/v1/client/mfa/totp/enable",
            post(|body: Bytes| async move {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                if parsed["mfa_token"] == "mfa_s1" && parsed["code"] == "123456" {
                    let mut out = pair(9);
                    out["recovery_codes"] = json!([]);
                    out["user"] = test_user();
                    json_response(StatusCode::OK, out)
                } else {
                    json_response(StatusCode::OK, json!({}))
                }
            }),
        )
        .route(
            "/v1/client/mfa/totp/disable",
            post(move |headers: HeaderMap, body: Bytes| {
                let rec = rec.clone();
                async move {
                    rec.push("/v1/client/mfa/totp/disable", headers, serde_json::from_slice(&body).unwrap()).await;
                    StatusCode::NO_CONTENT.into_response()
                }
            }),
        );
    let base_url = spawn(router).await;
    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();

    let err = client.disable_totp("654321").await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status), ("signed_out", 401));

    let r = client.sign_in("a@b.com", "pw").await.unwrap();
    assert_eq!(r, foxlogin::SignInResult::MfaSetupRequired { mfa_token: "mfa_s1".into(), factors: vec![] });
    assert!(!client.state().await.signed_in);

    let setup = client.setup_totp(Some("mfa_s1")).await.unwrap();
    assert_eq!(setup, foxlogin::TotpSetup { secret: "ABC".into(), otpauth_url: "otpauth://totp/x".into() });

    let done = client.enable_totp("123456", Some("mfa_s1")).await.unwrap();
    assert!(done.recovery_codes.is_empty());
    assert_eq!(done.user.unwrap().id, "usr_eu_1");
    assert_eq!(client.get_token().await.unwrap(), Some("at9".to_string()));

    // Signed in: the same calls use the access token.
    client.disable_totp("654321").await.unwrap();
    let calls = recorder.calls("/v1/client/mfa/totp/disable").await;
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].headers.get("authorization").unwrap(), "Bearer at9");
    assert_eq!(calls[0].body, json!({ "code": "654321" }));
}

#[tokio::test]
async fn google_profile_required_carries_the_fields_and_complete_google_sign_up_sends_them() {
    let recorder = Recorder::default();
    let rec = recorder.clone();
    let router = Router::new().route(
        "/v1/client/oauth/complete",
        post(move |headers: HeaderMap, body: Bytes| {
            let rec = rec.clone();
            async move {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                rec.push("/v1/client/oauth/complete", headers, parsed.clone()).await;
                if parsed["profile"]["username"] == "ada" {
                    let mut out = pair(5);
                    out["user"] = test_user();
                    out["user"]["profile"] = json!({ "username": "ada" });
                    json_response(StatusCode::OK, out)
                } else {
                    json_response(StatusCode::OK, json!({}))
                }
            }
        }),
    );
    let base_url = spawn(router).await;
    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();

    assert_eq!(client.handle_redirect("https://a.example/cb?x=1", None).await.unwrap(), None);
    let r = client
        .handle_redirect(
            "https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE&state=s1",
            Some("s1"),
        )
        .await
        .unwrap();
    assert_eq!(
        r,
        Some(foxlogin::GoogleRedirect::ProfileRequired {
            ticket: "fxc_2".into(),
            fields: vec!["username".into(), "phone".into()],
            country: Some("DE".into()),
        })
    );
    let r = client.handle_redirect("https://a.example/cb?fox_status=country_required&fox_ticket=fxc_3&state=s1", Some("s1")).await.unwrap();
    assert_eq!(r, Some(foxlogin::GoogleRedirect::CountryRequired { ticket: "fxc_3".into() }));
    let err = client.handle_redirect("https://a.example/cb?fox_error=access_denied&state=s2", Some("s1")).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status), ("invalid_state", 400));
    let err = client.handle_redirect("https://a.example/cb?fox_error=access_denied", None).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status, err.retryable), ("access_denied", 400, false));

    let profile = |phone: &str| Some([("username".to_string(), json!("ada")), ("phone".to_string(), json!(phone))].into_iter().collect());
    let err = client
        .complete_google_sign_up(foxlogin::CompleteGoogleSignUpInput { ticket: "fxc_2".into(), country: None, profile: profile("0532") })
        .await
        .unwrap_err();
    assert_eq!((err.code.as_str(), err.status, err.details_str("field")), ("invalid_field", 0, Some("phone")));
    assert!(recorder.calls("/v1/client/oauth/complete").await.is_empty());

    let s = client
        .complete_google_sign_up(foxlogin::CompleteGoogleSignUpInput {
            ticket: "fxc_2".into(),
            country: None,
            profile: profile("+905321112233"),
        })
        .await
        .unwrap();
    let foxlogin::SignInResult::SignedIn { user } = s else { panic!("expected SignedIn") };
    assert_eq!(user.profile.unwrap()["username"], "ada");
    let calls = recorder.calls("/v1/client/oauth/complete").await;
    assert_eq!(calls[0].body, json!({ "ticket": "fxc_2", "profile": { "username": "ada", "phone": "+905321112233" } }));
}

#[tokio::test]
async fn check_ip_reads_the_ip_country_decision() {
    let recorder = Recorder::default();
    let rec = recorder.clone();
    let router = Router::new().route(
        "/v1/client/ip",
        get(move |headers: HeaderMap| {
            let rec = rec.clone();
            async move {
                rec.push("/v1/client/ip", headers, Value::Null).await;
                json_response(
                    StatusCode::OK,
                    json!({ "country": "US", "sign_up_allowed": false, "sign_in_allowed": true, "ip_check": true }),
                )
            }
        }),
    );
    let base_url = spawn(router).await;
    let client = Client::builder("pk_live_eu_x").base_url(base_url).build().unwrap();

    let ip = client.check_ip().await.unwrap();
    assert_eq!(
        ip,
        foxlogin::IpCheck { country: Some("US".into()), sign_up_allowed: false, sign_in_allowed: true, ip_check: true }
    );
    let calls = recorder.calls("/v1/client/ip").await;
    assert_eq!(calls.len(), 1, "a GET");
    assert_eq!(calls[0].headers.get("x-fox-publishable-key").unwrap(), "pk_live_eu_x");
}

#[tokio::test]
async fn sms_sign_in_locates_by_phone_sends_and_verifies() {
    let hits: Arc<Mutex<Vec<String>>> = Arc::default();
    let eu_hits = hits.clone();
    let eu = spawn(Router::new().route(
        "/v1/client/locate",
        post(move |body: Bytes| {
            let hits = eu_hits.clone();
            async move {
                hits.lock().await.push("eu /v1/client/locate".into());
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(parsed, json!({ "phone": "+905321234567" }));
                json_response(StatusCode::OK, json!({ "region": "TR", "host": "https://tr.auth.foxlogin.app" }))
            }
        }),
    ))
    .await;
    let tr_hits = hits.clone();
    let tr = spawn(Router::new().fallback(move |uri: axum::http::Uri, body: Bytes| {
        let hits = tr_hits.clone();
        async move {
            let path = uri.path().to_string();
            hits.lock().await.push(format!("tr {path}"));
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            match path.as_str() {
                "/v1/client/sign_in/sms" => {
                    assert_eq!(parsed, json!({ "phone": "+905321234567" }));
                    json_response(StatusCode::ACCEPTED, json!({ "status": "code_sent" }))
                }
                "/v1/client/sign_in/sms/verify" if parsed["code"] == "123456" => {
                    let mut s = pair(3);
                    s["user"] = test_user();
                    s["user"]["region"] = json!("TR");
                    json_response(StatusCode::OK, s)
                }
                _ => json_response(StatusCode::BAD_REQUEST, json!({ "error": { "code": "invalid_code", "message": "x" } })),
            }
        }
    }))
    .await;
    let client = Client::builder("pk_live_eu_x").base_url(&eu).region_host("TR", &tr).build().unwrap();

    let err = client.send_sms_code("0532").await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status, err.details_str("field")), ("invalid_field", 0, Some("phone")));
    assert!(hits.lock().await.is_empty(), "nothing sent for a bad number");

    let sent = client.send_sms_code("+90 532 123 45 67").await.unwrap();
    assert_eq!(sent.status, "code_sent");
    let r = client.sign_in_with_sms("+905321234567", "123456").await.unwrap();
    assert!(matches!(r, foxlogin::SignInResult::SignedIn { .. }));
    assert_eq!(client.get_token().await.unwrap(), Some("at3".to_string()));
    assert_eq!(
        *hits.lock().await,
        vec![
            "eu /v1/client/locate".to_string(),
            "tr /v1/client/sign_in/sms".to_string(),
            "tr /v1/client/sign_in/sms/verify".to_string(),
        ],
        "located once, then both calls at the phone's region"
    );
}
