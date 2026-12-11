//! Calls after sign-in go to the region the account lives in. Two regions answer, each on its
//! own local axum server; the publishable key is an EU key (the entry host is EU) and the
//! account lives in TR. A TR access token is not valid at the EU host (each region signs with
//! its own key), so EU answers every call made with it `401 invalid_token`, as the server does.

use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use foxlogin::{Client, SessionStorage, SignInResult, StepUpInput, UpdateProfileInput};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const KEY: &str = "pk_live_eu_x";

/// Storage the test can share with several clients ("restarts").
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

fn token(n: u32) -> String {
    format!(
        "{}.{}.sig",
        B64.encode(r#"{"alg":"EdDSA","kid":"tr-v1"}"#),
        B64.encode(format!(r#"{{"sub":"usr_tr_1","rgn":"TR","n":{n}}}"#))
    )
}

fn user(region: &str, id: &str) -> Value {
    json!({
        "id": id, "region": region, "email": "elif@example.com", "email_verified": true, "name": null,
        "country": "TR", "status": "active", "labels": {}, "created_at": "2026-12-02T00:00:00Z", "last_sign_in_at": null,
    })
}

fn pair(n: u32) -> Value {
    json!({ "session_id": "ses_tr_1", "access_token": token(n), "refresh_token": format!("rt{n}"), "token_type": "Bearer", "expires_in": 600 })
}

/// A fake EU + TR network. With `wrong_region` EU answers `409 wrong_region` instead of 401.
struct TwoRegions {
    eu: String,
    tr: String,
    /// `"EU"` or `"TR"` for every call made with the session, in order.
    signed_in: Arc<Mutex<Vec<&'static str>>>,
}

impl TwoRegions {
    async fn start(wrong_region: bool) -> TwoRegions {
        let signed_in = Arc::new(Mutex::new(Vec::new()));
        let tr = serve("TR", wrong_region, None, signed_in.clone()).await;
        let eu = serve("EU", wrong_region, Some(tr.clone()), signed_in.clone()).await;
        TwoRegions { eu, tr, signed_in }
    }

    fn client(&self, storage: Shared) -> Client<Shared> {
        Client::builder(KEY).base_url(&self.eu).region_host("EU", &self.eu).region_host("TR", &self.tr).storage(storage).build().unwrap()
    }

    async fn hosts(&self) -> Vec<&'static str> {
        self.signed_in.lock().await.clone()
    }
}

async fn serve(region: &'static str, wrong_region: bool, tr: Option<String>, log: Arc<Mutex<Vec<&'static str>>>) -> String {
    let router = Router::new().fallback(move |method: Method, uri: Uri, headers: HeaderMap| {
        let log = log.clone();
        let tr = tr.clone();
        async move {
            let path = uri.path().to_string();
            let signed = headers.contains_key("authorization") || path == "/v1/client/token" || path == "/v1/client/sign_out";
            if signed {
                log.lock().await.push(region);
            }
            let (status, body): (u16, Value) = if path == "/v1/client/locate" {
                (200, json!({ "region": "TR", "host": tr.clone().unwrap_or_default() }))
            } else if region == "EU" && signed {
                if wrong_region {
                    (409, json!({ "error": { "code": "wrong_region", "message": "other region",
                        "details": { "region": "TR", "host": tr.clone().unwrap_or_default() } } }))
                } else {
                    (401, json!({ "error": { "code": "invalid_token", "message": "invalid" } }))
                }
            } else if region != "TR" {
                (500, json!({ "error": { "code": "unexpected_host", "message": format!("{path} reached {region}") } }))
            } else {
                match format!("{method} {path}").as_str() {
                    "POST /v1/client/sign_in" => (200, json!({ "status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp"] })),
                    "POST /v1/client/sign_in/mfa" => {
                        let mut s = pair(1);
                        s["user"] = user("TR", "usr_tr_1");
                        (200, s)
                    }
                    "GET /v1/client/profile" | "PATCH /v1/client/profile" => (200, user("TR", "usr_tr_1")),
                    "POST /v1/client/step_up" => (200, json!({ "session_id": "ses_tr_1", "access_token": token(2), "expires_in": 600,
                        "auth_time": 1, "amr": ["pwd"], "mfa": false })),
                    "POST /v1/client/mfa/totp/setup" => (200, json!({ "secret": "S", "otpauth_url": "otpauth://x" })),
                    "POST /v1/client/mfa/totp/enable" => (200, json!({ "recovery_codes": ["r1"] })),
                    "POST /v1/client/mfa/sms/setup" | "POST /v1/client/mfa/sms/send" => (202, json!({ "status": "code_sent" })),
                    "POST /v1/client/passkeys/register/start" => {
                        (200, json!({ "passkey_token": "pkt_1", "options": { "publicKey": {} }, "expires_in": 300 }))
                    }
                    "GET /v1/client/passkeys" => (200, json!({ "data": [] })),
                    "POST /v1/client/token" => (200, pair(3)),
                    "POST /v1/client/sign_out" => (204, Value::Null),
                    other => (404, json!({ "error": { "code": "not_found", "message": other } })),
                }
            };
            if status == 204 {
                StatusCode::NO_CONTENT.into_response()
            } else {
                (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response()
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

/// Storage holding a session as an earlier version stored it.
async fn stored(host: Option<&str>, user: Value, access_token: &str) -> Shared {
    let expires = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64 + 600_000;
    let mut s = json!({ "user": user, "access_token": access_token, "refresh_token": "rt0",
        "expires_at_unix_ms": expires, "session_id": "ses_tr_1" });
    if let Some(h) = host {
        s["host"] = json!(h);
    }
    let storage = Shared::default();
    storage.set(&format!("foxlogin:{KEY}"), &s.to_string()).await.unwrap();
    storage
}

async fn use_account(fox: &Client<Shared>) {
    fox.get_profile().await.unwrap();
    fox.update_profile(UpdateProfileInput { name: Some("Elif K.".into()), profile: None }).await.unwrap();
    fox.step_up(StepUpInput::Password("pw".into())).await.unwrap();
    fox.setup_totp(None).await.unwrap();
    fox.enable_totp("123456", None).await.unwrap();
    fox.setup_sms_mfa("+905321234567", None).await.unwrap();
    fox.send_sms_mfa_code().await.unwrap();
    fox.start_passkey_registration().await.unwrap();
    fox.list_passkeys().await.unwrap();
    assert!(fox.refresh().await.unwrap().is_some(), "refresh keeps the session");
    assert!(fox.state().await.signed_in);
    fox.sign_out().await.unwrap();
}

#[tokio::test]
async fn a_tr_account_signed_in_through_the_eu_key_uses_tr_for_every_call_after_sign_in() {
    let net = TwoRegions::start(false).await;
    let fox = net.client(Shared::default());
    assert!(matches!(fox.sign_in("elif@example.com", "pw").await.unwrap(), SignInResult::MfaRequired { .. }));
    fox.verify_mfa("mfa_1", "123456").await.unwrap();
    assert_eq!(fox.account_host().await, net.tr);
    use_account(&fox).await;
    let hosts = net.hosts().await;
    assert!(hosts.len() >= 11, "{hosts:?}");
    assert!(hosts.iter().all(|h| *h == "TR"), "{hosts:?}");
}

#[tokio::test]
async fn a_stored_tr_session_whose_host_is_the_eu_entry_host_is_used_at_tr() {
    let net = TwoRegions::start(false).await;
    let fox = net.client(stored(Some(&net.eu), user("TR", "usr_tr_1"), &token(0)).await);
    use_account(&fox).await;
    let hosts = net.hosts().await;
    assert!(hosts.iter().all(|h| *h == "TR"), "{hosts:?}");
}

#[tokio::test]
async fn without_a_region_on_the_user_the_token_rgn_then_the_usr_id_names_the_region() {
    for access in [token(0), "opaque".to_string()] {
        let net = TwoRegions::start(false).await;
        let fox = net.client(stored(None, user("", "usr_tr_1"), &access).await);
        fox.step_up(StepUpInput::Password("pw".into())).await.unwrap();
        fox.setup_totp(None).await.unwrap();
        assert_eq!(net.hosts().await, vec!["TR", "TR"], "{access}");
    }
}

#[tokio::test]
async fn a_call_after_sign_in_follows_409_wrong_region_once_and_remembers_the_host() {
    let net = TwoRegions::start(true).await;
    let storage = stored(Some(&net.eu), user("", "usr_1"), "opaque").await;
    let fox = net.client(storage.clone());
    fox.step_up(StepUpInput::Password("pw".into())).await.unwrap();
    assert_eq!(net.hosts().await, vec!["EU", "TR"]);
    fox.setup_totp(None).await.unwrap();
    assert_eq!(net.hosts().await, vec!["EU", "TR", "TR"]);
    assert_eq!(fox.account_host().await, net.tr);
    // Remembered across restarts.
    assert_eq!(net.client(storage).account_host().await, net.tr);

    // Another error is not retried.
    let plain = TwoRegions::start(false).await;
    let other = plain.client(stored(Some(&plain.eu), user("", "usr_1"), "opaque").await);
    let err = other.step_up(StepUpInput::Password("pw".into())).await.unwrap_err();
    assert_eq!(err.code, "invalid_token");
    assert_eq!(plain.hosts().await, vec!["EU"]);
}

#[tokio::test]
async fn an_eu_account_with_a_base_url_override_stays_on_that_host() {
    let net = TwoRegions::start(false).await;
    // The key's region (EU) is served by the TR fake here: an EU account must stay on base_url.
    let fox = Client::builder(KEY)
        .base_url(format!("{}/", net.tr))
        .storage(stored(None, user("EU", "usr_eu_1"), &token(0)).await)
        .build()
        .unwrap();
    fox.setup_totp(None).await.unwrap();
    assert_eq!(net.hosts().await, vec!["TR"]);
    assert_eq!(fox.account_host().await, net.tr);
}
