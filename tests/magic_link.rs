#![cfg(feature = "magic-link")]
//! Magic links and their PKCE verifier. The local server binds a link to the challenge it was
//! asked with, like the real one: another verifier (or none) gets `link_other_browser`.

use axum::body::Bytes;
use axum::http::{StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use foxlogin::frontend::{create_pkce, magic_link, FoxLoginFrontend, SignInResult};
use foxlogin::{error_codes, Error, SessionStorage};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

const EMAIL: &str = "a@b.com";
const CALLBACK: &str = "https://app.example/cb";
const LINK: &str = "https://app.example/cb?fox_magic=mlt_1&fox_region=EU";
const KEY: &str = "foxlogin:pk_live_eu_x";
const MAGIC_KEY: &str = "foxlogin:pk_live_eu_x:magic";
const SEND: &str = "/v1/client/sign_in/magic_link";
const VERIFY: &str = "/v1/client/sign_in/magic_link/verify";
const CODE: &str = "/v1/client/sign_in/magic_link/code";

/// The challenge of the last link, the answer of a good sign-in and every `(path, body)`.
#[derive(Clone, Default)]
struct Server {
    challenge: Arc<Mutex<Option<String>>>,
    mfa: Arc<Mutex<bool>>,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
}

fn s256(verifier: &str) -> String {
    B64.encode(Sha256::digest(verifier.as_bytes()))
}

impl Server {
    async fn start(&self) -> String {
        let server = self.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let host = base.clone();
        let router = Router::new().fallback(move |uri: Uri, body: Bytes| {
            let (status, answer) = server.answer(uri.path(), serde_json::from_slice(&body).unwrap_or(Value::Null), &host);
            async move { (StatusCode::from_u16(status).unwrap(), axum::Json(answer)).into_response() }
        });
        tokio::spawn(async move {
            axum::serve(listener, router).await.ok();
        });
        base
    }

    fn answer(&self, path: &str, body: Value, host: &str) -> (u16, Value) {
        let fail = |status: u16, code: &str| (status, json!({ "error": { "code": code, "message": code } }));
        self.calls.lock().unwrap().push((path.to_string(), body.clone()));
        match path {
            "/v1/client/locate" => (200, json!({ "region": "EU", "host": host })),
            SEND => match body["code_challenge"].as_str().filter(|c| c.len() == 43) {
                Some(c) => {
                    *self.challenge.lock().unwrap() = Some(c.to_string());
                    (202, json!({ "status": "link_sent" }))
                }
                None => fail(400, "invalid_code_challenge"),
            },
            VERIFY | CODE => {
                let bound = self.challenge.lock().unwrap().clone();
                if body["code_verifier"].as_str().map(s256) != bound {
                    return fail(400, "link_other_browser");
                }
                if path == CODE && body["code"] != "123456" {
                    return fail(400, "invalid_code");
                }
                if *self.mfa.lock().unwrap() {
                    return (200, json!({ "status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp"] }));
                }
                (200, json!({
                    "user": {
                        "id": "usr_eu_1", "region": "EU", "email": EMAIL, "email_verified": true, "name": null, "country": "DE",
                        "status": "active", "labels": {}, "created_at": "2026-12-10T00:00:00Z", "last_sign_in_at": null,
                    },
                    "session_id": "ses_1", "access_token": "at", "refresh_token": "rt", "token_type": "Bearer", "expires_in": 600,
                }))
            }
            _ => fail(404, "not_found"),
        }
    }

    fn bodies(&self, path: &str) -> Vec<Value> {
        self.calls.lock().unwrap().iter().filter(|(p, _)| p == path).map(|(_, b)| b.clone()).collect()
    }
}

/// A storage two clients can share, and the tests can look into.
#[derive(Clone, Default)]
struct Shared(Arc<Mutex<HashMap<String, String>>>);

impl Shared {
    fn raw(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap().get(key).cloned()
    }

    fn put(&self, raw: &str) {
        self.0.lock().unwrap().insert(MAGIC_KEY.into(), raw.into());
    }

    /// The stored verifier and its time.
    fn kept(&self) -> Option<(String, i64)> {
        let v: Value = serde_json::from_str(&self.raw(MAGIC_KEY)?).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 2, "only v and at are stored");
        Some((v["v"].as_str().unwrap().to_string(), v["at"].as_i64().unwrap()))
    }
}

impl SessionStorage for Shared {
    async fn get(&self, key: &str) -> Result<Option<String>, Error> {
        Ok(self.raw(key))
    }

    async fn set(&self, key: &str, value: &str) -> Result<(), Error> {
        self.0.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }

    async fn remove(&self, key: &str) -> Result<(), Error> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64
}

fn fox(base: &str, storage: &Shared) -> FoxLoginFrontend<Shared> {
    FoxLoginFrontend::builder("pk_live_eu_x").base_url(base).storage(storage.clone()).build().unwrap()
}

async fn setup() -> (Server, String, Shared, FoxLoginFrontend<Shared>) {
    let server = Server::default();
    let base = server.start().await;
    let storage = Shared::default();
    let f = fox(&base, &storage);
    (server, base, storage, f)
}

fn signed_in(r: SignInResult) {
    match r {
        SignInResult::SignedIn { user } => assert_eq!(user.id, "usr_eu_1"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn send_stores_a_verifier_and_sends_its_challenge() {
    let (server, _, storage, f) = setup().await;
    let before = now();
    assert_eq!(magic_link::send_magic_link(&f, EMAIL, CALLBACK).await.unwrap().status, "link_sent");
    let (v, at) = storage.kept().unwrap();
    assert_eq!(v.len(), 43);
    assert!(at >= before && at <= now());
    assert_eq!(server.bodies(SEND), [json!({ "email": EMAIL, "redirect_uri": CALLBACK, "code_challenge": s256(&v) })]);
}

#[tokio::test]
async fn a_second_send_keeps_the_verifier_and_starts_its_time_again() {
    let (server, _, storage, f) = setup().await;
    let v = create_pkce().unwrap().code_verifier;
    let at = now() - 14 * 60_000;
    storage.put(&json!({ "v": v, "at": at }).to_string());
    magic_link::send_magic_link(&f, EMAIL, CALLBACK).await.unwrap();
    let kept = storage.kept().unwrap();
    assert_eq!(kept.0, v);
    assert!(kept.1 > at + 13 * 60_000);
    assert_eq!(server.bodies(SEND)[0]["code_challenge"], s256(&v));
}

#[tokio::test]
async fn an_expired_or_malformed_verifier_is_replaced_and_never_sent() {
    let old = create_pkce().unwrap().code_verifier;
    for raw in [
        json!({ "v": old, "at": now() - 15 * 60_000 - 1 }).to_string(),
        json!({ "v": old }).to_string(),
        json!({ "v": "", "at": now() }).to_string(),
        "not json".to_string(),
    ] {
        let (server, _, storage, f) = setup().await;
        storage.put(&raw);
        // Not used for a code or a link...
        assert_eq!(magic_link::sign_in_with_magic_link_code(&f, EMAIL, "123456").await.unwrap_err().code, "magic_link_not_started");
        let _ = magic_link::handle_magic_link_redirect(&f, LINK).await;
        assert_eq!(server.bodies(VERIFY), [json!({ "token": "mlt_1" })]);
        // ...and replaced by the next request.
        magic_link::send_magic_link(&f, EMAIL, CALLBACK).await.unwrap();
        let (v, _) = storage.kept().unwrap();
        assert_ne!(v, old);
        assert_eq!(server.bodies(SEND)[0]["code_challenge"], s256(&v));
    }
}

#[tokio::test]
async fn links_asked_for_at_the_same_time_share_one_verifier() {
    let (server, _, storage, f) = setup().await;
    let send = || magic_link::send_magic_link(&f, EMAIL, CALLBACK);
    let (a, b, c) = tokio::join!(send(), send(), send());
    for r in [a, b, c] {
        r.unwrap();
    }
    let challenge = s256(&storage.kept().unwrap().0);
    assert!(server.bodies(SEND).iter().all(|b| b["code_challenge"] == challenge.as_str()));
}

#[tokio::test]
async fn the_link_and_the_code_send_the_verifier_and_remove_it_on_success() {
    let (server, _, storage, f) = setup().await;
    magic_link::send_magic_link(&f, EMAIL, CALLBACK).await.unwrap();
    let (v, _) = storage.kept().unwrap();
    signed_in(magic_link::handle_magic_link_redirect(&f, LINK).await.unwrap().unwrap());
    assert_eq!(server.bodies(VERIFY), [json!({ "token": "mlt_1", "code_verifier": v })]);
    assert!(storage.kept().is_none());
    assert!(storage.raw(KEY).is_some(), "the session stays");

    magic_link::send_magic_link(&f, EMAIL, CALLBACK).await.unwrap();
    let (v2, _) = storage.kept().unwrap();
    assert_ne!(v2, v);
    signed_in(magic_link::sign_in_with_magic_link_code(&f, EMAIL, "123456").await.unwrap());
    assert_eq!(server.bodies(CODE), [json!({ "email": EMAIL, "code": "123456", "code_verifier": v2 })]);
    assert!(storage.kept().is_none());
}

#[tokio::test]
async fn a_second_factor_still_owed_is_a_success_too() {
    let (server, _, storage, f) = setup().await;
    *server.mfa.lock().unwrap() = true;
    magic_link::send_magic_link(&f, EMAIL, CALLBACK).await.unwrap();
    let r = magic_link::sign_in_with_magic_link(&f, "mlt_1", Some("EU")).await.unwrap();
    assert!(matches!(r, SignInResult::MfaRequired { .. }), "{r:?}");
    assert!(storage.kept().is_none());
}

#[tokio::test]
async fn an_error_keeps_the_verifier() {
    let (server, base, storage, f) = setup().await;
    magic_link::send_magic_link(&f, EMAIL, CALLBACK).await.unwrap();
    let kept = storage.kept();
    assert_eq!(magic_link::sign_in_with_magic_link_code(&f, EMAIL, "000000").await.unwrap_err().code, "invalid_code");
    assert_eq!(storage.kept(), kept);

    // Another client asks for the newest link: the stored verifier does not fit it.
    let other = fox(&base, &Shared::default());
    magic_link::send_magic_link(&other, EMAIL, CALLBACK).await.unwrap();
    let err = magic_link::handle_magic_link_redirect(&f, LINK).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status), (error_codes::LINK_OTHER_BROWSER, 400));
    assert_eq!(storage.kept(), kept);
    // The link stays usable where it was asked for.
    signed_in(magic_link::handle_magic_link_redirect(&other, LINK).await.unwrap().unwrap());
    assert_eq!(server.bodies(VERIFY).len(), 2);
}

#[tokio::test]
async fn a_pair_the_application_keeps_is_sent_and_not_stored() {
    let (server, base, storage, f) = setup().await;
    let p = create_pkce().unwrap();
    magic_link::send_magic_link_with_challenge(&f, EMAIL, CALLBACK, &p.code_challenge).await.unwrap();
    assert_eq!(server.bodies(SEND), [json!({ "email": EMAIL, "redirect_uri": CALLBACK, "code_challenge": p.code_challenge })]);
    assert!(storage.kept().is_none());

    // Any client with the verifier can finish, by redirect, token or code; a stored one stays.
    let stored = json!({ "v": create_pkce().unwrap().code_verifier, "at": now() }).to_string();
    let other_storage = Shared::default();
    other_storage.put(&stored);
    let other = fox(&base, &other_storage);
    let v = p.code_verifier.as_str();
    assert!(magic_link::handle_magic_link_redirect_with_verifier(&other, "https://app.example/cb?fox_code=c", v).await.unwrap().is_none());
    signed_in(magic_link::handle_magic_link_redirect_with_verifier(&other, LINK, v).await.unwrap().unwrap());
    signed_in(magic_link::sign_in_with_magic_link_with_verifier(&other, "mlt_1", None, v).await.unwrap());
    signed_in(magic_link::sign_in_with_magic_link_code_with_verifier(&other, EMAIL, "123456", v).await.unwrap());
    let sent: Vec<Value> = [server.bodies(VERIFY), server.bodies(CODE)].concat();
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|b| b["code_verifier"] == v));
    assert_eq!(other_storage.raw(MAGIC_KEY), Some(stored));
}

#[tokio::test]
async fn a_code_without_a_request_sends_nothing() {
    let (server, _, _, f) = setup().await;
    let err = magic_link::sign_in_with_magic_link_code(&f, EMAIL, "123456").await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status), (error_codes::MAGIC_LINK_NOT_STARTED, 0));
    assert_eq!(err.message, "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.");
    assert!(server.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_second_client_on_the_same_storage_finds_the_verifier() {
    let (_, base, storage, f) = setup().await;
    magic_link::send_magic_link(&f, EMAIL, CALLBACK).await.unwrap();
    drop(f);
    signed_in(magic_link::handle_magic_link_redirect(&fox(&base, &storage), LINK).await.unwrap().unwrap());
    assert!(storage.kept().is_none());
}

#[cfg(feature = "client")]
#[tokio::test]
async fn the_all_in_one_client_does_the_same() {
    use foxlogin::{Client, GoogleRedirect};
    let (server, base, storage, _) = setup().await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).storage(storage.clone()).build().unwrap();

    client.send_magic_link(EMAIL, CALLBACK).await.unwrap();
    let (v, _) = storage.kept().unwrap();
    match client.handle_redirect(LINK, Some("some-state")).await.unwrap() {
        Some(GoogleRedirect::SignIn(r)) => signed_in(r),
        other => panic!("{other:?}"),
    }
    assert_eq!(server.bodies(VERIFY)[0]["code_verifier"], v.as_str());
    assert!(storage.kept().is_none());

    client.send_magic_link(EMAIL, CALLBACK).await.unwrap();
    signed_in(client.sign_in_with_magic_link_code(EMAIL, "123456").await.unwrap());

    let p = create_pkce().unwrap();
    client.send_magic_link_with_challenge(EMAIL, CALLBACK, &p.code_challenge).await.unwrap();
    signed_in(client.handle_magic_link_redirect_with_verifier(LINK, &p.code_verifier).await.unwrap().unwrap());
    signed_in(client.sign_in_with_magic_link_with_verifier("mlt_1", Some("EU"), &p.code_verifier).await.unwrap());
    signed_in(client.sign_in_with_magic_link_code_with_verifier(EMAIL, "123456", &p.code_verifier).await.unwrap());
    assert!(storage.kept().is_none());
}
