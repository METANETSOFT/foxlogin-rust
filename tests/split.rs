#![cfg(all(feature = "client", feature = "server"))]
//! The frontend / server split: `foxlogin::frontend::FoxLoginFrontend` is the core without
//! feature methods, the feature modules are functions that take it, the all-in-one
//! `foxlogin::Client` has everything, and `foxlogin::server::FoxLoginServer` is the management
//! client (`AdminClient`). Run with the default features (every feature on).

use axum::body::Bytes;
use axum::http::{Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use foxlogin::frontend::{magic_link, passkeys, sms, social, FoxLoginFrontend, MemoryStorage, SignInResult};
use foxlogin::server::{FoxLoginServer, FoxLoginServerBuilder};
use foxlogin::{AdminClient, AdminClientBuilder, Client, GoogleRedirect};
use serde_json::{json, Value};
use std::any::TypeId;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

/// A local server answering by "METHOD /path" and recording `(path, body)` of every call.
#[derive(Clone, Default)]
struct Mock {
    routes: Arc<Mutex<HashMap<String, (u16, Value)>>>,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
}

impl Mock {
    async fn on(&self, route: &str, status: u16, body: Value) {
        self.routes.lock().await.insert(route.to_string(), (status, body));
    }

    async fn start(&self) -> String {
        let mock = self.clone();
        let router = Router::new().fallback(move |method: Method, uri: Uri, body: Bytes| {
            let mock = mock.clone();
            async move {
                let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                mock.calls.lock().await.push((uri.path().to_string(), parsed));
                let key = format!("{} {}", method, uri.path());
                match mock.routes.lock().await.get(&key).cloned() {
                    Some((status, body)) => (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response(),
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

fn session_json() -> Value {
    json!({
        "user": {
            "id": "usr_eu_1", "region": "EU", "email": "a@b.com", "email_verified": true, "name": null,
            "country": "DE", "status": "active", "labels": {}, "created_at": "2026-12-10T00:00:00Z", "last_sign_in_at": null,
        },
        "session_id": "ses_1", "access_token": "at", "refresh_token": "rt", "token_type": "Bearer", "expires_in": 600,
    })
}

// A method of this probe trait is picked only when FoxLoginFrontend has no inherent method of
// the same name: if the core grew a feature method, its call below would return that method's
// type instead of `&str` and this test would no longer compile.
trait NotOnTheCore {
    fn list_passkeys(&self) -> &'static str {
        "absent"
    }
    fn google_sign_in_url(&self) -> &'static str {
        "absent"
    }
    fn handle_redirect(&self) -> &'static str {
        "absent"
    }
    fn send_magic_link(&self) -> &'static str {
        "absent"
    }
    fn setup_totp(&self) -> &'static str {
        "absent"
    }
    fn send_sms_code(&self) -> &'static str {
        "absent"
    }
    fn hosted_sign_in_url(&self) -> &'static str {
        "absent"
    }
    fn accept_invitation(&self) -> &'static str {
        "absent"
    }
}
impl<S: foxlogin::SessionStorage> NotOnTheCore for FoxLoginFrontend<S> {}

#[test]
fn frontend_core_has_no_feature_methods() {
    let f = FoxLoginFrontend::new("pk_live_eu_x").unwrap();
    // The core methods are there.
    let _ = FoxLoginFrontend::<MemoryStorage>::sign_in;
    let _ = FoxLoginFrontend::<MemoryStorage>::get_token;
    let _ = FoxLoginFrontend::<MemoryStorage>::verify_mfa;
    // The feature methods are not.
    for got in [
        f.list_passkeys(),
        f.google_sign_in_url(),
        f.handle_redirect(),
        f.send_magic_link(),
        f.setup_totp(),
        f.send_sms_code(),
        f.hosted_sign_in_url(),
        f.accept_invitation(),
    ] {
        assert_eq!(got, "absent");
    }
}

#[test]
fn client_is_the_core_with_every_feature() {
    let client = Client::new("pk_live_eu_x").unwrap();
    // Deref: the core is reached through the all-in-one client.
    let core: &FoxLoginFrontend = &client;
    assert_eq!(core.base_url(), "https://eu.auth.foxlogin.app");
    // Every feature is a method (these lines compile only because they exist).
    let _ = Client::<MemoryStorage>::list_passkeys;
    let _ = Client::<MemoryStorage>::send_magic_link;
    let _ = Client::<MemoryStorage>::setup_totp;
    let _ = Client::<MemoryStorage>::send_sms_code;
    let _ = Client::<MemoryStorage>::hosted_sign_in_url;
    let _ = Client::<MemoryStorage>::accept_invitation;
    let _ = Client::<MemoryStorage>::handle_redirect;
    assert!(client.google_sign_in_url("https://a.example/cb", None, None).contains("/v1/oauth/google/start"));
    // And the same URL comes from the social module with the core.
    assert_eq!(
        social::google_sign_in_url(client.frontend(), "https://a.example/cb", None, None),
        client.google_sign_in_url("https://a.example/cb", None, None)
    );
    let back: Client = Client::from(client.into_frontend());
    assert!(back.google_sign_in_url("https://a.example/cb", None, None).starts_with("https://eu.auth.foxlogin.app/"));
}

#[tokio::test]
async fn feature_functions_take_the_core_client() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("POST /v1/client/locate", 200, json!({ "region": "EU", "host": base })).await;
    mock.on("POST /v1/client/sign_in/sms", 202, json!({ "status": "code_sent" })).await;
    let f = FoxLoginFrontend::builder("pk_live_eu_x").base_url(&base).build().unwrap();

    let sent = sms::send_sms_code(&f, "+90 532 123 45 67").await.unwrap();
    assert_eq!(sent.status, "code_sent");
    let calls = mock.calls.lock().await.clone();
    assert!(calls.iter().any(|(p, b)| p == "/v1/client/sign_in/sms" && b["phone"] == "+905321234567"), "{calls:?}");

    let err = passkeys::list_passkeys(&f).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status), ("signed_out", 401));
}

#[tokio::test]
async fn social_ignores_magic_links_magic_link_handles_them_client_does_both() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("POST /v1/client/sign_in/magic_link/verify", 200, session_json()).await;
    let magic_url = "https://a.example/cb?fox_magic=mlt_1&fox_region=EU";

    let f = FoxLoginFrontend::builder("pk_live_eu_x").base_url(&base).build().unwrap();
    assert!(social::handle_redirect(&f, magic_url, None).await.unwrap().is_none());
    assert!(magic_link::handle_magic_link_redirect(&f, "https://a.example/cb?fox_code=c").await.unwrap().is_none());
    assert!(mock.calls.lock().await.iter().all(|(p, _)| !p.starts_with("/v1/client/")));

    match magic_link::handle_magic_link_redirect(&f, magic_url).await.unwrap() {
        Some(SignInResult::SignedIn { user }) => assert_eq!(user.id, "usr_eu_1"),
        other => panic!("{other:?}"),
    }

    let client = Client::builder("pk_live_eu_x").base_url(&base).build().unwrap();
    match client.handle_redirect(magic_url, Some("ignored-for-magic-links")).await.unwrap() {
        Some(GoogleRedirect::SignIn(SignInResult::SignedIn { user })) => assert_eq!(user.id, "usr_eu_1"),
        other => panic!("{other:?}"),
    }
    // A social return still goes through the social handler (and its state check).
    let err = client.handle_redirect("https://a.example/cb?fox_code=c&state=x", Some("y")).await.unwrap_err();
    assert_eq!(err.code, "invalid_state");
    let calls = mock.calls.lock().await.clone();
    assert_eq!(calls.iter().filter(|(p, b)| p == "/v1/client/sign_in/magic_link/verify" && b["token"] == "mlt_1").count(), 2);
}

#[test]
fn server_entry_point_is_the_admin_client() {
    assert_eq!(TypeId::of::<FoxLoginServer>(), TypeId::of::<AdminClient>());
    assert_eq!(TypeId::of::<FoxLoginServerBuilder>(), TypeId::of::<AdminClientBuilder>());
    let _server: AdminClient = FoxLoginServer::new("sk_live_x").unwrap();
    // Token verification is in the server entry point too.
    let _ = foxlogin::server::verify_token::<foxlogin::server::JwksKeySource>;
    let _ = foxlogin::server::VerifyOptions::new();
}
