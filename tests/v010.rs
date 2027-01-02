//! Offline tests of the calls added with SDK contract 0.10. Every HTTP call goes to a local
//! axum server on `127.0.0.1:0`; tokens are signed with a locally generated Ed25519 key and
//! with the ML-DSA-44 key of the RFC 9964 example (seed all zeros), through the RustCrypto
//! `ml-dsa` crate.

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use foxlogin::{
    AcceptInvitationInput, AdminClient, Client, CompleteSignUpInput, FreshAuthOptions, HostedRedirectInput, HostedSignInUrlInput,
    OAuthSignInUrlInput, SignInResult, StaticKeySource, StepUpInput, TokenAlgorithm, VerifyOptions,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

// ---------------------------------------------------------------------------------------------
// a small mock HTTP server: answers by "METHOD /path", records every request
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Call {
    method: String,
    path: String,
    query: String,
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
                    query: uri.query().unwrap_or_default().to_string(),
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

#[allow(dead_code)]
fn _response_type_check(_: Response) {}

fn user(id: &str, region: &str) -> Value {
    json!({
        "id": id, "region": region, "email": "a@b.com", "email_verified": true, "name": null,
        "country": if region == "TR" { "TR" } else { "DE" }, "status": "active", "labels": {},
        "created_at": "2026-12-10T00:00:00Z", "last_sign_in_at": null,
    })
}

fn session(id: &str, region: &str, access: &str, refresh: &str) -> Value {
    json!({
        "user": user(id, region), "session_id": "ses_1", "access_token": access, "refresh_token": refresh,
        "token_type": "Bearer", "expires_in": 600,
    })
}

fn bearer(call: &Call) -> String {
    call.headers.get("authorization").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default()
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Signs a client in against `mock` so authed calls have a session.
async fn signed_in(mock: &Mock, base: &str) -> Client {
    mock.on("POST /v1/client/locate", 200, json!({ "region": "EU", "host": base })).await;
    mock.on("POST /v1/client/sign_in", 200, session("usr_eu_1", "EU", "at1", "rt1")).await;
    let client = Client::builder("pk_live_eu_x").base_url(base).region_host("EU", base).build().unwrap();
    client.sign_in("a@b.com", "pw").await.unwrap();
    client
}

// ---------------------------------------------------------------------------------------------
// token verification: kid-based key choice, EdDSA and ML-DSA-44
// ---------------------------------------------------------------------------------------------

struct Fixture {
    kid: String,
    public: String,
    seed: [u8; 32],
}

fn fixture() -> Fixture {
    let raw: Value = serde_json::from_str(include_str!("fixtures/rfc9964-ml-dsa-44.json")).unwrap();
    let seed: [u8; 32] = B64.decode(raw["jwk"]["priv"].as_str().unwrap()).unwrap().try_into().unwrap();
    Fixture { kid: raw["jwk"]["kid"].as_str().unwrap().into(), public: raw["jwk"]["pub"].as_str().unwrap().into(), seed }
}

fn good_claims() -> Value {
    let now = now();
    json!({
        "iss": "https://api.foxlogin.app", "sub": "usr_eu_1", "iat": now, "exp": now + 600,
        "rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": {},
        "amr": ["pwd", "otp"], "auth_time": now - 30, "mfa": true, "mfa_time": now - 20,
        "email": "a@b.com", "email_verified": true,
    })
}

fn signing_input(header: &Value, payload: &Value) -> String {
    format!("{}.{}", B64.encode(serde_json::to_vec(header).unwrap()), B64.encode(serde_json::to_vec(payload).unwrap()))
}

fn sign_ml_dsa(fx: &Fixture, header: &Value, payload: &Value) -> String {
    use ml_dsa::{MlDsa44, SigningKey};
    let key = SigningKey::<MlDsa44>::from_seed(&fx.seed.into());
    let key = key.expanded_key();
    assert_eq!(B64.encode(key.verifying_key().encode()), fx.public, "the fixture's seed gives its public key");
    let input = signing_input(header, payload);
    let signature = key.sign_deterministic(input.as_bytes(), &[]).unwrap();
    format!("{input}.{}", B64.encode(signature.encode()))
}

fn sign_ed(key: &SigningKey, header: &Value, payload: &Value) -> String {
    let input = signing_input(header, payload);
    format!("{input}.{}", B64.encode(key.sign(input.as_bytes()).to_bytes()))
}

fn ed_key() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}

fn jwks(fx: &Fixture, ed_kid: &str, ed: &SigningKey) -> String {
    json!({ "keys": [
        { "kty": "AKP", "alg": "ML-DSA-44", "kid": fx.kid, "pub": fx.public, "use": "sig" },
        { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": ed_kid, "x": B64.encode(ed.verifying_key().to_bytes()), "use": "sig" },
        { "kty": "RSA", "kid": "rsa-1", "n": "AQAB", "e": "AQAB" },
    ]})
    .to_string()
}

#[tokio::test]
async fn verify_token_picks_the_key_by_kid_and_accepts_both_algorithms() {
    let fx = fixture();
    let ed = ed_key();
    let keys = StaticKeySource::from_jwks(&jwks(&fx, "eu-v1", &ed)).unwrap();
    let opts = VerifyOptions::default().keys(keys.clone()).application_id("app_1");

    let ed_token = sign_ed(&ed, &json!({ "alg": "EdDSA", "typ": "JWT", "kid": "eu-v1" }), &good_claims());
    let claims = foxlogin::verify_token(&ed_token, &opts).await.unwrap();
    assert_eq!(claims.sub, "usr_eu_1");
    assert_eq!(claims.amr, vec!["pwd", "otp"]);
    assert!(claims.mfa);
    assert_eq!(claims.email.as_deref(), Some("a@b.com"));
    assert_eq!(claims.email_verified, Some(true));

    let pq_token = sign_ml_dsa(&fx, &json!({ "alg": "ML-DSA-44", "typ": "JWT", "kid": fx.kid }), &good_claims());
    let claims = foxlogin::verify_token(&pq_token, &opts).await.unwrap();
    assert_eq!(claims.sub, "usr_eu_1");
    assert!(claims.auth_time.is_some() && claims.mfa_time.is_some());

    // A token cannot choose the algorithm its key is checked with.
    let swapped = sign_ml_dsa(&fx, &json!({ "alg": "ML-DSA-44", "kid": "eu-v1" }), &good_claims());
    let err = foxlogin::verify_token(&swapped, &opts).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status), ("invalid_token", 401));
    let swapped = sign_ed(&ed, &json!({ "alg": "EdDSA", "kid": fx.kid }), &good_claims());
    assert_eq!(foxlogin::verify_token(&swapped, &opts).await.unwrap_err().code, "invalid_token");

    // No kid, an extension, alg none, HS256: refused.
    for header in [
        json!({ "alg": "EdDSA" }),
        json!({ "alg": "EdDSA", "kid": "eu-v1", "crit": ["exp"] }),
        json!({ "alg": "none", "kid": "eu-v1" }),
        json!({ "alg": "HS256", "kid": "eu-v1" }),
        json!({ "alg": "RS256", "kid": "rsa-1" }),
    ] {
        let token = sign_ed(&ed, &header, &good_claims());
        assert_eq!(foxlogin::verify_token(&token, &opts).await.unwrap_err().code, "invalid_token", "{header}");
    }

    // ML-DSA-44 tokens: a changed payload, an expired token, another issuer, another app.
    let parts: Vec<&str> = pq_token.split('.').collect();
    let mut other = good_claims();
    other["sub"] = json!("usr_eu_2");
    let forged = format!("{}.{}.{}", parts[0], B64.encode(serde_json::to_vec(&other).unwrap()), parts[2]);
    assert_eq!(foxlogin::verify_token(&forged, &opts).await.unwrap_err().code, "invalid_token");
    let header = json!({ "alg": "ML-DSA-44", "kid": fx.kid });
    let mut expired = good_claims();
    expired["exp"] = json!(now() - 120);
    assert_eq!(foxlogin::verify_token(&sign_ml_dsa(&fx, &header, &expired), &opts).await.unwrap_err().code, "invalid_token");
    let mut leeway = good_claims();
    leeway["exp"] = json!(now() - 30);
    assert!(foxlogin::verify_token(&sign_ml_dsa(&fx, &header, &leeway), &opts).await.is_ok(), "60 s leeway");
    let mut issuer = good_claims();
    issuer["iss"] = json!("https://evil.example");
    assert_eq!(foxlogin::verify_token(&sign_ml_dsa(&fx, &header, &issuer), &opts).await.unwrap_err().code, "invalid_token");
    let mut app = good_claims();
    app["app"] = json!("app_2");
    let err = foxlogin::verify_token(&sign_ml_dsa(&fx, &header, &app), &opts).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status), ("wrong_application", 401));

    // The application's algorithm, when known, refuses the other one.
    let pinned = VerifyOptions::default().keys(keys.clone()).algorithm(TokenAlgorithm::MlDsa44).application_id("app_1");
    assert!(foxlogin::verify_token(&pq_token, &pinned).await.is_ok());
    assert_eq!(foxlogin::verify_token(&ed_token, &pinned).await.unwrap_err().code, "invalid_token");
    let pinned = VerifyOptions::default().keys(keys).algorithm(TokenAlgorithm::EdDSA).application_id("app_1");
    assert_eq!(foxlogin::verify_token(&pq_token, &pinned).await.unwrap_err().code, "invalid_token");

    // A key source that serves only Ed25519 keys refuses ML-DSA-44 tokens.
    let ed_only = StaticKeySource::new().with_key(fx.kid.clone(), &ed.verifying_key().to_bytes());
    let err = foxlogin::verify_token(&pq_token, &VerifyOptions::default().keys(ed_only).application_id("app_1")).await.unwrap_err();
    assert_eq!(err.code, "invalid_token");
}

#[tokio::test]
async fn the_rfc9964_example_token_checks_its_signature() {
    let raw: Value = serde_json::from_str(include_str!("fixtures/rfc9964-ml-dsa-44.json")).unwrap();
    let keys = StaticKeySource::new().with_ml_dsa_44_key(
        raw["jwk"]["kid"].as_str().unwrap(),
        &B64.decode(raw["jwk"]["pub"].as_str().unwrap()).unwrap(),
    );
    // The example's payload is not a Fox Login token, so the signature passes and the claims
    // fail; a flipped signature byte fails before that.
    let err = foxlogin::verify_token(raw["jws"].as_str().unwrap(), &VerifyOptions::default().keys(keys.clone())).await.unwrap_err();
    assert_eq!(err.code, "invalid_token");
    assert!(!err.message.contains("signature"), "{}", err.message);
}

#[tokio::test]
async fn jwks_key_source_reads_both_key_types_and_does_not_refetch_at_once_for_an_unknown_kid() {
    let fx = fixture();
    let ed = ed_key();
    let mock = Mock::default();
    mock.on("GET /.well-known/jwks.json", 200, serde_json::from_str(&jwks(&fx, "eu-v1", &ed)).unwrap()).await;
    let base = mock.start().await;
    let opts = VerifyOptions::default().jwks_url(format!("{base}/.well-known/jwks.json")).application_id("app_1");

    let pq = sign_ml_dsa(&fx, &json!({ "alg": "ML-DSA-44", "kid": fx.kid }), &good_claims());
    let ed_token = sign_ed(&ed, &json!({ "alg": "EdDSA", "kid": "eu-v1" }), &good_claims());
    assert!(foxlogin::verify_token(&pq, &opts).await.is_ok());
    assert!(foxlogin::verify_token(&ed_token, &opts).await.is_ok());
    let unknown = sign_ed(&ed, &json!({ "alg": "EdDSA", "kid": "eu-v2" }), &good_claims());
    assert_eq!(foxlogin::verify_token(&unknown, &opts).await.unwrap_err().code, "invalid_token");
    assert_eq!(mock.calls("GET /.well-known/jwks.json").await.len(), 1, "cached; an unknown kid right after a fetch does not refetch");
}

#[test]
fn require_fresh_auth_checks_auth_time_and_mfa() {
    let mut claims: foxlogin::SessionClaims = serde_json::from_value(good_claims()).unwrap();
    let five = Some(Duration::from_secs(300));
    assert!(foxlogin::require_fresh_auth(&claims, &FreshAuthOptions { max_age: five, mfa: true, mfa_max_age: five }).is_ok());

    claims.auth_time = Some(now() - 3600);
    let err = foxlogin::require_fresh_auth(&claims, &FreshAuthOptions { max_age: five, ..Default::default() }).unwrap_err();
    assert_eq!((err.code.as_str(), err.status, err.details_str("factor")), ("step_up_required", 403, Some("password")));

    claims.auth_time = None;
    assert!(foxlogin::require_fresh_auth(&claims, &FreshAuthOptions { max_age: five, ..Default::default() }).is_err());
    assert!(foxlogin::require_fresh_auth(&claims, &FreshAuthOptions::default()).is_ok());

    claims.mfa = false;
    let err = foxlogin::require_fresh_auth(&claims, &FreshAuthOptions { mfa: true, ..Default::default() }).unwrap_err();
    assert_eq!(err.details_str("factor"), Some("mfa"));
    claims.mfa = true;
    claims.mfa_time = Some(now() - 3600);
    let err = foxlogin::require_fresh_auth(&claims, &FreshAuthOptions { mfa_max_age: five, ..Default::default() }).unwrap_err();
    assert_eq!(err.details_str("factor"), Some("mfa"));
}

// ---------------------------------------------------------------------------------------------
// client flows
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn sign_up_in_steps_and_password_reset_by_link() {
    let eu = Mock::default();
    let tr = Mock::default();
    let eu_base = eu.start().await;
    let tr_base = tr.start().await;
    // EU says the address belongs to TR; the SDK follows it once.
    eu.on("POST /v1/client/sign_up/start", 409, json!({ "error": { "code": "wrong_region", "message": "TR", "details": { "region": "TR", "host": "https://tr.auth.foxlogin.app" } } })).await;
    tr.on("POST /v1/client/sign_up/start", 202, json!({ "status": "verification_sent" })).await;
    tr.on("POST /v1/client/sign_up/code", 200, json!({ "status": "code_valid" })).await;
    tr.on("POST /v1/client/sign_up/complete", 200, session("usr_tr_1", "TR", "at1", "rt1")).await;
    tr.on("POST /v1/client/password_reset/link/check", 200, json!({ "status": "valid" })).await;
    tr.on("POST /v1/client/password_reset/link/confirm", 200, session("usr_tr_1", "TR", "at2", "rt2")).await;

    let client = Client::builder("pk_live_eu_x").base_url(&eu_base).region_host("TR", &tr_base).build().unwrap();
    assert_eq!(client.start_sign_up("not-an-email", "DE").await.unwrap_err().code, "invalid_email");
    let r = client.start_sign_up("ayse@b.com", "DE").await.unwrap();
    assert_eq!(r.status, "verification_sent");
    assert_eq!(tr.calls("POST /v1/client/sign_up/start").await[0].body, json!({ "email": "ayse@b.com", "country": "DE" }));

    assert_eq!(client.check_sign_up_code("ayse@b.com", "123456").await.unwrap().status, "code_valid");
    let profile = [("username".to_string(), json!("ayse"))].into_iter().collect();
    let r = client
        .complete_sign_up(CompleteSignUpInput {
            email: Some("ayse@b.com".into()),
            code: Some("123456".into()),
            password: Some("pw".into()),
            name: Some("Ayşe".into()),
            profile: Some(profile),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(matches!(r, SignInResult::SignedIn { .. }));
    assert_eq!(
        tr.calls("POST /v1/client/sign_up/complete").await[0].body,
        json!({ "email": "ayse@b.com", "code": "123456", "password": "pw", "name": "Ayşe", "profile": { "username": "ayse" } })
    );
    assert_eq!(client.get_token().await.unwrap().as_deref(), Some("at1"));

    // Reset links go to the region the token names.
    eu.on("POST /v1/client/locate", 200, json!({ "region": "EU", "host": eu_base })).await;
    eu.on("POST /v1/client/password_reset", 202, json!({ "status": "link_sent" })).await;
    let r = client.start_password_reset_with_redirect("x@b.com", "https://app/reset").await.unwrap();
    assert_eq!(r.status, "link_sent");
    assert_eq!(eu.calls("POST /v1/client/password_reset").await[0].body, json!({ "email": "x@b.com", "redirect_url": "https://app/reset" }));
    assert_eq!(client.check_password_reset_link("prt_tr_abc").await.unwrap().status, "valid");
    client.confirm_password_reset_link("prt_tr_abc", "new-pw").await.unwrap();
    assert_eq!(tr.calls("POST /v1/client/password_reset/link/confirm").await[0].body, json!({ "token": "prt_tr_abc", "password": "new-pw" }));
    assert_eq!(client.get_token().await.unwrap().as_deref(), Some("at2"));
}

#[tokio::test]
async fn step_up_replaces_the_access_token_and_keeps_the_refresh_token() {
    let mock = Mock::default();
    let base = mock.start().await;
    let client = signed_in(&mock, &base).await;
    let changes = Arc::new(Mutex::new(0));
    let c = changes.clone();
    client.on_change(move |_| {
        let c = c.clone();
        tokio::spawn(async move { *c.lock().await += 1 });
    })
    .await;
    mock.on("POST /v1/client/step_up", 200, json!({ "access_token": "at-fresh", "expires_in": 600, "session_id": "ses_1", "auth_time": 1_800_000_000, "amr": ["pwd"], "mfa": false })).await;
    mock.on("POST /v1/client/token", 200, json!({ "session_id": "ses_1", "access_token": "at3", "refresh_token": "rt3", "token_type": "Bearer", "expires_in": 600 })).await;

    let r = client.step_up(StepUpInput::Password("pw".into())).await.unwrap();
    assert_eq!((r.auth_time, r.amr.clone(), r.mfa), (1_800_000_000, vec!["pwd".to_string()], false));
    let call = &mock.calls("POST /v1/client/step_up").await[0];
    assert_eq!(bearer(call), "Bearer at1");
    assert_eq!(call.body, json!({ "password": "pw" }));
    assert_eq!(client.get_token().await.unwrap().as_deref(), Some("at-fresh"));
    client.step_up(StepUpInput::Code("123456".into())).await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/step_up").await[1].body, json!({ "code": "123456" }));

    // The refresh token was kept: a refresh sends rt1.
    client.refresh().await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/token").await[0].body, json!({ "refresh_token": "rt1" }));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(*changes.lock().await >= 2);
}

#[tokio::test]
async fn invitations_are_looked_up_and_accepted_at_the_tokens_region() {
    let eu = Mock::default();
    let tr = Mock::default();
    let eu_base = eu.start().await;
    let tr_base = tr.start().await;
    tr.on("POST /v1/client/invitations/lookup", 200, json!({
        "status": "pending", "application": { "id": "app_1", "name": "Anka" }, "email": "new@b.com", "country": "TR",
        "name": null, "profile": null, "inviter_name": "Mehmet", "labels": { "team": "a" }, "redirect_url": null,
        "expires_at": "2026-12-17T00:00:00Z", "password": { "allowed": true, "required": true },
        "user_fields": { "fields": {}, "custom": [] },
    })).await;
    tr.on("POST /v1/client/invitations/accept", 409, json!({ "error": { "code": "wrong_region", "message": "EU", "details": { "region": "EU", "host": "https://eu.auth.foxlogin.app" } } })).await;
    eu.on("POST /v1/client/invitations/accept", 200, session("usr_eu_1", "EU", "at1", "rt1")).await;

    let client = Client::builder("pk_live_eu_x").base_url(&eu_base).region_host("TR", &tr_base).build().unwrap();
    let info = client.lookup_invitation("fit_tr_abc").await.unwrap();
    assert_eq!((info.application.name.as_str(), info.inviter_name.as_deref(), info.password.required), ("Anka", Some("Mehmet"), true));

    let r = client
        .accept_invitation(AcceptInvitationInput { token: "fit_tr_abc".into(), password: Some("pw".into()), name: Some("Ada".into()), profile: None })
        .await
        .unwrap();
    assert!(matches!(r, SignInResult::SignedIn { .. }));
    assert_eq!(eu.calls("POST /v1/client/invitations/accept").await[0].body, json!({ "token": "fit_tr_abc", "password": "pw", "name": "Ada" }));
    assert_eq!(client.get_token().await.unwrap().as_deref(), Some("at1"));
}

#[tokio::test]
async fn providers_magic_links_and_sms_as_a_second_factor() {
    let mock = Mock::default();
    let base = mock.start().await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).region_host("EU", &base).build().unwrap();

    let url = client
        .oauth_sign_in_url_with_challenge(&OAuthSignInUrlInput { provider: "github".into(), redirect_uri: "https://app/cb".into(), state: Some("st".into()), country: None }, "c1")
        .unwrap();
    assert_eq!(url, format!("{base}/v1/oauth/github/start?publishable_key=pk_live_eu_x&redirect_uri=https%3A%2F%2Fapp%2Fcb&state=st&code_challenge=c1&code_challenge_method=S256"));
    let err = client.oauth_sign_in_url(&OAuthSignInUrlInput { provider: "facebook".into(), ..Default::default() }).unwrap_err();
    assert_eq!((err.code.as_str(), err.status, err.details_str("field")), ("invalid_provider", 0, Some("provider")));

    // A magic link returns with fox_magic and fox_region; the state is not compared (the PKCE
    // verifier binds the link to this client; see tests/magic_link.rs).
    mock.on("POST /v1/client/locate", 200, json!({ "region": "EU", "host": base })).await;
    mock.on("POST /v1/client/sign_in/magic_link", 202, json!({ "status": "link_sent" })).await;
    assert_eq!(client.send_magic_link("a@b.com", "https://app/cb").await.unwrap().status, "link_sent");
    let sent = mock.calls("POST /v1/client/sign_in/magic_link").await[0].body.clone();
    let challenge = sent["code_challenge"].as_str().unwrap().to_string();
    assert_eq!(sent, json!({ "email": "a@b.com", "redirect_uri": "https://app/cb", "code_challenge": challenge }));
    mock.on("POST /v1/client/sign_in/magic_link/verify", 200, json!({ "status": "mfa_required", "mfa_token": "mfa_1", "factors": ["totp", "sms"] })).await;
    let r = client.handle_redirect("https://app/cb?fox_magic=fml_eu_1&fox_region=EU", Some("other-state")).await.unwrap();
    let Some(foxlogin::GoogleRedirect::SignIn(SignInResult::MfaRequired { mfa_token, factors })) = r else { panic!("{r:?}") };
    assert_eq!((mfa_token.as_str(), factors), ("mfa_1", vec!["totp".to_string(), "sms".to_string()]));
    let verified = mock.calls("POST /v1/client/sign_in/magic_link/verify").await[0].body.clone();
    let verifier = verified["code_verifier"].as_str().unwrap().to_string();
    assert_eq!(verified, json!({ "token": "fml_eu_1", "code_verifier": verifier }));
    assert_eq!(B64.encode(<sha2::Sha256 as sha2::Digest>::digest(verifier.as_bytes())), challenge);

    // A provider error names no provider in particular.
    let err = client.handle_redirect("https://app/cb?fox_error=email_not_verified&state=st", Some("st")).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.retryable), ("email_not_verified", false));
    assert!(!err.message.contains("Google"));

    // SMS second factor.
    mock.on("POST /v1/client/sign_in/mfa/sms", 202, json!({ "status": "code_sent" })).await;
    mock.on("POST /v1/client/sign_in/mfa", 200, session("usr_eu_1", "EU", "at1", "rt1")).await;
    assert_eq!(client.send_mfa_sms_code("mfa_1").await.unwrap().status, "code_sent");
    client.verify_mfa_with_factor("mfa_1", "123456", "sms").await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/sign_in/mfa").await[0].body, json!({ "mfa_token": "mfa_1", "code": "123456", "factor": "sms" }));

    // The signed-in user manages SMS two-factor.
    mock.on("POST /v1/client/mfa/sms/setup", 202, json!({ "status": "code_sent" })).await;
    mock.on("POST /v1/client/mfa/sms/enable", 200, json!({ "factor": "sms", "phone": "+905321234567" })).await;
    mock.on("POST /v1/client/mfa/sms/send", 202, json!({ "status": "code_sent" })).await;
    mock.on("POST /v1/client/mfa/sms/remove", 204, json!(null)).await;
    assert_eq!(client.setup_sms_mfa("12", None).await.unwrap_err().code, "invalid_field");
    client.setup_sms_mfa("+90 532 123 45 67", None).await.unwrap();
    let setup = &mock.calls("POST /v1/client/mfa/sms/setup").await[0];
    assert_eq!((setup.body.clone(), bearer(setup)), (json!({ "phone": "+905321234567" }), "Bearer at1".to_string()));
    let on = client.enable_sms_mfa("111111", None).await.unwrap();
    assert_eq!((on.phone.as_str(), on.user), ("+905321234567", None));
    client.send_sms_mfa_code().await.unwrap();
    client.remove_sms_mfa("222222").await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/mfa/sms/remove").await[0].body, json!({ "code": "222222" }));

    // During mfa_setup_required, enable with the mfa token finishes the sign-in.
    mock.on("POST /v1/client/sign_in", 200, json!({ "status": "mfa_setup_required", "mfa_token": "mfa_s", "factors": ["totp", "sms"] })).await;
    client.sign_out().await.unwrap();
    let r = client.sign_in("a@b.com", "pw").await.unwrap();
    assert!(matches!(r, SignInResult::MfaSetupRequired { ref factors, .. } if factors.len() == 2));
    mock.on("POST /v1/client/mfa/sms/enable", 200, json!({ "factor": "sms", "phone": "+905321234567", "user": user("usr_eu_1", "EU"), "session_id": "ses_2", "access_token": "at9", "refresh_token": "rt9", "token_type": "Bearer", "expires_in": 600 })).await;
    let on = client.enable_sms_mfa("333333", Some("mfa_s")).await.unwrap();
    assert_eq!(on.user.unwrap().id, "usr_eu_1");
    assert_eq!(client.get_token().await.unwrap().as_deref(), Some("at9"));
}

#[tokio::test]
async fn passkeys_register_list_rename_delete_and_sign_in() {
    let mock = Mock::default();
    let base = mock.start().await;
    let client = signed_in(&mock, &base).await;
    let challenge = json!({ "passkey_token": "pkt_1", "options": { "publicKey": { "challenge": "abc" } }, "expires_in": 300 });
    let passkey = json!({ "id": "pk_1", "name": "MacBook", "backed_up": true, "created_at": "2026-12-10T00:00:00Z", "last_used_at": null });
    mock.on("POST /v1/client/passkeys/register/start", 200, challenge.clone()).await;
    mock.on("POST /v1/client/passkeys/register/finish", 201, passkey.clone()).await;
    mock.on("GET /v1/client/passkeys", 200, json!({ "data": [passkey.clone()] })).await;
    mock.on("PATCH /v1/client/passkeys/pk_1", 200, json!({ "id": "pk_1", "name": "Work", "backed_up": true, "created_at": "x", "last_used_at": null })).await;
    mock.on("DELETE /v1/client/passkeys/pk_1", 204, json!(null)).await;

    let ch = client.start_passkey_registration().await.unwrap();
    assert_eq!((ch.passkey_token.as_str(), ch.options["publicKey"]["challenge"].as_str()), ("pkt_1", Some("abc")));
    assert_eq!(bearer(&mock.calls("POST /v1/client/passkeys/register/start").await[0]), "Bearer at1");
    let credential = json!({ "id": "cred", "response": {} });
    let pk = client.finish_passkey_registration("pkt_1", credential.clone(), Some("MacBook")).await.unwrap();
    assert!(pk.backed_up);
    assert_eq!(
        mock.calls("POST /v1/client/passkeys/register/finish").await[0].body,
        json!({ "passkey_token": "pkt_1", "credential": credential, "name": "MacBook" })
    );
    assert_eq!(client.list_passkeys().await.unwrap().len(), 1);
    assert_eq!(client.rename_passkey("pk_1", "Work").await.unwrap().name, "Work");
    client.delete_passkey("pk_1").await.unwrap();
    assert_eq!(mock.calls("DELETE /v1/client/passkeys/pk_1").await.len(), 1);

    // Sign-in with no email, and a passkey as the second factor.
    client.sign_out().await.unwrap();
    assert_eq!(client.start_passkey_registration().await.unwrap_err().code, "signed_out");
    mock.on("POST /v1/client/sign_in/passkey", 200, challenge.clone()).await;
    mock.on("POST /v1/client/sign_in/passkey/verify", 200, session("usr_eu_1", "EU", "at5", "rt5")).await;
    client.start_passkey_sign_in().await.unwrap();
    let r = client.finish_passkey_sign_in("pkt_1", credential.clone()).await.unwrap();
    assert!(matches!(r, SignInResult::SignedIn { .. }));
    assert_eq!(client.get_token().await.unwrap().as_deref(), Some("at5"));

    mock.on("POST /v1/client/sign_in/mfa/passkey", 200, challenge).await;
    mock.on("POST /v1/client/sign_in/mfa/passkey/verify", 200, session("usr_eu_1", "EU", "at6", "rt6")).await;
    client.start_passkey_mfa("mfa_2").await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/sign_in/mfa/passkey").await[0].body, json!({ "mfa_token": "mfa_2" }));
    let u = client.finish_passkey_mfa("mfa_2", "pkt_1", credential.clone()).await.unwrap();
    assert_eq!(u.id, "usr_eu_1");
    assert_eq!(
        mock.calls("POST /v1/client/sign_in/mfa/passkey/verify").await[0].body,
        json!({ "mfa_token": "mfa_2", "passkey_token": "pkt_1", "credential": credential })
    );
    assert_eq!(client.get_token().await.unwrap().as_deref(), Some("at6"));
}

#[tokio::test]
async fn hosted_pages_use_s256_pkce_check_the_state_and_exchange_at_the_returned_region() {
    let eu = Mock::default();
    let tr = Mock::default();
    let eu_base = eu.start().await;
    let tr_base = tr.start().await;
    let client = Client::builder("pk_live_eu_x").base_url(&eu_base).region_host("TR", &tr_base).build().unwrap();

    let pkce = foxlogin::create_pkce().unwrap();
    let url = client
        .hosted_sign_in_url(&HostedSignInUrlInput {
            redirect_uri: "https://app/cb".into(), state: "st1".into(), code_challenge: pkce.code_challenge.clone(), locale: Some("tr".into()), page: None,
        })
        .unwrap();
    let parsed = reqwest::Url::parse(&url).unwrap();
    assert_eq!(parsed.path(), "/hosted/sign-in");
    let q: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["code_challenge"], pkce.code_challenge);
    assert_eq!((q["state"].as_str(), q["locale"].as_str(), q["publishable_key"].as_str()), ("st1", "tr", "pk_live_eu_x"));
    let err = client.hosted_sign_in_url(&HostedSignInUrlInput { state: String::new(), ..Default::default() }).unwrap_err();
    assert_eq!(err.code, "invalid_state");
    let err = client.hosted_sign_in_url(&HostedSignInUrlInput { state: "s".into(), page: Some("admin".into()), ..Default::default() }).unwrap_err();
    assert_eq!(err.code, "invalid_field");
    let sign_up = client.hosted_sign_in_url(&HostedSignInUrlInput { state: "s".into(), page: Some("sign-up".into()), ..Default::default() }).unwrap();
    assert!(sign_up.contains("/hosted/sign-up?"));

    let kept = HostedRedirectInput { state: "st1".into(), code_verifier: pkce.code_verifier.clone(), redirect_uri: "https://app/cb".into() };
    assert!(client.handle_hosted_redirect("https://app/cb?foo=1", &kept).await.unwrap().is_none());
    let err = client.handle_hosted_redirect("https://app/cb?code=c1&state=evil&fox_region=TR", &kept).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.status), ("invalid_state", 400));
    assert!(tr.calls("POST /v1/client/hosted/token").await.is_empty());

    tr.on("POST /v1/client/hosted/token", 200, json!({
        "user": user("usr_tr_1", "TR"), "session_id": "ses_tr_9", "access_token": "at1", "refresh_token": "rt1", "token_type": "Bearer", "expires_in": 600,
    })).await;
    let r = client.handle_hosted_redirect("https://app/cb?code=c1&state=st1&fox_region=TR", &kept).await.unwrap();
    assert!(matches!(r, Some(SignInResult::SignedIn { .. })));
    assert_eq!(
        tr.calls("POST /v1/client/hosted/token").await[0].body,
        json!({ "code": "c1", "code_verifier": pkce.code_verifier, "redirect_uri": "https://app/cb" })
    );

    let out = client.hosted_sign_out_url("https://app/", Some("bye"), None).await.unwrap().unwrap();
    assert!(out.starts_with(&format!("{tr_base}/hosted/sign-out?")), "{out}");
    assert!(out.contains("session_id=ses_tr_9") && out.contains("state=bye"));
    client.sign_out().await.unwrap();
    assert!(client.hosted_sign_out_url("https://app/", None, None).await.unwrap().is_none());

    // A refused code carries the reason.
    tr.on("POST /v1/client/hosted/token", 400, json!({ "error": { "code": "invalid_grant", "message": "no", "details": { "reason": "code_verifier" } } })).await;
    let err = client.exchange_hosted_code("c2", "v", "https://app/cb", Some("TR")).await.unwrap_err();
    assert_eq!((err.code.as_str(), err.details_str("reason")), ("invalid_grant", Some("code_verifier")));
}

// ---------------------------------------------------------------------------------------------
// management API
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn admin_batch_passkeys_invitations_and_providers() {
    let mock = Mock::default();
    let base = mock.start().await;
    let admin = AdminClient::builder("sk_live_eu_x").base_url(&base).build().unwrap();
    let invitation = json!({ "id": "inv_1", "region": "TR", "email": "n@b.com", "country": "TR", "name": null, "labels": {}, "profile": null,
        "redirect_url": "https://app/join", "inviter_name": "Mehmet", "invited_by": null, "status": "pending", "created_at": "x",
        "expires_at": "y", "sent_at": "x", "send_count": 1, "accepted_at": null, "revoked_at": null, "user_id": null });

    mock.on("GET /v1/applications/app_1", 200, json!({ "id": "app_1", "name": "Anka", "region": "TR", "multi_region": false, "block": "tr",
        "sector": null, "user_countries": [], "country_restriction": { "mode": "all", "countries": [] }, "publishable_key": "pk_live_tr_x",
        "created_at": "x", "token_alg": "ML-DSA-44" })).await;
    assert_eq!(admin.get_application("app_1").await.unwrap().token_alg.as_deref(), Some("ML-DSA-44"));

    mock.on("POST /v1/applications/app_1/users/batch", 200, json!({ "data": [user("usr_tr_1", "TR")], "not_found": ["usr_eu_9"], "regions_unavailable": [], "partial": false })).await;
    let batch = admin.batch_users("app_1", &["usr_tr_1", "usr_eu_9"]).await.unwrap();
    assert_eq!((batch.data.len(), batch.not_found.clone(), batch.partial), (1, vec!["usr_eu_9".to_string()], false));
    let call = &mock.calls("POST /v1/applications/app_1/users/batch").await[0];
    assert_eq!((call.body.clone(), bearer(call)), (json!({ "ids": ["usr_tr_1", "usr_eu_9"] }), "Bearer sk_live_eu_x".to_string()));

    mock.on("GET /v1/applications/app_1/users/usr_1/passkeys", 200, json!({ "data": [{ "id": "pk_1", "name": "Mac", "backed_up": false, "created_at": "x", "last_used_at": null }] })).await;
    mock.on("DELETE /v1/applications/app_1/users/usr_1/passkeys/pk_1", 204, json!(null)).await;
    assert_eq!(admin.list_user_passkeys("app_1", "usr_1").await.unwrap()[0].id, "pk_1");
    admin.delete_user_passkey("app_1", "usr_1", "pk_1").await.unwrap();

    mock.on("POST /v1/applications/app_1/invitations", 201, invitation.clone()).await;
    mock.on("POST /v1/applications/app_1/invitations/bulk", 200, json!({ "data": [
        { "email": "a@b.com", "status": "created", "invitation": invitation },
        { "email": "bad", "status": "failed", "error": { "code": "invalid_email", "message": "no" } },
    ], "created": 1, "failed": 1 })).await;
    mock.on("GET /v1/applications/app_1/invitations", 200, json!({ "data": [invitation], "next_cursor": null, "partial": false, "regions_unavailable": [], "counts": { "pending": 1 } })).await;
    mock.on("GET /v1/applications/app_1/invitations/inv_1", 200, invitation.clone()).await;
    mock.on("POST /v1/applications/app_1/invitations/inv_1/revoke", 200, invitation.clone()).await;
    mock.on("POST /v1/applications/app_1/invitations/inv_1/resend", 200, invitation.clone()).await;

    let inv = admin
        .create_invitation("app_1", foxlogin::CreateInvitationInput {
            email: "n@b.com".into(), country: "TR".into(), redirect_url: Some("https://app/join".into()), inviter_name: Some("Mehmet".into()),
            expires_in_days: Some(7), ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!((inv.id.as_str(), inv.status.as_str()), ("inv_1", "pending"));
    assert_eq!(
        mock.calls("POST /v1/applications/app_1/invitations").await[0].body,
        json!({ "email": "n@b.com", "country": "TR", "redirect_url": "https://app/join", "expires_in_days": 7, "inviter_name": "Mehmet" })
    );
    let bulk = admin
        .bulk_invitations("app_1", foxlogin::BulkInvitationsInput { emails: vec!["a@b.com".into(), "bad".into()], country: "TR".into(), ..Default::default() })
        .await
        .unwrap();
    assert_eq!((bulk.created, bulk.failed, bulk.data[1].error.as_ref().unwrap().code.as_str()), (1, 1, "invalid_email"));
    let page = admin
        .list_invitations("app_1", foxlogin::ListInvitationsInput { status: Some("pending".into()), limit: Some(10), ..Default::default() })
        .await
        .unwrap();
    assert_eq!(page.counts["pending"], 1);
    assert_eq!(mock.calls("GET /v1/applications/app_1/invitations").await[0].query, "status=pending&limit=10");
    admin.list_invitations("app_1", Default::default()).await.unwrap();
    assert_eq!(mock.calls("GET /v1/applications/app_1/invitations").await[1].query, "");
    admin.get_invitation("app_1", "inv_1").await.unwrap();
    admin.revoke_invitation("app_1", "inv_1").await.unwrap();
    admin.resend_invitation("app_1", "inv_1").await.unwrap();

    let github = json!({ "provider": "github", "enabled": true, "mode": "custom", "client_id": "cid", "secret_set": true, "status": "ready", "redirect_url": "https://eu.auth.foxlogin.app/v1/oauth/github/callback", "shown_name": null });
    mock.on("GET /v1/applications/app_1/providers", 200, json!({ "data": [github.clone()] })).await;
    mock.on("GET /v1/applications/app_1/providers/github", 200, github.clone()).await;
    mock.on("PUT /v1/applications/app_1/providers/github", 200, github).await;
    assert_eq!(admin.list_providers("app_1").await.unwrap()[0].provider, "github");
    assert!(admin.get_provider("app_1", "github").await.unwrap().secret_set);
    admin
        .update_provider("app_1", "github", foxlogin::UpdateProviderInput {
            enabled: Some(true), mode: Some("custom".into()),
            credentials: Some(foxlogin::ProviderCredentials { client_id: Some("cid".into()), client_secret: Some("sec".into()), ..Default::default() }),
        })
        .await
        .unwrap();
    assert_eq!(
        mock.calls("PUT /v1/applications/app_1/providers/github").await[0].body,
        json!({ "enabled": true, "mode": "custom", "credentials": { "client_id": "cid", "client_secret": "sec" } })
    );

    // Errors keep their shape: a missing scope.
    mock.on("POST /v1/applications/app_1/invitations/inv_1/revoke", 403, json!({ "error": { "code": "missing_scope", "message": "no" } })).await;
    let err = admin.revoke_invitation("app_1", "inv_1").await.unwrap_err();
    assert_eq!((err.status, err.code.as_str()), (403, "missing_scope"));
}
