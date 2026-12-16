//! Offline tests of flexible sign-in identifiers (email, phone, username; nullable email),
//! the `requirements` sign-in outcome, the identifier change calls, the new error codes, the
//! `req` claim and the new management calls. Every HTTP call goes to a local axum server on
//! `127.0.0.1:0`.

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use foxlogin::{
    error_codes, parse_identifier, requirement, AddIdentifierInput, AdminClient, Client, CompleteSignUpInput, CreateUserInput,
    IdentifierAction, IdentifierChangeInput, IdentifierFactor, IdentifierKind, IdentifierWriteResult, LabelValue, Labels, ListUsersInput,
    SignInResult, SignUpInput, SignUpOutcome, StaticKeySource, User, VerifyLinkOptions, VerifyOptions,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

// ---------------------------------------------------------------------------------------------
// a small mock HTTP server: answers by "METHOD /path", records every request
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Call {
    method: String,
    path: String,
    query: Option<String>,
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
                    query: uri.query().map(str::to_string),
                    headers,
                    body: parsed,
                });
                let answer = mock.routes.lock().await.get(&key).cloned();
                match answer {
                    Some((204, _)) => StatusCode::NO_CONTENT.into_response(),
                    Some((status, body)) => (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response(),
                    None => {
                        (StatusCode::NOT_FOUND, axum::Json(json!({ "error": { "code": "not_found", "message": key } }))).into_response()
                    }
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

/// A user with only a phone and a username: `email` is `null`.
fn phone_user(id: &str) -> Value {
    json!({
        "id": id, "region": "EU", "email": null, "email_verified": false,
        "phone": "+905321234567", "phone_verified": true, "username": "ece",
        "name": null, "country": "DE", "status": "active", "labels": {},
        "identifiers": [
            { "id": "idn_1", "kind": "phone", "value": "+905321234567", "verified": true,
              "verified_at": "2026-12-13T00:00:00Z", "primary": true, "source": "sign_up",
              "state": "active", "created_at": "2026-12-13T00:00:00Z" },
            { "id": "idn_2", "kind": "username", "value": "ece", "verified": false, "primary": true }
        ],
        "created_at": "2026-12-13T00:00:00Z", "last_sign_in_at": null,
    })
}

fn session(id: &str) -> Value {
    json!({
        "user": phone_user(id), "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
        "token_type": "Bearer", "expires_in": 600,
    })
}

/// The `requirements` answer: a SignedIn shape (user and a token pair) with
/// `status: "requirements"`.
fn requirements_answer() -> Value {
    json!({
        "status": "requirements",
        "requirements": ["data_required", "verification_required"],
        "details": {
            "fields": ["company"],
            "identifiers": ["email"],
            "verify": [{ "id": "idn_1", "kind": "phone", "value": "+905321234567" }],
        },
        "requirements_token": "rq_1",
        "access_token": "rq_1", "refresh_token": "", "token_type": "Bearer", "expires_in": 900,
        "user": phone_user("usr_eu_1"),
    })
}

fn app_info() -> Value {
    json!({
        "id": "app_1", "name": "A", "region": "EU",
        "sign_in": { "password": true, "email_code": false, "username": true, "sms": true },
        "providers": { "google": { "enabled": false } },
        "user_fields": {
            "fields": { "username": { "mode": "on" } },
            "custom": [
                { "key": "company", "label": "Company", "type": "text", "mode": "off", "editable": true,
                  "off_since": "2026-11-01T00:00:00Z" }
            ],
        },
        "country_restriction": { "mode": "all", "countries": [] },
        "identifiers": { "email": "optional", "phone": "required", "username": "on", "guest": true, "default_calling_code": "90" },
    })
}

async fn client_for(mock: &Mock) -> (Client, String) {
    let base = mock.start().await;
    mock.on("GET /v1/client/app", 200, app_info()).await;
    mock.on("POST /v1/client/locate", 200, json!({ "region": "EU", "host": base })).await;
    let client = Client::builder("pk_live_eu_x").base_url(&base).region_host("EU", &base).build().unwrap();
    (client, base)
}

async fn signed_in(mock: &Mock) -> Client {
    let (client, _) = client_for(mock).await;
    mock.on("POST /v1/client/sign_in", 200, session("usr_eu_1")).await;
    client.sign_in_with_identifier("ece", "pw").await.unwrap();
    client
}

fn err(code: &str, details: Value) -> Value {
    json!({ "error": { "code": code, "message": "m", "details": details } })
}

// ---------------------------------------------------------------------------------------------
// parsing: nullable email, identifiers, app config
// ---------------------------------------------------------------------------------------------

#[test]
fn a_user_without_an_email_and_with_identifiers_parses() {
    let user: User = serde_json::from_value(phone_user("usr_1")).unwrap();
    assert_eq!(user.email, None);
    assert!(!user.email_verified);
    assert_eq!(user.phone.as_deref(), Some("+905321234567"));
    assert!(user.phone_verified);
    assert_eq!(user.username.as_deref(), Some("ece"));
    assert_eq!(user.identifiers.len(), 2);
    assert_eq!(user.identifiers[0].kind, IdentifierKind::Phone);
    assert!(user.identifiers[0].primary && user.identifiers[0].verified);
    assert_eq!(user.identifiers[1].kind, IdentifierKind::Username);
    assert!(!user.frozen);

    // older servers: no email_verified, no identifiers; a missing email is None too
    let old: User = serde_json::from_value(json!({
        "id": "usr_2", "region": "EU", "name": null, "country": "DE", "status": "active", "labels": {},
        "created_at": "2026-12-13T00:00:00Z", "last_sign_in_at": null,
    }))
    .unwrap();
    assert_eq!(old.email, None);
    assert!(old.identifiers.is_empty());

    // a kind added later does not break parsing
    let k: IdentifierKind = serde_json::from_value(json!("wechat")).unwrap();
    assert_eq!(k, IdentifierKind::Other);
}

#[tokio::test]
async fn app_config_reads_identifier_modes_and_the_on_alias() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    let config = client.get_app_config().await.unwrap();
    let ids = config.identifiers.clone().unwrap();
    assert_eq!(ids.mode(IdentifierKind::Phone), "required");
    assert_eq!(ids.mode(IdentifierKind::Username), "optional", "\"on\" is read as optional");
    assert!(ids.is_enabled(IdentifierKind::Email));
    assert_eq!(ids.default_calling_code.as_deref(), Some("90"));
    assert!(config.sign_in.sms);
    let username = &config.user_fields.fields["username"];
    assert_eq!(username.effective_mode(), "optional");
    assert!(username.editable, "editable defaults to true");
    let company = &config.user_fields.custom[0];
    assert_eq!(company.off_since.as_deref(), Some("2026-11-01T00:00:00Z"));
}

#[test]
fn the_sign_in_box_rule_matches_the_server() {
    assert_eq!(parse_identifier("A@B.com", None).0, IdentifierKind::Email);
    assert_eq!(parse_identifier("+90 (532) 123-45-67", None), (IdentifierKind::Phone, "+905321234567".into()));
    assert_eq!(parse_identifier("00905321234567", Some("90")), (IdentifierKind::Phone, "+905321234567".into()));
    assert_eq!(parse_identifier("12345", Some("90")).0, IdentifierKind::Username, "under 6 digits");
    assert_eq!(parse_identifier("ece", Some("90")), (IdentifierKind::Username, "ece".into()));
}

// ---------------------------------------------------------------------------------------------
// error codes
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn new_error_codes_and_their_details_pass_through() {
    let mock = Mock::default();
    let client = signed_in(&mock).await;
    mock.on(
        "POST /v1/client/identifiers/changes",
        403,
        err(error_codes::STRONG_FACTOR_REQUIRED, json!({ "factors": ["totp", "passkey", "recovery_code"] })),
    )
    .await;
    let e = client
        .start_identifier_change(IdentifierChangeInput {
            action: IdentifierAction::Change,
            kind: IdentifierKind::Phone,
            identifier_id: Some("idn_1".into()),
            value: Some("+905329999999".into()),
        })
        .await
        .unwrap_err();
    assert_eq!(e.status, 403);
    assert!(e.is(error_codes::STRONG_FACTOR_REQUIRED));
    assert_eq!(e.details_strings("factors"), vec!["totp", "passkey", "recovery_code"]);
    assert!(e.details_strings("nothing").is_empty());

    for (status, code) in [
        (409, error_codes::IDENTIFIER_TAKEN),
        (422, error_codes::LAST_IDENTIFIER),
        (422, error_codes::REQUIRED_IDENTIFIER),
        (423, error_codes::IDENTIFIERS_FROZEN),
        (402, error_codes::PLAN_LIMIT),
    ] {
        mock.on("POST /v1/client/identifiers/changes", status, err(code, json!({}))).await;
        let e = client.start_identifier_change(IdentifierChangeInput::default()).await.unwrap_err();
        assert_eq!((e.status, e.code.as_str()), (status, code));
    }
    assert_eq!(error_codes::REQUIREMENTS_PENDING, "requirements_pending");
    assert_eq!(error_codes::LINK_STALE, "link_stale");
    assert_eq!(error_codes::IDENTIFIER_CHANGE_REQUIRED, "identifier_change_required");
    assert_eq!(error_codes::IDENTIFIER_CHANGE_2FA_REQUIRED, "identifier_change_2fa_required");
    assert_eq!(error_codes::LABELS_NOT_ALLOWED, "labels_not_allowed");
    assert_eq!(error_codes::CUSTOM_FIELD_NOT_DELETABLE, "custom_field_not_deletable");
}

// ---------------------------------------------------------------------------------------------
// sign-up
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn sign_up_with_a_phone_sends_a_code_and_verifies_by_phone() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    mock.on("POST /v1/client/sign_up", 200, json!({ "status": "verification_sent", "channel": "phone" })).await;
    let out = client
        .sign_up(SignUpInput {
            phone: Some("+90 532 123 45 67".into()),
            password: Some("pw-long-enough".into()),
            country: "DE".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(out, SignUpOutcome::VerificationSent { channel: "phone".into() });
    let body = &mock.calls("POST /v1/client/sign_up").await[0].body;
    assert_eq!(body, &json!({ "phone": "+905321234567", "password": "pw-long-enough", "country": "DE" }));
    assert!(body.get("labels").is_none(), "end users never send labels");

    mock.on("POST /v1/client/sign_up/verify", 200, session("usr_eu_1")).await;
    let r = client.verify_sign_up_identifier("0532 123 45 67", "123456").await.unwrap();
    assert!(matches!(r, SignInResult::SignedIn { ref user } if user.email.is_none()));
    assert_eq!(mock.calls("POST /v1/client/sign_up/verify").await[0].body, json!({ "phone": "+905321234567", "code": "123456" }));
    assert!(client.state().await.user.is_some());
}

#[tokio::test]
async fn a_username_only_sign_up_signs_in_at_once() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    mock.on("POST /v1/client/sign_up", 201, session("usr_eu_1")).await;
    let out = client
        .sign_up(SignUpInput { username: Some("ece".into()), password: Some("pw".into()), country: "DE".into(), ..Default::default() })
        .await
        .unwrap();
    assert!(matches!(out, SignUpOutcome::Completed(SignInResult::SignedIn { ref user }) if user.username.as_deref() == Some("ece")));
    assert_eq!(client.state().await.user.unwrap().id, "usr_eu_1");
}

#[tokio::test]
async fn sign_up_checks_identifiers_locally() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    let e = client.sign_up(SignUpInput { country: "DE".into(), ..Default::default() }).await.unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (0, error_codes::MISSING_IDENTIFIER));
    let e = client.sign_up(SignUpInput { phone: Some("12ab".into()), country: "DE".into(), ..Default::default() }).await.unwrap_err();
    assert_eq!(e.code, error_codes::INVALID_PHONE);
    assert_eq!(e.details_str("field"), Some("phone"));
    let e = client.sign_up(SignUpInput { username: Some("a@b".into()), country: "DE".into(), ..Default::default() }).await.unwrap_err();
    assert_eq!(e.code, error_codes::INVALID_USERNAME);
    let e = client.sign_up(SignUpInput { email: Some("nope".into()), country: "DE".into(), ..Default::default() }).await.unwrap_err();
    assert_eq!(e.code, error_codes::INVALID_EMAIL);
    assert!(mock.calls("POST /v1/client/sign_up").await.is_empty());
}

#[tokio::test]
async fn username_complete_sign_up() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    mock.on("POST /v1/client/sign_up/complete", 200, session("usr_eu_2")).await;
    client
        .complete_sign_up(CompleteSignUpInput {
            username: Some("ece".into()),
            password: Some("pw".into()),
            country: Some("DE".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        mock.calls("POST /v1/client/sign_up/complete").await[0].body,
        json!({ "username": "ece", "password": "pw", "country": "DE" })
    );
}

// ---------------------------------------------------------------------------------------------
// sign-in by identifier and code, password reset
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn sign_in_code_and_password_reset_take_an_identifier() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    mock.on("POST /v1/client/sign_in/code", 200, json!({ "status": "code_sent" })).await;
    mock.on("POST /v1/client/sign_in/code/verify", 200, session("usr_eu_1")).await;
    client.send_identifier_code(" +905321234567 ").await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/locate").await[0].body, json!({ "phone": "+905321234567" }));
    assert_eq!(mock.calls("POST /v1/client/sign_in/code").await[0].body, json!({ "identifier": "+905321234567" }));
    let r = client.sign_in_with_identifier_code("+905321234567", "123456").await.unwrap();
    assert!(matches!(r, SignInResult::SignedIn { .. }));
    assert_eq!(mock.calls("POST /v1/client/sign_in/code/verify").await[0].body, json!({ "identifier": "+905321234567", "code": "123456" }));

    mock.on("POST /v1/client/password_reset", 200, json!({ "status": "code_sent" })).await;
    client.start_password_reset_for_identifier("ece", Some("https://app.example/reset")).await.unwrap();
    assert_eq!(
        mock.calls("POST /v1/client/password_reset").await[0].body,
        json!({ "identifier": "ece", "redirect_url": "https://app.example/reset" })
    );
    mock.on("POST /v1/client/password_reset/confirm", 200, session("usr_eu_1")).await;
    client.confirm_password_reset_for_identifier("ece", "123456", "new-password").await.unwrap();
    let confirm = &mock.calls("POST /v1/client/password_reset/confirm").await[0].body;
    assert_eq!(confirm["identifier"], "ece");
    assert_eq!(confirm["code"], "123456");
}

// ---------------------------------------------------------------------------------------------
// the requirements outcome
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_requirements_answer_is_never_stored_as_a_session() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    mock.on("POST /v1/client/sign_in", 200, requirements_answer()).await;

    let r = client.sign_in_with_identifier("ece", "pw").await.unwrap();
    let SignInResult::Requirements(req) = r else { panic!("expected requirements, got {r:?}") };
    assert!(req.has(requirement::DATA_REQUIRED));
    assert!(req.has(requirement::VERIFICATION_REQUIRED));
    assert!(!req.has(requirement::MFA_SETUP_REQUIRED));
    assert_eq!(req.details.fields, vec!["company"]);
    assert_eq!(req.details.identifiers, vec!["email"]);
    assert_eq!(req.details.verify[0].kind, IdentifierKind::Phone);
    assert_eq!(req.requirements_token, "rq_1");
    assert_eq!(req.expires_in, 900);
    assert_eq!(req.user.as_ref().unwrap().id, "usr_eu_1");
    assert!(client.state().await.user.is_none(), "not signed in");
    assert_eq!(client.requirements_token().await.as_deref(), Some("rq_1"));

    // the profile is read and written with the requirements token
    mock.on("GET /v1/client/profile", 200, phone_user("usr_eu_1")).await;
    client.get_profile().await.unwrap();
    let profile = mock.calls("GET /v1/client/profile").await;
    assert_eq!(profile[0].headers.get("authorization").unwrap(), "Bearer rq_1");

    // completing stores the real session
    mock.on("POST /v1/client/requirements/complete", 200, session("usr_eu_1")).await;
    let done = client.complete_requirements().await.unwrap();
    assert!(matches!(done, SignInResult::SignedIn { .. }));
    let complete = mock.calls("POST /v1/client/requirements/complete").await;
    assert_eq!(complete[0].headers.get("authorization").unwrap(), "Bearer rq_1");
    assert_eq!(client.state().await.user.unwrap().id, "usr_eu_1");
    assert_eq!(client.requirements_token().await, None, "cleared once signed in");
}

#[tokio::test]
async fn completing_too_early_keeps_the_token_and_verify_mfa_reports_requirements_pending() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    mock.on("POST /v1/client/sign_in", 200, json!({ "status": "mfa_required", "mfa_token": "mt_1", "factors": ["totp"] })).await;
    let r = client.sign_in_with_identifier("ece", "pw").await.unwrap();
    assert!(matches!(r, SignInResult::MfaRequired { .. }));

    mock.on("POST /v1/client/sign_in/mfa", 200, requirements_answer()).await;
    let e = client.verify_mfa("mt_1", "123456").await.unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (403, error_codes::REQUIREMENTS_PENDING));
    assert_eq!(e.details_strings("requirements"), vec!["data_required", "verification_required"]);
    assert_eq!(client.requirements_token().await.as_deref(), Some("rq_1"));
    assert!(client.state().await.user.is_none());

    mock.on("POST /v1/client/requirements/complete", 403, err("requirements_pending", json!({ "requirements": ["data_required"] }))).await;
    let e = client.complete_requirements().await.unwrap_err();
    assert_eq!(e.code, error_codes::REQUIREMENTS_PENDING);
    assert_eq!(client.requirements_token().await.as_deref(), Some("rq_1"), "still held");
}

// ---------------------------------------------------------------------------------------------
// identifier changes
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_identifier_change_runs_its_steps() {
    let mock = Mock::default();
    let client = signed_in(&mock).await;

    mock.on(
        "GET /v1/client/identifiers",
        200,
        json!({
            "identifiers": phone_user("usr_eu_1")["identifiers"].clone(),
            "factors": { "totp": true, "passkey": false, "recovery_codes": true },
            "frozen": false,
        }),
    )
    .await;
    let list = client.list_identifiers().await.unwrap();
    assert_eq!(list.identifiers.len(), 2);
    assert!(list.factors.totp && list.factors.recovery_codes && !list.factors.passkey);

    let change = json!({ "change": {
        "id": "chg_1", "action": "add", "kind": "email",
        "steps": [{ "step": "factor", "done": false }, { "step": "new_code", "done": false, "sent": false }],
        "factors": ["totp", "recovery_code"], "expires_at": "2026-12-16T01:00:00Z",
    }});
    mock.on("POST /v1/client/identifiers/changes", 201, change.clone()).await;
    let started = client
        .start_identifier_change(IdentifierChangeInput {
            action: IdentifierAction::Add,
            kind: IdentifierKind::Email,
            value: Some("ece@anka.com".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(started.id, "chg_1");
    assert!(!started.needs("old_code") && started.needs("factor") && started.needs("new_code"));
    let sent = &mock.calls("POST /v1/client/identifiers/changes").await[0];
    assert_eq!(sent.body, json!({ "action": "add", "kind": "email", "value": "ece@anka.com" }));
    assert_eq!(sent.headers.get("authorization").unwrap(), "Bearer at1");

    // Legacy: only changes started before 2026-12-15 carry an old_code step; the deprecated
    // call keeps working for them.
    let legacy = json!({ "change": {
        "id": "chg_1", "action": "change", "kind": "email",
        "steps": [{ "step": "old_code", "done": true }, { "step": "factor", "done": false }, { "step": "new_code", "done": false }],
        "factors": ["totp", "recovery_code"], "expires_at": "2026-12-14T01:00:00Z",
    }});
    mock.on("POST /v1/client/identifiers/changes/chg_1/old_code", 200, legacy).await;
    #[allow(deprecated)]
    let next = client.submit_identifier_change_old_code("chg_1", "111111").await.unwrap().unwrap();
    assert!(!next.needs("old_code") && next.needs("factor"));
    assert_eq!(mock.calls("POST /v1/client/identifiers/changes/chg_1/old_code").await[0].body, json!({ "code": "111111" }));

    mock.on("POST /v1/client/identifiers/changes/chg_1/factor", 204, json!(null)).await;
    let none = client.submit_identifier_change_factor("chg_1", IdentifierFactor::RecoveryCode("abcd-efgh".into())).await.unwrap();
    assert!(none.is_none());
    assert_eq!(mock.calls("POST /v1/client/identifiers/changes/chg_1/factor").await[0].body, json!({ "recovery_code": "abcd-efgh" }));

    mock.on("POST /v1/client/identifiers/changes/chg_1/resend", 204, json!(null)).await;
    client.resend_identifier_change_code("chg_1").await.unwrap();

    let mut updated = phone_user("usr_eu_1");
    updated["email"] = json!("ece@anka.com");
    mock.on("POST /v1/client/identifiers/changes/chg_1/confirm", 200, json!({ "user": updated, "identifiers": [] })).await;
    let done = client.confirm_identifier_change("chg_1", Some("222222")).await.unwrap();
    assert_eq!(done.user.unwrap().email.as_deref(), Some("ece@anka.com"));
    assert_eq!(client.state().await.user.unwrap().email.as_deref(), Some("ece@anka.com"), "the stored user is updated");

    mock.on("DELETE /v1/client/identifiers/changes/chg_2", 204, json!(null)).await;
    client.cancel_identifier_change("chg_2").await.unwrap();
    assert_eq!(mock.calls("DELETE /v1/client/identifiers/changes/chg_2").await.len(), 1);

    mock.on("POST /v1/client/identifiers/idn_1/primary", 200, json!({ "user": phone_user("usr_eu_1") })).await;
    client.make_identifier_primary("idn_1").await.unwrap();

    mock.on("POST /v1/client/identifiers/changes", 423, err("identifiers_frozen", json!({}))).await;
    let e = client.start_identifier_change(IdentifierChangeInput::default()).await.unwrap_err();
    assert_eq!(e.code, error_codes::IDENTIFIERS_FROZEN);
}

#[tokio::test]
async fn a_profile_identifier_change_needs_2fa() {
    let mock = Mock::default();
    let client = signed_in(&mock).await;
    let details = json!({ "field": "phone", "factors": ["totp"], "steps": ["factor", "new_code"] });
    mock.on("PATCH /v1/client/profile", 409, err(error_codes::IDENTIFIER_CHANGE_2FA_REQUIRED, details)).await;
    let e = client
        .update_profile(foxlogin::UpdateProfileInput {
            profile: Some([("phone".to_string(), json!("+905321234567"))].into_iter().collect()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(e.status, 409);
    assert!(e.is(error_codes::IDENTIFIER_CHANGE_2FA_REQUIRED));
    assert_eq!(e.code, "identifier_change_2fa_required");
    assert_eq!(e.details_str("field"), Some("phone"));
    assert_eq!(e.details_strings("factors"), vec!["totp"]);
    assert_eq!(e.details_strings("steps"), vec!["factor", "new_code"]);
}

#[tokio::test]
async fn a_dispute_needs_no_session_and_a_restore_takes_a_factor() {
    let mock = Mock::default();
    let (client, _) = client_for(&mock).await;
    mock.on("POST /v1/client/identifiers/dispute", 200, json!({ "status": "disputed", "dispute_id": "dsp_1" })).await;
    let answer = client.dispute_identifier_change("dt_1").await.unwrap().unwrap();
    assert_eq!(answer["dispute_id"], "dsp_1");
    let call = &mock.calls("POST /v1/client/identifiers/dispute").await[0];
    assert_eq!(call.body, json!({ "token": "dt_1" }));

    mock.on("POST /v1/client/sign_in", 200, session("usr_eu_1")).await;
    client.sign_in_with_identifier("ece", "pw").await.unwrap();
    mock.on("POST /v1/client/identifiers/disputes/dsp_1/restore", 200, json!({ "user": phone_user("usr_eu_1") })).await;
    client.restore_identifier_dispute("dsp_1", IdentifierFactor::Totp("123456".into())).await.unwrap();
    assert_eq!(mock.calls("POST /v1/client/identifiers/disputes/dsp_1/restore").await[0].body, json!({ "totp": "123456" }));
}

// ---------------------------------------------------------------------------------------------
// server: the `req` claim
// ---------------------------------------------------------------------------------------------

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn sign_ed(key: &SigningKey, header: &Value, payload: &Value) -> String {
    let input = format!("{}.{}", B64.encode(serde_json::to_vec(header).unwrap()), B64.encode(serde_json::to_vec(payload).unwrap()));
    format!("{input}.{}", B64.encode(key.sign(input.as_bytes()).to_bytes()))
}

#[tokio::test]
async fn verify_token_rejects_a_token_with_pending_requirements() {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = SigningKey::from_bytes(&seed);
    let jwks = json!({ "keys": [
        { "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "eu-v1", "x": B64.encode(key.verifying_key().to_bytes()), "use": "sig" },
    ]});
    let opts = VerifyOptions::default().keys(StaticKeySource::from_jwks(&jwks.to_string()).unwrap()).application_id("app_1");
    let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": "eu-v1" });
    let n = now();
    let mut claims = json!({
        "iss": "https://api.foxlogin.app", "sub": "usr_eu_1", "iat": n, "exp": n + 600,
        "rgn": "EU", "app": "app_1", "sid": "ses_1", "labels": {}, "amr": ["pwd"],
        "phone_number": "+905321234567", "phone_number_verified": true, "preferred_username": "ece",
    });

    let ok = foxlogin::verify_token(&sign_ed(&key, &header, &claims), &opts).await.unwrap();
    assert_eq!(ok.email, None);
    assert_eq!(ok.phone_number.as_deref(), Some("+905321234567"));
    assert_eq!(ok.phone_number_verified, Some(true));
    assert_eq!(ok.preferred_username.as_deref(), Some("ece"));
    assert!(ok.req.is_empty());

    claims["req"] = json!([]);
    assert!(foxlogin::verify_token(&sign_ed(&key, &header, &claims), &opts).await.is_ok(), "an empty req is fine");

    claims["req"] = json!(["data_required"]);
    let e = foxlogin::verify_token(&sign_ed(&key, &header, &claims), &opts).await.unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (403, error_codes::REQUIREMENTS_PENDING));
    assert_eq!(e.details_strings("requirements"), vec!["data_required"]);
}

// ---------------------------------------------------------------------------------------------
// management: users, labels, identifiers, links
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn create_user_sends_only_the_identifiers_given() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("POST /v1/applications/app_1/users", 201, phone_user("usr_eu_1")).await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();
    let user = admin
        .create_user(
            "app_1",
            CreateUserInput { phone: Some("+905321234567".into()), phone_verified: true, country: "TR".into(), ..Default::default() },
        )
        .await
        .unwrap();
    assert_eq!(user.email, None);
    let body = &mock.calls("POST /v1/applications/app_1/users").await[0].body;
    assert_eq!(body["phone"], "+905321234567");
    assert_eq!(body["phone_verified"], true);
    assert!(body.get("email").is_none());
    assert!(body.get("username").is_none());
}

/// Guests are ordinary username accounts your server creates: username, password and country,
/// no email or phone.
#[tokio::test]
async fn create_user_with_username_password_and_country_only() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("POST /v1/applications/app_1/users", 201, phone_user("usr_eu_1")).await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();
    admin
        .create_user(
            "app_1",
            CreateUserInput {
                username: Some("player_42".into()),
                password: Some("s3cret-pw".into()),
                country: "TR".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let body = &mock.calls("POST /v1/applications/app_1/users").await[0].body;
    assert_eq!(body["username"], "player_42");
    assert_eq!(body["password"], "s3cret-pw");
    assert_eq!(body["country"], "TR");
    assert!(body.get("email").is_none());
    assert!(body.get("phone").is_none());
    assert!(body.get("phone_verified").is_none());
}

#[tokio::test]
async fn list_users_sends_its_filters_as_query_parameters() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on(
        "GET /v1/applications/app_1/users",
        200,
        json!({ "data": [phone_user("usr_eu_1")], "has_more": true, "next_cursor": "c2", "total": 3, "partial": true, "regions_unavailable": ["TR"] }),
    )
    .await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();
    let page = admin
        .list_users(
            "app_1",
            ListUsersInput {
                email_verified: Some(false),
                phone_verified: Some(false),
                labels: vec!["plan:pro".into(), "team:a".into()],
                count: true,
                limit: Some(50),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.data[0].email, None);
    assert!(page.has_more && page.partial);
    assert_eq!(page.next_cursor.as_deref(), Some("c2"));
    assert_eq!(page.total, Some(3));
    assert_eq!(page.regions_unavailable, vec!["TR"]);
    let query = mock.calls("GET /v1/applications/app_1/users").await[0].query.clone().unwrap();
    for part in ["email_verified=false", "phone_verified=false", "count=true", "limit=50", "label=plan%3Apro", "label=team%3Aa"] {
        assert!(query.split('&').any(|p| p == part), "{part} in {query}");
    }
    assert!(!query.contains("status="));
}

#[tokio::test]
async fn set_labels_replaces_a_users_labels() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on("PUT /v1/applications/app_1/users/usr_1/labels", 200, json!({ "plan": "pro", "teams": ["a", "b"] })).await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();
    let mut labels = Labels::new();
    labels.insert("plan".into(), LabelValue::from("pro"));
    labels.insert("teams".into(), LabelValue::from(vec!["a", "b"]));
    let stored = admin.set_labels("app_1", "usr_1", &labels).await.unwrap();
    assert_eq!(stored, labels);
    assert_eq!(mock.calls("PUT /v1/applications/app_1/users/usr_1/labels").await[0].body, json!({ "plan": "pro", "teams": ["a", "b"] }));

    // a user holding them is read too
    mock.on("PUT /v1/applications/app_1/users/usr_1/labels", 200, json!({ "id": "usr_1", "labels": { "plan": "pro" } })).await;
    let stored = admin.set_labels("app_1", "usr_1", &Labels::new()).await.unwrap();
    assert_eq!(stored.len(), 1);
}

#[tokio::test]
async fn owner_identifier_calls_apply_or_request_approval() {
    let mock = Mock::default();
    let base = mock.start().await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();
    let path = "/v1/applications/app_1/users/usr_1/identifiers";

    mock.on(&format!("GET {path}"), 200, json!({ "data": phone_user("usr_1")["identifiers"].clone() })).await;
    assert_eq!(admin.list_user_identifiers("app_1", "usr_1").await.unwrap().len(), 2);

    mock.on(
        &format!("POST {path}"),
        201,
        json!({ "identifier": { "id": "idn_3", "kind": "email", "value": "e@x.com", "verified": true, "primary": false } }),
    )
    .await;
    let input = || AddIdentifierInput { kind: IdentifierKind::Email, value: "e@x.com".into(), verified: Some(true), primary: None };
    let IdentifierWriteResult::Applied(applied) = admin.add_user_identifier("app_1", "usr_1", input()).await.unwrap() else {
        panic!("applied expected")
    };
    assert_eq!(applied.identifier.unwrap().id, "idn_3");
    assert_eq!(mock.calls(&format!("POST {path}")).await[0].body, json!({ "kind": "email", "value": "e@x.com", "verified": true }));

    mock.on(
        &format!("POST {path}"),
        202,
        json!({ "status": "approval_requested", "request": { "id": "apr_1", "status": "pending", "action": "identifier.add" } }),
    )
    .await;
    let IdentifierWriteResult::ApprovalRequested(req) = admin.add_user_identifier("app_1", "usr_1", input()).await.unwrap() else {
        panic!("approval expected")
    };
    assert_eq!((req.id.as_str(), req.status.as_str()), ("apr_1", "pending"));
    assert_eq!(req.extra["action"], "identifier.add");

    mock.on(&format!("DELETE {path}/idn_3"), 204, json!(null)).await;
    assert!(matches!(admin.delete_user_identifier("app_1", "usr_1", "idn_3").await.unwrap(), IdentifierWriteResult::Applied(_)));

    mock.on(&format!("DELETE {path}/idn_1"), 422, err("last_identifier", json!({}))).await;
    assert_eq!(admin.delete_user_identifier("app_1", "usr_1", "idn_1").await.unwrap_err().code, error_codes::LAST_IDENTIFIER);

    mock.on("POST /v1/applications/app_1/users/usr_1/unfreeze", 200, phone_user("usr_1")).await;
    let IdentifierWriteResult::Applied(applied) = admin.unfreeze_user("app_1", "usr_1").await.unwrap() else { panic!() };
    assert_eq!(applied.user.unwrap().id, "usr_1");
}

#[tokio::test]
async fn verify_link_checks_a_link_and_reports_stale_ones() {
    let mock = Mock::default();
    let base = mock.start().await;
    mock.on(
        "POST /v1/links/verify",
        200,
        json!({ "valid": true, "user_id": "usr_1", "identifier": { "kind": "email", "value": "a@b.com" } }),
    )
    .await;
    let admin = AdminClient::builder("sk_live_eu_1").base_url(&base).build().unwrap();
    let ok = admin.verify_link("lk_1", VerifyLinkOptions { expect_email: Some("a@b.com".into()), ..Default::default() }).await.unwrap();
    assert!(ok.valid);
    assert_eq!(ok.user_id.as_deref(), Some("usr_1"));
    assert_eq!(ok.identifier.unwrap()["kind"], "email");
    assert_eq!(mock.calls("POST /v1/links/verify").await[0].body, json!({ "token": "lk_1", "expect_email": "a@b.com" }));

    mock.on("POST /v1/links/verify", 410, err("link_stale", json!({}))).await;
    let e = admin.verify_link("lk_1", VerifyLinkOptions::default()).await.unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (410, error_codes::LINK_STALE));
}
