//! `foxlogin::actix_web` (cargo feature `actix-web`): middleware and extractors, run with
//! `actix_web::test`. Tokens are signed with a local Ed25519 key.
#![cfg(feature = "actix-web")]

use actix_web::http::{header, StatusCode};
use actix_web::{test, web, App, HttpResponse};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use foxlogin::actix_web::{optional_auth, require_auth, require_role, FoxUser, OptionalFoxUser};
use foxlogin::server::{FoxAuth, SessionClaims, StaticKeySource, VerifyOptions, ISSUER};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header as JwtHeader};
use serde_json::{json, Value};

fn key() -> SigningKey {
    SigningKey::from_bytes(&[13u8; 32])
}

fn token(app: &str, labels: Value) -> String {
    let der = key().to_pkcs8_der().unwrap();
    let mut header = JwtHeader::new(Algorithm::EdDSA);
    header.kid = Some("k1".into());
    let now = jsonwebtoken::get_current_timestamp() as i64;
    let claims = json!({ "iss": ISSUER, "sub": "usr_eu_1", "rgn": "EU", "app": app, "aud": app, "sid": "ses_1", "labels": labels, "iat": now, "exp": now + 600 });
    encode(&header, &claims, &EncodingKey::from_ed_der(der.as_bytes())).unwrap()
}

fn auth() -> FoxAuth {
    let keys = StaticKeySource::new().with_key("k1", &key().verifying_key().to_bytes());
    FoxAuth::new(VerifyOptions::new().application_id("app_1").keys(keys))
}

async fn me(FoxUser(user): FoxUser) -> HttpResponse {
    HttpResponse::Ok().json(json!({ "sub": user.sub }))
}

async fn guest(OptionalFoxUser(user): OptionalFoxUser) -> HttpResponse {
    HttpResponse::Ok().json(user.map(|c| c.sub).unwrap_or_else(|| "guest".into()))
}

macro_rules! app {
    () => {
        test::init_service(
            App::new().service(
                web::scope("")
                    .wrap(require_auth(auth()))
                    .route("/me", web::get().to(me))
                    .route("/claims", web::get().to(|c: web::ReqData<SessionClaims>| async move { HttpResponse::Ok().json(&c.sub) }))
                    .service(web::resource("/admin").wrap(require_role("admin")).to(|| async { HttpResponse::Ok().json("admin") })),
            ),
        )
        .await
    };
}

async fn send<S, B>(app: &S, auth: Option<String>, cookie: Option<String>, path: &str) -> (StatusCode, Value)
where
    S: actix_web::dev::Service<actix_http::Request, Response = actix_web::dev::ServiceResponse<B>, Error = actix_web::Error>,
    B: actix_web::body::MessageBody,
{
    let mut req = test::TestRequest::get().uri(path);
    if let Some(h) = auth {
        req = req.insert_header((header::AUTHORIZATION, h));
    }
    if let Some(c) = cookie {
        req = req.insert_header((header::COOKIE, c));
    }
    let res = test::call_service(app, req.to_request()).await;
    let status = res.status();
    let bytes = test::read_body(res).await;
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn bearer(t: &str) -> Option<String> {
    Some(format!("Bearer {t}"))
}

#[actix_web::test]
async fn a_valid_token_reaches_the_handler_with_the_claims() {
    let app = app!();
    let t = token("app_1", json!({}));
    assert_eq!(send(&app, bearer(&t), None, "/me").await, (StatusCode::OK, json!({ "sub": "usr_eu_1" })));
    assert_eq!(send(&app, bearer(&t), None, "/claims").await, (StatusCode::OK, json!("usr_eu_1")));
    assert_eq!(send(&app, None, Some(format!("foxlogin_token={t}")), "/me").await.0, StatusCode::OK);
}

#[actix_web::test]
async fn a_missing_or_invalid_token_is_401() {
    let app = app!();
    let (status, body) = send(&app, None, None, "/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, json!({ "error": { "code": "signed_out", "message": "Sign in first." } }));
    let (status, body) = send(&app, bearer("not.a.token"), None, "/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "invalid_token");
    let (status, body) = send(&app, bearer(&token("app_other", json!({}))), None, "/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "wrong_application");
}

#[actix_web::test]
async fn require_role_is_403_without_the_role() {
    let app = app!();
    let (status, body) = send(&app, bearer(&token("app_1", json!({ "roles": ["staff"] }))), None, "/admin").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "forbidden");
    assert_eq!(send(&app, bearer(&token("app_1", json!({ "roles": ["admin"] }))), None, "/admin").await, (StatusCode::OK, json!("admin")));
    assert_eq!(send(&app, None, None, "/admin").await.0, StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn optional_auth_goes_on_signed_out() {
    let app = test::init_service(
        App::new().service(web::scope("").wrap(optional_auth(auth())).route("/", web::get().to(guest)).route("/strict", web::get().to(me))),
    )
    .await;
    assert_eq!(send(&app, None, None, "/").await, (StatusCode::OK, json!("guest")));
    assert_eq!(send(&app, bearer("bad"), None, "/").await, (StatusCode::OK, json!("guest")));
    assert_eq!(send(&app, bearer(&token("app_1", json!({}))), None, "/").await, (StatusCode::OK, json!("usr_eu_1")));
    assert_eq!(send(&app, None, None, "/strict").await.0, StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn the_extractor_works_without_middleware_with_app_data() {
    let app = test::init_service(App::new().app_data(auth()).route("/me", web::get().to(me))).await;
    assert_eq!(send(&app, bearer(&token("app_1", json!({}))), None, "/me").await.0, StatusCode::OK);
    assert_eq!(send(&app, None, None, "/me").await.0, StatusCode::UNAUTHORIZED);
    let bare = test::init_service(App::new().route("/me", web::get().to(me))).await;
    let (status, body) = send(&bare, None, None, "/me").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"]["code"], "foxlogin_not_configured");
}
