//! [actix-web](https://docs.rs/actix-web) 4 integration (cargo feature `actix-web`): middleware
//! and extractors that verify the Fox Login access token. Not compiled, and actix-web not
//! depended on, unless the feature is turned on.
//!
//! ```no_run
//! use actix_web::{web, App, HttpResponse};
//! use foxlogin::actix_web::{require_auth, require_role, FoxUser};
//! use foxlogin::server::{FoxAuth, VerifyOptions};
//!
//! let auth = FoxAuth::new(VerifyOptions::new().application_id("app_123"));
//! let app = App::new().service(
//!     web::scope("/api")
//!         .wrap(require_auth(auth))
//!         .route("/me", web::get().to(|FoxUser(user): FoxUser| async move { HttpResponse::Ok().json(user.sub) }))
//!         .service(web::resource("/admin").wrap(require_role("admin")).to(|| async { "hi" })),
//! );
//! ```
//!
//! The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie.
//! Without a valid token the answer is `401` with `{"error": {"code", "message"}}`; without the
//! role, `403` (`forbidden`).
//!
//! [`FoxUser`] and [`OptionalFoxUser`] read the claims the middleware verified. Without the
//! middleware they verify the token themselves with a [`FoxAuth`] given as app data
//! (`App::new().app_data(auth)`).

use crate::error::Error;
use crate::server_auth::{error_body, forbidden, has_role, status_of, FoxAuth};
use crate::verify::SessionClaims;
use ::actix_web::body::EitherBody;
use ::actix_web::dev::{forward_ready, Payload, Service, ServiceRequest, ServiceResponse, Transform};
use ::actix_web::http::header::{self, HeaderMap};
use ::actix_web::http::StatusCode;
use ::actix_web::{FromRequest, HttpMessage, HttpRequest, HttpResponse, ResponseError};
use std::fmt;
use std::future::{ready, Future, Ready};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;

/// The verified claims of the request (`FoxUser(claims)`); `401` without a valid token.
#[derive(Debug, Clone)]
pub struct FoxUser(pub SessionClaims);

/// The verified claims, or `None` without a valid token. Never rejects for a missing or
/// invalid token (a key set that cannot be read is still an error, `503`).
#[derive(Debug, Clone)]
pub struct OptionalFoxUser(pub Option<SessionClaims>);

/// What the middleware found, kept in the request's extensions.
#[derive(Clone)]
struct Verified(Result<SessionClaims, Error>);

/// The error answer of the middleware and the extractors: the status of the [`Error`] and
/// `{"error": {"code", "message"}}`.
#[derive(Debug, Clone)]
pub struct AuthRejection(pub Error);

impl fmt::Display for AuthRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl ResponseError for AuthRejection {
    fn status_code(&self) -> StatusCode {
        StatusCode::from_u16(status_of(&self.0)).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    fn error_response(&self) -> HttpResponse {
        HttpResponse::build(self.status_code()).json(error_body(&self.0))
    }
}

impl From<Error> for AuthRejection {
    fn from(e: Error) -> Self {
        AuthRejection(e)
    }
}

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

async fn verify(auth: &FoxAuth, headers: &HeaderMap) -> Result<SessionClaims, Error> {
    auth.authenticate(header_str(headers, header::AUTHORIZATION), header_str(headers, header::COOKIE)).await
}

fn is_auth_failure(e: &Error) -> bool {
    e.status == 401 || e.status == 403
}

fn auth_of(req: &HttpRequest) -> Option<FoxAuth> {
    req.extensions()
        .get::<FoxAuth>()
        .cloned()
        .or_else(|| req.app_data::<FoxAuth>().cloned())
        .or_else(|| req.app_data::<::actix_web::web::Data<FoxAuth>>().map(|d| d.get_ref().clone()))
}

/// The verification result of a request: the middleware's, else verified with the
/// [`FoxAuth`] app data (and kept for the next extractor).
async fn resolve(req: &HttpRequest) -> Result<SessionClaims, Error> {
    if let Some(Verified(result)) = req.extensions().get::<Verified>() {
        return result.clone();
    }
    let Some(auth) = auth_of(req) else {
        return Err(Error::local(
            "foxlogin_not_configured",
            "Wrap the service in foxlogin::actix_web::require_auth (or optional_auth) or give a FoxAuth as app data.",
        )
        .with_status(500));
    };
    let result = verify(&auth, req.headers()).await;
    req.extensions_mut().insert(Verified(result.clone()));
    result
}

type LocalFuture<T> = Pin<Box<dyn Future<Output = T>>>;

impl FromRequest for FoxUser {
    type Error = AuthRejection;
    type Future = LocalFuture<Result<Self, AuthRejection>>;

    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let req = req.clone();
        Box::pin(async move { Ok(FoxUser(resolve(&req).await?)) })
    }
}

impl FromRequest for OptionalFoxUser {
    type Error = AuthRejection;
    type Future = LocalFuture<Result<Self, AuthRejection>>;

    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        let req = req.clone();
        Box::pin(async move {
            match resolve(&req).await {
                Ok(claims) => Ok(OptionalFoxUser(Some(claims))),
                Err(e) if is_auth_failure(&e) => Ok(OptionalFoxUser(None)),
                Err(e) => Err(AuthRejection(e)),
            }
        })
    }
}

#[derive(Clone)]
enum Mode {
    Require(FoxAuth),
    Optional(FoxAuth),
    Role(Arc<str>),
}

/// The middleware of [`require_auth`], [`optional_auth`] and [`require_role`] (for `.wrap`).
#[derive(Clone)]
pub struct FoxAuthMiddleware {
    mode: Mode,
}

/// Middleware: answers `401` without a valid token, else keeps the claims for [`FoxUser`] (and
/// as a `web::ReqData<SessionClaims>`) and goes on.
pub fn require_auth(auth: FoxAuth) -> FoxAuthMiddleware {
    FoxAuthMiddleware { mode: Mode::Require(auth) }
}

/// Middleware: keeps the claims when the token is valid and always goes on; [`OptionalFoxUser`]
/// is then `None` for a signed-out request.
pub fn optional_auth(auth: FoxAuth) -> FoxAuthMiddleware {
    FoxAuthMiddleware { mode: Mode::Optional(auth) }
}

/// Middleware, inside [`require_auth`] or [`optional_auth`] (or with a [`FoxAuth`] as app data):
/// answers `401` without a valid token and `403` (`forbidden`) unless the claims have `role`
/// (see [`has_role`]).
pub fn require_role(role: impl Into<String>) -> FoxAuthMiddleware {
    FoxAuthMiddleware { mode: Mode::Role(role.into().into()) }
}

impl<S, B> Transform<S, ServiceRequest> for FoxAuthMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ::actix_web::Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = ::actix_web::Error;
    type Transform = FoxAuthService<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(FoxAuthService { service: Rc::new(service), mode: self.mode.clone() }))
    }
}

/// The service [`FoxAuthMiddleware`] wraps around the next one.
pub struct FoxAuthService<S> {
    service: Rc<S>,
    mode: Mode,
}

impl<S, B> Service<ServiceRequest> for FoxAuthService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = ::actix_web::Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = ::actix_web::Error;
    type Future = LocalFuture<Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let service = self.service.clone();
        let mode = self.mode.clone();
        Box::pin(async move {
            let reject = |req: ServiceRequest, e: Error| Ok(req.error_response(AuthRejection(e)).map_into_right_body());
            match mode {
                Mode::Require(ref auth) | Mode::Optional(ref auth) => {
                    let optional = matches!(mode, Mode::Optional(_));
                    let result = verify(auth, req.headers()).await;
                    match &result {
                        Err(e) if !optional || !is_auth_failure(e) => return reject(req, e.clone()),
                        Ok(claims) => {
                            req.extensions_mut().insert(claims.clone());
                        }
                        Err(_) => {}
                    }
                    req.extensions_mut().insert(auth.clone());
                    req.extensions_mut().insert(Verified(result));
                    Ok(service.call(req).await?.map_into_left_body())
                }
                Mode::Role(role) => {
                    let result = resolve(req.request()).await;
                    match result {
                        Err(e) => reject(req, e),
                        Ok(claims) if !has_role(&claims, &role) => reject(req, forbidden(&role)),
                        Ok(_) => Ok(service.call(req).await?.map_into_left_body()),
                    }
                }
            }
        })
    }
}
