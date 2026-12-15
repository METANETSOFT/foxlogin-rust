//! [axum](https://docs.rs/axum) 0.8 integration (cargo feature `axum`): middleware and
//! extractors that verify the Fox Login access token. Not compiled, and axum not depended on,
//! unless the feature is turned on.
//!
//! ```no_run
//! use axum::{middleware::from_fn, routing::get, Json, Router};
//! use foxlogin::axum::{require_auth, require_role, FoxUser};
//! use foxlogin::server::{FoxAuth, VerifyOptions};
//!
//! let auth = FoxAuth::new(VerifyOptions::new().application_id("app_123"));
//! let app: Router = Router::new()
//!     .route("/api/me", get(|FoxUser(user): FoxUser| async move { Json(user.sub) }))
//!     .route("/api/admin", get(|| async { "hi" }).layer(from_fn(require_role("admin"))))
//!     .layer(from_fn(require_auth(auth)));
//! ```
//!
//! The token is read from `Authorization: Bearer …`, else from the `foxlogin_token` cookie.
//! Without a valid token the answer is `401` with `{"error": {"code", "message"}}`; without the
//! role, `403` (`forbidden`).
//!
//! [`FoxUser`] and [`OptionalFoxUser`] read the claims the middleware verified. Without the
//! middleware they verify the token themselves with a [`FoxAuth`] given as an extension
//! (`.layer(axum::Extension(auth))`).

use crate::error::Error;
use crate::server_auth::{error_body, forbidden, has_role, status_of, FoxAuth};
use crate::verify::SessionClaims;
use ::axum::extract::{FromRequestParts, OptionalFromRequestParts, Request};
use ::axum::http::request::Parts;
use ::axum::http::{header, HeaderMap, StatusCode};
use ::axum::middleware::Next;
use ::axum::response::{IntoResponse, Response};
use ::axum::Json;
use std::future::Future;
use std::pin::Pin;

/// The future of the middleware functions.
pub type MiddlewareFuture = Pin<Box<dyn Future<Output = Response> + Send + 'static>>;

/// The verified claims of the request (`FoxUser(claims)`); `401` without a valid token.
#[derive(Debug, Clone)]
pub struct FoxUser(pub SessionClaims);

/// The verified claims, or `None` without a valid token. Never rejects for a missing or
/// invalid token (a key set that cannot be read is still an error, `503`).
#[derive(Debug, Clone)]
pub struct OptionalFoxUser(pub Option<SessionClaims>);

/// What the middleware found, kept in the request's extensions: the claims, or the error that
/// a required sign-in answers with.
#[derive(Clone)]
struct Verified(Result<SessionClaims, Error>);

/// The error answer of the middleware and the extractors: the status of the [`Error`] and
/// `{"error": {"code", "message"}}`.
#[derive(Debug, Clone)]
pub struct AuthRejection(pub Error);

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(status_of(&self.0)).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(error_body(&self.0))).into_response()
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

/// The verification result of a request: the middleware's, else verified with the
/// [`FoxAuth`] extension (and kept for the next extractor).
async fn resolve(parts: &mut Parts) -> Result<SessionClaims, Error> {
    if let Some(Verified(result)) = parts.extensions.get::<Verified>() {
        return result.clone();
    }
    let Some(auth) = parts.extensions.get::<FoxAuth>().cloned() else {
        return Err(Error::local(
            "foxlogin_not_configured",
            "Add foxlogin::axum::require_auth (or optional_auth) or an Extension(FoxAuth) to the router.",
        )
        .with_status(500));
    };
    let result = verify(&auth, &parts.headers).await;
    parts.extensions.insert(Verified(result.clone()));
    result
}

/// Whether the error only means "not signed in" (as opposed to a server-side failure).
fn is_auth_failure(e: &Error) -> bool {
    e.status == 401 || e.status == 403
}

impl<S: Send + Sync> FromRequestParts<S> for FoxUser {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(FoxUser(resolve(parts).await?))
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for FoxUser {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Option<Self>, Self::Rejection> {
        match resolve(parts).await {
            Ok(claims) => Ok(Some(FoxUser(claims))),
            Err(e) if is_auth_failure(&e) => Ok(None),
            Err(e) => Err(AuthRejection(e)),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for OptionalFoxUser {
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = <FoxUser as OptionalFromRequestParts<S>>::from_request_parts(parts, state).await?;
        Ok(OptionalFoxUser(user.map(|FoxUser(c)| c)))
    }
}

fn middleware(auth: FoxAuth, optional: bool) -> impl Fn(Request, Next) -> MiddlewareFuture + Clone + Send + Sync + 'static {
    move |mut req: Request, next: Next| {
        let auth = auth.clone();
        Box::pin(async move {
            let result = verify(&auth, req.headers()).await;
            match &result {
                Err(e) if !optional || !is_auth_failure(e) => return AuthRejection(e.clone()).into_response(),
                Ok(claims) => {
                    req.extensions_mut().insert(claims.clone());
                }
                Err(_) => {}
            }
            req.extensions_mut().insert(auth);
            req.extensions_mut().insert(Verified(result));
            next.run(req).await
        })
    }
}

/// Middleware (for `axum::middleware::from_fn`): answers `401` without a valid token, else
/// keeps the claims for [`FoxUser`] (and as an `Extension<SessionClaims>`) and goes on.
pub fn require_auth(auth: FoxAuth) -> impl Fn(Request, Next) -> MiddlewareFuture + Clone + Send + Sync + 'static {
    middleware(auth, false)
}

/// Middleware (for `axum::middleware::from_fn`): keeps the claims when the token is valid and
/// always goes on; [`OptionalFoxUser`] is then `None` for a signed-out request.
pub fn optional_auth(auth: FoxAuth) -> impl Fn(Request, Next) -> MiddlewareFuture + Clone + Send + Sync + 'static {
    middleware(auth, true)
}

/// Middleware (for `axum::middleware::from_fn`), put inside [`require_auth`] or
/// [`optional_auth`] (or with an `Extension(FoxAuth)`): answers `401` without a valid token
/// and `403` (`forbidden`) unless the claims have `role` (see [`has_role`]).
pub fn require_role(role: impl Into<String>) -> impl Fn(Request, Next) -> MiddlewareFuture + Clone + Send + Sync + 'static {
    let role: std::sync::Arc<str> = role.into().into();
    move |req: Request, next: Next| {
        let role = role.clone();
        Box::pin(async move {
            let (mut parts, body) = req.into_parts();
            let claims = match resolve(&mut parts).await {
                Ok(claims) => claims,
                Err(e) => return AuthRejection(e).into_response(),
            };
            if !has_role(&claims, &role) {
                return AuthRejection(forbidden(&role)).into_response();
            }
            next.run(Request::from_parts(parts, body)).await
        })
    }
}
