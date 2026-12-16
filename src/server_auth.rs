//! Reading and verifying the access token of an incoming request: the framework-free core of the
//! web framework integrations ([`crate::axum`], [`crate::actix_web`]), usable on its own with any
//! other server.

use crate::error::Error;
use crate::verify::{verify_token, JwksKeySource, SessionClaims, StaticKeySource, VerifyOptions};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// The cookie the access token is read from when a request has no `Authorization: Bearer`
/// header.
pub const DEFAULT_COOKIE: &str = "foxlogin_token";

/// A boxed `Send` future, returned by [`TokenVerifier::verify`].
pub type VerifyFuture<'a> = Pin<Box<dyn Future<Output = Result<SessionClaims, Error>> + Send + 'a>>;

/// Verifies an access token. Implemented for [`VerifyOptions`] with the built-in key sources
/// ([`JwksKeySource`], the default, and [`StaticKeySource`] for tests); implement it to check
/// tokens some other way.
pub trait TokenVerifier: Send + Sync + 'static {
    /// The token's claims, or the error to answer with.
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a>;
}

impl TokenVerifier for VerifyOptions<JwksKeySource> {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        Box::pin(verify_token(token, self))
    }
}

impl TokenVerifier for VerifyOptions<StaticKeySource> {
    fn verify<'a>(&'a self, token: &'a str) -> VerifyFuture<'a> {
        Box::pin(verify_token(token, self))
    }
}

/// How a server reads and checks the Fox Login access token of a request: the
/// [`VerifyOptions`] (or another [`TokenVerifier`]) and the cookie to fall back to. Cheap to
/// clone (an `Arc`), so give one to every route.
///
/// ```no_run
/// # async fn run(authorization: Option<&str>, cookie: Option<&str>) -> Result<(), foxlogin::Error> {
/// use foxlogin::server::{FoxAuth, VerifyOptions};
///
/// let auth = FoxAuth::new(VerifyOptions::new().application_id("app_123"));
/// let claims = auth.authenticate(authorization, cookie).await?; // 401 without a valid token
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct FoxAuth {
    verifier: Arc<dyn TokenVerifier>,
    cookie: Option<Arc<str>>,
}

impl std::fmt::Debug for FoxAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FoxAuth").field("cookie", &self.cookie).finish_non_exhaustive()
    }
}

impl FoxAuth {
    /// Verifies tokens with `verifier` (usually [`VerifyOptions`], with its
    /// `application_id`) and reads them from `Authorization: Bearer …`, else from the
    /// `foxlogin_token` cookie.
    pub fn new(verifier: impl TokenVerifier) -> Self {
        Self { verifier: Arc::new(verifier), cookie: Some(DEFAULT_COOKIE.into()) }
    }

    /// The cookie to read the token from when there is no `Authorization` header; `None` reads
    /// the header only. Default [`DEFAULT_COOKIE`].
    pub fn cookie_name(mut self, name: Option<&str>) -> Self {
        self.cookie = name.map(Into::into);
        self
    }

    /// The access token of a request, from the values of its `Authorization` and `Cookie`
    /// headers: the bearer token first, then the cookie.
    pub fn token_of(&self, authorization: Option<&str>, cookie: Option<&str>) -> Option<String> {
        if let Some(t) = bearer_of(authorization) {
            return Some(t.to_string());
        }
        cookie_of(cookie?, self.cookie.as_deref()?)
    }

    /// The verified claims of a request's token. The error carries the status to answer with:
    /// 401 (`signed_out` without a token, `invalid_token`, `wrong_application`, …), 403
    /// (`requirements_pending`), or 503 when the key set could not be read.
    pub async fn authenticate(&self, authorization: Option<&str>, cookie: Option<&str>) -> Result<SessionClaims, Error> {
        let Some(token) = self.token_of(authorization, cookie) else {
            return Err(signed_out());
        };
        self.verifier.verify(&token).await.map_err(|mut e| {
            if e.status != 401 && e.status != 403 {
                // the key set could not be read: not the user's fault
                e.status = 503;
                e.retryable = true;
            }
            e
        })
    }
}

/// Whether the claims carry `role` in their `roles` or `role` label (a string or a list of
/// strings). Labels are set by your backend with the Management API; users cannot pick them.
pub fn has_role(claims: &SessionClaims, role: &str) -> bool {
    ["roles", "role"].iter().any(|key| claims.labels.get(*key).is_some_and(|v| v.contains(role)))
}

/// `401 signed_out`: the request has no token.
pub(crate) fn signed_out() -> Error {
    Error::local("signed_out", "Sign in first.").with_status(401)
}

/// `403 forbidden`: the user lacks the role.
#[cfg(any(feature = "axum", feature = "actix-web"))]
pub(crate) fn forbidden(role: &str) -> Error {
    Error::local("forbidden", format!("This needs the {role:?} role.")).with_status(403)
}

/// The JSON body of an error answer, in the shape of Fox Login's own errors:
/// `{"error": {"code", "message"}}`.
#[cfg(any(feature = "axum", feature = "actix-web"))]
pub(crate) fn error_body(e: &Error) -> serde_json::Value {
    serde_json::json!({ "error": { "code": e.code, "message": e.message } })
}

/// The status of an error answer (500 for an error without one).
#[cfg(any(feature = "axum", feature = "actix-web"))]
pub(crate) fn status_of(e: &Error) -> u16 {
    if (400..600).contains(&e.status) {
        e.status
    } else {
        500
    }
}

/// The token of `Authorization: Bearer <token>`.
fn bearer_of(header: Option<&str>) -> Option<&str> {
    let header = header?.trim();
    let (scheme, rest) = header.split_once([' ', '\t'])?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    let body = token.trim_end_matches('=');
    let ok = !body.is_empty() && body.chars().all(|c| c.is_ascii_alphanumeric() || "-._~+/".contains(c));
    ok.then_some(token)
}

/// The value of one cookie of a `Cookie` header, percent-decoded.
fn cookie_of(header: &str, name: &str) -> Option<String> {
    for part in header.split(';') {
        let Some((k, v)) = part.split_once('=') else { continue };
        if k.trim() != name {
            continue;
        }
        let v = v.trim();
        let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v);
        return percent_decode(v).filter(|v| !v.is_empty());
    }
    None
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_bearer_header_then_the_cookie() {
        let auth = FoxAuth::new(VerifyOptions::new().application_id("app"));
        assert_eq!(auth.token_of(Some("Bearer a.b.c"), Some("foxlogin_token=x.y.z")).as_deref(), Some("a.b.c"));
        assert_eq!(auth.token_of(Some("bearer  a.b.c "), None).as_deref(), Some("a.b.c"));
        assert_eq!(auth.token_of(Some("Basic abc"), Some("a=1; foxlogin_token=x.y%2Ez")).as_deref(), Some("x.y.z"));
        assert_eq!(auth.token_of(None, Some("foxlogin_token=\"q\"")).as_deref(), Some("q"));
        assert_eq!(auth.token_of(Some("Bearer a b"), None), None);
        assert_eq!(auth.token_of(None, Some("foxlogin_token=")), None);
        assert_eq!(auth.token_of(None, Some("foxlogin_token=%zz")), None);
        let header_only = auth.cookie_name(None);
        assert_eq!(header_only.token_of(None, Some("foxlogin_token=x.y.z")), None);
    }
}
