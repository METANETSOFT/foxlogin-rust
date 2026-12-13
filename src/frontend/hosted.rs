//! Hosted pages (cargo feature `hosted`): the sign-in, sign-up, password reset and sign-out
//! pages Fox Login hosts for the application, with PKCE. Functions that take the core
//! [`FoxLoginFrontend`].
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::{create_pkce, hosted};
//!
//! let pkce = create_pkce()?;
//! let url = hosted::hosted_sign_in_url(fox, &hosted::HostedSignInUrlInput {
//!     redirect_uri: "https://app.example/callback".into(),
//!     state: "st".into(),
//!     code_challenge: pkce.code_challenge.clone(),
//!     ..Default::default()
//! })?;
//! # Ok(())
//! # }
//! ```

use super::base::{FoxLoginFrontend, SessionStorage};
use super::steps::build_url;
use crate::error::Error;
use crate::types::SignInResult;
use serde_json::json;
use std::collections::HashMap;

/// The input for [`hosted_sign_in_url`].
#[derive(Debug, Clone, Default)]
pub struct HostedSignInUrlInput {
    pub redirect_uri: String,
    /// Returned unchanged; keep it and pass it to [`handle_hosted_redirect`]. Required.
    pub state: String,
    /// From [`create_pkce`](super::create_pkce).
    pub code_challenge: String,
    /// `"en"`, `"tr"` or `"de"`.
    pub locale: Option<String>,
    /// `"sign-in"` (the default), `"sign-up"` or `"reset-password"`.
    pub page: Option<String>,
}

/// What you kept when you sent the browser to a hosted page, for [`handle_hosted_redirect`].
#[derive(Debug, Clone, Default)]
pub struct HostedRedirectInput {
    pub state: String,
    pub code_verifier: String,
    pub redirect_uri: String,
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn invalid_state() -> Error {
    Error::local("invalid_state", "The sign-in did not start in this browser. Start again.").with_status(400)
}

/// The URL of a page Fox Login hosts for the application; redirect the browser to it. The page
/// returns to `redirect_uri` with `code`, `state` and `fox_region`.
pub fn hosted_sign_in_url<S: SessionStorage>(fox: &FoxLoginFrontend<S>, input: &HostedSignInUrlInput) -> Result<String, Error> {
    let page = input.page.as_deref().filter(|p| !p.is_empty()).unwrap_or("sign-in");
    if !matches!(page, "sign-in" | "sign-up" | "reset-password") {
        let mut err = Error::local("invalid_field", "page must be sign-in, sign-up or reset-password.");
        err.details.insert("field".into(), json!("page"));
        return Err(err);
    }
    if input.state.is_empty() {
        return Err(Error::local("invalid_state", "state is required: keep it and compare it on return."));
    }
    let mut query = vec![
        ("publishable_key", fox.key.as_str()),
        ("redirect_uri", input.redirect_uri.as_str()),
        ("state", input.state.as_str()),
        ("code_challenge", input.code_challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    if let Some(locale) = input.locale.as_deref().filter(|l| !l.is_empty()) {
        query.push(("locale", locale));
    }
    let name = match page {
        "sign-up" => op!("hosted.sign_up"),
        "reset-password" => op!("hosted.reset_password"),
        _ => op!("hosted.sign_in"),
    };
    Ok(build_url(&format!("{}{}", fox.host_now(None), fox.path_now(name, &[])?), &query))
}

/// Exchanges the code a hosted page returned for a session, at the region in `fox_region`
/// (`region`). A refusal is `invalid_grant` (400) with `details["reason"]`.
pub async fn exchange_hosted_code<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    code: &str,
    code_verifier: &str,
    redirect_uri: &str,
    region: Option<&str>,
) -> Result<SignInResult, Error> {
    let host = match region.filter(|r| !r.trim().is_empty()) {
        Some(r) => fox.host_of(r).await,
        None => fox.entry_host().await,
    };
    fox.complete_sign_in(
        op!("client.hosted.token"),
        json!({ "code": code, "code_verifier": code_verifier, "redirect_uri": redirect_uri }),
        host,
    )
    .await
}

/// Call on the page a hosted page returns to, with its full URL. Returns `Ok(None)` when the URL
/// carries no `code`; fails with `invalid_state` (400) unless `state` is the one you kept;
/// otherwise exchanges the code at `fox_region` and signs the user in.
pub async fn handle_hosted_redirect<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    url: &str,
    kept: &HostedRedirectInput,
) -> Result<Option<SignInResult>, Error> {
    let u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let Some(code) = q.get("code").filter(|c| !c.is_empty()) else { return Ok(None) };
    let state = q.get("state").map(String::as_str).unwrap_or_default();
    if kept.state.is_empty() || !constant_time_eq(state, &kept.state) {
        return Err(invalid_state());
    }
    let result = exchange_hosted_code(fox, code, &kept.code_verifier, &kept.redirect_uri, q.get("fox_region").map(String::as_str)).await?;
    Ok(Some(result))
}

/// The URL of the hosted sign-out page for the current session, at the user's region.
/// `Ok(None)` when nobody is signed in or the stored session has no id (sessions stored by
/// versions before 0.10).
pub async fn hosted_sign_out_url<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    redirect_uri: &str,
    state: Option<&str>,
    locale: Option<&str>,
) -> Result<Option<String>, Error> {
    fox.ensure_loaded().await;
    let session_id = fox.session.lock().await.as_ref().and_then(|s| s.session_id.clone());
    let Some(session_id) = session_id.filter(|s| !s.is_empty()) else { return Ok(None) };
    let mut query = vec![("publishable_key", fox.key.as_str()), ("redirect_uri", redirect_uri), ("session_id", session_id.as_str())];
    if let Some(state) = state.filter(|s| !s.is_empty()) {
        query.push(("state", state));
    }
    if let Some(locale) = locale.filter(|l| !l.is_empty()) {
        query.push(("locale", locale));
    }
    let (_, path) = fox.route(op!("hosted.sign_out"), &[]).await?;
    Ok(Some(build_url(&format!("{}{path}", fox.session_host().await), &query)))
}
