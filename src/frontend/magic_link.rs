//! Magic links (cargo feature `magic-link`): a sign-in link sent by email, and the page it
//! returns to. Functions that take the core [`FoxLoginFrontend`].
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend, url: &str) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::magic_link;
//!
//! magic_link::send_magic_link(fox, "a@b.com", "https://app.example/callback").await?;
//! // ... on the callback page:
//! if let Some(result) = magic_link::handle_magic_link_redirect(fox, url).await? { /* signed in */ }
//! # Ok(())
//! # }
//! ```

use super::base::{FoxLoginFrontend, SessionStorage};
use crate::error::Error;
use crate::types::{CodeSentResult, SignInResult};
use serde_json::json;
use std::collections::HashMap;

/// Emails a sign-in link. `redirect_uri` is the page of yours the link returns to (one of the
/// application's redirect URLs), with `fox_magic` and `fox_region` in the query:
/// [`handle_magic_link_redirect`] signs in there. Always resolves to `{status: "link_sent"}`.
pub async fn send_magic_link<S: SessionStorage>(fox: &FoxLoginFrontend<S>, email: &str, redirect_uri: &str) -> Result<CodeSentResult, Error> {
    let host = fox.host_for_email(email).await?;
    fox.send(&host, op!("client.sign_in.magic_link"), &[], Some(&json!({ "email": email, "redirect_uri": redirect_uri })))
        .await
}

/// Signs in with the token of a magic link (`fox_magic`), at the region the link names
/// (`fox_region`). [`handle_magic_link_redirect`] does this for you. There is no state check:
/// the link may be opened in another browser than the one that asked for it.
pub async fn sign_in_with_magic_link<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    token: &str,
    region: Option<&str>,
) -> Result<SignInResult, Error> {
    let host = match region.filter(|r| !r.trim().is_empty()) {
        Some(r) => fox.host_of(r).await,
        None => fox.entry_host().await,
    };
    fox.complete_sign_in(op!("client.sign_in.magic_link.verify"), json!({ "token": token }), host).await
}

/// Call on the page a magic link returns to, with its full URL. Returns `Ok(None)` when the URL
/// carries no `fox_magic` (social returns are handled by `social::handle_redirect`); otherwise
/// signs in at `fox_region` like [`sign_in_with_magic_link`].
pub async fn handle_magic_link_redirect<S: SessionStorage>(fox: &FoxLoginFrontend<S>, url: &str) -> Result<Option<SignInResult>, Error> {
    let u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let Some(magic) = q.get("fox_magic").filter(|m| !m.is_empty()) else { return Ok(None) };
    Ok(Some(sign_in_with_magic_link(fox, magic, q.get("fox_region").map(String::as_str)).await?))
}
