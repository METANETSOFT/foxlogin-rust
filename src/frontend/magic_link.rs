//! Magic links (cargo feature `magic-link`): a sign-in link sent by email, the page it returns
//! to, and the six-digit code of the same email for another device. Functions that take the core
//! [`FoxLoginFrontend`].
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
//!
//! A link works once, for 15 minutes, and only where it was asked for: [`send_magic_link`] makes a
//! PKCE verifier (S256), keeps it in the client's [`SessionStorage`] and sends its challenge; the
//! other calls send the verifier. So the client that handles the return must have the storage of
//! the client that asked. With the default in-memory storage that is the same client.
//!
//! A web backend that serves many visitors keeps the verifier itself, one per visitor:
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend, url: &str) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::{create_pkce, magic_link};
//!
//! let pkce = create_pkce()?; // keep pkce.code_verifier in the visitor's own server-side session
//! magic_link::send_magic_link_with_challenge(fox, "a@b.com", "https://app.example/callback", &pkce.code_challenge).await?;
//! // ... on the callback page, with the verifier from that session:
//! magic_link::handle_magic_link_redirect_with_verifier(fox, url, &pkce.code_verifier).await?;
//! # Ok(())
//! # }
//! ```

use super::base::{now_unix_ms, FoxLoginFrontend, SessionStorage};
use super::steps::{create_pkce, s256};
use crate::error::{error_codes, Error};
use crate::types::{CodeSentResult, SignInResult};
use serde_json::json;
use std::collections::HashMap;

/// How long the verifier is kept after the last request: as long as a link works.
const LIFE_MS: i64 = 15 * 60_000;

/// The stored verifier, under `<storage key>:magic`. No `Debug`: it is a secret.
#[derive(serde::Serialize, serde::Deserialize)]
struct Kept {
    v: String,
    /// Unix milliseconds of the last request.
    at: i64,
}

fn magic_key<S: SessionStorage>(fox: &FoxLoginFrontend<S>) -> String {
    format!("{}:magic", fox.storage_key)
}

/// The live verifier of the links this client asked for; `None` when there is none (missing,
/// malformed or expired).
async fn stored_verifier<S: SessionStorage>(fox: &FoxLoginFrontend<S>) -> Result<Option<String>, Error> {
    let raw = fox.storage.get(&magic_key(fox)).await?;
    Ok(raw
        .and_then(|raw| serde_json::from_str::<Kept>(&raw).ok())
        .filter(|k| !k.v.is_empty() && now_unix_ms().saturating_sub(k.at) < LIFE_MS)
        .map(|k| k.v))
}

/// The challenge of the stored verifier, making one when there is none. The 15 minutes start
/// again. A verifier that is still live is kept, so an earlier link still works.
async fn start_stored<S: SessionStorage>(fox: &FoxLoginFrontend<S>) -> Result<String, Error> {
    let _gate = fox.magic_link_gate.lock().await;
    let v = match stored_verifier(fox).await? {
        Some(v) => v,
        None => create_pkce()?.code_verifier,
    };
    let challenge = s256(&v);
    let raw = serde_json::to_string(&Kept { v, at: now_unix_ms() })
        .map_err(|_| Error::local("storage_error", "could not encode the magic-link verifier"))?;
    fox.storage.set(&magic_key(fox), &raw).await?;
    Ok(challenge)
}

/// Removes the stored verifier after a sign-in. A storage error is ignored: the sign-in is done,
/// and the verifier is of no use for a used link.
async fn forget<S: SessionStorage>(fox: &FoxLoginFrontend<S>) {
    let _gate = fox.magic_link_gate.lock().await;
    let _ = fox.storage.remove(&magic_key(fox)).await;
}

/// Emails a sign-in link, and in the same email a six-digit code for
/// [`sign_in_with_magic_link_code`]. `redirect_uri` is the page of yours the link returns to (one
/// of the application's redirect URLs), with `fox_magic` and `fox_region` in the query:
/// [`handle_magic_link_redirect`] signs in there. Always resolves to `{status: "link_sent"}`.
///
/// Keeps a PKCE verifier in the client's storage for 15 minutes; asking again keeps the same
/// verifier, so an earlier link still works. Do not share one client between several visitors this
/// way: see [`send_magic_link_with_challenge`].
pub async fn send_magic_link<S: SessionStorage>(fox: &FoxLoginFrontend<S>, email: &str, redirect_uri: &str) -> Result<CodeSentResult, Error> {
    let host = fox.host_for_email(email).await?;
    let challenge = start_stored(fox).await?;
    request_link(fox, &host, email, redirect_uri, &challenge).await
}

/// [`send_magic_link`] for an application that keeps the verifier itself (see
/// [`create_pkce`](super::create_pkce)): sends `code_challenge` and stores nothing. Pass the
/// verifier to [`handle_magic_link_redirect_with_verifier`],
/// [`sign_in_with_magic_link_with_verifier`] or [`sign_in_with_magic_link_code_with_verifier`].
pub async fn send_magic_link_with_challenge<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    email: &str,
    redirect_uri: &str,
    code_challenge: &str,
) -> Result<CodeSentResult, Error> {
    let host = fox.host_for_email(email).await?;
    request_link(fox, &host, email, redirect_uri, code_challenge).await
}

async fn request_link<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    host: &str,
    email: &str,
    redirect_uri: &str,
    code_challenge: &str,
) -> Result<CodeSentResult, Error> {
    let body = json!({ "email": email, "redirect_uri": redirect_uri, "code_challenge": code_challenge });
    fox.send(host, op!("client.sign_in.magic_link"), &[], Some(&body)).await
}

/// Signs in with the token of a magic link (`fox_magic`), at the region the link names
/// (`fox_region`), with the verifier [`send_magic_link`] stored. [`handle_magic_link_redirect`]
/// does this for you. A client that did not ask for the link gets an [`Error`] with code
/// `link_other_browser` ([`error_codes::LINK_OTHER_BROWSER`]): nobody is signed in and the link
/// stays usable. The stored verifier is removed when the sign-in succeeds, also when a second
/// factor is still needed.
pub async fn sign_in_with_magic_link<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    token: &str,
    region: Option<&str>,
) -> Result<SignInResult, Error> {
    let verifier = stored_verifier(fox).await?;
    let result = verify_link(fox, token, region, verifier.as_deref()).await?;
    forget(fox).await;
    Ok(result)
}

/// [`sign_in_with_magic_link`] with a verifier the application kept itself: the one whose
/// challenge was given to [`send_magic_link_with_challenge`].
pub async fn sign_in_with_magic_link_with_verifier<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    token: &str,
    region: Option<&str>,
    code_verifier: &str,
) -> Result<SignInResult, Error> {
    verify_link(fox, token, region, Some(code_verifier)).await
}

async fn verify_link<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    token: &str,
    region: Option<&str>,
    code_verifier: Option<&str>,
) -> Result<SignInResult, Error> {
    let host = match region.filter(|r| !r.trim().is_empty()) {
        Some(r) => fox.host_of(r).await,
        None => fox.entry_host().await,
    };
    let body = match code_verifier {
        Some(v) => json!({ "token": token, "code_verifier": v }),
        None => json!({ "token": token }),
    };
    fox.complete_sign_in(op!("client.sign_in.magic_link.verify"), body, host).await
}

/// For an email opened on another device: the person types the six-digit code from that email
/// where they asked for the link, and is signed in there. Fails with `magic_link_not_started`
/// (status 0, nothing is sent; [`error_codes::MAGIC_LINK_NOT_STARTED`]) when this client has no
/// live verifier, `invalid_code` for a wrong code and `too_many_wrong_codes` after too many of
/// them (wait `retry_after` seconds; the link itself keeps working).
pub async fn sign_in_with_magic_link_code<S: SessionStorage>(fox: &FoxLoginFrontend<S>, email: &str, code: &str) -> Result<SignInResult, Error> {
    let Some(verifier) = stored_verifier(fox).await? else {
        return Err(Error::local(
            error_codes::MAGIC_LINK_NOT_STARTED,
            "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.",
        ));
    };
    let result = sign_in_with_magic_link_code_with_verifier(fox, email, code, &verifier).await?;
    forget(fox).await;
    Ok(result)
}

/// [`sign_in_with_magic_link_code`] with a verifier the application kept itself: the one whose
/// challenge was given to [`send_magic_link_with_challenge`].
pub async fn sign_in_with_magic_link_code_with_verifier<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    email: &str,
    code: &str,
    code_verifier: &str,
) -> Result<SignInResult, Error> {
    let host = fox.host_for_email(email).await?;
    let body = json!({ "email": email, "code": code, "code_verifier": code_verifier });
    fox.complete_sign_in(op!("client.sign_in.magic_link.code"), body, host).await
}

/// Call on the page a magic link returns to, with its full URL. Returns `Ok(None)` when the URL
/// carries no `fox_magic` (social returns are handled by `social::handle_redirect`); otherwise
/// signs in at `fox_region` like [`sign_in_with_magic_link`]. There is no state to compare: the
/// link only works for the client that asked for it, and fails with `link_other_browser` elsewhere.
pub async fn handle_magic_link_redirect<S: SessionStorage>(fox: &FoxLoginFrontend<S>, url: &str) -> Result<Option<SignInResult>, Error> {
    let Some((token, region)) = link_of(url)? else { return Ok(None) };
    Ok(Some(sign_in_with_magic_link(fox, &token, region.as_deref()).await?))
}

/// [`handle_magic_link_redirect`] with a verifier the application kept itself: the one whose
/// challenge was given to [`send_magic_link_with_challenge`].
pub async fn handle_magic_link_redirect_with_verifier<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    url: &str,
    code_verifier: &str,
) -> Result<Option<SignInResult>, Error> {
    let Some((token, region)) = link_of(url)? else { return Ok(None) };
    Ok(Some(sign_in_with_magic_link_with_verifier(fox, &token, region.as_deref(), code_verifier).await?))
}

/// The `fox_magic` token and `fox_region` of a return URL; `None` without a token.
fn link_of(url: &str) -> Result<Option<(String, Option<String>)>, Error> {
    let u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
    let mut q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    Ok(q.remove("fox_magic").filter(|m| !m.is_empty()).map(|token| (token, q.remove("fox_region"))))
}
