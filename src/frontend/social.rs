//! Social sign-in (cargo feature `social`): Google, Microsoft, GitHub and Apple, and the page the
//! provider returns to. Functions that take the core [`FoxLoginFrontend`].
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend, url: &str) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::social;
//!
//! let start = social::google_sign_in_url(fox, "https://app.example/callback", Some("st"), None);
//! // ... the browser comes back to the callback page:
//! if let Some(result) = social::handle_redirect(fox, url, Some("st")).await? { /* signed in or asks */ }
//! # Ok(())
//! # }
//! ```
//!
//! [`handle_redirect`] handles social returns only; a magic link's return is handled by
//! `magic_link::handle_magic_link_redirect` (feature `magic-link`). The all-in-one
//! [`crate::Client::handle_redirect`] does both.

use super::base::{invalid_phone, FoxLoginFrontend, SessionStorage};
use super::steps::build_url;
use crate::error::Error;
use crate::types::SignInResult;
use crate::validate::normalize_phone;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

pub use crate::types::GoogleRedirect;

/// The providers [`oauth_sign_in_url`] accepts.
const PROVIDERS: [&str; 4] = ["google", "microsoft", "github", "apple"];

/// The payload for [`complete_google_sign_up`].
#[derive(Debug, Clone, Default)]
pub struct CompleteGoogleSignUpInput {
    /// `fox_ticket` from the redirect ([`GoogleRedirect::CountryRequired`] /
    /// [`GoogleRedirect::ProfileRequired`]).
    pub ticket: String,
    /// An ISO 3166-1 alpha-2 code; needed unless the redirect carried one.
    pub country: Option<String>,
    /// Values of the application's user fields (the required ones from
    /// [`GoogleRedirect::ProfileRequired`]).
    pub profile: Option<BTreeMap<String, Value>>,
}

/// The input for [`oauth_sign_in_url`].
#[derive(Debug, Clone, Default)]
pub struct OAuthSignInUrlInput {
    /// `"google"`, `"microsoft"`, `"github"` or `"apple"`.
    pub provider: String,
    /// Where the sign-in returns; one of the application's redirect URLs.
    pub redirect_uri: String,
    /// Returned unchanged; keep it in the user's session and pass it to [`handle_redirect`].
    pub state: Option<String>,
    /// The user's country when your application already knows it.
    pub country: Option<String>,
}

/// The URL that starts Google sign-in; redirect the browser to it. `redirect_uri` must be one
/// of the application's redirect URLs. Fox Login picks the Google app itself (its own, or the
/// application's own when set up in the dashboard), so the URL is the same in both modes. Keep
/// `state` in the user's session and compare it on return; `country` is used when Google
/// sign-in creates a new user.
pub fn google_sign_in_url<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    redirect_uri: &str,
    state: Option<&str>,
    country: Option<&str>,
) -> String {
    let path = fox.path_now(op!("oauth.google.start"), &[]).unwrap_or_else(|_| "/v1/oauth/google/start".to_string());
    let mut url = reqwest::Url::parse(&format!("{}{path}", fox.host_now(None)))
        .unwrap_or_else(|_| reqwest::Url::parse("https://invalid.foxlogin.app/v1/oauth/google/start").expect("static URL"));
    {
        let mut query = url.query_pairs_mut();
        query.append_pair("publishable_key", &fox.key).append_pair("redirect_uri", redirect_uri);
        if let Some(state) = state.filter(|s| !s.is_empty()) {
            query.append_pair("state", state);
        }
        if let Some(country) = country.filter(|c| !c.is_empty()) {
            query.append_pair("country", country);
        }
    }
    url.into()
}

/// The URL that starts sign-in with a provider; redirect the browser to it. The return is
/// handled by [`handle_redirect`], the same way for every provider. A provider other than
/// `google`, `microsoft`, `github` and `apple` fails with `invalid_provider` (status 0).
pub fn oauth_sign_in_url<S: SessionStorage>(fox: &FoxLoginFrontend<S>, input: &OAuthSignInUrlInput) -> Result<String, Error> {
    if !PROVIDERS.contains(&input.provider.as_str()) {
        let mut err = Error::local("invalid_provider", "Provider must be one of: google, microsoft, github, apple.");
        err.details.insert("field".into(), json!("provider"));
        return Err(err);
    }
    let mut query = vec![("publishable_key", fox.key.as_str()), ("redirect_uri", input.redirect_uri.as_str())];
    if let Some(state) = input.state.as_deref().filter(|s| !s.is_empty()) {
        query.push(("state", state));
    }
    if let Some(country) = input.country.as_deref().filter(|c| !c.is_empty()) {
        query.push(("country", country));
    }
    let path = fox.path_now(op!("oauth.start"), &[("provider", &input.provider)])?;
    Ok(build_url(&format!("{}{path}", fox.host_now(None)), &query))
}

/// On the redirect URI: exchanges the `fox_code` query parameter for a session, with the same
/// result as [`FoxLoginFrontend::sign_in`]. Pass the `fox_region` query parameter as `region`:
/// the code was issued by the user's region, which may not be the entry one (`None` uses the
/// entry host). [`handle_redirect`] reads the whole redirect URL (codes, new users and errors)
/// and calls this for you.
pub async fn exchange_google_code<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    code: &str,
    region: Option<&str>,
) -> Result<SignInResult, Error> {
    let host = match region.filter(|r| !r.trim().is_empty()) {
        Some(r) => fox.host_of(r).await,
        None => fox.entry_host().await,
    };
    fox.complete_sign_in(op!("client.oauth.token"), json!({ "code": code }), host).await
}

/// Call on the page a social sign-in returns to, with its full URL. Returns `Ok(None)` when the
/// URL is not a social return (no `fox_code`, `fox_status` or `fox_error`; a magic link's
/// `fox_magic` is not handled here). Otherwise it signs in ([`GoogleRedirect::SignIn`]: signed
/// in, `MfaRequired` or `MfaSetupRequired`), or, for a new user, asks first:
/// [`GoogleRedirect::CountryRequired`] (the country) or [`GoogleRedirect::ProfileRequired`]
/// (the application's required fields, plus the country when `country` is `None`). Then call
/// [`complete_google_sign_up`].
///
/// Pass the `state` given to [`google_sign_in_url`] / [`oauth_sign_in_url`] (kept in the
/// user's session) as `expected_state`: a different `state` fails with `invalid_state` (400).
/// A `fox_error` (for example `access_denied`) fails with that code (400).
pub async fn handle_redirect<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    url: &str,
    expected_state: Option<&str>,
) -> Result<Option<GoogleRedirect>, Error> {
    let q = query_of(url)?;
    if !q.contains_key("fox_code") && !q.contains_key("fox_status") && !q.contains_key("fox_error") {
        return Ok(None);
    }
    if let Some(expected) = expected_state.filter(|s| !s.is_empty()) {
        if q.get("state").map(String::as_str) != Some(expected) {
            return Err(Error::local("invalid_state", "The sign-in did not start in this browser. Start again.").with_status(400));
        }
    }
    if let Some(err) = q.get("fox_error").filter(|e| !e.is_empty()) {
        let mut e = Error::local(err, format!("The sign-in did not finish ({err}).")).with_status(400);
        e.retryable = err != "access_denied" && err != "email_not_verified";
        return Err(e);
    }
    let ticket = || q.get("fox_ticket").cloned().unwrap_or_default();
    match q.get("fox_status").map(String::as_str) {
        Some("country_required") => return Ok(Some(GoogleRedirect::CountryRequired { ticket: ticket() })),
        Some("profile_required") => {
            let fields = q
                .get("fox_fields")
                .map(|f| f.split(',').filter(|x| !x.is_empty()).map(str::to_string).collect())
                .unwrap_or_default();
            return Ok(Some(GoogleRedirect::ProfileRequired { ticket: ticket(), fields, country: q.get("fox_country").cloned() }));
        }
        _ => {}
    }
    // The code was issued by the user's region (`fox_region`), which may not be the entry one.
    let code = q.get("fox_code").cloned().unwrap_or_default();
    let result = exchange_google_code(fox, &code, q.get("fox_region").map(String::as_str)).await?;
    Ok(Some(GoogleRedirect::SignIn(result)))
}

/// New social user: creates the account and signs in. `country` is needed unless the redirect
/// carried one; `profile` holds the required fields from [`GoogleRedirect::ProfileRequired`]
/// (and optional ones). A `phone` in `profile` that is not an international number fails with
/// `invalid_field` (status 0) before sending. Field errors from the server (`missing_field`,
/// `invalid_field`, `field_taken`) can be fixed and sent again with the same ticket.
pub async fn complete_google_sign_up<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    input: CompleteGoogleSignUpInput,
) -> Result<SignInResult, Error> {
    if let Some(Value::String(phone)) = input.profile.as_ref().and_then(|p| p.get("phone")) {
        if !phone.trim().is_empty() && normalize_phone(phone).is_none() {
            return Err(invalid_phone());
        }
    }
    let mut body = json!({ "ticket": input.ticket });
    if let Some(country) = input.country {
        body["country"] = json!(country);
    }
    if let Some(profile) = input.profile {
        body["profile"] = json!(profile);
    }
    fox.complete_sign_in(op!("client.oauth.complete"), body, fox.entry_host().await).await
}

fn query_of(url: &str) -> Result<HashMap<String, String>, Error> {
    let u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
    Ok(u.query_pairs().into_owned().collect())
}
