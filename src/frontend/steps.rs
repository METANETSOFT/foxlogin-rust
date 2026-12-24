//! Core calls added with SDK contract 0.10 (sign-up in steps, password reset by link) and the
//! helpers the feature units share.

use super::base::{invalid_phone, local_field_error, signed_out, FoxLoginFrontend, SessionStorage, SignUpResult};
use crate::error::Error;
use crate::types::{CodeSentResult, IdentifierKind, Pkce, SignInResult};
use crate::validate::{is_valid_email, normalize_phone};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The payload for [`FoxLoginFrontend::complete_sign_up`]: the email, phone or sign-in box
/// `identifier` the code went to (with `code`), or only a `username` and the `country` for a
/// username-only sign-up (no code). Everything else is optional.
#[derive(Debug, Clone, Default)]
pub struct CompleteSignUpInput {
    pub email: Option<String>,
    pub phone: Option<String>,
    /// A value typed in the sign-in box (email or phone), when you do not split it yourself.
    pub identifier: Option<String>,
    pub code: Option<String>,
    pub password: Option<String>,
    pub username: Option<String>,
    pub name: Option<String>,
    pub profile: Option<BTreeMap<String, Value>>,
    /// Required for a username-only sign-up.
    pub country: Option<String>,
}

/// A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages and
/// for magic links whose verifier the application keeps itself.
pub fn create_pkce() -> Result<Pkce, Error> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| Error::local("random_unavailable", format!("could not read random bytes: {e}")))?;
    let code_verifier = URL_SAFE_NO_PAD.encode(raw);
    let code_challenge = s256(&code_verifier);
    Ok(Pkce { code_verifier, code_challenge })
}

/// The PKCE S256 challenge of a verifier: base64url (no padding) of its SHA-256.
pub(crate) fn s256(code_verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()))
}

/// The region a token names (`prt_tr_…`, `prt_tr1_…`, `fit_eu_…`), lower case.
pub(crate) fn region_of_token<'a>(token: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = token.strip_prefix(prefix)?.strip_prefix('_')?;
    let (segment, _) = rest.split_once('_')?;
    super::base::region_of_segment(segment)
}

pub(crate) fn check_profile_phone(profile: Option<&BTreeMap<String, Value>>) -> Result<(), Error> {
    if let Some(Value::String(phone)) = profile.and_then(|p| p.get("phone")) {
        if !phone.trim().is_empty() && normalize_phone(phone).is_none() {
            return Err(invalid_phone());
        }
    }
    Ok(())
}

#[allow(dead_code)] // used by some feature units only
pub(crate) fn build_url(base: &str, query: &[(&str, &str)]) -> String {
    let mut url = reqwest::Url::parse(base).unwrap_or_else(|_| reqwest::Url::parse("https://invalid.foxlogin.app/").expect("static URL"));
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in query {
            q.append_pair(k, v);
        }
    }
    url.into()
}

impl<S: SessionStorage> FoxLoginFrontend<S> {
    /// The host of the region a token names, or the entry host.
    pub(crate) async fn host_of_token(&self, token: &str, prefix: &str) -> String {
        match region_of_token(token, prefix) {
            Some(region) => self.host_of(region).await,
            None => self.entry_host().await,
        }
    }

    /// The host to retry at for a 409 `wrong_region` answer.
    pub(crate) fn wrong_region_host(&self, err: &Error) -> Option<String> {
        if err.code != "wrong_region" {
            return None;
        }
        let host = err.details_str("host").filter(|h| !h.is_empty())?;
        Some(self.override_or(err.details_str("region"), host))
    }

    /// Posts, following one `wrong_region` answer. Returns the answer and the host that gave it.
    pub(crate) async fn post_following_region<T: serde::de::DeserializeOwned>(
        &self,
        host: String,
        name: &str,
        body: &Value,
    ) -> Result<(T, String), Error> {
        match self.send(&host, name, &[], Some(body)).await {
            Ok(v) => Ok((v, host)),
            Err(e) => match self.wrong_region_host(&e) {
                Some(next) => {
                    let v = self.send(&next, name, &[], Some(body)).await?;
                    Ok((v, next))
                }
                None => Err(e),
            },
        }
    }

    /// A call for the signed-in user, at the region the account lives in (follows one
    /// `wrong_region` answer).
    #[allow(dead_code)] // used by some feature units only
    pub(crate) async fn authed<T: serde::de::DeserializeOwned>(&self, name: &str, params: &[(&str, &str)], body: Option<&Value>) -> Result<T, Error> {
        let token = self.get_token().await?.ok_or_else(signed_out)?;
        self.at_account_host(name, params, body, Some(&token)).await
    }

    #[allow(dead_code)] // used by some feature units only
    pub(crate) async fn authed_no_content(&self, name: &str, params: &[(&str, &str)], body: Option<&Value>) -> Result<(), Error> {
        let token = self.get_token().await?.ok_or_else(signed_out)?;
        self.at_account_host_no_content(name, params, body, Some(&token)).await
    }

    /// The host that issued an MFA token, else the entry host.
    pub(crate) async fn mfa_host(&self, mfa_token: &str) -> String {
        let known = self.mfa_hosts.lock().await.get(mfa_token).cloned();
        match known {
            Some(host) => host,
            None => self.entry_host().await,
        }
    }

    // ---- sign-up in steps ----

    /// Sign-up in steps, step 1: emails a code to the address. Always resolves to
    /// `{status: "verification_sent"}`. The request goes to the region of `country` (and
    /// follows one `wrong_region` answer). A malformed email fails with `invalid_email`
    /// (status 0) before anything is sent.
    pub async fn start_sign_up(&self, email: &str, country: &str) -> Result<SignUpResult, Error> {
        if !is_valid_email(email) {
            let mut err = Error::local("invalid_email", "Enter a valid email address.");
            err.details.insert("field".into(), json!("email"));
            return Err(err);
        }
        let first = self.host_for_new_account(&self.region_for_country(country).await).await;
        let (_, host): (Value, String) =
            self.post_following_region(first, op!("client.sign_up.start"), &json!({ "email": email, "country": country })).await?;
        self.email_hosts.lock().await.insert(email.trim().to_lowercase(), host);
        Ok(SignUpResult { status: "verification_sent".into(), channel: Some("email".into()) })
    }

    /// [`FoxLoginFrontend::start_sign_up`] for an email **or a phone number** typed in one box:
    /// an email is sent as `email`, a phone (E.164) as `phone` (code by SMS), anything else as
    /// `identifier`. Resolves to `{status: "verification_sent", channel}`.
    pub async fn start_sign_up_with_identifier(&self, identifier: &str, country: &str) -> Result<SignUpResult, Error> {
        let (kind, value) = self.classify_identifier(identifier).await;
        let (mut body, key, channel) = match kind {
            IdentifierKind::Email => (json!({ "email": value }), value.to_lowercase(), "email"),
            IdentifierKind::Phone => (json!({ "phone": value }), format!("phone:{value}"), "phone"),
            _ => (json!({ "identifier": identifier.trim() }), format!("username:{}", value.to_lowercase()), "email"),
        };
        body["country"] = json!(country);
        let first = self.host_for_new_account(&self.region_for_country(country).await).await;
        let (answer, host): (Value, String) = self.post_following_region(first, op!("client.sign_up.start"), &body).await?;
        self.email_hosts.lock().await.insert(key, host);
        let channel = answer.get("channel").and_then(Value::as_str).unwrap_or(channel).to_string();
        Ok(SignUpResult { status: "verification_sent".into(), channel: Some(channel) })
    }

    /// Step 2 for an email or phone typed in one box (see
    /// [`FoxLoginFrontend::start_sign_up_with_identifier`]): `{status: "code_valid"}`.
    pub async fn check_sign_up_code_for_identifier(&self, identifier: &str, code: &str) -> Result<CodeSentResult, Error> {
        let (mut body, host) = self.identifier_body(identifier).await?;
        body["code"] = json!(code);
        self.send(&host, op!("client.sign_up.code"), &[], Some(&body)).await
    }

    /// Step 2: is the emailed code right? `{status: "code_valid"}`. The code stays usable for
    /// [`FoxLoginFrontend::complete_sign_up`].
    pub async fn check_sign_up_code(&self, email: &str, code: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_for_email(email).await?;
        self.send(&host, op!("client.sign_up.code"), &[], Some(&json!({ "email": email, "code": code })))
            .await
    }

    /// Step 3: creates the account with the code, the password and the profile, and signs in.
    /// For a username-only sign-up give `username` and `country` and no code (the request goes
    /// to the region of `country`).
    pub async fn complete_sign_up(&self, input: CompleteSignUpInput) -> Result<SignInResult, Error> {
        check_profile_phone(input.profile.as_ref())?;
        let given = |v: &Option<String>| v.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
        let (mut body, host) = if let Some(email) = given(&input.email) {
            let host = self.host_for_email(&email).await?;
            (json!({ "email": email }), host)
        } else if let Some(phone) = given(&input.phone) {
            let host = self.host_for_phone(&phone).await?;
            (json!({ "phone": phone }), host)
        } else if let Some(identifier) = given(&input.identifier) {
            self.identifier_body(&identifier).await?
        } else {
            let username = given(&input.username).ok_or_else(|| {
                local_field_error("missing_identifier", "email", "Enter an email address, a phone number or a username.")
            })?;
            let host = match given(&input.country) {
                Some(country) => self.host_for_new_account(&self.region_for_country(&country).await).await,
                None => self.host_for_username(&username).await?,
            };
            (json!({}), host)
        };
        if let Some(code) = given(&input.code) {
            body["code"] = json!(code);
        }
        if let Some(password) = input.password.filter(|p| !p.is_empty()) {
            body["password"] = json!(password);
        }
        if let Some(username) = given(&input.username) {
            body["username"] = json!(username);
        }
        if let Some(country) = given(&input.country) {
            body["country"] = json!(country);
        }
        if let Some(name) = input.name {
            body["name"] = json!(name);
        }
        if let Some(profile) = input.profile {
            body["profile"] = json!(profile);
        }
        self.complete_sign_in(op!("client.sign_up.complete"), body, host).await
    }

    // ---- password reset by link ----

    /// Whether the token of a password reset link (`prt_…`) is still usable:
    /// `{status: "valid"}`. It is sent to the region the token names.
    pub async fn check_password_reset_link(&self, token: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_of_token(token, "prt").await;
        self.send(&host, op!("client.password_reset.link.check"), &[], Some(&json!({ "token": token })))
            .await
    }

    /// Sets the new password with the token of a reset link, ends all other sessions and signs
    /// in.
    pub async fn confirm_password_reset_link(&self, token: &str, password: &str) -> Result<SignInResult, Error> {
        let host = self.host_of_token(token, "prt").await;
        self.complete_sign_in(op!("client.password_reset.link.confirm"), json!({ "token": token, "password": password }), host)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_of_token_reads_the_prefix() {
        assert_eq!(region_of_token("prt_tr_abc", "prt"), Some("tr"));
        assert_eq!(region_of_token("fit_eu_x_y", "fit"), Some("eu"));
        assert_eq!(region_of_token("prt_abc", "prt"), None);
        assert_eq!(region_of_token("fit_tr_abc", "prt"), None);
        // Newer servers add a cell number after the region.
        assert_eq!(region_of_token("prt_tr1_abc", "prt"), Some("tr"));
        assert_eq!(region_of_token("fit_eu12_x", "fit"), Some("eu"));
        assert_eq!(region_of_token("prt_t1_abc", "prt"), None);
        assert_eq!(region_of_token("prt_eux_abc", "prt"), None);
    }

    #[test]
    fn pkce_is_s256_of_the_verifier() {
        let p = create_pkce().unwrap();
        assert_eq!(p.code_verifier.len(), 43);
        assert!(p.code_verifier.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(p.code_challenge, URL_SAFE_NO_PAD.encode(Sha256::digest(p.code_verifier.as_bytes())));
        assert_ne!(create_pkce().unwrap().code_verifier, p.code_verifier);
    }

    #[test]
    fn s256_matches_rfc_7636_appendix_b() {
        assert_eq!(s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }
}
