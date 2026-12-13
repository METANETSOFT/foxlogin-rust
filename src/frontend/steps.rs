//! Core calls added with SDK contract 0.10 (sign-up in steps, password reset by link) and the
//! helpers the feature units share.

use super::base::{invalid_phone, signed_out, FoxLoginFrontend, SessionStorage, SignUpResult};
use crate::error::Error;
use crate::types::{CodeSentResult, Pkce, SignInResult};
use crate::validate::{is_valid_email, normalize_phone};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The payload for [`FoxLoginFrontend::complete_sign_up`]. `name` and `profile` are optional.
#[derive(Debug, Clone, Default)]
pub struct CompleteSignUpInput {
    pub email: String,
    pub code: String,
    pub password: String,
    pub name: Option<String>,
    pub profile: Option<BTreeMap<String, Value>>,
}

/// A random PKCE code verifier (43 characters) and its S256 challenge, for the hosted pages.
pub fn create_pkce() -> Result<Pkce, Error> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| Error::local("random_unavailable", format!("could not read random bytes: {e}")))?;
    let code_verifier = URL_SAFE_NO_PAD.encode(raw);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    Ok(Pkce { code_verifier, code_challenge })
}

/// The region a token names (`prt_tr_…`, `fit_eu_…`), upper case.
pub(crate) fn region_of_token<'a>(token: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = token.strip_prefix(prefix)?.strip_prefix('_')?;
    let (region, _) = rest.split_once('_')?;
    (region.len() == 2 && region.bytes().all(|b| b.is_ascii_lowercase())).then_some(region)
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
    pub(crate) async fn post_following_region<T: serde::de::DeserializeOwned>(&self, host: String, name: &str, body: &Value) -> Result<(T, String), Error> {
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
        Ok(SignUpResult { status: "verification_sent".into() })
    }

    /// Step 2: is the emailed code right? `{status: "code_valid"}`. The code stays usable for
    /// [`FoxLoginFrontend::complete_sign_up`].
    pub async fn check_sign_up_code(&self, email: &str, code: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_for_email(email).await?;
        self.send(&host, op!("client.sign_up.code"), &[], Some(&json!({ "email": email, "code": code })))
            .await
    }

    /// Step 3: creates the account with the code, the password and the profile, and signs in.
    pub async fn complete_sign_up(&self, input: CompleteSignUpInput) -> Result<SignInResult, Error> {
        check_profile_phone(input.profile.as_ref())?;
        let host = self.host_for_email(&input.email).await?;
        let mut body = json!({ "email": input.email, "code": input.code, "password": input.password });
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
    }

    #[test]
    fn pkce_is_s256_of_the_verifier() {
        let p = create_pkce().unwrap();
        assert_eq!(p.code_verifier.len(), 43);
        assert!(p.code_verifier.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert_eq!(p.code_challenge, URL_SAFE_NO_PAD.encode(Sha256::digest(p.code_verifier.as_bytes())));
        assert_ne!(create_pkce().unwrap().code_verifier, p.code_verifier);
    }
}
