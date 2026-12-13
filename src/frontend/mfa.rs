//! Second factors and step-up (cargo feature `mfa`): TOTP setup / enable / disable, SMS as a
//! second factor, and step-up (the signed-in user confirms it is them). Functions that take the
//! core [`FoxLoginFrontend`]. Finishing a sign-in with a code is in the core:
//! [`FoxLoginFrontend::verify_mfa`] and [`FoxLoginFrontend::verify_mfa_with_factor`].
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::mfa;
//!
//! let setup = mfa::setup_totp(fox, None).await?; // show setup.otpauth_url as a QR code
//! let enabled = mfa::enable_totp(fox, "123456", None).await?;
//! # Ok(())
//! # }
//! ```

use super::base::{invalid_phone, now_unix_ms, signed_out, AuthState, FoxLoginFrontend, SessionStorage, StoredSession};
use crate::error::Error;
use crate::types::{CodeSentResult, SignInResponse};
use crate::validate::normalize_phone;
use serde_json::{json, Value};

pub use crate::types::{SmsMfaEnabled, StepUpResult, TotpEnabled, TotpSetup};

/// The payload for [`step_up`]: the user's password, or a second-factor code (TOTP, recovery
/// or SMS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUpInput {
    Password(String),
    Code(String),
}

/// A 2FA call: with the access token at the account's region, or (during a sign-in) with
/// `mfa_token` in the body, at the host that issued it.
async fn mfa_post<S: SessionStorage, T: serde::de::DeserializeOwned>(
    fox: &FoxLoginFrontend<S>,
    name: &str,
    mut body: Value,
    mfa_token: Option<&str>,
) -> Result<T, Error> {
    if let Some(token) = mfa_token {
        body["mfa_token"] = json!(token);
        let host = fox.mfa_host(token).await;
        return fox.send(&host, name, &[], Some(&body)).await;
    }
    let token = fox.get_token().await?.ok_or_else(signed_out)?;
    fox.at_account_host(name, &[], Some(&body), Some(&token)).await
}

/// [`mfa_post`] for an answer without a body.
async fn mfa_post_no_content<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    name: &str,
    mut body: Value,
    mfa_token: Option<&str>,
) -> Result<(), Error> {
    if let Some(token) = mfa_token {
        body["mfa_token"] = json!(token);
        let host = fox.mfa_host(token).await;
        return fox.send_no_content(&host, name, &[], Some(&body)).await;
    }
    let token = fox.get_token().await?.ok_or_else(signed_out)?;
    fox.at_account_host_no_content(name, &[], Some(&body), Some(&token)).await
}

/// Stores the session an enable call returned with `mfa_token` (the waiting sign-in finishes).
async fn finish_waiting_sign_in<S: SessionStorage>(fox: &FoxLoginFrontend<S>, token: &str, r: Value) -> Result<Option<crate::types::User>, Error> {
    let Ok(response) = serde_json::from_value::<SignInResponse>(r) else { return Ok(None) };
    if matches!(response, SignInResponse::Mfa { .. }) {
        return Ok(None);
    }
    let host = match fox.mfa_hosts.lock().await.remove(token) {
        Some(h) => h,
        None => fox.entry_host().await,
    };
    fox.finish_second_factor(response, host).await.map(Some)
}

/// Starts two-factor setup: returns the secret and an `otpauth://` URL to show as a QR code. For
/// the signed-in user (`None`), or with the `mfa_token` of [`SignInResult::MfaSetupRequired`](crate::SignInResult::MfaSetupRequired)
/// during a sign-in in an application that requires 2FA. Not active until [`enable_totp`].
pub async fn setup_totp<S: SessionStorage>(fox: &FoxLoginFrontend<S>, mfa_token: Option<&str>) -> Result<TotpSetup, Error> {
    mfa_post(fox, op!("client.mfa.totp.setup"), json!({}), mfa_token).await
}

/// Turns 2FA on with the first code from the authenticator app. Returns the one-time recovery
/// codes (empty when the application turned them off) — show them once. With `mfa_token` the
/// waiting sign-in finishes too: the session is stored and `user` is the signed-in user.
pub async fn enable_totp<S: SessionStorage>(fox: &FoxLoginFrontend<S>, code: &str, mfa_token: Option<&str>) -> Result<TotpEnabled, Error> {
    let r: Value = mfa_post(fox, op!("client.mfa.totp.enable"), json!({ "code": code }), mfa_token).await?;
    let recovery_codes = r
        .get("recovery_codes")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .unwrap_or_default();
    let mut user = None;
    if let Some(token) = mfa_token {
        if r.get("access_token").is_some() {
            user = finish_waiting_sign_in(fox, token, r).await?;
        }
    }
    Ok(TotpEnabled { recovery_codes, user })
}

/// Turns 2FA off for the signed-in user; needs a current code (or a recovery code). Fails with
/// `signed_out` (401) when nobody is signed in.
pub async fn disable_totp<S: SessionStorage>(fox: &FoxLoginFrontend<S>, code: &str) -> Result<(), Error> {
    mfa_post_no_content(fox, op!("client.mfa.totp.disable"), json!({ "code": code }), None).await
}

/// Texts the code during a sign-in that returned [`SignInResult::MfaRequired`](crate::SignInResult::MfaRequired) with `"sms"` in
/// `factors`. Then call [`FoxLoginFrontend::verify_mfa_with_factor`] with `"sms"`.
pub async fn send_mfa_sms_code<S: SessionStorage>(fox: &FoxLoginFrontend<S>, mfa_token: &str) -> Result<CodeSentResult, Error> {
    let host = fox.mfa_host(mfa_token).await;
    fox.send(&host, op!("client.sign_in.mfa.sms"), &[], Some(&json!({ "mfa_token": mfa_token }))).await
}

/// Starts SMS two-factor setup: texts a code to `phone`. For the signed-in user (`None`), or
/// with the `mfa_token` of [`SignInResult::MfaSetupRequired`](crate::SignInResult::MfaSetupRequired). A malformed number fails with
/// `invalid_field` (status 0) before anything is sent.
pub async fn setup_sms_mfa<S: SessionStorage>(fox: &FoxLoginFrontend<S>, phone: &str, mfa_token: Option<&str>) -> Result<CodeSentResult, Error> {
    let phone = normalize_phone(phone).ok_or_else(invalid_phone)?;
    mfa_post(fox, op!("client.mfa.sms.setup"), json!({ "phone": phone }), mfa_token).await
}

/// Turns SMS two-factor on with the texted code. With `mfa_token` the waiting sign-in finishes
/// too: the session is stored and `user` is set.
pub async fn enable_sms_mfa<S: SessionStorage>(fox: &FoxLoginFrontend<S>, code: &str, mfa_token: Option<&str>) -> Result<SmsMfaEnabled, Error> {
    let r: Value = mfa_post(fox, op!("client.mfa.sms.enable"), json!({ "code": code }), mfa_token).await?;
    let phone = r.get("phone").and_then(Value::as_str).unwrap_or_default().to_string();
    let mut user = None;
    if let Some(token) = mfa_token {
        if r.get("access_token").is_some() && r.get("user").is_some() {
            user = finish_waiting_sign_in(fox, token, r).await?;
        }
    }
    Ok(SmsMfaEnabled { phone, user })
}

/// Texts a code to the signed-in user's two-factor phone (to remove the factor, or for
/// [`step_up`]).
pub async fn send_sms_mfa_code<S: SessionStorage>(fox: &FoxLoginFrontend<S>) -> Result<CodeSentResult, Error> {
    mfa_post(fox, op!("client.mfa.sms.send"), json!({}), None).await
}

/// Turns SMS two-factor off for the signed-in user; needs a current code.
pub async fn remove_sms_mfa<S: SessionStorage>(fox: &FoxLoginFrontend<S>, code: &str) -> Result<(), Error> {
    mfa_post_no_content(fox, op!("client.mfa.sms.remove"), json!({ "code": code }), None).await
}

/// The signed-in user confirms it is them, with their password or a second-factor code. The
/// stored access token is replaced with a fresh one whose `auth_time` (and `mfa_time`) is now;
/// the refresh token stays. Your backend checks the facts with `require_fresh_auth`.
pub async fn step_up<S: SessionStorage>(fox: &FoxLoginFrontend<S>, input: StepUpInput) -> Result<StepUpResult, Error> {
    let body = match input {
        StepUpInput::Password(p) => json!({ "password": p }),
        StepUpInput::Code(c) => json!({ "code": c }),
    };
    let r: Value = fox.authed(op!("client.step_up"), &[], Some(&body)).await?;
    let access_token = r.get("access_token").and_then(Value::as_str).unwrap_or_default().to_string();
    let expires_in = r.get("expires_in").and_then(Value::as_i64).unwrap_or_default();
    let session_id = r.get("session_id").and_then(Value::as_str).map(str::to_string);
    replace_access(fox, access_token, expires_in, session_id).await?;
    serde_json::from_value(r).map_err(|e| Error::local("invalid_response", format!("could not decode response: {e}")))
}

/// Stores the access token a step-up returned; the refresh token stays.
async fn replace_access<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    access_token: String,
    expires_in: i64,
    session_id: Option<String>,
) -> Result<(), Error> {
    if access_token.is_empty() {
        return Ok(());
    }
    let next: StoredSession = {
        let session = fox.session.lock().await;
        let Some(current) = session.as_ref() else { return Ok(()) };
        let mut next = current.clone();
        next.access_token = access_token;
        next.expires_at_unix_ms = now_unix_ms() + expires_in * 1000;
        if let Some(id) = session_id.filter(|s| !s.is_empty()) {
            next.session_id = Some(id);
        }
        next
    };
    let raw = serde_json::to_string(&next).map_err(|e| Error::local("storage_error", format!("could not encode session: {e}")))?;
    fox.storage.set(&fox.storage_key, &raw).await?;
    let user = next.user.clone();
    *fox.session.lock().await = Some(next);
    fox.emit(AuthState { signed_in: true, user: Some(user) }).await;
    Ok(())
}
