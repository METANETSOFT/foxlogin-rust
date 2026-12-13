//! SMS sign-in (cargo feature `sms`): a 6-digit code texted to the user's phone signs them in.
//! Functions that take the core [`FoxLoginFrontend`]. SMS as a *second* factor is in the `mfa`
//! module.
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::sms;
//!
//! sms::send_sms_code(fox, "+90 532 123 45 67").await?;
//! let result = sms::sign_in_with_sms(fox, "+90 532 123 45 67", "123456").await?;
//! # Ok(())
//! # }
//! ```

use super::base::{invalid_phone, FoxLoginFrontend, LocateResult, SessionStorage};
use crate::error::Error;
use crate::types::{CodeSentResult, SignInResult};
use crate::validate::normalize_phone;
use serde_json::json;

/// The region host of the user with this phone number: asks `/v1/client/locate` once per number
/// and caches it; the entry host when that fails.
async fn host_for_phone<S: SessionStorage>(fox: &FoxLoginFrontend<S>, phone: &str) -> Result<String, Error> {
    let k = format!("phone:{}", normalize_phone(phone).unwrap_or_else(|| phone.trim().to_string()));
    if let Some(h) = fox.email_hosts.lock().await.get(&k) {
        return Ok(h.clone());
    }
    let entry = fox.entry_host().await;
    let located: Result<LocateResult, Error> = fox.send(&entry, op!("client.locate"), &[], Some(&json!({ "phone": phone }))).await;
    match located {
        Ok(r) => {
            let host = fox.override_or(Some(&r.region), &r.host);
            fox.email_hosts.lock().await.insert(k, host.clone());
            Ok(host)
        }
        Err(e) if e.code == "rate_limited" || e.code == "invalid_publishable_key" => Err(e),
        Err(_) => Ok(entry),
    }
}

/// SMS sign-in, step 1: sends a 6-digit code to the user with this phone number (international
/// format, e.g. `"+905321234567"`; spaces and dashes are fine). Always resolves to
/// `{status: "code_sent"}`, also when no account has the number. A number that can't be
/// international fails with `invalid_field` (status 0) before sending. Needs SMS sign-in turned
/// on for the application.
pub async fn send_sms_code<S: SessionStorage>(fox: &FoxLoginFrontend<S>, phone: &str) -> Result<CodeSentResult, Error> {
    let phone = normalize_phone(phone).ok_or_else(invalid_phone)?;
    let host = host_for_phone(fox, &phone).await?;
    fox.send(&host, op!("client.sign_in.sms"), &[], Some(&json!({ "phone": phone }))).await
}

/// SMS sign-in, step 2: the code from the SMS signs the user in. Resolves like
/// [`FoxLoginFrontend::sign_in`] (a second factor may be needed).
pub async fn sign_in_with_sms<S: SessionStorage>(fox: &FoxLoginFrontend<S>, phone: &str, code: &str) -> Result<SignInResult, Error> {
    let phone = normalize_phone(phone).unwrap_or_else(|| phone.to_string());
    let host = host_for_phone(fox, &phone).await?;
    fox.complete_sign_in(op!("client.sign_in.sms.verify"), json!({ "phone": phone, "code": code }), host).await
}
