//! Passkeys (cargo feature `passkeys`): adding, listing, renaming and removing the signed-in
//! user's passkeys, signing in with one, and a passkey as the second factor. Functions that take
//! the core [`FoxLoginFrontend`].
//!
//! Rust has no WebAuthn prompt. Hand [`PasskeyChallenge::options`] to the browser
//! (`navigator.credentials.create` / `.get` with its `publicKey`) and send the credential's
//! `toJSON()` back as `credential`.
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::passkeys;
//!
//! for key in passkeys::list_passkeys(fox).await? { println!("{}", key.name); }
//! # Ok(())
//! # }
//! ```

use super::base::{FoxLoginFrontend, SessionStorage};
use crate::error::Error;
use crate::types::{Session, SignInResult, User};
use serde_json::{json, Value};

pub use crate::types::{Passkey, PasskeyChallenge};

/// Step 1 of the signed-in user adding a passkey: the creation options.
pub async fn start_passkey_registration<S: SessionStorage>(fox: &FoxLoginFrontend<S>) -> Result<PasskeyChallenge, Error> {
    fox.authed(op!("client.passkeys.register.start"), &[], None).await
}

/// Step 2: the browser's answer. Returns the new passkey.
pub async fn finish_passkey_registration<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    passkey_token: &str,
    credential: Value,
    name: Option<&str>,
) -> Result<Passkey, Error> {
    let mut body = json!({ "passkey_token": passkey_token, "credential": credential });
    if let Some(name) = name.filter(|n| !n.is_empty()) {
        body["name"] = json!(name);
    }
    fox.authed(op!("client.passkeys.register.finish"), &[], Some(&body)).await
}

/// The signed-in user's passkeys. Fails with `signed_out` (401) when nobody is signed in.
pub async fn list_passkeys<S: SessionStorage>(fox: &FoxLoginFrontend<S>) -> Result<Vec<Passkey>, Error> {
    #[derive(serde::Deserialize)]
    struct Listing {
        #[serde(default)]
        data: Vec<Passkey>,
    }
    let listing: Listing = fox.authed(op!("client.passkeys.list"), &[], None).await?;
    Ok(listing.data)
}

/// Renames one of the signed-in user's passkeys.
pub async fn rename_passkey<S: SessionStorage>(fox: &FoxLoginFrontend<S>, id: &str, name: &str) -> Result<Passkey, Error> {
    fox.authed(op!("client.passkeys.update"), &[("passkey_id", id)], Some(&json!({ "name": name }))).await
}

/// Removes one of the signed-in user's passkeys.
pub async fn delete_passkey<S: SessionStorage>(fox: &FoxLoginFrontend<S>, id: &str) -> Result<(), Error> {
    fox.authed_no_content(op!("client.passkeys.delete"), &[("passkey_id", id)], None).await
}

/// Starts a sign-in with a passkey, with no email typed: the request options.
pub async fn start_passkey_sign_in<S: SessionStorage>(fox: &FoxLoginFrontend<S>) -> Result<PasskeyChallenge, Error> {
    fox.send(&fox.entry_host().await, op!("client.sign_in.passkey"), &[], None).await
}

/// Sends the browser's answer and signs the user in.
pub async fn finish_passkey_sign_in<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    passkey_token: &str,
    credential: Value,
) -> Result<SignInResult, Error> {
    fox.complete_sign_in(
        op!("client.sign_in.passkey.verify"),
        json!({ "passkey_token": passkey_token, "credential": credential }),
        fox.entry_host().await,
    )
    .await
}

/// The request options for the user's passkey during a sign-in that returned
/// [`SignInResult::MfaRequired`] with `"passkey"` in `factors`.
pub async fn start_passkey_mfa<S: SessionStorage>(fox: &FoxLoginFrontend<S>, mfa_token: &str) -> Result<PasskeyChallenge, Error> {
    let host = fox.mfa_host(mfa_token).await;
    fox.send(&host, op!("client.sign_in.mfa.passkey"), &[], Some(&json!({ "mfa_token": mfa_token }))).await
}

/// Uses the passkey as the second factor: finishes the sign-in, stores the session and returns
/// the user.
pub async fn finish_passkey_mfa<S: SessionStorage>(
    fox: &FoxLoginFrontend<S>,
    mfa_token: &str,
    passkey_token: &str,
    credential: Value,
) -> Result<User, Error> {
    let host = fox.mfa_host(mfa_token).await;
    let session: Session = fox
        .send(
            &host,
            op!("client.sign_in.mfa.passkey.verify"),
            &[],
            Some(&json!({ "mfa_token": mfa_token, "passkey_token": passkey_token, "credential": credential })),
        )
        .await?;
    fox.mfa_hosts.lock().await.remove(mfa_token);
    fox.save(session.user.clone(), session.token, Some(host)).await?;
    Ok(session.user)
}
