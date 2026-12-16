//! The signed-in user manages their own sign-in identifiers (email, phone, username): list,
//! add, change, delete, make primary, and dispute or restore a change. Part of the core client
//! (cargo feature `frontend`).
//!
//! A change runs in steps the server lists in [`IdentifierChange::steps`]. Adding or changing an
//! email or phone: `factor` (an authenticator code, a recovery code or a passkey: never an SMS
//! or email code), then `new_code` (a code sent to the new value once the factor is done).
//! Deleting any identifier, or adding or changing a username: `factor` only. No code goes to
//! the old value: the strong factor proves the account. Without an authenticator app, passkey
//! or recovery codes the server answers `403 strong_factor_required` (`details["factors"]`),
//! except for the first email or phone of an account with no verified channel, or a kind the
//! application requires and the account lacks (then only `new_code`; a username: nothing).
//! Changes started before 2026-12-15 may still carry a legacy `old_code` step (the deprecated
//! [`FoxLoginFrontend::submit_identifier_change_old_code`]).
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::{IdentifierAction, IdentifierChangeInput, IdentifierFactor};
//! use foxlogin::IdentifierKind;
//!
//! let change = fox
//!     .start_identifier_change(IdentifierChangeInput {
//!         action: IdentifierAction::Add,
//!         kind: IdentifierKind::Phone,
//!         value: Some("+905321234567".into()),
//!         ..Default::default()
//!     })
//!     .await?;
//! if change.needs("factor") {
//!     fox.submit_identifier_change_factor(&change.id, IdentifierFactor::Totp("654321".into())).await?;
//! }
//! let done = fox.confirm_identifier_change(&change.id, Some("111222")).await?;
//! # Ok(())
//! # }
//! ```

use super::base::{FoxLoginFrontend, SessionStorage};
use crate::error::Error;
use crate::transport::{call_bytes, decode_optional};
use crate::types::{Identifier, IdentifierKind, PasskeyChallenge, User};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// What a change does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentifierAction {
    /// Adds a value of a kind.
    #[default]
    Add,
    /// Replaces a value (`identifier_id`) with a new one.
    Change,
    /// Removes a value (`identifier_id`).
    Delete,
}

/// The input of [`FoxLoginFrontend::start_identifier_change`].
#[derive(Debug, Clone)]
pub struct IdentifierChangeInput {
    pub action: IdentifierAction,
    pub kind: IdentifierKind,
    /// The value changed or deleted (`change` and `delete`).
    pub identifier_id: Option<String>,
    /// The new value (`add` and `change`).
    pub value: Option<String>,
}

impl Default for IdentifierChangeInput {
    fn default() -> Self {
        Self { action: IdentifierAction::Add, kind: IdentifierKind::Email, identifier_id: None, value: None }
    }
}

/// One step of an identifier change: `"factor"` or `"new_code"`. `"old_code"` is legacy: only
/// changes started before 2026-12-15 carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierChangeStep {
    pub step: String,
    #[serde(default)]
    pub done: bool,
}

/// An identifier change in progress (`change` of the server's answer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierChange {
    pub id: String,
    #[serde(default)]
    pub action: Option<IdentifierAction>,
    #[serde(default)]
    pub kind: Option<IdentifierKind>,
    /// The steps, in order, and whether each is done.
    #[serde(default)]
    pub steps: Vec<IdentifierChangeStep>,
    /// The strong factors the user can use for the `factor` step (`"totp"`, `"passkey"`,
    /// `"recovery_code"`).
    #[serde(default)]
    pub factors: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

impl IdentifierChange {
    /// Whether the change has the step `step` and it is not done yet.
    pub fn needs(&self, step: &str) -> bool {
        self.steps.iter().any(|s| s.step == step && !s.done)
    }
}

/// Which strong factors the user has (`factors` of [`FoxLoginFrontend::list_identifiers`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierFactors {
    #[serde(default)]
    pub totp: bool,
    #[serde(default)]
    pub passkey: bool,
    #[serde(default)]
    pub recovery_codes: bool,
}

/// The answer of [`FoxLoginFrontend::list_identifiers`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierList {
    #[serde(default)]
    pub identifiers: Vec<Identifier>,
    #[serde(default)]
    pub factors: IdentifierFactors,
    /// The identifiers are frozen after a disputed change (`423 identifiers_frozen`).
    #[serde(default)]
    pub frozen: bool,
}

/// The user and their identifiers after a change was applied (confirm, primary, restore).
/// Fields the server does not send are empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierUpdate {
    #[serde(default)]
    pub user: Option<User>,
    #[serde(default)]
    pub identifiers: Vec<Identifier>,
}

/// The strong factor of an identifier change or a dispute restore: an authenticator code, a
/// recovery code, or a passkey (the `passkey_token` of
/// [`FoxLoginFrontend::identifier_change_passkey_options`] and the browser's credential).
#[derive(Debug, Clone, PartialEq)]
pub enum IdentifierFactor {
    Totp(String),
    RecoveryCode(String),
    Passkey { passkey_token: String, credential: Value },
}

impl IdentifierFactor {
    fn body(&self) -> Value {
        match self {
            Self::Totp(code) => json!({ "totp": code }),
            Self::RecoveryCode(code) => json!({ "recovery_code": code }),
            Self::Passkey { passkey_token, credential } => json!({ "passkey_token": passkey_token, "credential": credential }),
        }
    }
}

/// `{"change": {...}}` or a bare change.
fn change_of(answer: Option<Value>) -> Result<Option<IdentifierChange>, Error> {
    let Some(mut v) = answer else { return Ok(None) };
    let inner = match v.get_mut("change") {
        Some(c) => c.take(),
        None => v,
    };
    if inner.get("id").is_none() {
        return Ok(None);
    }
    serde_json::from_value(inner).map(Some).map_err(|e| Error::local("invalid_response", format!("could not decode response: {e}")))
}

impl<S: SessionStorage> FoxLoginFrontend<S> {
    /// The signed-in user's identifiers, which strong factors they have, and whether the
    /// identifiers are frozen (`GET /v1/client/identifiers`). Works with a requirements token
    /// too.
    pub async fn list_identifiers(&self) -> Result<IdentifierList, Error> {
        self.restricted_call(op!("client.identifiers.list"), &[], None).await
    }

    /// Starts adding, changing or deleting an identifier (`POST /v1/client/identifiers/changes`).
    /// Steps: `factor` then `new_code` (email, phone) or `factor` only (delete, username).
    /// Errors: `403
    /// strong_factor_required`, `423 identifiers_frozen`, `409 last_identifier` /
    /// `required_identifier`, `402 plan_limit`, `400 invalid_email` / `invalid_phone` /
    /// `invalid_username`. A value of another account is answered like a free one until the
    /// confirm step (no enumeration). Works with a requirements token (add and verify).
    pub async fn start_identifier_change(&self, input: IdentifierChangeInput) -> Result<IdentifierChange, Error> {
        let mut body = json!({ "action": input.action, "kind": input.kind });
        if let Some(id) = input.identifier_id {
            body["identifier_id"] = json!(id);
        }
        if let Some(value) = input.value {
            body["value"] = json!(value);
        }
        let bytes = self.restricted_call_bytes(op!("client.identifiers.changes.create"), &[], Some(&body)).await?;
        change_of(decode_optional(&bytes)?)?.ok_or_else(|| Error::local("invalid_response", "the answer holds no change"))
    }

    /// The code sent to the old value (the legacy step `old_code`). Returns the change when the
    /// server sends it back.
    #[deprecated(
        note = "the server no longer creates an old_code step; only identifier changes started before 2026-12-15 carry one. New changes run factor then new_code (email, phone) or factor only (delete, username)"
    )]
    pub async fn submit_identifier_change_old_code(&self, change_id: &str, code: &str) -> Result<Option<IdentifierChange>, Error> {
        let bytes = self
            .restricted_call_bytes(op!("client.identifiers.changes.old_code"), &[("change_id", change_id)], Some(&json!({ "code": code })))
            .await?;
        change_of(decode_optional(&bytes)?)
    }

    /// Starts a passkey ceremony for the `factor` step: hand `options` to the browser, then send
    /// the credential with [`IdentifierFactor::Passkey`].
    pub async fn identifier_change_passkey_options(&self, change_id: &str) -> Result<PasskeyChallenge, Error> {
        self.restricted_call(op!("client.identifiers.changes.passkey_options"), &[("change_id", change_id)], Some(&json!({}))).await
    }

    /// The strong factor (step `factor`). Once it is done, the server sends the code to the new
    /// value (email, phone). Returns the change when the server sends it back.
    pub async fn submit_identifier_change_factor(
        &self,
        change_id: &str,
        factor: IdentifierFactor,
    ) -> Result<Option<IdentifierChange>, Error> {
        let bytes =
            self.restricted_call_bytes(op!("client.identifiers.changes.factor"), &[("change_id", change_id)], Some(&factor.body())).await?;
        change_of(decode_optional(&bytes)?)
    }

    /// Applies the change with the code sent to the new value (`None` when the change needs no
    /// code, e.g. a username). Updates the stored user. `409 identifier_taken` when the value
    /// belongs to another account.
    pub async fn confirm_identifier_change(&self, change_id: &str, code: Option<&str>) -> Result<IdentifierUpdate, Error> {
        let body = match code {
            Some(c) => json!({ "code": c }),
            None => json!({}),
        };
        let bytes = self.restricted_call_bytes(op!("client.identifiers.changes.confirm"), &[("change_id", change_id)], Some(&body)).await?;
        self.applied(&bytes).await
    }

    /// Sends the current code of the change again.
    pub async fn resend_identifier_change_code(&self, change_id: &str) -> Result<(), Error> {
        self.restricted_call_bytes(op!("client.identifiers.changes.resend"), &[("change_id", change_id)], Some(&json!({})))
            .await
            .map(|_| ())
    }

    /// Cancels a change in progress.
    pub async fn cancel_identifier_change(&self, change_id: &str) -> Result<(), Error> {
        self.restricted_call_bytes(op!("client.identifiers.changes.cancel"), &[("change_id", change_id)], None).await.map(|_| ())
    }

    /// Makes a verified extra value the primary one of its kind. Updates the stored user when
    /// the server sends it.
    pub async fn make_identifier_primary(&self, identifier_id: &str) -> Result<IdentifierUpdate, Error> {
        let bytes =
            self.restricted_call_bytes(op!("client.identifiers.primary"), &[("identifier_id", identifier_id)], Some(&json!({}))).await?;
        self.applied(&bytes).await
    }

    /// Disputes a change from the link in the notice sent to the old value (no sign-in needed):
    /// the account's identifiers are frozen until the owner restores them. Returns the server's
    /// answer (`None` when empty).
    pub async fn dispute_identifier_change(&self, token: &str) -> Result<Option<Value>, Error> {
        let (method, path) = self.route(op!("client.identifiers.dispute"), &[]).await?;
        let body = json!({ "token": token });
        let host = self.entry_host().await;
        let bytes = match call_bytes(&self.http, method.clone(), &format!("{host}{path}"), &self.post_headers(), Some(&body)).await {
            Ok(b) => b,
            Err(e) => match self.wrong_region_host(&e) {
                Some(next) => call_bytes(&self.http, method, &format!("{next}{path}"), &self.post_headers(), Some(&body)).await?,
                None => return Err(e),
            },
        };
        decode_optional(&bytes)
    }

    /// Restores the old value of a disputed change with a strong factor the user had before the
    /// change, and unfreezes the account. Updates the stored user when the server sends it.
    pub async fn restore_identifier_dispute(&self, dispute_id: &str, factor: IdentifierFactor) -> Result<IdentifierUpdate, Error> {
        let bytes = self
            .restricted_call_bytes(op!("client.identifiers.disputes.restore"), &[("dispute_id", dispute_id)], Some(&factor.body()))
            .await?;
        self.applied(&bytes).await
    }

    async fn applied(&self, bytes: &[u8]) -> Result<IdentifierUpdate, Error> {
        let update: IdentifierUpdate = match decode_optional(bytes)? {
            Some(v) => {
                serde_json::from_value(v).map_err(|e| Error::local("invalid_response", format!("could not decode response: {e}")))?
            }
            None => IdentifierUpdate::default(),
        };
        if let Some(user) = &update.user {
            self.update_stored_user(user.clone()).await?;
        }
        Ok(update)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factor_bodies() {
        assert_eq!(IdentifierFactor::Totp("1".into()).body(), json!({ "totp": "1" }));
        assert_eq!(IdentifierFactor::RecoveryCode("r".into()).body(), json!({ "recovery_code": "r" }));
        assert_eq!(
            IdentifierFactor::Passkey { passkey_token: "pk".into(), credential: json!({ "id": "c" }) }.body(),
            json!({ "passkey_token": "pk", "credential": { "id": "c" } })
        );
    }

    #[test]
    fn change_is_read_wrapped_or_bare() {
        let wrapped = json!({ "change": { "id": "chg_1", "action": "add", "kind": "phone", "steps": [{ "step": "new_code", "done": false }], "factors": [], "expires_at": "2026-12-13T00:10:00Z" } });
        let c = change_of(Some(wrapped)).unwrap().unwrap();
        assert_eq!(c.id, "chg_1");
        assert_eq!(c.kind, Some(IdentifierKind::Phone));
        assert!(c.needs("new_code"));
        assert!(!c.needs("old_code"));
        assert!(change_of(Some(json!({ "status": "ok" }))).unwrap().is_none());
        assert!(change_of(None).unwrap().is_none());
    }
}
