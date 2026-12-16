//! Invitations (cargo feature `invitations`): what an invitation link invites to, and accepting
//! it. Functions that take the core [`FoxLoginFrontend`]. Sending invitations is a server call
//! (`foxlogin::server::FoxLoginServer::create_invitation`).
//!
//! ```no_run
//! # async fn run(fox: &foxlogin::frontend::FoxLoginFrontend) -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::invitations;
//!
//! let info = invitations::lookup_invitation(fox, "fit_eu_abc").await?;
//! # Ok(())
//! # }
//! ```

use super::base::{FoxLoginFrontend, SessionStorage};
use super::steps::check_profile_phone;
use crate::error::Error;
use crate::types::SignInResult;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub use crate::types::InvitationInfo;

/// The payload for [`accept_invitation`]. [`lookup_invitation`] says whether a password is
/// needed.
#[derive(Debug, Clone, Default)]
pub struct AcceptInvitationInput {
    /// The `fit_…` token of the invitation link.
    pub token: String,
    pub password: Option<String>,
    pub name: Option<String>,
    pub profile: Option<BTreeMap<String, Value>>,
}

/// What an invitation link (`fit_…` token) invites to: the application, the email, the country,
/// the fields to fill in and whether a password is needed.
pub async fn lookup_invitation<S: SessionStorage>(fox: &FoxLoginFrontend<S>, token: &str) -> Result<InvitationInfo, Error> {
    let host = fox.host_of_token(token, "fit").await;
    let (info, _) = fox.post_following_region(host, op!("client.invitations.lookup"), &json!({ "token": token })).await?;
    Ok(info)
}

/// Accepts an invitation: creates the account (the email is already verified) and signs in.
pub async fn accept_invitation<S: SessionStorage>(fox: &FoxLoginFrontend<S>, input: AcceptInvitationInput) -> Result<SignInResult, Error> {
    check_profile_phone(input.profile.as_ref())?;
    let mut body = json!({ "token": input.token });
    if let Some(password) = input.password {
        body["password"] = json!(password);
    }
    if let Some(name) = input.name {
        body["name"] = json!(name);
    }
    if let Some(profile) = input.profile {
        body["profile"] = json!(profile);
    }
    let host = fox.host_of_token(&input.token, "fit").await;
    match fox.complete_sign_in(op!("client.invitations.accept"), body.clone(), host).await {
        Err(e) => match fox.wrong_region_host(&e) {
            Some(next) => fox.complete_sign_in(op!("client.invitations.accept"), body, next).await,
            None => Err(e),
        },
        ok => ok,
    }
}
