//! The calls added with SDK contract 0.10: sign-up in steps, password reset by link, step-up,
//! invitations, more providers, magic links, SMS as a second factor, passkeys and the hosted
//! pages.

use super::{invalid_phone, signed_out, Client, SessionStorage, SignUpResult, StoredSession};
use crate::error::Error;
use crate::transport::{call_json, call_no_content, post_json};
use crate::types::{
    CodeSentResult, InvitationInfo, Passkey, PasskeyChallenge, Pkce, Session, SignInResult, SmsMfaEnabled, StepUpResult, User,
};
use crate::validate::{is_valid_email, normalize_phone};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The providers [`Client::oauth_sign_in_url`] accepts.
const PROVIDERS: [&str; 4] = ["google", "microsoft", "github", "apple"];

/// The payload for [`Client::complete_sign_up`]. `name` and `profile` are optional.
#[derive(Debug, Clone, Default)]
pub struct CompleteSignUpInput {
    pub email: String,
    pub code: String,
    pub password: String,
    pub name: Option<String>,
    pub profile: Option<BTreeMap<String, Value>>,
}

/// The payload for [`Client::step_up`]: the user's password, or a second-factor code (TOTP,
/// recovery or SMS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepUpInput {
    Password(String),
    Code(String),
}

/// The payload for [`Client::accept_invitation`]. [`Client::lookup_invitation`] says whether a
/// password is needed.
#[derive(Debug, Clone, Default)]
pub struct AcceptInvitationInput {
    /// The `fit_…` token of the invitation link.
    pub token: String,
    pub password: Option<String>,
    pub name: Option<String>,
    pub profile: Option<BTreeMap<String, Value>>,
}

/// The input for [`Client::oauth_sign_in_url`].
#[derive(Debug, Clone, Default)]
pub struct OAuthSignInUrlInput {
    /// `"google"`, `"microsoft"`, `"github"` or `"apple"`.
    pub provider: String,
    /// Where the sign-in returns; one of the application's redirect URLs.
    pub redirect_uri: String,
    /// Returned unchanged; keep it in the user's session and pass it to
    /// [`Client::handle_redirect`].
    pub state: Option<String>,
    /// The user's country when your application already knows it.
    pub country: Option<String>,
}

/// The input for [`Client::hosted_sign_in_url`].
#[derive(Debug, Clone, Default)]
pub struct HostedSignInUrlInput {
    pub redirect_uri: String,
    /// Returned unchanged; keep it and pass it to [`Client::handle_hosted_redirect`]. Required.
    pub state: String,
    /// From [`create_pkce`].
    pub code_challenge: String,
    /// `"en"`, `"tr"` or `"de"`.
    pub locale: Option<String>,
    /// `"sign-in"` (the default), `"sign-up"` or `"reset-password"`.
    pub page: Option<String>,
}

/// What you kept when you sent the browser to a hosted page, for
/// [`Client::handle_hosted_redirect`].
#[derive(Debug, Clone, Default)]
pub struct HostedRedirectInput {
    pub state: String,
    pub code_verifier: String,
    pub redirect_uri: String,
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
fn region_of_token<'a>(token: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = token.strip_prefix(prefix)?.strip_prefix('_')?;
    let (region, _) = rest.split_once('_')?;
    (region.len() == 2 && region.bytes().all(|b| b.is_ascii_lowercase())).then_some(region)
}

fn check_profile_phone(profile: Option<&BTreeMap<String, Value>>) -> Result<(), Error> {
    if let Some(Value::String(phone)) = profile.and_then(|p| p.get("phone")) {
        if !phone.trim().is_empty() && normalize_phone(phone).is_none() {
            return Err(invalid_phone());
        }
    }
    Ok(())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn invalid_state() -> Error {
    Error::local("invalid_state", "The sign-in did not start in this browser. Start again.").with_status(400)
}

fn build_url(base: &str, query: &[(&str, &str)]) -> String {
    let mut url = reqwest::Url::parse(base).unwrap_or_else(|_| reqwest::Url::parse("https://invalid.foxlogin.app/").expect("static URL"));
    {
        let mut q = url.query_pairs_mut();
        for (k, v) in query {
            q.append_pair(k, v);
        }
    }
    url.into()
}

impl<S: SessionStorage> Client<S> {
    /// The host of the region a token names, or the entry host.
    async fn host_of_token(&self, token: &str, prefix: &str) -> String {
        match region_of_token(token, prefix) {
            Some(region) => self.host_of(region).await,
            None => self.base_url.clone(),
        }
    }

    /// The host to retry at for a 409 `wrong_region` answer.
    fn wrong_region_host(&self, err: &Error) -> Option<String> {
        if err.code != "wrong_region" {
            return None;
        }
        let host = err.details_str("host").filter(|h| !h.is_empty())?;
        Some(self.override_or(err.details_str("region"), host))
    }

    /// Posts, following one `wrong_region` answer. Returns the answer and the host that gave it.
    async fn post_following_region<T: serde::de::DeserializeOwned>(&self, host: String, path: &str, body: &Value) -> Result<(T, String), Error> {
        match post_json(&self.http, &format!("{host}{path}"), &self.post_headers(), body).await {
            Ok(v) => Ok((v, host)),
            Err(e) => match self.wrong_region_host(&e) {
                Some(next) => {
                    let v = post_json(&self.http, &format!("{next}{path}"), &self.post_headers(), body).await?;
                    Ok((v, next))
                }
                None => Err(e),
            },
        }
    }

    async fn authed_headers(&self) -> Result<Vec<(&'static str, String)>, Error> {
        let token = self.get_token().await?.ok_or_else(signed_out)?;
        Ok(vec![("X-Fox-Publishable-Key", self.key.clone()), ("Authorization", format!("Bearer {token}"))])
    }

    /// A call for the signed-in user, at their region.
    async fn authed<T: serde::de::DeserializeOwned>(&self, method: Method, path: &str, body: Option<&Value>) -> Result<T, Error> {
        let headers = self.authed_headers().await?;
        call_json(&self.http, method, &format!("{}{path}", self.session_host().await), &headers, body).await
    }

    async fn authed_no_content(&self, method: Method, path: &str, body: Option<&Value>) -> Result<(), Error> {
        let headers = self.authed_headers().await?;
        call_no_content(&self.http, method, &format!("{}{path}", self.session_host().await), &headers, body).await
    }

    async fn mfa_host(&self, mfa_token: &str) -> String {
        self.mfa_hosts.lock().await.get(mfa_token).cloned().unwrap_or_else(|| self.base_url.clone())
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
        let first = self.host_of(&self.region_for_country(country).await).await;
        let (_, host): (Value, String) =
            self.post_following_region(first, "/v1/client/sign_up/start", &json!({ "email": email, "country": country })).await?;
        self.email_hosts.lock().await.insert(email.trim().to_lowercase(), host);
        Ok(SignUpResult { status: "verification_sent".into() })
    }

    /// Step 2: is the emailed code right? `{status: "code_valid"}`. The code stays usable for
    /// [`Client::complete_sign_up`].
    pub async fn check_sign_up_code(&self, email: &str, code: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_for_email(email).await?;
        post_json(&self.http, &format!("{host}/v1/client/sign_up/code"), &self.post_headers(), &json!({ "email": email, "code": code }))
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
        self.complete_sign_in("/v1/client/sign_up/complete", body, host).await
    }

    // ---- password reset by link ----

    /// Whether the token of a password reset link (`prt_…`) is still usable:
    /// `{status: "valid"}`. It is sent to the region the token names.
    pub async fn check_password_reset_link(&self, token: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_of_token(token, "prt").await;
        post_json(&self.http, &format!("{host}/v1/client/password_reset/link/check"), &self.post_headers(), &json!({ "token": token }))
            .await
    }

    /// Sets the new password with the token of a reset link, ends all other sessions and signs
    /// in.
    pub async fn confirm_password_reset_link(&self, token: &str, password: &str) -> Result<SignInResult, Error> {
        let host = self.host_of_token(token, "prt").await;
        self.complete_sign_in("/v1/client/password_reset/link/confirm", json!({ "token": token, "password": password }), host)
            .await
    }

    // ---- step-up ----

    /// The signed-in user confirms it is them, with their password or a second-factor code.
    /// The stored access token is replaced with a fresh one whose `auth_time` (and `mfa_time`)
    /// is now; the refresh token stays. Your backend checks the facts with
    /// `require_fresh_auth`.
    pub async fn step_up(&self, input: StepUpInput) -> Result<StepUpResult, Error> {
        let body = match input {
            StepUpInput::Password(p) => json!({ "password": p }),
            StepUpInput::Code(c) => json!({ "code": c }),
        };
        let r: Value = self.authed(Method::POST, "/v1/client/step_up", Some(&body)).await?;
        let access_token = r.get("access_token").and_then(Value::as_str).unwrap_or_default().to_string();
        let expires_in = r.get("expires_in").and_then(Value::as_i64).unwrap_or_default();
        let session_id = r.get("session_id").and_then(Value::as_str).map(str::to_string);
        self.replace_access(access_token, expires_in, session_id).await?;
        serde_json::from_value(r).map_err(|e| Error::local("invalid_response", format!("could not decode response: {e}")))
    }

    /// Stores the access token a step-up returned; the refresh token stays.
    async fn replace_access(&self, access_token: String, expires_in: i64, session_id: Option<String>) -> Result<(), Error> {
        if access_token.is_empty() {
            return Ok(());
        }
        let next: StoredSession = {
            let session = self.session.lock().await;
            let Some(current) = session.as_ref() else { return Ok(()) };
            let mut next = current.clone();
            next.access_token = access_token;
            next.expires_at_unix_ms = super::now_unix_ms() + expires_in * 1000;
            if let Some(id) = session_id.filter(|s| !s.is_empty()) {
                next.session_id = Some(id);
            }
            next
        };
        let raw = serde_json::to_string(&next)
            .map_err(|e| Error::local("storage_error", format!("could not encode session: {e}")))?;
        self.storage.set(&self.storage_key, &raw).await?;
        let user = next.user.clone();
        *self.session.lock().await = Some(next);
        self.emit(super::AuthState { signed_in: true, user: Some(user) }).await;
        Ok(())
    }

    // ---- invitations ----

    /// What an invitation link (`fit_…` token) invites to: the application, the email, the
    /// country, the fields to fill in and whether a password is needed.
    pub async fn lookup_invitation(&self, token: &str) -> Result<InvitationInfo, Error> {
        let host = self.host_of_token(token, "fit").await;
        let (info, _) = self.post_following_region(host, "/v1/client/invitations/lookup", &json!({ "token": token })).await?;
        Ok(info)
    }

    /// Accepts an invitation: creates the account (the email is already verified) and signs in.
    pub async fn accept_invitation(&self, input: AcceptInvitationInput) -> Result<SignInResult, Error> {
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
        let host = self.host_of_token(&input.token, "fit").await;
        match self.complete_sign_in("/v1/client/invitations/accept", body.clone(), host).await {
            Err(e) => match self.wrong_region_host(&e) {
                Some(next) => self.complete_sign_in("/v1/client/invitations/accept", body, next).await,
                None => Err(e),
            },
            ok => ok,
        }
    }

    // ---- providers and magic links ----

    /// The URL that starts sign-in with a provider; redirect the browser to it. The return is
    /// handled by [`Client::handle_redirect`], the same way for every provider. A provider other
    /// than `google`, `microsoft`, `github` and `apple` fails with `invalid_provider` (status 0).
    pub fn oauth_sign_in_url(&self, input: &OAuthSignInUrlInput) -> Result<String, Error> {
        if !PROVIDERS.contains(&input.provider.as_str()) {
            let mut err = Error::local("invalid_provider", "Provider must be one of: google, microsoft, github, apple.");
            err.details.insert("field".into(), json!("provider"));
            return Err(err);
        }
        let mut query = vec![("publishable_key", self.key.as_str()), ("redirect_uri", input.redirect_uri.as_str())];
        if let Some(state) = input.state.as_deref().filter(|s| !s.is_empty()) {
            query.push(("state", state));
        }
        if let Some(country) = input.country.as_deref().filter(|c| !c.is_empty()) {
            query.push(("country", country));
        }
        Ok(build_url(&format!("{}/v1/oauth/{}/start", self.base_url, input.provider), &query))
    }

    /// Emails a sign-in link. `redirect_uri` is the page of yours the link returns to (one of
    /// the application's redirect URLs), with `fox_magic` and `fox_region` in the query:
    /// [`Client::handle_redirect`] signs in there. Always resolves to `{status: "link_sent"}`.
    pub async fn send_magic_link(&self, email: &str, redirect_uri: &str) -> Result<CodeSentResult, Error> {
        let host = self.host_for_email(email).await?;
        post_json(
            &self.http,
            &format!("{host}/v1/client/sign_in/magic_link"),
            &self.post_headers(),
            &json!({ "email": email, "redirect_uri": redirect_uri }),
        )
        .await
    }

    /// Signs in with the token of a magic link (`fox_magic`), at the region the link names
    /// (`fox_region`). [`Client::handle_redirect`] does this for you. There is no state check:
    /// the link may be opened in another browser than the one that asked for it.
    pub async fn sign_in_with_magic_link(&self, token: &str, region: Option<&str>) -> Result<SignInResult, Error> {
        let host = match region.filter(|r| !r.trim().is_empty()) {
            Some(r) => self.host_of(r).await,
            None => self.base_url.clone(),
        };
        self.complete_sign_in("/v1/client/sign_in/magic_link/verify", json!({ "token": token }), host).await
    }

    // ---- SMS as a second factor ----

    /// Texts the code during a sign-in that returned [`SignInResult::MfaRequired`] with `"sms"`
    /// in `factors`. Then call [`Client::verify_mfa_with_factor`] with `"sms"`.
    pub async fn send_mfa_sms_code(&self, mfa_token: &str) -> Result<CodeSentResult, Error> {
        let host = self.mfa_host(mfa_token).await;
        post_json(&self.http, &format!("{host}/v1/client/sign_in/mfa/sms"), &self.post_headers(), &json!({ "mfa_token": mfa_token }))
            .await
    }

    /// Starts SMS two-factor setup: texts a code to `phone`. For the signed-in user (`None`), or
    /// with the `mfa_token` of [`SignInResult::MfaSetupRequired`]. A malformed number fails with
    /// `invalid_field` (status 0) before anything is sent.
    pub async fn setup_sms_mfa(&self, phone: &str, mfa_token: Option<&str>) -> Result<CodeSentResult, Error> {
        let phone = normalize_phone(phone).ok_or_else(invalid_phone)?;
        let (url, headers, body) = self.mfa_request("/v1/client/mfa/sms/setup", json!({ "phone": phone }), mfa_token).await?;
        post_json(&self.http, &url, &headers, &body).await
    }

    /// Turns SMS two-factor on with the texted code. With `mfa_token` the waiting sign-in
    /// finishes too: the session is stored and `user` is set.
    pub async fn enable_sms_mfa(&self, code: &str, mfa_token: Option<&str>) -> Result<SmsMfaEnabled, Error> {
        let (url, headers, body) = self.mfa_request("/v1/client/mfa/sms/enable", json!({ "code": code }), mfa_token).await?;
        let r: Value = post_json(&self.http, &url, &headers, &body).await?;
        let phone = r.get("phone").and_then(Value::as_str).unwrap_or_default().to_string();
        let mut user = None;
        if let Some(token) = mfa_token {
            if r.get("access_token").is_some() && r.get("user").is_some() {
                if let Ok(session) = serde_json::from_value::<Session>(r) {
                    let host = self.mfa_hosts.lock().await.remove(token).unwrap_or_else(|| self.base_url.clone());
                    self.save(session.user.clone(), session.token, Some(host)).await?;
                    user = Some(session.user);
                }
            }
        }
        Ok(SmsMfaEnabled { phone, user })
    }

    /// Texts a code to the signed-in user's two-factor phone (to remove the factor, or for
    /// [`Client::step_up`]).
    pub async fn send_sms_mfa_code(&self) -> Result<CodeSentResult, Error> {
        let (url, headers, body) = self.mfa_request("/v1/client/mfa/sms/send", json!({}), None).await?;
        post_json(&self.http, &url, &headers, &body).await
    }

    /// Turns SMS two-factor off for the signed-in user; needs a current code.
    pub async fn remove_sms_mfa(&self, code: &str) -> Result<(), Error> {
        let (url, headers, body) = self.mfa_request("/v1/client/mfa/sms/remove", json!({ "code": code }), None).await?;
        call_no_content(&self.http, Method::POST, &url, &headers, Some(&body)).await
    }

    // ---- passkeys ----
    //
    // Rust has no WebAuthn prompt. Hand `PasskeyChallenge::options` to the browser
    // (`navigator.credentials.create` / `.get` with its `publicKey`) and send the credential's
    // `toJSON()` back as `credential`.

    /// Step 1 of the signed-in user adding a passkey: the creation options.
    pub async fn start_passkey_registration(&self) -> Result<PasskeyChallenge, Error> {
        self.authed(Method::POST, "/v1/client/passkeys/register/start", None).await
    }

    /// Step 2: the browser's answer. Returns the new passkey.
    pub async fn finish_passkey_registration(&self, passkey_token: &str, credential: Value, name: Option<&str>) -> Result<Passkey, Error> {
        let mut body = json!({ "passkey_token": passkey_token, "credential": credential });
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            body["name"] = json!(name);
        }
        self.authed(Method::POST, "/v1/client/passkeys/register/finish", Some(&body)).await
    }

    /// The signed-in user's passkeys.
    pub async fn list_passkeys(&self) -> Result<Vec<Passkey>, Error> {
        #[derive(serde::Deserialize)]
        struct Listing {
            #[serde(default)]
            data: Vec<Passkey>,
        }
        let listing: Listing = self.authed(Method::GET, "/v1/client/passkeys", None).await?;
        Ok(listing.data)
    }

    /// Renames one of the signed-in user's passkeys.
    pub async fn rename_passkey(&self, id: &str, name: &str) -> Result<Passkey, Error> {
        self.authed(Method::PATCH, &format!("/v1/client/passkeys/{}", encode_segment(id)), Some(&json!({ "name": name }))).await
    }

    /// Removes one of the signed-in user's passkeys.
    pub async fn delete_passkey(&self, id: &str) -> Result<(), Error> {
        self.authed_no_content(Method::DELETE, &format!("/v1/client/passkeys/{}", encode_segment(id)), None).await
    }

    /// Starts a sign-in with a passkey, with no email typed: the request options.
    pub async fn start_passkey_sign_in(&self) -> Result<PasskeyChallenge, Error> {
        call_json(&self.http, Method::POST, &format!("{}/v1/client/sign_in/passkey", self.base_url), &self.post_headers(), None).await
    }

    /// Sends the browser's answer and signs the user in.
    pub async fn finish_passkey_sign_in(&self, passkey_token: &str, credential: Value) -> Result<SignInResult, Error> {
        self.complete_sign_in(
            "/v1/client/sign_in/passkey/verify",
            json!({ "passkey_token": passkey_token, "credential": credential }),
            self.base_url.clone(),
        )
        .await
    }

    /// The request options for the user's passkey during a sign-in that returned
    /// [`SignInResult::MfaRequired`] with `"passkey"` in `factors`.
    pub async fn start_passkey_mfa(&self, mfa_token: &str) -> Result<PasskeyChallenge, Error> {
        let host = self.mfa_host(mfa_token).await;
        post_json(&self.http, &format!("{host}/v1/client/sign_in/mfa/passkey"), &self.post_headers(), &json!({ "mfa_token": mfa_token }))
            .await
    }

    /// Uses the passkey as the second factor: finishes the sign-in, stores the session and
    /// returns the user.
    pub async fn finish_passkey_mfa(&self, mfa_token: &str, passkey_token: &str, credential: Value) -> Result<User, Error> {
        let host = self.mfa_host(mfa_token).await;
        let session: Session = post_json(
            &self.http,
            &format!("{host}/v1/client/sign_in/mfa/passkey/verify"),
            &self.post_headers(),
            &json!({ "mfa_token": mfa_token, "passkey_token": passkey_token, "credential": credential }),
        )
        .await?;
        self.mfa_hosts.lock().await.remove(mfa_token);
        self.save(session.user.clone(), session.token, Some(host)).await?;
        Ok(session.user)
    }

    // ---- hosted pages ----

    /// The URL of a page Fox Login hosts for the application; redirect the browser to it. The
    /// page returns to `redirect_uri` with `code`, `state` and `fox_region`.
    pub fn hosted_sign_in_url(&self, input: &HostedSignInUrlInput) -> Result<String, Error> {
        let page = input.page.as_deref().filter(|p| !p.is_empty()).unwrap_or("sign-in");
        if !matches!(page, "sign-in" | "sign-up" | "reset-password") {
            let mut err = Error::local("invalid_field", "page must be sign-in, sign-up or reset-password.");
            err.details.insert("field".into(), json!("page"));
            return Err(err);
        }
        if input.state.is_empty() {
            return Err(Error::local("invalid_state", "state is required: keep it and compare it on return."));
        }
        let mut query = vec![
            ("publishable_key", self.key.as_str()),
            ("redirect_uri", input.redirect_uri.as_str()),
            ("state", input.state.as_str()),
            ("code_challenge", input.code_challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if let Some(locale) = input.locale.as_deref().filter(|l| !l.is_empty()) {
            query.push(("locale", locale));
        }
        Ok(build_url(&format!("{}/hosted/{page}", self.base_url), &query))
    }

    /// Exchanges the code a hosted page returned for a session, at the region in `fox_region`
    /// (`region`). A refusal is `invalid_grant` (400) with `details["reason"]`.
    pub async fn exchange_hosted_code(&self, code: &str, code_verifier: &str, redirect_uri: &str, region: Option<&str>) -> Result<SignInResult, Error> {
        let host = match region.filter(|r| !r.trim().is_empty()) {
            Some(r) => self.host_of(r).await,
            None => self.base_url.clone(),
        };
        self.complete_sign_in(
            "/v1/client/hosted/token",
            json!({ "code": code, "code_verifier": code_verifier, "redirect_uri": redirect_uri }),
            host,
        )
        .await
    }

    /// Call on the page a hosted page returns to, with its full URL. Returns `Ok(None)` when the
    /// URL carries no `code`; fails with `invalid_state` (400) unless `state` is the one you
    /// kept; otherwise exchanges the code at `fox_region` and signs the user in.
    pub async fn handle_hosted_redirect(&self, url: &str, kept: &HostedRedirectInput) -> Result<Option<SignInResult>, Error> {
        let u = reqwest::Url::parse(url).map_err(|e| Error::local("invalid_url", format!("not a URL: {e}")))?;
        let q: std::collections::HashMap<String, String> = u.query_pairs().into_owned().collect();
        let Some(code) = q.get("code").filter(|c| !c.is_empty()) else { return Ok(None) };
        let state = q.get("state").map(String::as_str).unwrap_or_default();
        if kept.state.is_empty() || !constant_time_eq(state, &kept.state) {
            return Err(invalid_state());
        }
        let result =
            self.exchange_hosted_code(code, &kept.code_verifier, &kept.redirect_uri, q.get("fox_region").map(String::as_str)).await?;
        Ok(Some(result))
    }

    /// The URL of the hosted sign-out page for the current session, at the user's region.
    /// `Ok(None)` when nobody is signed in or the stored session has no id (sessions stored by
    /// versions before 0.10).
    pub async fn hosted_sign_out_url(&self, redirect_uri: &str, state: Option<&str>, locale: Option<&str>) -> Result<Option<String>, Error> {
        self.ensure_loaded().await;
        let session_id = self.session.lock().await.as_ref().and_then(|s| s.session_id.clone());
        let Some(session_id) = session_id.filter(|s| !s.is_empty()) else { return Ok(None) };
        let mut query = vec![("publishable_key", self.key.as_str()), ("redirect_uri", redirect_uri), ("session_id", session_id.as_str())];
        if let Some(state) = state.filter(|s| !s.is_empty()) {
            query.push(("state", state));
        }
        if let Some(locale) = locale.filter(|l| !l.is_empty()) {
            query.push(("locale", locale));
        }
        Ok(Some(build_url(&format!("{}/hosted/sign-out", self.session_host().await), &query)))
    }
}

/// Percent-encodes a URL path segment.
fn encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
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
