use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The value of one label: a string, or a list of strings (a label group with
/// `selection: multiple` holds a list). On the wire it is a JSON string or a JSON array of
/// strings.
///
/// ```
/// use foxlogin::{LabelValue, Labels};
///
/// let mut labels = Labels::new();
/// labels.insert("store".into(), "kadikoy".into());
/// labels.insert("roles".into(), vec!["owner", "staff"].into());
/// assert_eq!(labels["store"].as_str(), Some("kadikoy"));
/// assert_eq!(labels["roles"].values(), ["owner", "staff"]);
/// assert!(labels["roles"].contains("staff"));
/// assert_eq!(labels["store"], "kadikoy");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum LabelValue {
    /// One value.
    One(String),
    /// A list of values; it may be empty.
    Many(Vec<String>),
}

/// Labels of a user or an invitation, by label key.
pub type Labels = BTreeMap<String, LabelValue>;

impl LabelValue {
    /// The value when it is a single string; `None` for a list.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::One(s) => Some(s),
            Self::Many(_) => None,
        }
    }

    /// Every value: one element for a string, the elements of a list.
    pub fn values(&self) -> &[String] {
        match self {
            Self::One(s) => std::slice::from_ref(s),
            Self::Many(v) => v,
        }
    }

    /// Whether the label is `value` or its list has `value`.
    pub fn contains(&self, value: &str) -> bool {
        self.values().iter().any(|v| v == value)
    }

    /// Whether the label is a list.
    pub fn is_list(&self) -> bool {
        matches!(self, Self::Many(_))
    }
}

impl From<String> for LabelValue {
    fn from(value: String) -> Self {
        Self::One(value)
    }
}

impl From<&str> for LabelValue {
    fn from(value: &str) -> Self {
        Self::One(value.to_string())
    }
}

impl From<Vec<String>> for LabelValue {
    fn from(values: Vec<String>) -> Self {
        Self::Many(values)
    }
}

impl From<Vec<&str>> for LabelValue {
    fn from(values: Vec<&str>) -> Self {
        Self::Many(values.into_iter().map(str::to_string).collect())
    }
}

impl<const N: usize> From<[&str; N]> for LabelValue {
    fn from(values: [&str; N]) -> Self {
        Self::Many(values.iter().map(|v| v.to_string()).collect())
    }
}

/// A label equals a string when it is that single string (a list never does).
impl PartialEq<str> for LabelValue {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == Some(other)
    }
}

impl PartialEq<&str> for LabelValue {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}

impl PartialEq<String> for LabelValue {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == Some(other.as_str())
    }
}

/// A Fox Login end user, as returned by the client and admin APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub region: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub country: String,
    pub status: String,
    #[serde(default)]
    /// Each value is a string or a list of strings.
    pub labels: Labels,
    pub created_at: String,
    pub last_sign_in_at: Option<String>,
    /// Values of the application's user fields (username, phone, custom fields...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
}

/// The access/refresh token pair returned by sign-in, sign-up verification and refresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenPair {
    pub session_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: i64,
}

/// A [`TokenPair`] plus the signed-in [`User`], as returned by sign-in and sign-up
/// verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub user: User,
    #[serde(flatten)]
    pub token: TokenPair,
}

/// The result of a sign-in step ([`Client::sign_in`], [`Client::verify_sign_up`],
/// [`Client::sign_in_with_code`], [`Client::confirm_password_reset`],
/// [`Client::sign_in_with_sms`]): either the user is signed in, or a second factor is needed —
/// nothing is stored for those cases.
///
/// [`Client::sign_in`]: crate::frontend::FoxLoginFrontend::sign_in
/// [`Client::verify_sign_up`]: crate::frontend::FoxLoginFrontend::verify_sign_up
/// [`Client::sign_in_with_code`]: crate::frontend::FoxLoginFrontend::sign_in_with_code
/// [`Client::confirm_password_reset`]: crate::frontend::FoxLoginFrontend::confirm_password_reset
/// [`Client::sign_in_with_sms`]: crate::Client::sign_in_with_sms
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SignInResult {
    /// The user is signed in; the session has been stored.
    SignedIn { user: User },
    /// The account has two-factor authentication on. Nothing was stored; call
    /// [`Client::verify_mfa`](crate::frontend::FoxLoginFrontend::verify_mfa) with `mfa_token` and the user's code.
    /// `factors` lists the second factors the user can use (`"totp"`, `"sms"`, `"passkey"`)
    /// when the server sends them; empty otherwise.
    MfaRequired { mfa_token: String, factors: Vec<String> },
    /// The application requires two-factor authentication and this user has none yet. Nothing
    /// was stored; show the QR code from
    /// [`Client::setup_totp`](crate::Client::setup_totp)`(Some(&mfa_token))`, then
    /// [`Client::enable_totp`](crate::Client::enable_totp)`(code, Some(&mfa_token))` signs in.
    MfaSetupRequired { mfa_token: String, factors: Vec<String> },
}

/// The raw wire shape of a sign-in response: either a [`Session`], or
/// `{"status":"mfa_required"|"mfa_setup_required","mfa_token":...}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum SignInResponse {
    Mfa {
        status: MfaStatus,
        mfa_token: String,
        #[serde(default)]
        factors: Vec<String>,
    },
    Session(Session),
}

/// The `status` of a second-factor answer. Deserializes only from `"mfa_required"` or
/// `"mfa_setup_required"`, so the untagged [`SignInResponse`] enum does not accidentally match
/// a session body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MfaStatus {
    MfaRequired,
    MfaSetupRequired,
}

/// What the page Google sign-in returns to means, from
/// [`Client::handle_redirect`](crate::Client::handle_redirect).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum GoogleRedirect {
    /// The Google code was exchanged: signed in, or a second factor is needed.
    SignIn(SignInResult),
    /// A new user: ask for their country, then call
    /// [`Client::complete_google_sign_up`](crate::Client::complete_google_sign_up).
    CountryRequired { ticket: String },
    /// A new user and the application requires fields Google does not give (`fields`, e.g.
    /// `["username"]`), plus the country when `country` is `None`. Ask for them, then call
    /// [`Client::complete_google_sign_up`](crate::Client::complete_google_sign_up).
    ProfileRequired { ticket: String, fields: Vec<String>, country: Option<String> },
}

/// Two-factor setup data from [`Client::setup_totp`](crate::Client::setup_totp): show
/// `otpauth_url` as a QR code (or `secret` for manual entry).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpSetup {
    pub secret: String,
    pub otpauth_url: String,
}

/// The answer of [`Client::enable_totp`](crate::Client::enable_totp): the one-time recovery
/// codes (empty when the application turned them off) and, when 2FA was set up during a
/// sign-in, the signed-in user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpEnabled {
    pub recovery_codes: Vec<String>,
    pub user: Option<User>,
}

/// The answer of [`Client::check_ip`](crate::frontend::FoxLoginFrontend::check_ip): the visitor's IP country
/// (`None` when unknown) and whether the application lets them sign up / sign in from there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpCheck {
    pub country: Option<String>,
    pub sign_up_allowed: bool,
    pub sign_in_allowed: bool,
    pub ip_check: bool,
}

/// `{"status": "code_sent"}`, returned by [`Client::send_sign_in_code`] and
/// [`Client::start_password_reset`].
///
/// [`Client::send_sign_in_code`]: crate::frontend::FoxLoginFrontend::send_sign_in_code
/// [`Client::start_password_reset`]: crate::frontend::FoxLoginFrontend::start_password_reset
#[derive(Debug, Clone, Deserialize)]
pub struct CodeSentResult {
    pub status: String,
}

/// Limits which countries may sign up to an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryRestriction {
    pub mode: String, // "all" or "only_listed"
    #[serde(default)]
    pub countries: Vec<String>,
}

/// Public configuration of an application (`GET /v1/client/app`): which sign-in methods are on,
/// the providers, and the user fields the sign-up form should show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub id: String,
    pub name: String,
    pub region: String,
    pub sign_in: SignInMethods,
    pub providers: Providers,
    pub user_fields: UserFields,
    pub country_restriction: CountryRestriction,
    /// Users live in their country's region: hosts per region and the country → region map.
    /// Missing on older servers (single region).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regions: Option<Regions>,
    /// `mode` is `"public"` or `"invitation_only"` (hide the sign-up form; people join with
    /// [`Client::accept_invitation`](crate::Client::accept_invitation)). Missing on older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_up: Option<SignUpSettings>,
    /// `method` is `"code"` or `"link"` (the reset email links to your page). Missing on older
    /// servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_reset: Option<PasswordResetSettings>,
    /// Whether passkeys are on. Missing on older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<PasskeySettings>,
}

/// How people join an application: `mode` is `"public"` or `"invitation_only"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignUpSettings {
    pub mode: String,
}

/// How a password reset works: `method` is `"code"` or `"link"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordResetSettings {
    pub method: String,
}

/// Whether passkeys are on, and the WebAuthn relying party id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySettings {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
}

/// A WebAuthn passkey of a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkey {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// The passkey's provider syncs it to the user's other devices.
    #[serde(default)]
    pub backed_up: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub last_used_at: Option<String>,
}

/// The start of a passkey ceremony. Hand `options` (`{"publicKey": {...}}`) to the browser
/// (`navigator.credentials.create` / `.get`) and send the credential's `toJSON()` back with
/// `passkey_token`, which works once, for 5 minutes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasskeyChallenge {
    pub passkey_token: String,
    pub options: serde_json::Value,
    #[serde(default)]
    pub expires_in: i64,
}

/// The facts of the fresh access token from [`Client::step_up`](crate::Client::step_up).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpResult {
    pub auth_time: i64,
    #[serde(default)]
    pub amr: Vec<String>,
    #[serde(default)]
    pub mfa: bool,
}

/// The answer of [`Client::enable_sms_mfa`](crate::Client::enable_sms_mfa): the phone number
/// and, when SMS two-factor was set up during a sign-in, the signed-in user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmsMfaEnabled {
    pub phone: String,
    pub user: Option<User>,
}

/// The application an invitation is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationApplication {
    pub id: String,
    pub name: String,
}

/// Whether accepting an invitation takes a password: `allowed` (password sign-in is on) and
/// `required` (the account needs one).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationPassword {
    #[serde(default)]
    pub allowed: bool,
    #[serde(default)]
    pub required: bool,
}

/// What an invited person sees before accepting, from
/// [`Client::lookup_invitation`](crate::Client::lookup_invitation).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvitationInfo {
    pub status: String,
    pub application: InvitationApplication,
    pub email: String,
    pub country: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub profile: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    pub inviter_name: Option<String>,
    #[serde(default)]
    /// Each value is a string or a list of strings.
    pub labels: Labels,
    #[serde(default)]
    pub redirect_url: Option<String>,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub password: InvitationPassword,
    #[serde(default)]
    pub user_fields: Option<UserFields>,
}

/// A PKCE pair for the hosted pages, from [`create_pkce`](crate::create_pkce): keep
/// `code_verifier` (for example in the visitor's server-side session) until the return, and
/// put `code_challenge` in [`Client::hosted_sign_in_url`](crate::Client::hosted_sign_in_url).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pkce {
    pub code_verifier: String,
    pub code_challenge: String,
}

/// Where an application's users are stored: `hosts` maps a region (`"EU"`, `"TR"`) to its API
/// host, `countries` maps a country code to a region, and `default` is the region of every
/// other country.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Regions {
    #[serde(default)]
    pub hosts: BTreeMap<String, String>,
    #[serde(default)]
    pub countries: BTreeMap<String, String>,
    #[serde(default)]
    pub default: String,
}

/// The answer of [`Client::check_availability`](crate::frontend::FoxLoginFrontend::check_availability): `value` is
/// the normalised form (for example a phone number in E.164) and `available` tells whether it is
/// valid and still free in the application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Availability {
    pub field: String,
    pub value: String,
    pub available: bool,
}

/// Which sign-in methods are on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInMethods {
    pub password: bool,
    pub email_code: bool,
    /// Magic links are on (missing on older servers).
    #[serde(default)]
    pub magic_link: bool,
    /// People may sign in with their username instead of the email
    /// ([`Client::sign_in_with_identifier`](crate::frontend::FoxLoginFrontend::sign_in_with_identifier)). Missing
    /// (`false`) on older servers.
    #[serde(default)]
    pub username: bool,
}

/// `{"google": {"enabled": true}}`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Providers {
    pub google: ProviderState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub microsoft: Option<ProviderState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<ProviderState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apple: Option<ProviderState>,
}

/// Whether a sign-in provider is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderState {
    pub enabled: bool,
}

/// Built-in fields keyed by name, and the application's custom fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserFields {
    #[serde(default)]
    pub fields: BTreeMap<String, FieldRule>,
    #[serde(default)]
    pub custom: Vec<CustomField>,
}

/// `mode` is `"off"`, `"optional"` or `"required"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRule {
    pub mode: String,
    pub editable: bool,
}

/// An application-defined field. `type` is `"text"`, `"number"`, `"date"`, `"boolean"`,
/// `"select"` or `"url"`; `options` is set for `"select"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub field_type: String,
    pub mode: String,
    pub editable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
}
