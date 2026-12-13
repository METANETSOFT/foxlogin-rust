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
///
/// A user signs in with an email, a phone number (E.164) or a username; any of them can be
/// missing, so `email`, `phone` and `username` are the user's *primary* value of each kind or
/// `None`. Every value is in `identifiers` when the server sends them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub region: String,
    /// The primary email; `None` when the account has none.
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: bool,
    /// The primary phone number (E.164); `None` when the account has none. Missing on older
    /// servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// Whether the primary phone number is verified. `false` on older servers.
    #[serde(default)]
    pub phone_verified: bool,
    /// The primary username; `None` when the account has none. Missing on older servers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Every sign-in identifier of the user (primary first), when the server sends them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<Identifier>,
    /// The account's identifiers are frozen after a disputed change (`423 identifiers_frozen`
    /// until restored or unfrozen). `false` when the server does not send it.
    #[serde(default)]
    pub frozen: bool,
    /// Management API only: a summary of a pending identifier change, as the server sends it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier_change: Option<serde_json::Value>,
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

/// The kind of a sign-in identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentifierKind {
    Email,
    Phone,
    Username,
    /// A kind newer than this SDK.
    #[serde(other)]
    Other,
}

impl IdentifierKind {
    /// `"email"`, `"phone"`, `"username"` (`"other"` for a kind newer than this SDK).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Username => "username",
            Self::Other => "other",
        }
    }
}

impl std::fmt::Display for IdentifierKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One sign-in identifier of a user: an email, a phone number (E.164) or a username.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identifier {
    pub id: String,
    pub kind: IdentifierKind,
    pub value: String,
    /// Proven with a code (a username is always verified).
    #[serde(default)]
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    /// The user's main value of this kind (the one in [`User::email`] / `phone` / `username`).
    #[serde(default)]
    pub primary: bool,
    /// Who added it: `"user"`, `"owner"`, `"social"`, `"import"` or `"guest"`.
    #[serde(default)]
    pub source: String,
    /// `"active"`, `"pending"` (an unverified value given at sign-up, held for 24 hours) or
    /// `"quarantined"`.
    #[serde(default)]
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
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
    /// The credentials were right but the user still owes something before a full session
    /// (`status: "requirements"`): missing required data, an unverified required email or
    /// phone, or two-factor setup. Nothing was stored as a session; the client keeps
    /// `requirements_token` (see
    /// [`FoxLoginFrontend::requirements_token`](crate::frontend::FoxLoginFrontend::requirements_token)).
    /// It works only for the profile (`get_profile` / `update_profile`), identifier changes
    /// and [`FoxLoginFrontend::complete_requirements`](crate::frontend::FoxLoginFrontend::complete_requirements);
    /// every other call and every server verifier answers `403 requirements_pending`.
    Requirements(Requirements),
}

/// A sign-in that ended with `status: "requirements"` (see [`SignInResult::Requirements`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirements {
    /// What is owed: [`requirement::DATA_REQUIRED`], [`requirement::MFA_SETUP_REQUIRED`],
    /// [`requirement::VERIFICATION_REQUIRED`] (or a newer value).
    pub requirements: Vec<String>,
    /// What the forms need to ask for.
    pub details: RequirementDetails,
    /// The restricted access token (Bearer) for the profile, identifier changes and
    /// `complete_requirements`.
    pub requirements_token: String,
    /// Seconds until `requirements_token` expires.
    pub expires_in: i64,
    /// The user, when the server sends it.
    pub user: Option<User>,
}

impl Requirements {
    /// Whether `requirement` (e.g. [`requirement::DATA_REQUIRED`]) is owed.
    pub fn has(&self, requirement: &str) -> bool {
        self.requirements.iter().any(|r| r == requirement)
    }
}

/// The values of [`Requirements::requirements`].
pub mod requirement {
    /// A required user field or identifier is missing: see [`RequirementDetails::fields`]
    /// and [`RequirementDetails::identifiers`](super::RequirementDetails::identifiers).
    ///
    /// [`RequirementDetails::fields`]: super::RequirementDetails::fields
    pub const DATA_REQUIRED: &str = "data_required";
    /// The application (or a label) requires two-factor authentication and the user has none.
    pub const MFA_SETUP_REQUIRED: &str = "mfa_setup_required";
    /// A required email or phone is not verified, or the user signed in with a value they have
    /// not verified yet: see [`RequirementDetails::verify`](super::RequirementDetails::verify).
    pub const VERIFICATION_REQUIRED: &str = "verification_required";
}

/// What a `requirements` answer asks for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementDetails {
    /// Required user fields that are missing (`"name"`, custom field keys, ...).
    #[serde(default)]
    pub fields: Vec<String>,
    /// Required identifier kinds the user has none of (`"email"`, `"phone"`, `"username"`).
    #[serde(default)]
    pub identifiers: Vec<String>,
    /// Values to verify: a code was sent to each.
    #[serde(default)]
    pub verify: Vec<RequirementVerify>,
}

/// An email or phone of the user that must be verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementVerify {
    pub id: String,
    pub kind: IdentifierKind,
    pub value: String,
}

/// The raw wire shape of a sign-in response: a [`Session`],
/// `{"status":"mfa_required"|"mfa_setup_required","mfa_token":...}`, or
/// `{"status":"requirements",...}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum SignInResponse {
    /// Checked first: a `requirements` answer may also carry a (restricted) token pair and the
    /// user, which must never be stored as a session.
    Requirements {
        #[allow(dead_code)]
        status: RequirementsStatus,
        #[serde(default)]
        requirements: Vec<String>,
        #[serde(default)]
        details: Option<RequirementDetails>,
        #[serde(default)]
        requirements_token: Option<String>,
        #[serde(default)]
        access_token: Option<String>,
        #[serde(default)]
        expires_in: i64,
        #[serde(default)]
        user: Option<User>,
    },
    Mfa {
        status: MfaStatus,
        mfa_token: String,
        #[serde(default)]
        factors: Vec<String>,
    },
    Session(Session),
}

/// `"requirements"`, the only value the [`SignInResponse::Requirements`] arm accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RequirementsStatus {
    Requirements,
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
    /// Which sign-in identifiers sign-up takes (off / optional / required), guest accounts and
    /// the calling code the sign-in box adds to a national number. Missing on older servers
    /// (email only). Replaces `label_groups`, which the server no longer sends: end users do
    /// not pick labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifiers: Option<IdentifierSettings>,
}

/// The identifier options of an application (`identifiers` of the app info).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierSettings {
    /// `"off"`, `"optional"` or `"required"`.
    #[serde(default = "mode_off")]
    pub email: String,
    /// `"off"`, `"optional"` or `"required"` (`"off"` while SMS is off for the application).
    #[serde(default = "mode_off")]
    pub phone: String,
    /// `"off"`, `"optional"` or `"required"`.
    #[serde(default = "mode_off")]
    pub username: String,
    /// Guest accounts are on: [`FoxLoginFrontend::sign_up_as_guest`](crate::frontend::FoxLoginFrontend::sign_up_as_guest).
    #[serde(default)]
    pub guest: bool,
    /// Country calling code (digits, e.g. `"90"`) that turns a national number typed in the
    /// sign-in box into E.164 (see [`parse_identifier`](crate::parse_identifier)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_calling_code: Option<String>,
}

impl IdentifierSettings {
    /// The mode of one kind: `"off"`, `"optional"` or `"required"` (`"on"` reads as
    /// `"optional"`).
    pub fn mode(&self, kind: IdentifierKind) -> &str {
        let m = match kind {
            IdentifierKind::Email => self.email.as_str(),
            IdentifierKind::Phone => self.phone.as_str(),
            IdentifierKind::Username => self.username.as_str(),
            IdentifierKind::Other => "off",
        };
        normalize_mode(m)
    }

    /// Whether sign-up takes this kind (optional or required).
    pub fn is_enabled(&self, kind: IdentifierKind) -> bool {
        self.mode(kind) != "off"
    }
}

fn mode_off() -> String {
    "off".to_string()
}

/// `"on"` is accepted as an alias of `"optional"`.
fn normalize_mode(mode: &str) -> &str {
    if mode == "on" {
        "optional"
    } else {
        mode
    }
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
    /// SMS sign-in is on (missing, `false`, on older servers).
    #[serde(default)]
    pub sms: bool,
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

/// `mode` is `"off"`, `"optional"` or `"required"` (`"on"` is an alias of `"optional"`; see
/// [`FieldRule::effective_mode`]). `email` is a field key too: its mode says whether an
/// email is off, optional or required at sign-up (missing = required on older applications).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRule {
    pub mode: String,
    #[serde(default = "yes")]
    pub editable: bool,
}

impl FieldRule {
    /// `mode`, with `"on"` read as `"optional"`.
    pub fn effective_mode(&self) -> &str {
        normalize_mode(&self.mode)
    }
}

fn yes() -> bool {
    true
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
    /// When the field was turned off (RFC 3339), or `None` while it is on. A custom field
    /// can only be deleted once it has been off for 30 days (`422 custom_field_not_deletable`
    /// before that).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off_since: Option<String>,
}

impl CustomField {
    /// `mode`, with `"on"` read as `"optional"`.
    pub fn effective_mode(&self) -> &str {
        normalize_mode(&self.mode)
    }
}
