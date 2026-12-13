//! Rust SDK for [Fox Login](https://foxlogin.app).
//!
//! Two entry points, so the import says which side code is for:
//!
//! - **[`frontend`]** (feature `frontend`): the end user's app, with a publishable key.
//!   [`frontend::FoxLoginFrontend`] is the core client; social sign-in, magic links, passkeys,
//!   MFA, SMS, hosted pages and invitations are modules of functions behind their own features
//!   (`social`, `magic-link`, `passkeys`, `mfa`, `sms`, `hosted`, `invitations`), so features
//!   an application does not turn on are not compiled.
//! - **[`server`]** (feature `server`): your backend only. [`server::FoxLoginServer`] (the
//!   management API; [`AdminClient`] is its old name) and [`server::verify_token`].
//!
//! The all-in-one [`Client`] (feature `client`: the core plus every frontend feature) and the
//! root re-exports of earlier versions stay. Default features: `client`, `server`, `admin`.
//!
//! - **Discovery** (always on): every call is sent where the deployment's discovery document
//!   (`/.well-known/foxlogin-configuration`) says, so regions and paths added after this release
//!   are reached without an update. See [`DiscoveryDocument`] and `request(…)`.
//! - **Validators** (always on): [`is_valid_email`], [`normalize_phone`], [`is_valid_phone`] and
//!   [`is_valid_username`] check input before it is sent.

/// Names an operation of the discovery document (`operationId`). A marker, so a unit test can
/// check every name the SDK uses against its built-in table.
macro_rules! op {
    ($name:literal) => {
        $name
    };
}

mod discovery;
mod error;
mod transport;
mod types;
mod validate;

#[cfg(feature = "frontend")]
pub mod frontend;
#[cfg(feature = "client")]
mod client;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
mod verify;
#[cfg(feature = "admin")]
mod admin;

pub use discovery::{env_base_url, DiscoveryDocument, Operation, RegionInfo, RequestOptions, BASE_URL_ENV, DISCOVERY_PATH};
pub use error::Error;
pub use types::{
    AppConfig, Availability, CodeSentResult, CountryRestriction, CustomField, FieldRule, GoogleRedirect, InvitationApplication,
    InvitationInfo, InvitationPassword, IpCheck, LabelValue, Labels, Passkey, PasskeyChallenge, PasskeySettings, PasswordResetSettings, Pkce,
    ProviderState, Providers, Regions, Session, SignInMethods, SignInResult, SignUpSettings, SmsMfaEnabled, StepUpResult,
    TokenPair, TotpEnabled, TotpSetup, User, UserFields,
};
pub use validate::{is_valid_email, is_valid_phone, is_valid_username, normalize_phone};

#[cfg(feature = "frontend")]
pub use frontend::{
    create_pkce, region_from_publishable_key, AuthState, CompleteSignUpInput, MemoryStorage, SessionStorage, SignUpInput, SignUpResult,
    UpdateProfileInput,
};
#[cfg(feature = "social")]
pub use frontend::social::{CompleteGoogleSignUpInput, OAuthSignInUrlInput};
#[cfg(feature = "mfa")]
pub use frontend::mfa::StepUpInput;
#[cfg(feature = "hosted")]
pub use frontend::hosted::{HostedRedirectInput, HostedSignInUrlInput};
#[cfg(feature = "invitations")]
pub use frontend::invitations::AcceptInvitationInput;
#[cfg(feature = "client")]
pub use client::{Client, ClientBuilder};

#[cfg(feature = "server")]
pub use verify::{
    require_fresh_auth, verify_token, FreshAuthOptions, JwksKeySource, KeySource, SessionClaims, StaticKeySource, TokenAlgorithm,
    VerificationKey, VerifyOptions, DEFAULT_JWKS_URL, ISSUER,
};

#[cfg(feature = "admin")]
pub use admin::{
    AdminClient, AdminClientBuilder, Application, BulkInvitationError, BulkInvitationItem, BulkInvitationsInput,
    BulkInvitationsResult, ClaimLink, CreateApplicationInput, CreateInvitationInput, CreateUserInput, FoxLoginServer,
    FoxLoginServerBuilder, InvitationList, ListInvitationsInput, Provider, ProviderCredentials, TokenVerification,
    UpdateApplicationInput, UpdateProviderInput, UpdateSignInSettings, UserBatch, UserInvitation, ADMIN_BASE_URL,
};
