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
//! - **Web frameworks** (features `axum`, `actix-web`, off by default): `foxlogin::axum` and
//!   `foxlogin::actix_web`, middleware and extractors that verify a request's access token. The
//!   framework is a dependency only when its feature is on.
//!
//! The all-in-one [`Client`] (feature `client`: the core plus every frontend feature) and the
//! root re-exports of earlier versions stay. Default features: `client`, `server`, `admin`.
//!
//! - **Discovery** (always on): every call is sent where the deployment's discovery document
//!   (`/.well-known/foxlogin-configuration`) says, so regions and paths added after this release
//!   are reached without an update. See [`DiscoveryDocument`] and `request(…)`.
//! - **Validators** (always on): [`is_valid_email`], [`normalize_phone`], [`is_valid_phone`] and
//!   [`is_valid_username`] check input before it is sent; [`parse_identifier`] reads a single
//!   sign-in box (email, phone or username) the way the server does.
//! - **Sign-in identifiers**: a user signs in with an email, a phone number or a username, and
//!   any of them may be missing ([`User::email`] is an `Option`). A sign-in may end in
//!   [`SignInResult::Requirements`] (a restricted token, never a session); [`error_codes`]
//!   lists the codes programs branch on.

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
#[cfg(feature = "server")]
mod server_auth;
#[cfg(feature = "axum")]
pub mod axum;
#[cfg(feature = "actix-web")]
pub mod actix_web;
#[cfg(feature = "admin")]
mod admin;

pub use discovery::{env_base_url, DiscoveryDocument, Operation, RegionInfo, RequestOptions, BASE_URL_ENV, DISCOVERY_PATH};
pub use error::{error_codes, Error};
pub use types::{
    requirement, AppConfig, Availability, CodeSentResult, CountryRestriction, CustomField, FieldRule, GoogleRedirect, Identifier,
    IdentifierKind, IdentifierSettings, InvitationApplication, InvitationInfo, InvitationPassword, IpCheck, LabelValue, Labels, Passkey,
    PasskeyChallenge, PasskeySettings, PasswordResetSettings, Pkce, ProviderState, Providers, Regions, RequirementDetails,
    RequirementVerify, Requirements, Session, SignInMethods, SignInResult, SignUpSettings, SmsMfaEnabled, StepUpResult, TokenPair,
    TotpEnabled, TotpSetup, User, UserFields,
};
pub use validate::{is_valid_email, is_valid_phone, is_valid_username, normalize_phone, parse_identifier};

#[cfg(feature = "frontend")]
pub use frontend::{
    create_pkce, region_from_publishable_key, AuthState, CompleteSignUpInput, IdentifierAction, IdentifierChange, IdentifierChangeInput,
    IdentifierChangeStep, IdentifierFactor, IdentifierFactors, IdentifierList, IdentifierUpdate, MemoryStorage, SessionStorage,
    SignUpInput, SignUpOutcome, SignUpResult, UpdateProfileInput,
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
    UpdateIdentifierSettings, UpdateLockout, UpdateMfaSettings, UpdatePasswordReset, UpdatePasswordRules, UpdateSessionRules,
    UpdateSignUp,
};
#[cfg(feature = "admin")]
pub use admin::{
    AddIdentifierInput, AdminClient, AdminClientBuilder, Application, ApprovalRequest, BulkInvitationError, BulkInvitationItem,
    BulkInvitationsInput, BulkInvitationsResult, ClaimLink, CreateApplicationInput, CreateInvitationInput, CreateUserInput,
    FoxLoginServer, FoxLoginServerBuilder, IdentifierWriteResult, InvitationList, LinkVerification, ListInvitationsInput,
    ListUsersInput, ManagedIdentifierUpdate, Provider, ProviderCredentials, TokenVerification, UpdateApplicationInput,
    UpdateIdentifierInput, UpdateProviderInput, UpdateSignInSettings, UserBatch, UserInvitation, UserList, VerifyLinkOptions,
    ADMIN_BASE_URL,
};
