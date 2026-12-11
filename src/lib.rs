//! Rust SDK for [Fox Login](https://foxlogin.app).
//!
//! - **Client** (feature `client`, default on): end-user sign-up/sign-in sessions, authenticated
//!   with a publishable key. See [`Client`].
//! - **Server** (feature `server`, default on): verifies access tokens issued by Fox Login. See
//!   [`verify_token`].
//! - **Admin** (feature `admin`, default on): the management API (applications, users),
//!   authenticated with a secret key (`sk_live_...`) or an organization API key (`fk_live_...`).
//!   See [`AdminClient`].
//! - **Validators** (always on): [`is_valid_email`], [`normalize_phone`], [`is_valid_phone`] and
//!   [`is_valid_username`] check input before it is sent.

mod error;
mod transport;
mod types;
mod validate;

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "server")]
mod server;
#[cfg(feature = "admin")]
mod admin;

pub use error::Error;
pub use types::{
    AppConfig, Availability, CodeSentResult, CountryRestriction, CustomField, FieldRule, GoogleRedirect, InvitationApplication,
    InvitationInfo, InvitationPassword, IpCheck, LabelValue, Labels, Passkey, PasskeyChallenge, PasskeySettings, PasswordResetSettings, Pkce,
    ProviderState, Providers, Regions, Session, SignInMethods, SignInResult, SignUpSettings, SmsMfaEnabled, StepUpResult,
    TokenPair, TotpEnabled, TotpSetup, User, UserFields,
};
pub use validate::{is_valid_email, is_valid_phone, is_valid_username, normalize_phone};

#[cfg(feature = "client")]
pub use client::{
    create_pkce, region_from_publishable_key, AcceptInvitationInput, AuthState, Client, ClientBuilder, CompleteGoogleSignUpInput,
    CompleteSignUpInput, HostedRedirectInput, HostedSignInUrlInput, MemoryStorage, OAuthSignInUrlInput, SessionStorage,
    SignUpInput, SignUpResult, StepUpInput, UpdateProfileInput,
};

#[cfg(feature = "server")]
pub use server::{
    require_fresh_auth, verify_token, FreshAuthOptions, JwksKeySource, KeySource, SessionClaims, StaticKeySource, TokenAlgorithm,
    VerificationKey, VerifyOptions, DEFAULT_JWKS_URL, ISSUER,
};

#[cfg(feature = "admin")]
pub use admin::{
    AdminClient, AdminClientBuilder, Application, BulkInvitationError, BulkInvitationItem, BulkInvitationsInput,
    BulkInvitationsResult, CreateApplicationInput, CreateInvitationInput, CreateUserInput, InvitationList, ListInvitationsInput,
    Provider, ProviderCredentials, UpdateProviderInput, UserBatch, UserInvitation, ADMIN_BASE_URL,
};
