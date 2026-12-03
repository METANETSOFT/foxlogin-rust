//! Rust SDK for [Fox Login](https://foxlogin.app).
//!
//! - **Client** (feature `client`, default on): end-user sign-up/sign-in sessions, authenticated
//!   with a publishable key. See [`Client`].
//! - **Server** (feature `server`, default on): verifies access tokens issued by Fox Login. See
//!   [`verify_token`].
//! - **Admin** (feature `admin`, default on): the management API (applications, users),
//!   authenticated with a secret key (`sk_live_...`) or an organization API key (`fk_live_...`).
//!   See [`AdminClient`].

mod error;
mod transport;
mod types;

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "server")]
mod server;
#[cfg(feature = "admin")]
mod admin;

pub use error::Error;
pub use types::{
    AppConfig, CodeSentResult, CountryRestriction, CustomField, FieldRule, ProviderState, Providers, Session, SignInMethods,
    SignInResult, TokenPair, User, UserFields,
};

#[cfg(feature = "client")]
pub use client::{
    region_from_publishable_key, AuthState, Client, ClientBuilder, MemoryStorage, SessionStorage, SignUpInput, SignUpResult,
};

#[cfg(feature = "server")]
pub use server::{
    verify_token, JwksKeySource, KeySource, SessionClaims, StaticKeySource, VerifyOptions, DEFAULT_JWKS_URL, ISSUER,
};

#[cfg(feature = "admin")]
pub use admin::{
    AdminClient, AdminClientBuilder, Application, CreateApplicationInput, CreateUserInput, ADMIN_BASE_URL,
};
