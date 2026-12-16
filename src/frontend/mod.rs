//! **Frontend** entry point: code that runs in the end user's app (browser via WASM, desktop,
//! mobile, CLI), authenticated with a publishable key (`pk_live_…`). Never put a secret key here.
//!
//! [`FoxLoginFrontend`] is the core client (cargo feature `frontend`): configuration, sign-up
//! (one call and in steps), password and email-code sign-in, password reset, the second sign-in
//! step with a code ([`FoxLoginFrontend::verify_mfa`]), tokens and refresh, profile, sign-out,
//! locate / availability / IP check, the discovery document and `request(…)`; sign-in with an
//! email, phone or username ([`FoxLoginFrontend::sign_in_with_identifier`]), guest sign-up,
//! the `requirements` step ([`FoxLoginFrontend::complete_requirements`]) and the user's own
//! identifier management ([`FoxLoginFrontend::start_identifier_change`]).
//!
//! Every other feature is a module of functions that take the core client as first argument,
//! behind its own cargo feature, so an application that does not turn a feature on does not
//! compile it:
//!
//! | Module | Cargo feature | What |
//! |---|---|---|
//! | [`social`] | `social` | Google, Microsoft, GitHub, Apple; the social return page |
//! | [`magic_link`] | `magic-link` | sign-in links by email and their return page |
//! | [`passkeys`] | `passkeys` | adding, listing and signing in with passkeys; passkey as second factor |
//! | [`mfa`] | `mfa` | TOTP, SMS second factor, step-up |
//! | [`sms`] | `sms` | SMS sign-in |
//! | [`hosted`] | `hosted` | the hosted sign-in / sign-up / reset / sign-out pages |
//! | [`invitations`] | `invitations` | looking up and accepting invitations |
//!
//! ```toml
//! foxlogin = { version = "0.11", default-features = false, features = ["frontend", "social"] }
//! ```
//!
//! ```no_run
//! # #[cfg(feature = "social")]
//! # async fn run() -> Result<(), foxlogin::Error> {
//! use foxlogin::frontend::{social, FoxLoginFrontend};
//!
//! let fox = FoxLoginFrontend::new("pk_live_eu_abc123")?;
//! fox.sign_in("a@b.com", "s3cret!").await?;
//! let url = social::google_sign_in_url(&fox, "https://app.example/callback", Some("st"), None);
//! # Ok(())
//! # }
//! ```
//!
//! The all-in-one [`crate::Client`] (cargo feature `client`, on by default) is this core with
//! every feature as a method, as in earlier versions.

mod base;
mod identifiers;
mod steps;

#[cfg(feature = "hosted")]
pub mod hosted;
#[cfg(feature = "invitations")]
pub mod invitations;
#[cfg(feature = "magic-link")]
pub mod magic_link;
#[cfg(feature = "mfa")]
pub mod mfa;
#[cfg(feature = "passkeys")]
pub mod passkeys;
#[cfg(feature = "sms")]
pub mod sms;
#[cfg(feature = "social")]
pub mod social;

pub use base::{
    region_from_publishable_key, AuthState, FoxLoginFrontend, FoxLoginFrontendBuilder, MemoryStorage, SessionStorage, SignUpInput,
    SignUpOutcome, SignUpResult, UpdateProfileInput,
};
pub use identifiers::{
    IdentifierAction, IdentifierChange, IdentifierChangeInput, IdentifierChangeStep, IdentifierFactor, IdentifierFactors,
    IdentifierList, IdentifierUpdate,
};
pub use steps::{create_pkce, CompleteSignUpInput};

pub use crate::discovery::{DiscoveryDocument, RequestOptions};
pub use crate::error::Error;
pub use crate::types::{
    AppConfig, Availability, CodeSentResult, Identifier, IdentifierKind, IdentifierSettings, IpCheck, Pkce, RequirementDetails,
    RequirementVerify, Requirements, SignInResult, User,
};
