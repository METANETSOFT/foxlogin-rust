//! **Server** entry point (cargo feature `server`): code that runs only on your backend.
//!
//! - [`FoxLoginServer`]: the Management API client (applications, users, invitations,
//!   providers), authenticated with a secret key (`sk_live_…`) or an organization API key
//!   (`fk_live_…`). [`AdminClient`] is its name in earlier versions and stays as an alias.
//! - [`verify_token`]: checks a Fox Login access token (EdDSA or ML-DSA-44, by `kid`) and returns
//!   its claims; [`require_fresh_auth`] checks a recent sign-in or step-up.
//!
//! Never ship this module's keys to a browser or an app.
//!
//! ```no_run
//! # async fn run(bearer: &str) -> Result<(), foxlogin::Error> {
//! use foxlogin::server::{verify_token, FoxLoginServer, VerifyOptions};
//!
//! let claims = verify_token(bearer, &VerifyOptions::new().application_id("app_123")).await?;
//! let fox = FoxLoginServer::new("sk_live_...")?;
//! let user = fox.get_user("app_123", &claims.sub).await?;
//! # Ok(())
//! # }
//! ```

pub use crate::admin::{
    AdminClient, AdminClientBuilder, Application, BulkInvitationError, BulkInvitationItem, BulkInvitationsInput,
    BulkInvitationsResult, ClaimLink, CreateApplicationInput, CreateInvitationInput, CreateUserInput, FoxLoginServer,
    FoxLoginServerBuilder, InvitationList, ListInvitationsInput, Provider, ProviderCredentials, TokenVerification,
    UpdateApplicationInput, UpdateProviderInput, UpdateSignInSettings, UserBatch, UserInvitation, ADMIN_BASE_URL,
};
pub use crate::verify::{
    require_fresh_auth, verify_token, FreshAuthOptions, JwksKeySource, KeySource, SessionClaims, StaticKeySource, TokenAlgorithm,
    VerificationKey, VerifyOptions, DEFAULT_JWKS_URL, ISSUER,
};

pub use crate::discovery::{DiscoveryDocument, RequestOptions};
pub use crate::error::Error;
pub use crate::types::{LabelValue, Labels, User};
