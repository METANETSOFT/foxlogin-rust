//! **Server** entry point (cargo feature `server`): code that runs only on your backend.
//!
//! - [`FoxLoginServer`]: the Management API client (applications, users, invitations,
//!   providers), authenticated with a secret key (`sk_live_…`) or an organization API key
//!   (`fk_live_…`). [`AdminClient`] is its name in earlier versions and stays as an alias.
//! - [`verify_token`]: checks a Fox Login access token (EdDSA or ML-DSA-44, by `kid`) and returns
//!   its claims; a restricted `requirements` token (claim `req`) is refused with `403
//!   requirements_pending`. [`require_fresh_auth`] checks a recent sign-in or step-up.
//! - [`FoxAuth`]: reads a request's token (`Authorization: Bearer`, else the `foxlogin_token`
//!   cookie) and verifies it, for any web framework; the `axum` and `actix-web` features build
//!   middleware and extractors on it ([`has_role`] checks a `roles`/`role` label).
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
    UpdateIdentifierSettings, UpdateLockout, UpdateMfaSettings, UpdatePasswordReset, UpdatePasswordRules, UpdateSessionRules,
    UpdateSignUp,
};
pub use crate::admin::{
    AddIdentifierInput, AdminClient, AdminClientBuilder, Application, ApprovalRequest, BulkInvitationError, BulkInvitationItem,
    BulkInvitationsInput, BulkInvitationsResult, ClaimLink, CreateApplicationInput, CreateInvitationInput, CreateUserInput,
    FoxLoginServer, FoxLoginServerBuilder, IdentifierWriteResult, InvitationList, LinkVerification, ListInvitationsInput,
    ListUsersInput, ManagedIdentifierUpdate, Provider, ProviderCredentials, TokenVerification, UpdateApplicationInput,
    UpdateIdentifierInput, UpdateProviderInput, UpdateSignInSettings, UserBatch, UserInvitation, UserList, VerifyLinkOptions,
    ADMIN_BASE_URL,
};
pub use crate::verify::{
    require_fresh_auth, verify_token, FreshAuthOptions, JwksKeySource, KeySource, SessionClaims, StaticKeySource, TokenAlgorithm,
    VerificationKey, VerifyOptions, DEFAULT_JWKS_URL, ISSUER,
};

pub use crate::server_auth::{has_role, FoxAuth, TokenVerifier, VerifyFuture, DEFAULT_COOKIE};

pub use crate::discovery::{DiscoveryDocument, RequestOptions};
pub use crate::error::{error_codes, Error};
pub use crate::types::{Identifier, IdentifierKind, LabelValue, Labels, User};
