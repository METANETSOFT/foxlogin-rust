# Changelog

All notable changes to this project are documented in this file.

## Unreleased

**Security: social sign-in checks `state` and uses PKCE** (fox-operations#4043, #3966).

- `google_sign_in_url` / `oauth_sign_in_url` always send `state` and an S256 `code_challenge`.
  The SDK makes them (or takes your `state`) and keeps them 15 minutes in the client's memory;
  `handle_redirect` checks `state` and sends the verifier.
- **Behaviour change:** a provider return that cannot be checked fails with `invalid_state`. If
  the callback runs in another process or client than the one that built the URL, use the
  `_with_challenge` / `_with_verifier` functions.
- Web backends: new `google_sign_in_url_with_challenge`, `oauth_sign_in_url_with_challenge`,
  `handle_redirect_with_verifier` and `exchange_google_code_with_verifier`. Make the pair with
  `create_pkce()`.

## [Unreleased]

## [1.12.1] — 24 December 2026

Fixes magic-link sign-in. Nothing breaks: existing code compiles and runs unchanged.

### Fixed

- Magic-link sign-in failed with `400 invalid_code_challenge` in 1.12.0 and earlier, because the
  SDK did not send the PKCE challenge the server requires. `send_magic_link` now makes a verifier,
  keeps it in the client's session storage for 15 minutes and sends its challenge;
  `sign_in_with_magic_link`, `handle_magic_link_redirect` and `Client::handle_redirect` send the
  verifier. Existing calls work without a change when the same client, or one with the same
  storage, asks for the link and handles the return.

### Added

- `sign_in_with_magic_link_code`: sign in with the six-digit code from the same email when it was
  opened on another device.
- For web backends that keep the verifier per visitor, with the existing `create_pkce`:
  `send_magic_link_with_challenge`, `sign_in_with_magic_link_with_verifier`,
  `sign_in_with_magic_link_code_with_verifier` and `handle_magic_link_redirect_with_verifier`.
  All are functions in `frontend::magic_link` and methods of `Client`.
- `error_codes::LINK_OTHER_BROWSER` (`link_other_browser`): the link was opened where it was not
  asked for. Nobody is signed in and the link stays usable.
  `error_codes::MAGIC_LINK_NOT_STARTED` (`magic_link_not_started`): this client has no live
  verifier.

## [1.12.0] — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

## [0.12.0] — 16 December 2026

Stable release of everything since 0.9.0 (the 0.10 and 0.11 betas below) plus: flexible
sign-in identifiers (email, phone, username), sign-in requirements, identifier changes with a
strong second factor, guest sign-up removed, the full application update, a security fix that
makes `VerifyOptions::application_id` required by default (fox-operations#3960), and opt-in
axum / actix-web integrations.

### Fixed: region of new-style user ids

- The region is read from both user id shapes: `usr_eu_…` (older servers) and `usr_eu1_…`
  (newer servers add a cell number after the region). The same applies to region-bound tokens
  such as `prt_tr1_…` and `fit_eu1_…`. Before, an id like `usr_eu1_…` named no region and calls
  after sign-in went to the entry host.

### Application update carries every setting

- `UpdateApplicationInput` carries every setting `PATCH /v1/applications/{app_id}` accepts,
  among them `password`, `lockout`, `session`, `block_disposable_email` and `allowed_origins`
  (replaces the list; an empty list allows every origin). `None` fields are not sent.

### Identifier changes need a strong second factor, not a code to the old value

- New `error_codes::IDENTIFIER_CHANGE_2FA_REQUIRED` (`identifier_change_2fa_required`):
  `update_profile` that would change email, phone or username now fails with `409
  identifier_change_2fa_required` (was `identifier_change_required`) with `details` `field`,
  `factors` (strong factors the account has; empty: set one up first) and `steps`
  (`["factor", "new_code"]`). `identifier_change_required` stays the Management API code; the
  application owner changes identifiers directly with `add_user_identifier` /
  `update_user_identifier` / `delete_user_identifier` (no codes, no 2FA).
- Identifier changes run `factor` then `new_code` (email, phone) or `factor` only (delete,
  username); no code is sent to the old value.
- **Deprecated:** `submit_identifier_change_old_code` is `#[deprecated]`. It keeps working, but
  only changes started before 2026-12-15 carry a legacy `old_code` step.

### Added: axum and actix-web integrations (cargo features, off by default)

- Feature `axum`: `foxlogin::axum` with `require_auth`, `optional_auth` and `require_role`
  middleware (for `axum::middleware::from_fn`) and the `FoxUser` / `OptionalFoxUser`
  extractors.
- Feature `actix-web`: `foxlogin::actix_web` with the same middleware (for `.wrap`) and
  extractors.
- Both answer `{"error": {"code", "message"}}` with `401` (no or bad token), `403`
  (`requirements_pending`, `forbidden` without the role) or `503` (key set unreachable), and
  read the token from `Authorization: Bearer`, else the `foxlogin_token` cookie.
- Feature `server`: `FoxAuth` (a request's token, verified; for any framework),
  `TokenVerifier`, `has_role` and `DEFAULT_COOKIE` in `foxlogin::server`.
- axum and actix-web are optional dependencies: without their features nothing of them is
  compiled. The default features are unchanged.

### Security fix (fox-operations#3960): `VerifyOptions::application_id` is required by default

Every application in a region signs session tokens with the same region key, so a valid
signature alone never proved which application issued a token. Before this change,
`verify_token` only compared the token's application when a caller explicitly set
`VerifyOptions::application_id` — the default accepted *any* application's token. A free
account could mint a token on its own application, set labels like `{"role": "admin"}` or a
spoofed `email`/`email_verified`, and a victim backend that forgot to call
`.application_id(...)` would accept it: privilege escalation / account takeover across
tenants. Fox Login's own servers were not affected.

- **Breaking:** `verify_token` now returns `Error { code: "missing_application_id" }` (401) by
  default unless `VerifyOptions::application_id` is set (recommended) or the caller explicitly
  opts out with `VerifyOptions::multi_app(true)` for a backend that deliberately serves more
  than one of its own applications and checks `SessionClaims::aud`/`SessionClaims::app` itself.
- New `SessionClaims::aud` (the application a token was issued for, when the server sends it).
  `verify_token` checks `aud`, falling back to the legacy `app` claim for tokens signed before
  this change.

### Removed

- Guest sign-up: `FoxLoginFrontend::sign_up_as_guest` (`POST /v1/client/sign_up/guest`),
  `IdentifierSettings::guest` (an `identifiers.guest` key from older servers is ignored),
  `error_codes::GUEST_DISABLED` and the `client.sign_up.guest` built-in operation. Guests are
  now ordinary username accounts your server creates with the secret key:
  `create_user(app_id, CreateUserInput { username: Some(..), password: Some(..), country: "TR".into(), ..Default::default() })`
  (no email or phone); the app then signs in with `sign_in_with_identifier(username, password)`.
  `Identifier::source` may still be `"guest"` for older accounts.

### Added

- Flexible sign-in identifiers (email, phone, username):
  - `User` has `phone`, `phone_verified`, `username`, `identifiers` (`Identifier`,
    `IdentifierKind`), `frozen` and `identifier_change`.
  - `AppConfig::identifiers` (`IdentifierSettings`: `email`, `phone`, `username` modes,
    `default_calling_code`; `"on"` is read as `"optional"`), `SignInMethods::sms`,
    `CustomField::off_since`, `FieldRule::effective_mode` / `CustomField::effective_mode`.
  - `parse_identifier(typed, default_calling_code)`: the server's sign-in box rule.
  - `FoxLoginFrontend::host_for_identifier`, `send_identifier_code`,
    `sign_in_with_identifier_code`, `start_password_reset_for_identifier`,
    `confirm_password_reset_for_identifier`, `verify_sign_up_identifier`,
    `start_sign_up_with_identifier`, `check_sign_up_code_for_identifier`.
  - Identifier management for the signed-in user (`frontend::identifiers`): `list_identifiers`,
    `start_identifier_change`, `submit_identifier_change_old_code`,
    `identifier_change_passkey_options`, `submit_identifier_change_factor`,
    `confirm_identifier_change`, `resend_identifier_change_code`, `cancel_identifier_change`,
    `make_identifier_primary`, `dispute_identifier_change`, `restore_identifier_dispute`.
  - The `requirements` sign-in outcome: `SignInResult::Requirements(Requirements)` with
    `requirement::{DATA_REQUIRED, MFA_SETUP_REQUIRED, VERIFICATION_REQUIRED}`,
    `RequirementDetails`, `RequirementVerify`. The requirements token is held in memory (never
    as a session) and used by `get_profile`, `update_profile` and the identifier calls;
    `requirements_token()`, `complete_requirements()`, `complete_requirements_with_token()`.
  - `error_codes` constants (`STRONG_FACTOR_REQUIRED`, `REQUIREMENTS_PENDING`, `LINK_STALE`,
    `IDENTIFIER_TAKEN`, `IDENTIFIER_CHANGE_REQUIRED`, `LAST_IDENTIFIER`, `REQUIRED_IDENTIFIER`,
    `IDENTIFIERS_FROZEN`, `LABELS_NOT_ALLOWED`, `MISSING_IDENTIFIER`,
    `PLAN_LIMIT`, `CUSTOM_FIELD_NOT_DELETABLE`, `INVALID_EMAIL`, `INVALID_PHONE`,
    `INVALID_USERNAME`), `Error::is` and `Error::details_strings`.
  - Server: `FoxLoginServer::list_users` (`ListUsersInput` filters, among them
    `email_verified` / `phone_verified`; `UserList`), `set_labels` (`PUT …/users/{id}/labels`),
    `list_user_identifiers`, `add_user_identifier`, `update_user_identifier`,
    `delete_user_identifier`, `unfreeze_user` (`IdentifierWriteResult`: `Applied` or a 202
    `ApprovalRequested`), `verify_link` (`VerifyLinkOptions`, `LinkVerification`; `410
    link_stale`). `CreateUserInput` takes `phone`, `phone_verified` and `username`.
  - `SessionClaims::phone_number`, `phone_number_verified`, `preferred_username`, `req`.
  - Built-in operations for the new endpoints (`client.identifiers.*`,
    `client.requirements.complete`, `client.sign_in.code`, `client.sign_in.code.verify`,
    `links.verify`, `users.identifiers.*`, `users.labels.set`,
    `users.list`, `users.unfreeze`).
- Two entry points, frontend and server (SDK spec "Frontend and server split"):
  - `foxlogin::frontend` (cargo feature `frontend`) with the core client `FoxLoginFrontend`
    (and `FoxLoginFrontendBuilder`): config, sign-up (also in steps), password and email-code
    sign-in, password reset, `verify_mfa` / `verify_mfa_with_factor`, tokens and refresh,
    profile, sign-out, locate / availability / IP check, discovery and `request`.
  - Feature modules of functions that take the core client, each behind its own cargo feature
    so it is not compiled when not turned on: `frontend::social` (`social`),
    `frontend::magic_link` (`magic-link`), `frontend::passkeys` (`passkeys`), `frontend::mfa`
    (`mfa`), `frontend::sms` (`sms`), `frontend::hosted` (`hosted`), `frontend::invitations`
    (`invitations`). `social::handle_redirect` handles social returns only; the new
    `magic_link::handle_magic_link_redirect` handles magic links.
  - `foxlogin::server` (cargo feature `server`) with `FoxLoginServer` (the management client,
    `FoxLoginServerBuilder`), `verify_token`, `require_fresh_auth` and their types.
- `FOXLOGIN_BASE_URL` environment variable (`foxlogin::BASE_URL_ENV`, `foxlogin::env_base_url()`):
  the deployment root where the discovery document is served (e.g.
  `https://api-staging.foxlogin.app`); trimmed, empty means unset, trailing `/` removed. When
  no `base_url` / `discovery_url` is given, `Client` reads the document there and takes the
  region hosts from it (the variable is not the entry host), `AdminClient` uses it as the
  Management API base, and `verify_token` (`VerifyOptions::new()` / `JwksKeySource::default()`)
  reads the issuer and key sets from it. Its host is trusted by the host check. Precedence:
  explicit option > `FOXLOGIN_BASE_URL` > built-in hosts.

### Changed

- `AdminClient` / `AdminClientBuilder` are now type aliases of `FoxLoginServer` /
  `FoxLoginServerBuilder` (same type; every existing call compiles unchanged).
- `Client` is now built on the split: it wraps `FoxLoginFrontend` (reached through `Deref`, so
  every core method works as before) and has every feature as a method that calls the feature
  module. Its `handle_redirect` handles social returns and magic links as before; new
  `Client::handle_magic_link_redirect`, `Client::frontend()`, `Client::into_frontend()`.
- Cargo features: `client` now means the all-in-one client and turns on `frontend` and every
  feature unit; `server` now also turns on `admin` (it is the server entry point). Defaults
  (`client`, `server`, `admin`) are unchanged, as is everything they make available.
- `sign_in_with_identifier` reads the box by the server's rule and locates by email, phone or
  username by the value's shape. Before, a value without `@` was located by username only when
  `sign_in.username` was on, else as an email. It sends the trimmed value.
- `verify_mfa`, `finish_waiting_sign_in` and passkey MFA fail with `403 requirements_pending`
  (the requirements token is held) when the server answers `status: "requirements"`.
- `sms` uses the shared `host_for_phone`.

### Breaking changes

- `User::email` is `Option<String>` (a user may sign up with only a phone or a username);
  `email_verified` defaults to `false` when absent.
- `SignInResult` has a new variant, `Requirements(Requirements)`: exhaustive matches need an arm.
- `SignUpInput`: `email` and `password` are `Option<String>`, new `phone` and `username`; there
  is no `labels`. `sign_up` returns `SignUpOutcome` (`VerificationSent { channel }` or
  `Completed(SignInResult)`) instead of `SignUpResult`; it checks identifiers locally
  (`missing_identifier`, `invalid_email`, `invalid_phone`, `invalid_username`).
- `CompleteSignUpInput`: every field is optional (`email`, `phone`, `identifier`, `code`,
  `password`, `username`, `name`, `profile`, `country`).
- `CreateUserInput::email` is `Option<String>`.
- `SessionClaims` has new public fields (struct literals need them).
- `verify_token` refuses a token with a non-empty `req` claim (`403 requirements_pending`).
- `FieldRule::editable` defaults to `true` when absent.
- `sign_in_with_identifier` locates a value without `@` by its shape (phone or username) even
  when `sign_in.username` is off.

## [0.11.0-beta.2] - 2026-12-13

Pre-release. The rest of SDK contract 0.11: sign-in by username and the new management calls.

### Added

- `Client::sign_in_with_identifier(identifier, password)`: sends `{identifier, password}` to
  `POST /v1/client/sign_in`. The identifier is the email, or the username where the
  application has `sign_in.username` on; an identifier without `@` is then located with
  `POST /v1/client/locate {username}` (cached per username) so the call goes to the user's
  region. `sign_in(email, password)` is unchanged and still sends `email`.
- `SignInMethods::username` (`sign_in.username` of the app info); `false` on older servers.
- `AdminClient::verify_token(app_id, token)` → `TokenVerification { valid, alg, claims }`
  (`POST /v1/applications/{app_id}/tokens/verify`, scope `users:read`). Server only: the API
  answers `403 secret_key_in_browser` to requests with `Origin` or `Sec-Fetch-Site`. A fallback;
  local `verify_token` (EdDSA and ML-DSA-44) stays the default.
- `CreateApplicationInput::token_alg` (`"EdDSA"`, the default, or `"ML-DSA-44"`), sent only
  when set.
- `AdminClient::update_application(app_id, UpdateApplicationInput)` (`PATCH
  /v1/applications/{app_id}`), with `sign_in.username` (`UpdateSignInSettings`).
- `AdminClient::organization_claim_link()` → `ClaimLink { claim_url }` (`POST /v1/claim-link`,
  organization API key only).
- Built-in operations `applications.tokens.verify`, `applications.update` and
  `organization.claim_link`.
- README: an AI agent can start with the MCP server `https://api.foxlogin.app/mcp` (tool
  `create_account`, no key).

New error codes are passed through as `Error::code`: `required_after_users`,
`username_field_off`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
`claim_not_found`, `agent_sign_ups_closed`.

### Changed

- `CreateApplicationInput` derives `Default` and has the new `token_alg` field: struct
  literals need `token_alg: None` or `..Default::default()`.

## [0.11.0-beta.1] - 2026-12-12

Pre-release. SDK contract 0.11: hosts and paths come from the discovery document.

### Added

- The client, the management client and token verification read hosts and paths from
  `/.well-known/foxlogin-configuration`: region hosts, the Management API, key sets
  (`jwks_uris`), issuer, and each operation's method and path. A region or path added to the
  document is used without an SDK update. The copy is kept for `max-age`, revalidated with its
  ETag, and stored in the client's session storage; if discovery is down the last good copy
  and then the built-ins are used. Discovery failing never fails a sign-in.
- Only `https` hosts under `foxlogin.app` are accepted from the document; other hosts make the
  document refused (the previous copy stays). `allowed_host` trusts more hosts; `http` only for
  `localhost`/`127.0.0.1` named with `http://`.
- `Client::request` / `AdminClient::request` call any operation by its id with
  `RequestOptions` (path parameters, query, body); `Client::operation_url` builds an
  operation's URL. `discovery_document()` and `refresh_discovery()` on both clients.
  New errors: `unknown_operation`, `operation_not_callable`.
- `ClientBuilder` / `AdminClientBuilder`: `discovery_url`, `allowed_host`.
- `VerifyOptions::discovery_url`, `allowed_host`, `issuer`; `JwksKeySource::discovered`.
  Verification fetches every key set in `jwks_uris` and accepts the key from any of them; an
  unknown `kid` refreshes the document first.

### Changed

- New accounts are not created in a region whose `status` is not `active`; such sign-ups go
  to the entry host.
- The Management API host is the document's `management_api` once a copy is held (the
  configured `base_url` is where the document is read).

## [0.10.0-beta.1] - 2026-12-10

Pre-release. This release brings the JavaScript SDK's 0.10 contract to Rust.

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out). A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `account_host()`: that host, for your own calls with the access token.

### Added

- Token verification picks the key by the token's `kid` and checks the key's own algorithm.
  Tokens may be signed with Ed25519 (`EdDSA`) or ML-DSA-44 (`ML-DSA-44`, FIPS 204; JWKS keys of
  type `AKP` as in RFC 9964). ML-DSA-44 is checked with the RustCrypto `ml-dsa` crate. Tokens
  without a `kid`, with `crit` or `b64` headers, or with any other algorithm are refused.
- `VerifyOptions::algorithm(TokenAlgorithm)` pins the application's algorithm: a token signed
  with the other one is refused (`invalid_token`).
- `JwksKeySource` refetches the JWKS for an unknown `kid`, at most every 30 seconds.
- `StaticKeySource::with_ml_dsa_44_key` and `StaticKeySource::from_jwks`.
- `SessionClaims` gains the auth facts `amr`, `auth_time`, `mfa`, `mfa_time`, `email` and
  `email_verified`; `require_fresh_auth(&claims, &FreshAuthOptions)` answers
  `step_up_required` (403, `details["factor"]` `"password"` or `"mfa"`).
- Client: `step_up` (replaces the access token, keeps the refresh token); sign-up in steps
  (`start_sign_up`, `check_sign_up_code`, `complete_sign_up`); password reset by link
  (`start_password_reset_with_redirect`, `check_password_reset_link`,
  `confirm_password_reset_link`); invitations (`lookup_invitation`, `accept_invitation`);
  `oauth_sign_in_url` for Google, Microsoft, GitHub and Apple (`invalid_provider` otherwise);
  magic links (`send_magic_link`, `sign_in_with_magic_link`, and `fox_magic` in
  `handle_redirect`); SMS as a second factor (`send_mfa_sms_code`, `verify_mfa_with_factor`,
  `setup_sms_mfa`, `enable_sms_mfa`, `send_sms_mfa_code`, `remove_sms_mfa`); passkeys
  (registration, list, rename, delete, sign-in and second factor); hosted pages
  (`create_pkce`, `hosted_sign_in_url`, `handle_hosted_redirect`, `exchange_hosted_code`,
  `hosted_sign_out_url`).
- `AppConfig` carries `sign_up`, `password_reset` and `passkeys` settings; `Providers` carries
  Microsoft, GitHub and Apple; `SignInMethods` carries `magic_link`.
- `Application::token_alg`: the application's token algorithm, to pin with
  `VerifyOptions::algorithm`.
- Admin: `batch_users`, `list_user_passkeys`, `delete_user_passkey`, invitations
  (`create_invitation`, `bulk_invitations`, `list_invitations`, `get_invitation`,
  `revoke_invitation`, `resend_invitation`) and providers (`list_providers`, `get_provider`,
  `update_provider`).

### Changed

- **Breaking:** `SignInResult::MfaRequired` and `SignInResult::MfaSetupRequired` have a new
  field `factors` (the second factors the user has). Match with `MfaRequired { mfa_token, .. }`.
- **Breaking:** `SessionClaims` has new fields (struct literals must set them).
- The stored session keeps the session id (for `hosted_sign_out_url`).
- `rust-version` is now 1.87 (was 1.85; needed by `ml-dsa`). New dependencies: `ml-dsa` (feature
  `server`), `base64`, `sha2`, `getrandom`.
### Changed (breaking)

- **Labels are a string or a list of strings.** New `LabelValue` (`One(String)` /
  `Many(Vec<String>)`) and `Labels` (`BTreeMap<String, LabelValue>`). `User.labels`,
  `InvitationInfo.labels`, `UserInvitation.labels`, `CreateUserInput.labels`,
  `CreateInvitationInput.labels` and `BulkInvitationsInput.labels` are `Labels`;
  `SessionClaims.labels` is `HashMap<String, LabelValue>`. Before, a user, invitation or token
  with a list-valued label (a label group with `selection: multiple`) failed to decode.
  Migration: `labels.insert(k, "v".into())` to write, `labels[k].as_str()` /
  `.values()` / `.contains("v")` to read; `labels[k] == "v"` still compiles.

## [0.9.0] - 2026-12-04

This release brings the JavaScript SDK's 0.7.0, 0.8.0 and 0.9.0 (there were no Rust 0.7.0 or
0.8.0).

### Added

- Two-factor: `Client::setup_totp(mfa_token)` (returns `TotpSetup { secret, otpauth_url }`),
  `Client::enable_totp(code, mfa_token)` (returns `TotpEnabled { recovery_codes, user }`) and
  `Client::disable_totp(code)`. Without `mfa_token` they use the signed-in user's access token;
  with the token from the new `SignInResult::MfaSetupRequired` (application policy "required")
  they finish the sign-in, and `enable_totp` stores the session. `recovery_codes` is empty when
  the application turned them off.
- Google: `Client::handle_redirect(url, expected_state)` reads the redirect URL and returns a
  `GoogleRedirect`: `SignIn` (the `fox_code` exchanged at `fox_region`), `CountryRequired` or
  the new `ProfileRequired { ticket, fields, country }` when the application requires fields
  Google does not give. `fox_error` and a state mismatch (`invalid_state`) are errors.
- `Client::check_ip()`: the visitor's IP country and whether the application allows sign-up
  and sign-in from there (`IpCheck`). The server refuses with `ip_country_not_allowed` (403).
- SMS sign-in: `Client::send_sms_code(phone)` and `Client::sign_in_with_sms(phone, code)`. The
  number is checked and normalised first (`invalid_field`, status 0), then located with
  `/v1/client/locate` (cached) and both calls go to that region.

### Changed

- **Breaking:** `SignInResult` has a new variant `MfaSetupRequired { mfa_token }`.
- **Breaking:** `Client::complete_google_sign_up` takes a `CompleteGoogleSignUpInput { ticket,
  country, profile }`; `country` is optional when the redirect carried one, and a malformed
  `phone` in `profile` fails with `invalid_field` before sending.

## [0.6.0] - 2026-12-04

This release also brings the profile calls of the JavaScript SDK's 0.5.0 (there was no Rust
0.5.0).

### Added

- Multi-region: users are stored in their country's region. `sign_up` sends to the region of
  `country` (and retries once at the host named by a `wrong_region` answer); `sign_in`,
  `verify_sign_up`, email codes and password reset ask `/v1/client/locate` first (cached per
  address); refresh, sign-out, 2FA and profile calls go to the session's region. New
  `Client::region_for_country(country)`, `ClientBuilder::region_host(region, host)` and
  `AppConfig::regions` (`Regions`). `get_app_config` is cached after the first success.
- `is_valid_email`, `normalize_phone`, `is_valid_phone`, `is_valid_username` (international
  phone numbers with the country code) and `Client::check_availability(field, value)` for
  usernames and phone numbers (returns `Availability`). `sign_up` rejects a malformed email
  (`invalid_email`) or `profile` phone (`invalid_field`) with status 0 before sending.
- `Client::get_profile()` and `Client::update_profile(UpdateProfileInput { name, profile })`:
  the signed-in user reads and changes their own details (only fields the application marks
  "user can edit"); the stored user is updated and listeners are notified.

### Changed

- **Breaking:** `Client::exchange_google_code(code, region)` takes the `fox_region` query
  parameter of the redirect URI (`None` keeps the entry host), since the code is issued by the
  user's region.
- **Breaking (struct literals):** `AppConfig` has a new `regions` field.
- `ClientBuilder::base_url` also sets the host of the publishable key's region unless
  `region_host` overrides it.

## [0.4.0] - 2026-12-03

### Added

- Google sign-in: `Client::google_sign_in_url(redirect_uri, state, country)`,
  `Client::exchange_google_code(code)` (the `fox_code` on the redirect URI; returns a
  `SignInResult` like `sign_in`) and `Client::complete_google_sign_up(ticket, country)` for a
  new user whose country is needed. Works the same with Fox Login's Google app and with an
  application's own Google app.
- `Client::get_app_config()` returns an `AppConfig` with the application's sign-in methods,
  providers and user fields. New error codes `method_disabled`, `missing_field`,
  `invalid_field` and `field_taken` arrive as `Error`; `details_str("field")` names the field.

### Changed

- **Breaking (struct literals):** `SignUpInput` has a new `profile` field (the values of the
  application's user fields) and now derives `Default`; add `profile: None` or
  `..Default::default()`. `User` has a new `profile` field.
- `CountryRestriction` moved to the always-available types (still `foxlogin::CountryRestriction`).

## [0.3.1] - 2026-12-02

### Changed

- `AdminClient` accepts per-application secret keys (`sk_live_…`) as well as organization API
  keys (`fk_live_…`). Other keys fail with `invalid_api_key`.

## [0.3.0] - 2026-12-02

### Added

- `Client::send_sign_in_code` / `Client::sign_in_with_code` (passwordless sign-in with an
  emailed code) and `Client::start_password_reset` / `Client::confirm_password_reset`.
- Two-factor authentication: `Client::verify_mfa(mfa_token, code)` finishes a sign-in that
  returned `SignInResult::MfaRequired`.

### Changed (breaking)

- `Client::sign_in`, `Client::verify_sign_up`, `Client::sign_in_with_code` and
  `Client::confirm_password_reset` now return `Result<SignInResult, Error>` instead of
  `Result<User, Error>`. `SignInResult` is `SignedIn { user }` (session stored) or
  `MfaRequired { mfa_token }` (nothing stored — call `Client::verify_mfa`).

## [0.1.0] - 2026-12-02

### Added

- Initial release.
- `client` feature (default on): `Client` — region parsed from the publishable key, sign up,
  verify sign up, sign in, refresh, sign out, `get_token` (auto-refreshes within 60s of expiry;
  concurrent callers share one in-flight refresh via a `tokio::sync::Mutex` gate), `on_change`
  listener, pluggable `SessionStorage` (`MemoryStorage` default).
- `server` feature (default on): `verify_token` — EdDSA (Ed25519) only via `jsonwebtoken`'s
  `rust_crypto` backend, issuer check, 60s leeway, JWKS fetched from
  `https://api.foxlogin.app/.well-known/jwks.json` and cached for 1 hour (refetched once on an
  unknown `kid`), optional application id check, injectable `KeySource` (`StaticKeySource`) for
  tests.
- `admin` feature (default on): `AdminClient` — applications create/list/get, users create/get.
- `Error` type implementing `std::error::Error`, carrying `status`, `code`, `message`,
  `retryable`, `retry_after`, `region` and `details`.
