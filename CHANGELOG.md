# Changelog

All notable changes to this project are documented in this file.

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
