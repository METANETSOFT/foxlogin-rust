# Changelog

All notable changes to this project are documented in this file.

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
