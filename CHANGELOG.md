# Changelog

All notable changes to this project are documented in this file.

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
