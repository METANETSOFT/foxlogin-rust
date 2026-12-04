# foxlogin

Rust SDK for [Fox Login](https://foxlogin.app): end-user sign-up/sign-in sessions, server-side
token verification, and a management (admin) API client.

## Install

```sh
cargo add foxlogin
```

or in `Cargo.toml`:

```toml
[dependencies]
foxlogin = "0.9"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

All three parts (`client`, `server`, `admin`) are enabled by default; disable the ones you
don't need with `default-features = false, features = [...]`.

## Client quick start

Use the client part wherever your users sign in, with your **publishable** key
(`pk_live_...`). The region is parsed from the key; you never pass a region yourself.

```rust
use foxlogin::Client;

#[tokio::main]
async fn main() -> Result<(), foxlogin::Error> {
    let client = Client::new("pk_live_eu_abc123")?;

    client.sign_up(foxlogin::SignUpInput {
        email: "a@b.com".into(), password: "s3cret!".into(), country: "DE".into(), name: None, profile: None,
    }).await?; // always resolves to "verification_sent" on success

    match client.verify_sign_up("a@b.com", "123456").await? {
        foxlogin::SignInResult::SignedIn { user } => println!("signed in as {}", user.email),
        foxlogin::SignInResult::MfaRequired { mfa_token } => {
            // ask the user for their authenticator app's 6-digit code, then:
            let user = client.verify_mfa(&mfa_token, "123456").await?;
            println!("signed in as {} after MFA", user.email);
        }
    }

    // Later, anywhere in the app:
    let token = client.get_token().await?; // refreshes automatically; None when signed out
    Ok(())
}
```

`sign_in`, `verify_sign_up`, `sign_in_with_code` and `confirm_password_reset` all resolve to a
`SignInResult`: `SignedIn { user }` (the session is stored) or `MfaRequired { mfa_token }`
(nothing is stored — ask the user for their code and call `verify_mfa`).

### Passwordless sign-in and password reset

```rust
client.send_sign_in_code("a@b.com").await?; // always "code_sent"
match client.sign_in_with_code("a@b.com", "123456").await? {
    foxlogin::SignInResult::SignedIn { user } => { /* ... */ }
    foxlogin::SignInResult::MfaRequired { mfa_token } => { /* ... */ }
}

client.start_password_reset("a@b.com").await?; // always "code_sent"
client.confirm_password_reset("a@b.com", "654321", "new-password").await?; // ends other sessions
```

`Client::new` defaults to in-memory session storage. Implement `foxlogin::SessionStorage` to
persist the session (Keychain, Android Keystore, an encrypted file, ...), and pass it with
`Client::builder(key).storage(my_storage).build()`.

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the client sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address
(asked once per address), session calls (refresh, sign-out, 2FA, profile) to the user's
region. Your code is the same for every user. `client.region_for_country("TR").await` tells
which region a country maps to. For tests or self-hosting, override hosts with
`Client::builder(key).region_host("EU", "http://localhost:8081").region_host("TR", "http://localhost:8082")`.

### Check input before sending

```rust
use foxlogin::{is_valid_email, is_valid_phone, is_valid_username, normalize_phone};

assert!(is_valid_email("ayse@anka.com.tr"));
assert_eq!(normalize_phone("+90 532 123 45 67").as_deref(), Some("+905321234567")); // the country code is required
assert!(!is_valid_phone("0532 123 45 67"));
assert!(is_valid_username("ece_k"));

let check = client.check_availability("username", "ece").await?; // Availability { available: true, .. }
```

`check_availability` works for usernames and phone numbers (unique in the application across
all regions). Email addresses are never checked this way, so nobody can find out which
addresses have accounts. `sign_up` rejects a malformed email (`invalid_email`) or phone
(`invalid_field`, field `phone`) before sending anything.

### Sign in with Google

```rust
// Sign-in page: redirect the browser (the redirect URI must be listed under Redirect URLs).
let state = random_state(); // keep it in the user's session
let url = client.google_sign_in_url("https://your.app/auth/callback", Some(&state), None);

// https://your.app/auth/callback — pass the full URL and the state you kept:
match client.handle_redirect(&callback_url, Some(&state)).await? {
    None => { /* not a Fox Login return */ }
    Some(GoogleRedirect::SignIn(result)) => { /* SignedIn, MfaRequired or MfaSetupRequired */ }
    Some(GoogleRedirect::CountryRequired { ticket }) => {
        client.complete_google_sign_up(CompleteGoogleSignUpInput {
            ticket, country: Some("TR".into()), ..Default::default() // ask the user first
        }).await?;
    }
    Some(GoogleRedirect::ProfileRequired { ticket, fields, country }) => {
        // The application requires fields Google doesn't give (`fields`, e.g. ["username"]).
        // Ask for them (and the country when `country` is None); fix errors and send again.
        client.complete_google_sign_up(CompleteGoogleSignUpInput {
            ticket,
            country: if country.is_none() { Some("TR".into()) } else { None },
            profile: Some([("username".to_string(), serde_json::json!("ada"))].into_iter().collect()),
        }).await?;
    }
}
// A `fox_error` (e.g. "access_denied") or a different state comes back as an Error.
```

`handle_redirect` exchanges `fox_code` at the region named by `fox_region`; you can also call
`exchange_google_code(code, region)` yourself. Whether Google shows Fox Login's app or your own
Google app is set in the dashboard; the code is the same in both cases.

### Sign in with an SMS code

```rust
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
client.send_sms_code("+905321234567").await?; // invalid_field (status 0) for a bad number
let result = client.sign_in_with_sms("+905321234567", &code).await?; // like sign_in
```

The code is sent from (and checked at) the region of the user with that number.

### Only some countries (IP check)

```rust
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
let ip = client.check_ip().await?; // IpCheck { country: Some("US"), sign_up_allowed: false, sign_in_allowed: true, ip_check: true }
if !ip.sign_up_allowed { /* "Sign-up is not available in your country." */ }
// The server refuses anyway with Error code "ip_country_not_allowed" (403).
```

### Two-factor authentication

```rust
// The signed-in user turns 2FA on in their settings:
let setup = client.setup_totp(None).await?;            // show setup.otpauth_url as a QR code
let on = client.enable_totp(&code, None).await?;       // first code from the app; show on.recovery_codes once
client.disable_totp(&code).await?;

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA
// sets it up during sign-in, before getting a session.
if let SignInResult::MfaSetupRequired { mfa_token } = client.sign_in(email, password).await? {
    let setup = client.setup_totp(Some(&mfa_token)).await?;
    let done = client.enable_totp(&code, Some(&mfa_token)).await?; // signed in: done.user
}
```

`recovery_codes` is empty when the application turned recovery codes off.

### Sign-up fields

```rust
let app = client.get_app_config().await?; // sign-in methods, providers and user fields
// app.user_fields.fields["username"].mode == "required" -> show a required username input
client.sign_up(foxlogin::SignUpInput {
    email: "a@b.com".into(), password: "s3cret!".into(), country: "TR".into(),
    profile: Some([("username".to_string(), serde_json::json!("ayse"))].into_iter().collect()),
    ..Default::default()
}).await?;
```

A missing or invalid field fails with code `missing_field` / `invalid_field` (400) or
`field_taken` (409); `err.details_str("field")` names the field. A sign-in method that is off
answers `method_disabled` (403). `User::profile` holds the field values.

### Users edit their profile

```rust
let me = client.get_profile().await?; // fresh from the server, with `profile`
client.update_profile(foxlogin::UpdateProfileInput {
    name: Some("Ece".into()),
    profile: Some([("username".to_string(), serde_json::json!("ece"))].into_iter().collect()),
}).await?; // only fields marked "user can edit"
```

Both need a signed-in user (`signed_out`, 401, otherwise) and update the stored user. Errors:
`field_not_editable`, `missing_field`, `invalid_field` (400) and `field_taken` (409), with
`err.details_str("field")` naming the field.

## Server quick start

Use the server part in your backend to verify tokens your frontend sends as
`Authorization: Bearer <token>` — no call to Fox Login needed per request.

```rust
use foxlogin::{verify_token, VerifyOptions};

let opts = VerifyOptions::default().application_id("app_123"); // optional
match verify_token(&token, &opts).await {
    Ok(claims) => println!("request from user {} region {}", claims.sub, claims.rgn),
    Err(e) => {
        // e.code is "invalid_token" or "wrong_application"; e.status is 401.
    }
}
```

### axum middleware

```rust
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use foxlogin::{verify_token, SessionClaims, VerifyOptions};

async fn require_foxlogin_auth(mut req: Request, next: Next) -> Result<Response, StatusCode> {
    let token = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let opts = VerifyOptions::default().application_id(std::env::var("FOXLOGIN_APPLICATION_ID").unwrap_or_default());
    let claims: SessionClaims = verify_token(token, &opts).await.map_err(|_| StatusCode::UNAUTHORIZED)?;

    req.extensions_mut().insert(claims);
    Ok(next.run(req).await)
}
```

### Admin (management API)

Pass a secret key (`sk_live_...`) for one application, or an organization API key
(`fk_live_...`) for all applications. Keep both on your server only. Never ship them to a
client.

```rust
use foxlogin::{AdminClient, CreateUserInput};

// A secret key belongs to one application. Copy it from the application's API keys tab.
let admin = AdminClient::new(std::env::var("FOXLOGIN_SECRET_KEY").unwrap())?;

match admin.create_user("app_123", CreateUserInput {
    email: "new@user.com".into(), country: "TR".into(), ..Default::default()
}).await {
    Ok(user) => println!("created {}", user.id),
    Err(e) if e.code == "email_exists" => println!("already exists as {:?}", e.details_str("user_id")),
    Err(e) => return Err(e),
}
```

A secret key works only inside its own application, within the role you gave it (Full access,
Read and write users, Read only). For work across applications, such as creating a new
application, use an organization API key (page "API keys" in the dashboard):

```rust
use foxlogin::{AdminClient, CreateApplicationInput};

let org = AdminClient::new(std::env::var("FOXLOGIN_API_KEY").unwrap())?;
let app = org
    .create_application(CreateApplicationInput {
        name: "Anka Market".into(),
        region: "TR".into(),
        sector: None,
        user_countries: vec![],
        country_restriction: None,
    })
    .await?;
```

## Errors

Every failing call returns a `foxlogin::Error` (implements `std::error::Error`) carrying
`status`, `code`, `message`, `retryable`, `retry_after` (seconds, from `Retry-After`), `region`
and `details`.

## Testing

```sh
source $HOME/.cargo/env
cargo clippy --all-targets -- -D warnings
cargo test
```

Tests run every HTTP call against a local `axum` server bound to `127.0.0.1:0`, and verify
tokens signed with a locally generated Ed25519 key pair — nothing talks to the live service.

## License

MIT, see [LICENSE](./LICENSE).
