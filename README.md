# foxlogin

Rust SDK for [Fox Login](https://foxlogin.app): end-user sign-up/sign-in sessions, server-side
token verification, and a management (admin) API client. Implements Fox Login SDK contract
0.11.

**AI agents:** an agent can start without any key at the MCP server
`https://api.foxlogin.app/mcp` (tool `create_account`): it opens an organization and an
application, and gives you a link to claim them. This SDK is for the code you write afterwards.

## Install

```sh
cargo add foxlogin
```

or in `Cargo.toml`:

```toml
[dependencies]
foxlogin = "1.12"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

The default features (`client`, `server`, `admin`) turn everything on; pick only what you need
with `default-features = false, features = [...]` (see below).

## Two entry points: frontend and server

| Import | Runs in | Key | What it has |
|---|---|---|---|
| `foxlogin::frontend` (feature `frontend`) | the user's app (desktop, mobile, CLI, WASM) | publishable `pk_live_…` | `FoxLoginFrontend`: config, sign-up (one call and in steps), password and email-code sign-in, password reset, second step with a code (`verify_mfa`), tokens and refresh, profile, sign-out, locate / availability / IP check, discovery and `request` |
| `foxlogin::frontend::<feature>` (one cargo feature each) | the user's app | publishable | one feature each, see below |
| `foxlogin::server` (feature `server`) | your backend only | secret `sk_live_…` / organization `fk_live_…` | `FoxLoginServer` (Management API), `verify_token`, `require_fresh_auth` |

Each feature is a module of functions that take the core client as their first argument, behind
its own cargo feature. A feature that is not turned on is not compiled at all, so its code (and
for `server`, the `jsonwebtoken` and `ml-dsa` dependencies) is not in your binary:

| Module | Cargo feature | Functions |
|---|---|---|
| `foxlogin::frontend::social` | `social` | `google_sign_in_url`, `oauth_sign_in_url` (Microsoft, GitHub, Apple), `handle_redirect`, `exchange_google_code`, `complete_google_sign_up` |
| `foxlogin::frontend::magic_link` | `magic-link` | `send_magic_link`, `handle_magic_link_redirect`, `sign_in_with_magic_link`, `sign_in_with_magic_link_code`, and the same calls with your own PKCE pair (`…_with_challenge`, `…_with_verifier`) |
| `foxlogin::frontend::passkeys` | `passkeys` | `start_/finish_passkey_registration`, `list_passkeys`, `rename_passkey`, `delete_passkey`, `start_/finish_passkey_sign_in`, `start_/finish_passkey_mfa` |
| `foxlogin::frontend::mfa` | `mfa` | `setup_totp`, `enable_totp`, `disable_totp`, `setup_sms_mfa`, `enable_sms_mfa`, `send_mfa_sms_code`, `send_sms_mfa_code`, `remove_sms_mfa`, `step_up` |
| `foxlogin::frontend::sms` | `sms` | `send_sms_code`, `sign_in_with_sms` |
| `foxlogin::frontend::hosted` | `hosted` | `hosted_sign_in_url`, `handle_hosted_redirect`, `exchange_hosted_code`, `hosted_sign_out_url` |
| `foxlogin::frontend::invitations` | `invitations` | `lookup_invitation`, `accept_invitation` |

```toml
# An app that signs in with a password and Google, nothing else:
foxlogin = { version = "1.12", default-features = false, features = ["frontend", "social"] }
# A backend:
foxlogin = { version = "1.12", default-features = false, features = ["server"] }
```

```rust,ignore
// Frontend
use foxlogin::frontend::{social, FoxLoginFrontend};

let fox = FoxLoginFrontend::new("pk_live_eu_abc123")?;
fox.sign_in_with_identifier("ece", "s3cret!").await?;
let url = social::google_sign_in_url(&fox, "https://your.app/auth/callback", Some(&state), None);
// on /auth/callback (social returns only; magic links: magic_link::handle_magic_link_redirect):
let result = social::handle_redirect(&fox, &callback_url, Some(&state)).await?;
```

```rust,ignore
// Backend
use foxlogin::server::{verify_token, FoxLoginServer, VerifyOptions};

let claims = verify_token(bearer, &VerifyOptions::new().application_id("app_123")).await?;
let fox = FoxLoginServer::new(std::env::var("FOXLOGIN_SECRET_KEY").unwrap())?;
let user = fox.get_user("app_123", &claims.sub).await?;
```

`foxlogin::Client` (feature `client`, on by default) stays: it is `FoxLoginFrontend` (reached
through `Deref`) with every feature as a method, `client.list_passkeys()` instead of
`passkeys::list_passkeys(&fox)`, and its `handle_redirect` handles both social returns and magic
links. The examples below use it; each method has the same-named function in the module above.
`AdminClient` is the same type as `FoxLoginServer`, and the crate-root re-exports
(`foxlogin::verify_token`, `foxlogin::SignUpInput`, …) keep working.

## Client quick start

Use the client part wherever your users sign in, with your **publishable** key
(`pk_live_...`). The region is parsed from the key; you never pass a region yourself.

```rust
use foxlogin::Client;

#[tokio::main]
async fn main() -> Result<(), foxlogin::Error> {
    let client = Client::new("pk_live_eu_abc123")?;

    client.sign_up(foxlogin::SignUpInput {
        email: Some("a@b.com".into()), password: Some("s3cret!".into()), country: "DE".into(), ..Default::default()
    }).await?; // SignUpOutcome::VerificationSent { channel: "email" }

    match client.verify_sign_up("a@b.com", "123456").await? {
        foxlogin::SignInResult::SignedIn { user } => println!("signed in as {}", user.id),
        foxlogin::SignInResult::MfaRequired { mfa_token, .. } => {
            // ask the user for their authenticator app's 6-digit code, then:
            let user = client.verify_mfa(&mfa_token, "123456").await?;
            println!("signed in as {} after MFA", user.id);
        }
        foxlogin::SignInResult::Requirements(req) => {
            // the user still owes data, a verification or 2FA setup: see "Requirements" below
            println!("still needed: {:?}", req.requirements);
        }
        _ => {}
    }

    // Later, anywhere in the app:
    let token = client.get_token().await?; // refreshes automatically; None when signed out
    Ok(())
}
```

`sign_in`, `verify_sign_up`, `sign_in_with_code` and `confirm_password_reset` all resolve to a
`SignInResult`: `SignedIn { user }` (the session is stored), `MfaRequired { mfa_token, factors }`
(nothing is stored — ask the user for their code and call `verify_mfa`) or `Requirements(..)`
(nothing is stored — see below).

A user may have no email: `User::email` is an `Option<String>`. A user can have an email, a
phone (`phone`, `phone_verified`) and a username, all listed in `User::identifiers`.

### Sign in with an email, phone or username

An application picks which identifiers its users have: `get_app_config().await?.identifiers`
gives `email`, `phone` and `username`, each `"off"`, `"optional"` or `"required"` (`"on"` is
read as `"optional"`), plus `default_calling_code`. Take one sign-in box and call
`sign_in_with_identifier`. It sends `{identifier, password}` and reads the box like the server
does (`foxlogin::parse_identifier`): with `@` an email; `+` and digits (spaces, `-`, `(`, `)`,
`.` ignored) a phone; with a `default_calling_code` a national number of 6+ digits is a phone
(`0532 123 45 67` → `+905321234567`); anything else a username. The value is located in its
region first. A wrong or unknown identifier answers like a wrong password
(`invalid_credentials`). `sign_in(email, password)` keeps working as before.

```rust
let result = client.sign_in_with_identifier("ece", "s3cret!").await?; // or an email or phone

// codes and password reset take the same box
client.send_identifier_code("+905321234567").await?;
client.sign_in_with_identifier_code("+905321234567", "123456").await?;
client.start_password_reset_for_identifier("ece", None).await?;
client.confirm_password_reset_for_identifier("ece", "654321", "new-password").await?;
```

### Sign up with an email, phone or username

`SignUpInput` takes at least one of `email`, `phone` and `username` (and the country). It is
checked before sending: none given is `missing_identifier`, a bad value `invalid_email`,
`invalid_phone` or `invalid_username` (status 0, `details["field"]`). `sign_up` returns
`SignUpOutcome::VerificationSent { channel }` (`"email"` or `"phone"`: confirm with
`verify_sign_up` / `verify_sign_up_identifier`), or `SignUpOutcome::Completed(result)` for a
username-only sign-up, which signs in at once. End users cannot pick labels: set them from
your backend (see "Let users choose a label").

```rust
use foxlogin::{SignUpInput, SignUpOutcome};

match client.sign_up(SignUpInput {
    phone: Some("+90 532 123 45 67".into()), password: Some("s3cret!".into()), country: "TR".into(), ..Default::default()
}).await? {
    SignUpOutcome::VerificationSent { channel } => {
        client.verify_sign_up_identifier("+905321234567", "123456").await?;
    }
    SignUpOutcome::Completed(result) => { /* username-only: signed in */ }
}
```

Guest accounts: there is no client-side guest sign-up. Your server creates an ordinary
username account with the secret key (`create_user` with `username`, `password` and
`country`, see "Server quick start") and the app signs in with
`sign_in_with_identifier(username, password)`.

### Requirements

When an application asks for a field, identifier, verification or 2FA the user does not have
yet, a sign-in resolves to `SignInResult::Requirements(req)` instead of a session.
`req.requirements` lists `requirement::DATA_REQUIRED`, `VERIFICATION_REQUIRED` and
`MFA_SETUP_REQUIRED`; `req.details` has the `fields`, `identifiers` and the values to
`verify`. Nothing is stored as a session: the client holds `req.requirements_token` (a
restricted token, `requirements_token()`) in memory and uses it for `get_profile`,
`update_profile` and the identifier calls. When the forms are done, `complete_requirements()`
stores the real session (`403 requirements_pending` while something is still owed).
`verify_mfa` fails with `requirements_pending` (the token is held) when the user still owes
something after the second factor.

```rust
if let foxlogin::SignInResult::Requirements(req) = client.sign_in_with_identifier("ece", "pw").await? {
    if req.has(foxlogin::requirement::DATA_REQUIRED) {
        client.update_profile(foxlogin::UpdateProfileInput { /* req.details.fields */ ..Default::default() }).await?;
    }
    client.complete_requirements().await?; // now signed in
}
```

### Users manage their identifiers

```rust
use foxlogin::{IdentifierAction, IdentifierChangeInput, IdentifierFactor, IdentifierKind};

let list = client.list_identifiers().await?; // identifiers, factors (totp/passkey/recovery_codes), frozen
let change = client.start_identifier_change(IdentifierChangeInput {
    action: IdentifierAction::Change, kind: IdentifierKind::Email,
    identifier_id: Some("idn_1".into()), value: Some("new@b.com".into()),
}).await?;
if change.needs("factor") { client.submit_identifier_change_factor(&change.id, IdentifierFactor::Totp("222222".into())).await?; }
client.confirm_identifier_change(&change.id, Some("333333")).await?; // the stored user is updated
```

Email and phone: `factor` (authenticator, passkey or recovery code; never SMS or email), then
`new_code` (sent to the new value once the factor is done). Deleting any identifier, or a
username: `factor` only. No code goes to the old value. Without a strong factor the server
answers `403 strong_factor_required` (`details["factors"]`), except for the first email or
phone of an account with no verified channel, or a kind the application requires and the
account lacks (then only `new_code`). `submit_identifier_change_old_code` is deprecated: only
changes started before 2026-12-15 carry a legacy `old_code` step.

`update_profile` refuses email, phone and username with `409 identifier_change_2fa_required`
(`error_codes::IDENTIFIER_CHANGE_2FA_REQUIRED`; `details`: `field`, `factors`, `steps`
`["factor", "new_code"]`). The Management API's user update still answers `409
identifier_change_required`; the application owner changes identifiers directly with
`add_user_identifier` / `update_user_identifier` / `delete_user_identifier` (no codes, no 2FA). Also: `resend_identifier_change_code`,
`cancel_identifier_change`, `make_identifier_primary`, `identifier_change_passkey_options`,
`dispute_identifier_change(token)` (from the "this wasn't me" link, no session needed; the
identifiers are frozen, `423 identifiers_frozen`) and `restore_identifier_dispute`.

### Passwordless sign-in and password reset

```rust
client.send_sign_in_code("a@b.com").await?; // always "code_sent"
match client.sign_in_with_code("a@b.com", "123456").await? {
    foxlogin::SignInResult::SignedIn { user } => { /* ... */ }
    foxlogin::SignInResult::MfaRequired { mfa_token, .. } => { /* ... */ }
    _ => { /* MfaSetupRequired, Requirements */ }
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
(asked once per address), every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`account_host()` names its host). Your code is the same for every user. `client.region_for_country("TR").await` tells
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

`state` and PKCE are mandatory. The URL functions make both, keep them 15 minutes in the client's
memory and `handle_redirect` checks and sends them, which suits a client that serves one user. A web
backend keeps them per visitor: `create_pkce()`, `google_sign_in_url_with_challenge(redirect_uri,
&state, &pkce.code_challenge, None)`, then `handle_redirect_with_verifier(url, &state,
&pkce.code_verifier)`. A return that cannot be checked fails with `invalid_state`.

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

### Sign-up in steps, reset links and other providers

```rust
use foxlogin::{CompleteSignUpInput, OAuthSignInUrlInput};

// Sign-up in steps: the address first, then the code, then the password.
client.start_sign_up("a@b.com", "DE").await?;
client.check_sign_up_code("a@b.com", "123456").await?; // optional early check
let result = client.complete_sign_up(CompleteSignUpInput {
    email: "a@b.com".into(), code: "123456".into(), password: "s3cret!".into(), ..Default::default()
}).await?;

// Password reset by link: the e-mail links to your redirect URL with a `prt_...` token.
client.start_password_reset_with_redirect("a@b.com", "https://app.example.com/reset").await?;
client.check_password_reset_link(&token).await?;            // is the link still good?
client.confirm_password_reset_link(&token, "n3w-pass!").await?;

// Google, Microsoft, GitHub or Apple:
let url = client.oauth_sign_in_url(&OAuthSignInUrlInput {
    provider: "github".into(), redirect_uri: "https://app.example.com/callback".into(),
    state: Some(state.clone()), country: None,
})?;
```

Any other provider fails with `invalid_provider` (status 0, `details["field"] == "provider"`).
`MfaRequired { factors, .. }` lists the second factors the user has (`"totp"`, `"sms"`,
`"passkey"`); `send_mfa_sms_code(&mfa_token)` sends the SMS code and
`verify_mfa_with_factor(&mfa_token, code, "sms")` checks it. A signed-in user manages SMS
two-factor with `setup_sms_mfa`, `enable_sms_mfa`, `send_sms_mfa_code` and `remove_sms_mfa`.

### Magic links

`send_magic_link` emails a sign-in link and a six-digit code. The link works once, for 15
minutes, and only where it was asked for: the SDK makes a PKCE verifier, sends its challenge with
the request and the verifier with the sign-in.

**Desktop app, CLI, mobile app: one client per user.** The client keeps the verifier in its
session storage. Give it a storage that lasts (your own `SessionStorage`), so a restarted app
still finds it; the default keeps everything in memory.

```rust
let client = foxlogin::Client::builder("pk_live_eu_abc123").storage(storage).build()?;

client.send_magic_link("a@b.com", "https://app.example.com/callback").await?;
// The link opens that URL with `fox_magic` and `fox_region` in the query:
let result = client.handle_redirect(&callback_url, None).await?;
```

Asking again keeps the verifier, so an earlier link still works.

**Web backend: keep the verifier yourself.** One client instance must not be shared by several
visitors with the stored verifier: they would all use the same one. Make a pair per visitor, keep
the verifier in that visitor's own server-side session, and use a client per request (a client
also holds the session of whoever signs in):

```rust
let pkce = foxlogin::create_pkce()?;
visitor.insert("magic_verifier", &pkce.code_verifier); // the visitor's own server-side session
client.send_magic_link_with_challenge("a@b.com", "https://app.example.com/callback", &pkce.code_challenge).await?;

// On https://app.example.com/callback, with the verifier from that session:
let result = client.handle_magic_link_redirect_with_verifier(&callback_url, &code_verifier).await?;
```

These calls store nothing. `sign_in_with_magic_link_with_verifier` and
`sign_in_with_magic_link_code_with_verifier` take the verifier too.

**The email was opened on another device.** The person types the six-digit code from the email
where they asked for the link:

```rust
let result = client.sign_in_with_magic_link_code("a@b.com", "123456").await?;
```

`magic_link_not_started` (status 0, nothing is sent) means this client did not ask for a link, or
asked more than 15 minutes ago: send a new one. A wrong code is `invalid_code`.

**The link was opened somewhere else.** `handle_redirect` then fails with `link_other_browser`
(400). Nobody is signed in and the link stays usable: tell the person to open it where they asked
for it, or to enter the code there. Both codes are constants in `foxlogin::error_codes`.

### Passkeys

The client returns the WebAuthn options and sends back the credential your platform's
authenticator API produced (as JSON); it does not talk to an authenticator itself.

```rust
let challenge = client.start_passkey_registration().await?;  // signed in
// ...create the credential with challenge.options...
let passkey = client.finish_passkey_registration(&challenge.passkey_token, credential, Some("Laptop")).await?;
client.list_passkeys().await?;
client.rename_passkey(&passkey.id, "Work laptop").await?;
client.delete_passkey(&passkey.id).await?;

let challenge = client.start_passkey_sign_in().await?;      // sign in with a passkey
let result = client.finish_passkey_sign_in(&challenge.passkey_token, assertion).await?;
// As a second factor: start_passkey_mfa(&mfa_token) / finish_passkey_mfa(...)
```

### Invitations

An invitation e-mail links to your redirect URL with a `fit_...` token.

```rust
let info = client.lookup_invitation(&token).await?;   // application, e-mail, whether a password is needed
let result = client.accept_invitation(foxlogin::AcceptInvitationInput {
    token, password: Some("s3cret!".into()), ..Default::default()
}).await?;
```

Both go to the token's region and follow one `wrong_region` answer.

### Hosted sign-in pages

Fox Login can host the sign-in, sign-up and password reset pages. The client builds the URL
with S256 PKCE and a state, and exchanges the returned code at the region the page names.

```rust
use foxlogin::{create_pkce, HostedRedirectInput, HostedSignInUrlInput};

let pkce = create_pkce()?;
let url = client.hosted_sign_in_url(&HostedSignInUrlInput {
    redirect_uri: "https://app.example.com/callback".into(),
    state: state.clone(),
    code_challenge: pkce.code_challenge.clone(),
    page: Some("sign-in".into()), // or "sign-up", "reset-password"
    locale: None,
})?;
// keep state and pkce.code_verifier in the user's session, redirect the browser to `url`

// On the callback page (`code`, `state`, `fox_region`):
let kept = HostedRedirectInput { state, code_verifier: pkce.code_verifier, redirect_uri: "https://app.example.com/callback".into() };
if let Some(result) = client.handle_hosted_redirect(&callback_url, &kept).await? { /* signed in */ }

let sign_out = client.hosted_sign_out_url("https://app.example.com/", None, None).await?;
```

A state that does not match fails with `invalid_state` (400); a refused code with
`invalid_grant` (400, `details["reason"]`).

### Step-up before a sensitive action

```rust
// The server answered `step_up_required`; confirm it is the user:
let facts = client.step_up(foxlogin::StepUpInput::Password(password)).await?;
// or StepUpInput::Code(code) for a TOTP, recovery or SMS code
// The stored access token is replaced; the refresh token stays the same.
```

### Two-factor authentication

```rust
// The signed-in user turns 2FA on in their settings:
let setup = client.setup_totp(None).await?;            // show setup.otpauth_url as a QR code
let on = client.enable_totp(&code, None).await?;       // first code from the app; show on.recovery_codes once
client.disable_totp(&code).await?;

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA
// sets it up during sign-in, before getting a session.
if let SignInResult::MfaSetupRequired { mfa_token, .. } = client.sign_in(email, password).await? {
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

Tokens are signed with Ed25519 (`EdDSA`) or ML-DSA-44 (`ML-DSA-44`, FIPS 204, keys of type
`AKP` as in RFC 9964), depending on the application. The key is picked by the token's `kid`
from the JWKS (cached for an hour; an unknown `kid` refetches it at most every 30 seconds)
and must have the token's algorithm. Tokens without a `kid`, with `crit` or `b64` headers, or
with any other algorithm are refused. ML-DSA-44 is checked with the RustCrypto
[`ml-dsa`](https://crates.io/crates/ml-dsa) crate.

When you know which algorithm your application signs with, pin it, so a token signed with the
other one is refused:

```rust
use foxlogin::{TokenAlgorithm, VerifyOptions};

let opts = VerifyOptions::default().application_id("app_123").algorithm(TokenAlgorithm::MlDsa44);
```

`SessionClaims` also carries the auth facts: `amr` (e.g. `["pwd", "totp", "mfa"]`), `auth_time`, `mfa`,
`mfa_time`, `email` and `email_verified` (both `None` for a user without an email),
`phone_number`, `phone_number_verified`, `preferred_username` and `req`. A token whose `req`
claim is not empty (a requirements token) is refused with `403 requirements_pending`
(`details["requirements"]`). Before a sensitive action, check them:

```rust
use std::time::Duration;
use foxlogin::{require_fresh_auth, FreshAuthOptions};

require_fresh_auth(&claims, &FreshAuthOptions { max_age: Some(Duration::from_secs(300)), ..Default::default() })?;
// Err: code "step_up_required", status 403, details["factor"] "password" or "mfa".
// Send it to the client, which calls `step_up` and sends the request again.
```

Local verification is the default and needs no call to Fox Login. As a fallback, the admin
client can ask Fox Login to check a token: `admin.verify_token("app_123", &token).await?`
(`POST /v1/applications/{app_id}/tokens/verify`, scope `users:read`; `Err` with status 401
when the token is not valid). Call it **only from your server**, never from a browser or app:
the API refuses requests with `Origin` or `Sec-Fetch-Site` (`403 secret_key_in_browser`). Like
local verification it does not check session revocation.

For tests or air-gapped setups, `StaticKeySource::new().with_key(kid, ed25519_bytes)`,
`.with_ml_dsa_44_key(kid, ml_dsa_bytes)` or `StaticKeySource::from_jwks(json)` replace the
JWKS fetch: `VerifyOptions::default().keys(source)`.

### Web frameworks: axum and actix-web

The cargo features `axum` and `actix-web` (off by default) add middleware and extractors that
verify the token of each request. The framework is a dependency of `foxlogin` only when its
feature is on, so a backend that uses neither never compiles them:

```toml
foxlogin = { version = "1.12", default-features = false, features = ["axum"] }      # or "actix-web"
```

Both read the token from `Authorization: Bearer …`, else from the `foxlogin_token` cookie
(`FoxAuth::cookie_name(None)` reads the header only), and answer errors as
`{"error": {"code", "message"}}`: `401 signed_out` (no token), `401 invalid_token` /
`wrong_application`, `403 requirements_pending`, `403 forbidden` (no role), `503` when the key
set cannot be read. A role is a value of the user's `roles` (or `role`) label, which your
backend sets with the Management API (`foxlogin::server::has_role`).

```rust,ignore
// axum 0.8
use axum::{middleware::from_fn, routing::get, Router};
use foxlogin::axum::{optional_auth, require_auth, require_role, FoxUser, OptionalFoxUser};
use foxlogin::server::{FoxAuth, VerifyOptions};

let auth = FoxAuth::new(VerifyOptions::new().application_id("app_123"));
let app: Router = Router::new()
    .route("/api/me", get(|FoxUser(user): FoxUser| async move { user.sub }))
    .route("/api/admin", get(admin).layer(from_fn(require_role("admin")))) // 403 without the role
    .layer(from_fn(require_auth(auth))); // 401 without a valid token
// optional_auth(auth) always goes on; handlers take OptionalFoxUser (Option<SessionClaims>).
```

```rust,ignore
// actix-web 4
use actix_web::{web, App};
use foxlogin::actix_web::{require_auth, require_role, FoxUser};
use foxlogin::server::{FoxAuth, VerifyOptions};

let auth = FoxAuth::new(VerifyOptions::new().application_id("app_123"));
App::new().service(
    web::scope("/api")
        .wrap(require_auth(auth))
        .route("/me", web::get().to(|FoxUser(user): FoxUser| async move { user.sub }))
        .service(web::resource("/admin").wrap(require_role("admin")).to(admin)),
);
```

`FoxUser` / `OptionalFoxUser` also work without the middleware when the `FoxAuth` is an
`axum::Extension` (axum) or app data (actix-web). For another framework, call
`FoxAuth::authenticate(authorization_header, cookie_header)` (feature `server`, no framework):
it returns the claims or the `Error` with the status to answer.

### Admin (management API)

Pass a secret key (`sk_live_...`) for one application, or an organization API key
(`fk_live_...`) for all applications. Keep both on your server only. Never ship them to a
client.

```rust
use foxlogin::{AdminClient, CreateUserInput};

// A secret key belongs to one application. Copy it from the application's API keys tab.
let admin = AdminClient::new(std::env::var("FOXLOGIN_SECRET_KEY").unwrap())?;

match admin.create_user("app_123", CreateUserInput {
    email: Some("new@user.com".into()), country: "TR".into(), ..Default::default() // or phone, username
}).await {
    Ok(user) => println!("created {}", user.id),
    Err(e) if e.code == "email_exists" => println!("already exists as {:?}", e.details_str("user_id")),
    Err(e) => return Err(e),
}

// A guest account: username, password and country only (no email or phone). The app then
// signs in with `sign_in_with_identifier("player_42", password)`.
let guest = admin.create_user("app_123", CreateUserInput {
    username: Some("player_42".into()), password: Some(password), country: "TR".into(), ..Default::default()
}).await?;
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
        token_alg: Some("ML-DSA-44".into()), // or None for EdDSA (the default)
    })
    .await?;
```

### More of the management API

```rust
let batch = admin.batch_users("app_123", &["usr_1", "usr_2"]).await?;   // batch.data, batch.not_found
admin.list_user_passkeys("app_123", "usr_1").await?;
admin.delete_user_passkey("app_123", "usr_1", "pk_1").await?;

let inv = admin.create_invitation("app_123", foxlogin::CreateInvitationInput {
    email: "new@user.com".into(), country: "TR".into(), ..Default::default()
}).await?;
admin.bulk_invitations("app_123", foxlogin::BulkInvitationsInput {
    emails: vec!["a@b.com".into(), "c@d.com".into()], country: "TR".into(), ..Default::default()
}).await?; // one item per address, with status "created" or an error
admin.list_invitations("app_123", foxlogin::ListInvitationsInput { status: Some("pending".into()), ..Default::default() }).await?;
admin.resend_invitation("app_123", &inv.id).await?;
admin.revoke_invitation("app_123", &inv.id).await?;

admin.list_providers("app_123").await?;
admin.update_provider("app_123", "github", foxlogin::UpdateProviderInput {
    enabled: Some(true),
    mode: Some("custom".into()),
    credentials: Some(foxlogin::ProviderCredentials {
        client_id: Some("Iv1.abc".into()),
        client_secret: Some(std::env::var("GITHUB_CLIENT_SECRET").unwrap()),
        ..Default::default()
    }),
}).await?;

// Let people sign in with their username (needs the `username` user field on,
// else 400 username_field_off).
admin.update_application("app_123", foxlogin::UpdateApplicationInput {
    sign_in: Some(foxlogin::UpdateSignInSettings { username: Some(true), ..Default::default() }),
    ..Default::default()
}).await?;

// Password policy, lockout, session lifetime, disposable e-mail blocking and the browser
// origins of the publishable key. Every field of ApplicationUpdateInput has a field here
// (UpdatePasswordRules, UpdateLockout, UpdateSessionRules, UpdateIdentifierSettings,
// UpdatePasswordReset, UpdateSignUp, UpdateMfaSettings; user_fields, sms, hosted, captcha,
// passkeys, providers, country_restriction and sign_in_redirects as JSON); unset ones are not sent.
admin.update_application("app_123", foxlogin::UpdateApplicationInput {
    password: Some(foxlogin::UpdatePasswordRules { min_length: Some(12), require_symbol: Some(true), ..Default::default() }),
    lockout: Some(foxlogin::UpdateLockout { max_attempts: Some(5), lock_minutes: Some(30), ..Default::default() }),
    session: Some(foxlogin::UpdateSessionRules { idle_timeout_minutes: Some(Some(120)), ..Default::default() }),
    block_disposable_email: Some(true),
    allowed_origins: Some(vec!["https://app.example.com".into()]),
    ..Default::default()
}).await?;

// Users: search and filter (each `labels` entry is a `label=key:value` parameter)
let page = admin.list_users("app_123", foxlogin::ListUsersInput {
    email_verified: Some(false), phone_verified: Some(false), count: true, ..Default::default()
}).await?; // page.data, has_more, next_cursor, total, partial, regions_unavailable

// A user's identifiers. A dashboard Support member's key gets IdentifierWriteResult::ApprovalRequested
// (202) instead of IdentifierWriteResult::Applied; 422 last_identifier / required_identifier.
admin.list_user_identifiers("app_123", "usr_1").await?;
admin.add_user_identifier("app_123", "usr_1", foxlogin::AddIdentifierInput {
    kind: foxlogin::IdentifierKind::Phone, value: "+905321234567".into(), verified: Some(true), primary: None,
}).await?;
admin.update_user_identifier("app_123", "usr_1", "idn_1", foxlogin::UpdateIdentifierInput { primary: Some(true), ..Default::default() }).await?;
admin.delete_user_identifier("app_123", "usr_1", "idn_2").await?;
admin.unfreeze_user("app_123", "usr_1").await?; // after a disputed change

// A link your backend received (magic link, verification link): still usable? 410 link_stale when not.
let link = admin.verify_link("lk_...", foxlogin::VerifyLinkOptions { expect_user_id: Some("usr_1".into()), ..Default::default() }).await?;

// An organization an AI agent opened over MCP: the link for the person who should own it
// (organization API key only; 409 already_claimed, 404 not_agent_account).
let link = org.organization_claim_link().await?;
println!("{}", link.claim_url);
```

### Let users choose a label

End users cannot send labels at sign-up any more (`labels_not_allowed`). To let them pick
one (a plan, a team), show the choices in your app, send the pick to your backend and set it
there; `set_labels` replaces all of the user's labels:

```rust
let mut labels = foxlogin::Labels::new();
labels.insert("plan".into(), foxlogin::LabelValue::from("pro"));
let stored = admin.set_labels("app_123", &user_id, &labels).await?; // PUT …/users/{id}/labels
```

## Hosts and paths (discovery)

The SDK does not keep server addresses in code. It reads them from the discovery document,
`GET https://api.foxlogin.app/.well-known/foxlogin-configuration`: the region hosts, the
Management API, the callback, the key sets (`jwks_uris`), the issuer and every operation's
method and path. A region or a path added there is used by apps that never update the SDK.

- The document is fetched on the first call and kept for its `max-age` (5 minutes by default).
  After that it is revalidated with `If-None-Match`; a `304` keeps the copy. The client also
  keeps the copy in its session storage, so an app that restarts while discovery is down
  still has it.
- If discovery cannot be reached, the last good copy is used, and without one the built-ins
  (`https://<region>.auth.foxlogin.app`, `https://api.foxlogin.app`, the SDK's own paths).
  A failed fetch is retried after 30 seconds. Discovery failing never fails a sign-in.
- Only `https` hosts under `foxlogin.app` are accepted. A document naming any other host is
  refused and the previous copy stays in use. Hosts you set yourself (`base_url`,
  `region_host`, `discovery_url`) are trusted, and `allowed_host` adds more. Plain `http` is
  accepted only for `localhost` and `127.0.0.1`, and only when you name it with `http://`.

- `FOXLOGIN_BASE_URL` (e.g. `https://api-staging.foxlogin.app`) names the deployment root where
  the document is read, when you set neither `base_url` nor `discovery_url`: `Client` reads the
  document there and takes the region hosts from it, `AdminClient` uses it as the Management API
  base, and `verify_token` reads the issuer and key sets from it. Its host is trusted. The value
  is trimmed, empty means unset and a trailing `/` is removed. Precedence: explicit option >
  `FOXLOGIN_BASE_URL` > built-in hosts.

```rust
let client = foxlogin::Client::builder("pk_live_eu_...")
    .discovery_url("https://api.foxlogin.app")      // where the document is read (default)
    .allowed_host("auth.example.com")               // a host outside foxlogin.app you trust
    .build()?;

// Any operation of the document, also ones this SDK has no method for yet.
let answer = client
    .request("client.passkeys.update", foxlogin::RequestOptions::new()
        .param("passkey_id", "pk_1")
        .body(serde_json::json!({ "name": "Laptop" })))
    .await?;                                        // Option<serde_json::Value>, None for 204
let url = client.operation_url("hosted.sign_in", foxlogin::RequestOptions::new()).await?;
let doc = client.discovery_document().await;        // the copy in use, if any
client.refresh_discovery().await?;                  // fetch now
```

`request` sends the publishable key, and the access token at the account's region once signed
in. `AdminClient::request` does the same for Management API operations with the secret key.
An operation not in the document (or the built-ins) answers `unknown_operation`; one the
client cannot call (e.g. a Management operation from `Client`) answers
`operation_not_callable`; a missing path parameter answers `invalid_request`.

Every typed method goes through the same table, so a moved path is followed. The URL builders
that do not wait (`google_sign_in_url`, `oauth_sign_in_url`, `hosted_sign_in_url`) use the copy
already held, else the built-ins.

Token verification reads the key sets from `jwks_uris` (all of them, so a token from any region
verifies) and the expected issuer from `issuer`. An unknown key id refreshes the document
before the key sets are fetched again. `VerifyOptions::discovery_url`, `allowed_host` and
`issuer` set these; `VerifyOptions::jwks_url` uses that one key set without discovery.

## Errors

Every failing call returns a `foxlogin::Error` (implements `std::error::Error`) carrying
`status`, `code`, `message`, `retryable`, `retry_after` (seconds, from `Retry-After`), `region`
and `details`. `foxlogin::error_codes` names the codes of the identifier features
(`STRONG_FACTOR_REQUIRED`, `REQUIREMENTS_PENDING`, `IDENTIFIER_TAKEN`, `LAST_IDENTIFIER`,
`IDENTIFIERS_FROZEN`, `LINK_STALE`, `PLAN_LIMIT`, ...): `e.is(code)`, and
`e.details_strings("factors")` reads a list in `details`.

## Testing

```sh
source $HOME/.cargo/env
cargo clippy --all-targets -- -D warnings
cargo test
# each entry point and feature unit also builds alone:
cargo build --no-default-features --features frontend
cargo build --no-default-features --features frontend,passkeys
cargo build --no-default-features --features magic-link
cargo build --no-default-features --features server
```

Tests run every HTTP call against a local `axum` server bound to `127.0.0.1:0`, and verify
tokens signed with locally generated Ed25519 and ML-DSA-44 keys (and the RFC 9964 example) — nothing talks to the live service.

## License

MIT, see [LICENSE](./LICENSE).
