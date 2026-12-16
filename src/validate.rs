//! Format checks to run before anything is sent. The API applies the same rules (and decides),
//! so these only give users a faster, clearer error.

/// Checks that `email` looks like an email address: one `@`, something before it, a domain with
/// a dot after it, no spaces, at most 254 characters (64 before the `@`). Surrounding spaces are
/// ignored. It does not prove the address exists: Fox Login sends a 6-digit code for that.
///
/// ```
/// use foxlogin::is_valid_email;
///
/// assert!(is_valid_email("ayse@anka.com.tr"));
/// assert!(!is_valid_email("ayse@anka"));   // no dot in the domain
/// assert!(!is_valid_email("a b@c.de"));    // a space
/// assert!(!is_valid_email("a@b..co"));     // an empty domain label
/// ```
pub fn is_valid_email(email: &str) -> bool {
    let e = email.trim();
    // Lengths count UTF-16 units, like the server and the JavaScript SDK.
    if e.encode_utf16().count() > 254 {
        return false;
    }
    let Some(at) = e.rfind('@') else { return false };
    let local = &e[..at];
    let domain = &e[at + 1..];
    let local_len = local.encode_utf16().count();
    if !(1..=64).contains(&local_len) {
        return false;
    }
    if local.chars().any(|c| c.is_whitespace() || c == '@') || domain.chars().any(char::is_whitespace) {
        return false;
    }
    // Domain: does not start with a dot, has a dot after its first character, does not end with
    // a dot, and has no empty label.
    if domain.starts_with('.') || domain.ends_with('.') || domain.contains("..") {
        return false;
    }
    matches!(domain.rfind('.'), Some(i) if i >= 1)
}

/// Normalises a phone number to the international (E.164) form Fox Login stores: spaces, dashes
/// and brackets are removed. The number must start with `+` and the country code (`+90`
/// Türkiye, `+49` Germany, `+1` USA…) followed by 7 to 15 digits in all. Returns `None` when it
/// can't be one.
///
/// ```
/// use foxlogin::normalize_phone;
///
/// assert_eq!(normalize_phone("+90 (532) 123-45-67").as_deref(), Some("+905321234567"));
/// assert_eq!(normalize_phone("0532 123 45 67"), None); // the country code is missing
/// ```
pub fn normalize_phone(phone: &str) -> Option<String> {
    let p: String = phone.trim().chars().filter(|c| !(c.is_whitespace() || matches!(c, '-' | '(' | ')'))).collect();
    let digits = p.strip_prefix('+')?;
    let ok = (7..=15).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.starts_with('0');
    ok.then_some(p)
}

/// True when `phone` has a `+`, a country code and 7 to 15 digits (see [`normalize_phone`]).
///
/// ```
/// use foxlogin::is_valid_phone;
///
/// assert!(is_valid_phone("+1 415 555 2671"));
/// assert!(!is_valid_phone("05321234567")); // needs + and the country code
/// ```
pub fn is_valid_phone(phone: &str) -> bool {
    normalize_phone(phone).is_some()
}

/// Usernames: 3 to 32 characters, ASCII letters, digits, `_`, `.` and `-`, no `@` (so a username
/// never looks like an email). Surrounding spaces are ignored. Unique in the application,
/// ignoring case: check with [`Client::check_availability`](crate::frontend::FoxLoginFrontend::check_availability).
///
/// ```
/// use foxlogin::is_valid_username;
///
/// assert!(is_valid_username("ece_k"));
/// assert!(!is_valid_username("ec"));  // too short
/// assert!(!is_valid_username("a@b")); // no @
/// ```
pub fn is_valid_username(username: &str) -> bool {
    let u = username.trim();
    (3..=32).contains(&u.len()) && u.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Reads what a person typed in a single sign-in box, the way Fox Login does: trimmed; with an
/// `@` it is an email; otherwise, without spaces, `-`, `(`, `)` and `.`, a leading `+` and
/// digits make it a phone; with the application's `default_calling_code` (see
/// [`IdentifierSettings`](crate::IdentifierSettings)) a national number of at least 6 digits
/// becomes `+<code><number>` (a leading `0` dropped, `00` read as `+`); anything else is a
/// username. Returns the kind and the value to send. It does not check the value; the server
/// does (`invalid_email`, `invalid_phone`, `invalid_username`).
///
/// ```
/// use foxlogin::{parse_identifier, IdentifierKind};
///
/// assert_eq!(parse_identifier(" ece@anka.com ", None), (IdentifierKind::Email, "ece@anka.com".to_string()));
/// assert_eq!(parse_identifier("+90 532 123-45-67", None), (IdentifierKind::Phone, "+905321234567".to_string()));
/// assert_eq!(parse_identifier("0532 123 45 67", Some("90")), (IdentifierKind::Phone, "+905321234567".to_string()));
/// assert_eq!(parse_identifier("05321234567", None), (IdentifierKind::Username, "05321234567".to_string()));
/// assert_eq!(parse_identifier("ece_k", Some("90")), (IdentifierKind::Username, "ece_k".to_string()));
/// ```
pub fn parse_identifier(typed: &str, default_calling_code: Option<&str>) -> (crate::IdentifierKind, String) {
    use crate::IdentifierKind;
    let t = typed.trim();
    if t.contains('@') {
        return (IdentifierKind::Email, t.to_string());
    }
    let compact: String = t.chars().filter(|c| !matches!(c, ' ' | '-' | '(' | ')' | '.')).collect();
    if let Some(rest) = compact.strip_prefix('+') {
        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
            return (IdentifierKind::Phone, compact);
        }
    }
    if let Some(cc) = default_calling_code.map(str::trim).filter(|c| !c.is_empty()) {
        if compact.len() >= 6 && compact.bytes().all(|b| b.is_ascii_digit()) {
            if let Some(intl) = compact.strip_prefix("00") {
                return (IdentifierKind::Phone, format!("+{intl}"));
            }
            let national = compact.strip_prefix('0').unwrap_or(&compact);
            return (IdentifierKind::Phone, format!("+{cc}{national}"));
        }
    }
    (IdentifierKind::Username, t.to_string())
}
