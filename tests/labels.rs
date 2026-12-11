//! Label values are a string or a list of strings, wherever labels appear.

use foxlogin::{LabelValue, Labels};
use serde_json::json;

fn user(labels: serde_json::Value) -> serde_json::Value {
    json!({
        "id": "usr_eu_1", "region": "EU", "email": "a@b.com", "email_verified": true, "name": null,
        "country": "DE", "status": "active", "labels": labels,
        "created_at": "2026-12-02T00:00:00Z", "last_sign_in_at": null,
    })
}

fn invitation_info(labels: serde_json::Value) -> serde_json::Value {
    json!({
        "status": "pending", "application": { "id": "app_1", "name": "Anka" }, "email": "new@b.com", "country": "TR",
        "name": null, "profile": null, "inviter_name": null, "labels": labels, "redirect_url": null,
        "expires_at": "2026-12-17T00:00:00Z", "password": { "allowed": true, "required": true },
        "user_fields": { "fields": {}, "custom": [] },
    })
}

fn invitation(labels: serde_json::Value) -> serde_json::Value {
    json!({ "id": "inv_1", "region": "TR", "email": "n@b.com", "country": "TR", "name": null, "labels": labels, "status": "pending" })
}

fn claims(labels: serde_json::Value) -> serde_json::Value {
    json!({
        "iss": "https://api.foxlogin.app", "sub": "usr_eu_1", "rgn": "EU", "app": "app_1", "sid": "ses_1",
        "labels": labels, "iat": 1, "exp": 2,
    })
}

fn lists() -> serde_json::Value {
    json!({ "store": "kadikoy", "roles": ["owner", "staff"], "none": [] })
}

#[test]
fn a_list_valued_label_decodes_on_users_invitations_and_claims() {
    let user = serde_json::from_value::<foxlogin::User>(user(lists())).expect("user");
    let info = serde_json::from_value::<foxlogin::InvitationInfo>(invitation_info(lists())).expect("invitation info");
    let invitation = serde_json::from_value::<foxlogin::UserInvitation>(invitation(lists())).expect("admin invitation");
    let claims = serde_json::from_value::<foxlogin::SessionClaims>(claims(lists())).expect("session claims");

    assert_eq!(user.labels["roles"], LabelValue::Many(vec!["owner".into(), "staff".into()]));
    assert_eq!(user.labels["store"], "kadikoy");
    assert_eq!(user.labels["none"].values(), [] as [&str; 0]);
    assert_eq!(info.labels["roles"].values(), ["owner", "staff"]);
    assert_eq!(invitation.labels["roles"].as_str(), None);
    assert!(claims.labels["roles"].contains("staff") && claims.labels["roles"].is_list());
    assert_eq!(claims.labels["store"].as_str(), Some("kadikoy"));
    // Encoding gives back the same JSON.
    assert_eq!(serde_json::to_value(&user.labels).unwrap(), lists());
    assert_eq!(serde_json::to_value(&claims).unwrap()["labels"], lists());
}

#[test]
fn labels_are_built_from_strings_and_lists() {
    let mut labels = Labels::new();
    labels.insert("store".into(), "kadikoy".into());
    labels.insert("roles".into(), ["owner", "staff"].into());
    labels.insert("none".into(), Vec::<String>::new().into());
    assert_eq!(serde_json::to_value(&labels).unwrap(), lists());
    // A number, an object or a list with a non-string is not a label.
    for bad in [json!({ "a": 1 }), json!({ "a": { "b": "c" } }), json!({ "a": ["b", 2] }), json!({ "a": null })] {
        assert!(serde_json::from_value::<Labels>(bad).is_err());
    }
}

#[test]
fn a_string_valued_label_still_decodes() {
    let plain = json!({ "store": "kadikoy" });
    let user = serde_json::from_value::<foxlogin::User>(user(plain.clone())).expect("user");
    assert_eq!(user.labels["store"], LabelValue::One("kadikoy".into()));
    serde_json::from_value::<foxlogin::InvitationInfo>(invitation_info(plain.clone())).expect("invitation info");
    serde_json::from_value::<foxlogin::UserInvitation>(invitation(plain.clone())).expect("admin invitation");
    serde_json::from_value::<foxlogin::SessionClaims>(claims(plain)).expect("session claims");
}
