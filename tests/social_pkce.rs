#![cfg(feature = "social")]
//! fox-operations#4043: social sign-in always has state and PKCE.
use foxlogin::frontend::{create_pkce, social, FoxLoginFrontend};
use std::collections::HashMap;

const CB: &str = "https://a.example/cb";

fn fox() -> FoxLoginFrontend {
    FoxLoginFrontend::new("pk_live_eu_x").unwrap()
}

fn query(url: &str) -> HashMap<String, String> {
    reqwest::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

#[tokio::test]
async fn unstarted_or_foreign_returns_are_refused() {
    let fox = fox();
    for url in ["https://a.example/cb?fox_code=attacker", "https://a.example/cb?fox_status=country_required&fox_ticket=t"] {
        assert_eq!(social::handle_redirect(&fox, url, None).await.unwrap_err().code, "invalid_state");
    }
    let a = query(&social::google_sign_in_url(&fox, CB, None, None));
    let b = query(&social::google_sign_in_url(&fox, CB, None, None));
    assert_eq!((&a["state"], &a["code_challenge"]), (&b["state"], &b["code_challenge"]));
    assert_eq!(a["code_challenge_method"], "S256");
    assert_eq!(a["code_challenge"].len(), 43);
    for url in ["https://a.example/cb?fox_code=attacker", "https://a.example/cb?fox_code=attacker&state=guess"] {
        assert_eq!(social::handle_redirect(&fox, url, None).await.unwrap_err().code, "invalid_state");
    }
    let own = format!("https://a.example/cb?fox_status=country_required&fox_ticket=t&state={}", a["state"]);
    assert!(social::handle_redirect(&fox, &own, None).await.unwrap().is_some());
}

#[test]
fn the_callers_pair_is_sent_as_given() {
    let pkce = create_pkce().unwrap();
    let q = query(&social::google_sign_in_url_with_challenge(&fox(), CB, "s1", &pkce.code_challenge, None));
    assert_eq!((q["state"].as_str(), q["code_challenge"].as_str()), ("s1", pkce.code_challenge.as_str()));
    let input = social::OAuthSignInUrlInput { provider: "github".into(), redirect_uri: CB.into(), ..Default::default() };
    let err = social::oauth_sign_in_url_with_challenge(&fox(), &input, &pkce.code_challenge).unwrap_err();
    assert_eq!(err.code, "invalid_state");
}

#[tokio::test]
async fn the_exchange_sends_the_kept_or_the_callers_verifier() {
    use axum::{routing::post, Json, Router};
    use std::sync::{Arc, Mutex};
    let bodies = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let seen = bodies.clone();
    let router = Router::new().route(
        "/v1/client/oauth/token",
        post(move |Json(b): Json<serde_json::Value>| {
            let seen = seen.clone();
            async move {
                seen.lock().unwrap().push(b);
                (axum::http::StatusCode::BAD_REQUEST, Json(serde_json::json!({"error":{"code":"stop","message":"stop"}})))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let fox = FoxLoginFrontend::builder("pk_live_eu_x").base_url(base).build().unwrap();
    let q = query(&social::google_sign_in_url(&fox, CB, None, None));
    let url = format!("{CB}?fox_code=c1&state={}", q["state"]);
    assert_eq!(social::handle_redirect(&fox, &url, None).await.unwrap_err().code, "stop");
    let url = format!("{CB}?fox_code=c2&state=s1");
    assert_eq!(social::handle_redirect_with_verifier(&fox, &url, "s1", "callers").await.unwrap_err().code, "stop");

    let bodies = bodies.lock().unwrap();
    let pkce = query(&social::google_sign_in_url(&fox, CB, None, None));
    assert_eq!(pkce["code_challenge"], q["code_challenge"]);
    assert_eq!(bodies[0]["code_verifier"].as_str().unwrap().len(), 43);
    assert_eq!(bodies[1], serde_json::json!({"code":"c2","code_verifier":"callers"}));
}
