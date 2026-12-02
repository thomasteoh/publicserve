//! Strict browser binding, two-step sign-in, and sign-in through an OpenID
//! Connect provider (against a fake provider that signs real ID tokens).

mod common;

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use common::*;
use publicserve::mfa;
use serde_json::{Value, json};

/// Throwaway P-256 key, used only by this fake provider.
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgyEkx2onk8skRGZdx
za5mvW2eNi9+jcJwBifVjQHjfwKhRANCAAQSqmbXnHYjFvmwg0SCMhsuLhs+pUXU
lBb9HnLAQZxMl9CXMSROB+MWKhFNnpq94hYEWEgNXw3VU6aU4cTOk4pG
-----END PRIVATE KEY-----
";
const KEY_X: &str = "Eqpm15x2Ixb5sINEgjIbLi4bPqVF1JQW_R5ywEGcTJc";
const KEY_Y: &str = "0JcxJE4H4xYqEU2emr3iFgRYSA1fDdVTppThxM6TikY";

async fn org_with_members(t: &TestApp) -> (Browser, Browser) {
    let mut root = t.login(BOOTSTRAP).await;
    let csrf = t.csrf(&mut root).await;
    t.post(
        &mut root,
        "/admin/orgs",
        &[("_csrf", &csrf), ("name", "Acme"), ("slug", "acme"), ("admin_email", "ada@acme.test")],
    )
    .await;
    let mut ada = t.login("ada@acme.test").await;
    let csrf = t.csrf(&mut ada).await;
    t.post(&mut ada, "/o/acme/members", &[("_csrf", &csrf), ("email", "bob@acme.test"), ("role", "member")]).await;
    (root, ada)
}

// --- Strict browser binding ---------------------------------------------------------

#[tokio::test]
async fn strict_binding_refuses_other_browsers_without_using_up_the_link() {
    let t = TestApp::new().await;
    let (_root, mut ada) = org_with_members(&t).await;
    let csrf = t.csrf(&mut ada).await;
    let r = t.post(&mut ada, "/o/acme/settings/signin", &[("_csrf", &csrf), ("strict_link_browser", "1")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    let mut laptop = Browser::default();
    t.get(&mut laptop, "/login").await;
    t.post(&mut laptop, "/login", &[("email", "bob@acme.test")]).await;
    let token = link_token(&t.last_mail_to("bob@acme.test").unwrap().body).unwrap();
    let r = t.post(&mut Browser::default(), "/auth/verify", &[("t", &token)]).await;
    assert!(r.text().contains("Open this link where you asked for it"));
    let r = t.post(&mut laptop, "/auth/verify", &[("t", &token)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "the requesting browser can still use it");
}

// --- Two-step sign-in -----------------------------------------------------------------

fn secret_from(page: &str) -> Vec<u8> {
    let key = extract_after(page, "this key instead: <code>").unwrap();
    let key = key.split('<').next().unwrap().to_string();
    data_encoding::BASE32_NOPAD.decode(key.as_bytes()).unwrap()
}

fn code(secret: &[u8], offset_steps: i64) -> String {
    let now = publicserve::db::now() as i64;
    format!("{:06}", mfa::code_at(secret, (now / 30 + offset_steps) as u64))
}

#[tokio::test]
async fn enrolment_then_every_sign_in_needs_a_code() {
    let t = TestApp::new().await;
    let _ = org_with_members(&t).await;
    let mut bob = t.login("bob@acme.test").await;
    let page = t.get(&mut bob, "/account/mfa").await.text();
    assert!(page.contains("<svg"), "QR code rendered");
    let secret = secret_from(&page);
    let csrf = t.csrf(&mut bob).await;
    let r = t.post(&mut bob, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", "000000")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = t.post(&mut bob, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", &code(&secret, 0))]).await;
    assert_eq!(r.status, StatusCode::OK);
    let start = r.text().find("<pre>").unwrap() + 5;
    let codes: Vec<String> = r.text()[start..].split("</pre>").next().unwrap().lines().map(str::to_string).collect();
    assert_eq!(codes.len(), 10);
    assert_eq!(t.get(&mut bob, "/").await.status, StatusCode::OK, "the enrolling session is already through");

    // A fresh sign-in has to pass the second step.
    let mut again = t.login("bob@acme.test").await;
    let r = t.get(&mut again, "/").await;
    assert_eq!(r.location(), Some("/auth/mfa"));
    assert_eq!(t.get(&mut again, "/o/acme").await.location(), Some("/auth/mfa"));
    let page = t.get(&mut again, "/auth/mfa").await.text();
    let csrf = extract_after(&page, r#"name="_csrf" value=""#).unwrap();
    // The enrolment code can't be replayed.
    let r = t.post(&mut again, "/auth/mfa", &[("_csrf", &csrf), ("code", &code(&secret, 0))]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // A recovery code works once.
    let r = t.post(&mut again, "/auth/mfa", &[("_csrf", &csrf), ("recovery", &codes[0].to_uppercase())]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut again, "/").await.status, StatusCode::OK);

    let mut third = t.login("bob@acme.test").await;
    let page = t.get(&mut third, "/auth/mfa").await.text();
    let csrf = extract_after(&page, r#"name="_csrf" value=""#).unwrap();
    let r = t.post(&mut third, "/auth/mfa", &[("_csrf", &csrf), ("recovery", &codes[0])]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "recovery codes are single use");
    let r = t.post(&mut third, "/auth/mfa", &[("_csrf", &csrf), ("code", &code(&secret, 1))]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "the next code works");
    // Signing out works mid-challenge too.
    let mut fourth = t.login("bob@acme.test").await;
    let page = t.get(&mut fourth, "/auth/mfa").await.text();
    let csrf = extract_after(&page, r#"name="_csrf" value=""#).unwrap();
    assert_eq!(t.post(&mut fourth, "/logout", &[("_csrf", &csrf)]).await.location(), Some("/login"));
}

#[tokio::test]
async fn org_policy_makes_admins_enrol_and_stops_them_turning_it_off() {
    let t = TestApp::new().await;
    let (mut root, mut ada) = org_with_members(&t).await;
    let csrf = t.csrf(&mut ada).await;
    t.post(&mut ada, "/o/acme/settings/signin", &[("_csrf", &csrf), ("require_mfa_admins", "1")]).await;
    // Ada's existing session now owes a second step, starting with enrolment.
    let r = t.get(&mut ada, "/o/acme").await;
    assert_eq!(r.location(), Some("/auth/mfa"));
    let page = t.get(&mut ada, "/auth/mfa").await.text();
    assert!(page.contains("requires a second step"));
    let secret = secret_from(&page);
    let csrf = extract_after(&page, r#"name="_csrf" value=""#).unwrap();
    let r = t.post(&mut ada, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", &code(&secret, 0))]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(t.get(&mut ada, "/o/acme").await.status, StatusCode::OK);
    // Members aren't affected.
    let mut bob = t.login("bob@acme.test").await;
    assert_eq!(t.get(&mut bob, "/o/acme").await.status, StatusCode::OK);

    let csrf = t.csrf(&mut ada).await;
    let r = t.post(&mut ada, "/account/mfa/disable", &[("_csrf", &csrf), ("code", &code(&secret, 1))]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "required by policy");

    // Lost phone: a platform admin resets it and signs her out.
    let ada_id: String = sqlx::query_scalar("SELECT id FROM users WHERE email = 'ada@acme.test'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    let csrf = t.csrf(&mut root).await;
    let r = t.post(&mut root, &format!("/admin/users/{ada_id}/reset-mfa"), &[("_csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(t.get(&mut ada, "/").await.location(), Some("/login"));
}

#[tokio::test]
async fn rotation_reseals_authenticator_secrets() {
    let t = TestApp::new().await;
    let _ = org_with_members(&t).await;
    let mut bob = t.login("bob@acme.test").await;
    let secret = secret_from(&t.get(&mut bob, "/account/mfa").await.text());
    let csrf = t.csrf(&mut bob).await;
    t.post(&mut bob, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", &code(&secret, 0))]).await;
    publicserve::rotate::rotate(&t.state.db, &[42u8; 32], &[43u8; 32], false).await.unwrap();
    let t = t.restart(|c| c.master_key = [43u8; 32]).await;
    let mut again = t.login("bob@acme.test").await;
    let page = t.get(&mut again, "/auth/mfa").await.text();
    let csrf = extract_after(&page, r#"name="_csrf" value=""#).unwrap();
    let r = t.post(&mut again, "/auth/mfa", &[("_csrf", &csrf), ("code", &code(&secret, 1))]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "the same authenticator works after rotation");
}

// --- OpenID Connect -------------------------------------------------------------------

type ClaimTweak = Box<dyn FnOnce(&mut Value)>;

#[derive(Default)]
struct Fake {
    /// Claims the next token response will carry. `nonce` is filled from the authorize request.
    claims: Value,
    challenge: String,
}

async fn fake_provider() -> (String, Arc<Mutex<Fake>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let fake = Arc::new(Mutex::new(Fake::default()));
    let b = base.clone();
    let app = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let b = b.clone();
                async move {
                    Json(json!({
                        "issuer": b, "authorization_endpoint": format!("{b}/authorize"),
                        "token_endpoint": format!("{b}/token"), "jwks_uri": format!("{b}/jwks"),
                    }))
                }
            }),
        )
        .route("/jwks", get(|| async { Json(json!({"keys": [{"kty": "EC", "crv": "P-256", "x": KEY_X, "y": KEY_Y, "kid": "k1", "alg": "ES256", "use": "sig"}]})) }))
        .route(
            "/token",
            post(|State(f): State<Arc<Mutex<Fake>>>, axum::Form(form): axum::Form<std::collections::HashMap<String, String>>| async move {
                let f = f.lock().unwrap();
                // PKCE: the verifier must hash to the challenge sent at the start.
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                if publicserve::oidc::pkce_challenge(&verifier) != f.challenge || form.get("code").map(String::as_str) != Some("good-code") {
                    return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"})));
                }
                let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
                header.kid = Some("k1".into());
                let key = jsonwebtoken::EncodingKey::from_ec_pem(KEY_PEM.as_bytes()).unwrap();
                let token = jsonwebtoken::encode(&header, &f.claims, &key).unwrap();
                (StatusCode::OK, Json(json!({"id_token": token, "access_token": "x", "token_type": "Bearer"})))
            }),
        )
        .with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, fake)
}

fn provider(issuer: &str, id: &str, trust_email: bool, satisfies_mfa: bool) -> publicserve::oidc::Provider {
    publicserve::oidc::Provider {
        id: id.into(),
        label: "Test IdP".into(),
        issuer: issuer.into(),
        client_id: "publicserve".into(),
        client_secret: "s3cret".into(),
        trust_email,
        satisfies_mfa,
        allowed_domains: if trust_email { vec!["acme.test".into()] } else { Vec::new() },
    }
}

/// Runs the browser side of a provider sign-in. `tweak` edits the claims after
/// the nonce is known. Returns the callback response and the browser.
async fn oidc_sign_in(
    t: &TestApp,
    fake: &Arc<Mutex<Fake>>,
    id: &str,
    sub: &str,
    email: &str,
    tweak: impl FnOnce(&mut Value),
) -> (Res, Browser) {
    let mut b = Browser::default();
    let r = t.get(&mut b, &format!("/auth/oidc/{id}")).await;
    let auth: url::Url = r.location().expect("redirect to provider").parse().unwrap();
    let q: std::collections::HashMap<String, String> = auth.query_pairs().into_owned().collect();
    {
        let mut f = fake.lock().unwrap();
        f.challenge = q["code_challenge"].clone();
        let now = publicserve::db::now();
        f.claims = json!({
            "iss": auth.origin().ascii_serialization(), "aud": "publicserve", "sub": sub,
            "email": email, "email_verified": true, "nonce": q["nonce"], "iat": now, "exp": now + 300,
        });
        tweak(&mut f.claims);
    }
    let r = t.get(&mut b, &format!("/auth/oidc/{id}/callback?code=good-code&state={}", q["state"])).await;
    (r, b)
}

#[tokio::test]
async fn provider_sign_in_links_by_verified_email_then_by_subject() {
    let (issuer, fake) = fake_provider().await;
    let iss = issuer.clone();
    let t = TestApp::with_config(move |c| c.oidc = vec![provider(&iss, "idpa", false, false)]).await;
    let _ = org_with_members(&t).await;
    assert!(t.get(&mut Browser::default(), "/login").await.text().contains("Sign in with Test IdP"));

    let (r, _) = oidc_sign_in(&t, &fake, "idpa", "sub-zed", "zed@nowhere.test", |_| {}).await;
    assert!(r.text().contains("no PublicServe account"), "unknown people can't sign in");

    let (r, _) =
        oidc_sign_in(&t, &fake, "idpa", "sub-bob", "bob@acme.test", |c| c["email_verified"] = json!(false)).await;
    assert!(r.text().contains("didn't confirm an email"), "unverified email isn't trusted");

    let (r, mut bob) = oidc_sign_in(&t, &fake, "idpa", "sub-bob", "BOB@acme.test", |_| {}).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(t.get(&mut bob, "/").await.text().contains("Acme"));

    // Once linked, the provider's subject identifies bob even if the email changes.
    let (r, mut bob2) =
        oidc_sign_in(&t, &fake, "idpa", "sub-bob", "robert@elsewhere.test", |c| c["email_verified"] = json!(false))
            .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(t.get(&mut bob2, "/account").await.text().contains("bob@acme.test"));
    let via_provider: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE method = 'oidc:idpa'")
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(via_provider, 2);
}

#[tokio::test]
async fn provider_tokens_are_validated() {
    let (issuer, fake) = fake_provider().await;
    let iss = issuer.clone();
    let t = TestApp::with_config(move |c| c.oidc = vec![provider(&iss, "idpb", false, false)]).await;
    let _ = org_with_members(&t).await;
    let cases: Vec<(&str, ClaimTweak)> = vec![
        ("wrong nonce", Box::new(|c: &mut Value| c["nonce"] = json!("other"))),
        ("wrong audience", Box::new(|c: &mut Value| c["aud"] = json!("someone-else"))),
        ("wrong issuer", Box::new(|c: &mut Value| c["iss"] = json!("https://evil.test"))),
        ("expired", Box::new(|c: &mut Value| c["exp"] = json!(publicserve::db::now() - 3600))),
    ];
    for (name, tweak) in cases {
        let (r, mut b) = oidc_sign_in(&t, &fake, "idpb", "sub-bob", "bob@acme.test", tweak).await;
        assert!(r.text().contains("couldn't confirm who you are"), "{name}: {}", r.text());
        assert_eq!(t.get(&mut b, "/").await.location(), Some("/login"), "{name}");
    }
    // A callback in a browser that didn't start the sign-in is refused.
    let mut starter = Browser::default();
    let r = t.get(&mut starter, "/auth/oidc/idpb").await;
    let auth: url::Url = r.location().unwrap().parse().unwrap();
    let state = auth.query_pairs().find(|(k, _)| k == "state").unwrap().1.to_string();
    let r = t.get(&mut Browser::default(), &format!("/auth/oidc/idpb/callback?code=good-code&state={state}")).await;
    assert!(r.text().contains("same browser"));
    // And a state can only be used once.
    let r = t.get(&mut starter, &format!("/auth/oidc/idpb/callback?code=good-code&state={state}")).await;
    assert!(r.text().contains("expired or was already used"));
}

#[tokio::test]
async fn trusted_providers_can_satisfy_the_second_step() {
    let (issuer, fake) = fake_provider().await;
    let iss = issuer.clone();
    let t = TestApp::with_config(move |c| c.oidc = vec![provider(&iss, "idpc", true, true)]).await;
    let (_root, mut ada) = org_with_members(&t).await;
    let csrf = t.csrf(&mut ada).await;
    t.post(&mut ada, "/o/acme/settings/signin", &[("_csrf", &csrf), ("require_mfa_admins", "1")]).await;
    // trust_email: the provider's email is accepted without email_verified.
    let (r, mut ada2) = oidc_sign_in(&t, &fake, "idpc", "sub-ada", "ada@acme.test", |c| {
        c.as_object_mut().unwrap().remove("email_verified");
    })
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(t.get(&mut ada2, "/o/acme").await.status, StatusCode::OK, "no second step: the provider did it");
}

// --- Provider linking and recovery codes (December 2026 review) ---------------------------

#[tokio::test]
async fn providers_cant_claim_protected_accounts_or_foreign_domains() {
    let (issuer, fake) = fake_provider().await;
    let iss = issuer.clone();
    let t = TestApp::with_config(move |c| c.oidc = vec![provider(&iss, "idpd", true, true)]).await;
    let _ = org_with_members(&t).await;

    // A trusted directory may only vouch for its own domains.
    let (r, _) = oidc_sign_in(&t, &fake, "idpd", "sub-root", BOOTSTRAP, |_| {}).await;
    assert!(r.text().contains("accepts from it"), "{}", r.text());

    // Bob has his own authenticator: the provider can't link to him on its say-so.
    let mut bob = t.login("bob@acme.test").await;
    let secret = secret_from(&t.get(&mut bob, "/account/mfa").await.text());
    let csrf = t.csrf(&mut bob).await;
    t.post(&mut bob, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", &code(&secret, 0))]).await;
    let (r, _) = oidc_sign_in(&t, &fake, "idpd", "sub-bob", "bob@acme.test", |_| {}).await;
    assert!(r.text().contains("link it from your account page"), "{}", r.text());
    let links: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_identities").fetch_one(&t.state.db.r).await.unwrap();
    assert_eq!(links, 0);

    // Linking from his account page works, and then the provider's MFA doesn't
    // stand in for his own authenticator.
    let csrf = t.csrf(&mut bob).await;
    let r = t.post(&mut bob, "/account/link/idpd", &[("_csrf", &csrf)]).await;
    let auth: url::Url = r.location().expect("to the provider").parse().unwrap();
    let q: std::collections::HashMap<String, String> = auth.query_pairs().into_owned().collect();
    {
        let mut f = fake.lock().unwrap();
        f.challenge = q["code_challenge"].clone();
        let now = publicserve::db::now();
        f.claims = json!({
            "iss": auth.origin().ascii_serialization(), "aud": "publicserve", "sub": "sub-bob",
            "email": "bob@acme.test", "email_verified": true, "nonce": q["nonce"], "iat": now, "exp": now + 300,
        });
    }
    let r = t.get(&mut bob, &format!("/auth/oidc/idpd/callback?code=good-code&state={}", q["state"])).await;
    assert_eq!(r.location(), Some("/account"), "{}", r.text());
    let (r, mut later) = oidc_sign_in(&t, &fake, "idpd", "sub-bob", "bob@acme.test", |_| {}).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.get(&mut later, "/o/acme").await.location(), Some("/auth/mfa"), "his own second step still applies");
}

#[test]
fn look_alike_unicode_emails_are_refused() {
    assert_eq!(publicserve::auth::normalise_email("\u{212A}ate@acme.test"), None);
    assert_eq!(publicserve::auth::normalise_email(" Kate@Acme.Test ").as_deref(), Some("kate@acme.test"));
}

#[tokio::test]
async fn recovery_codes_are_long_and_keyed() {
    let t = TestApp::new().await;
    let _ = org_with_members(&t).await;
    let mut bob = t.login("bob@acme.test").await;
    let secret = secret_from(&t.get(&mut bob, "/account/mfa").await.text());
    let csrf = t.csrf(&mut bob).await;
    let r = t.post(&mut bob, "/auth/mfa/enroll", &[("_csrf", &csrf), ("code", &code(&secret, 0))]).await;
    let start = r.text().find("<pre>").unwrap() + 5;
    let codes: Vec<String> = r.text()[start..].split("</pre>").next().unwrap().lines().map(str::to_string).collect();
    assert!(codes.iter().all(|c| c.len() == 14), "{codes:?}");
    let plain = publicserve::crypto::sha256(publicserve::mfa::normalise_recovery(&codes[0]).as_bytes());
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes WHERE code_hash = ?")
        .bind(plain)
        .fetch_one(&t.state.db.r)
        .await
        .unwrap();
    assert_eq!(stored, 0, "not a plain hash anyone with the database could search");

    // Codes survive a key rotation.
    publicserve::rotate::rotate(&t.state.db, &[42u8; 32], &[43u8; 32], true).await.unwrap();
    let t = t.restart(|c| c.master_key = [43u8; 32]).await;
    let mut again = t.login("bob@acme.test").await;
    let page = t.get(&mut again, "/auth/mfa").await.text();
    let csrf = extract_after(&page, r#"name="_csrf" value=""#).unwrap();
    let r = t.post(&mut again, "/auth/mfa", &[("_csrf", &csrf), ("recovery", &codes[1])]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}
