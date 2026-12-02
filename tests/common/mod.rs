#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

use publicserve::config::{AuditIp, Config};
use publicserve::mail::{Mailer, Outgoing};
use publicserve::state::AppState;

pub const BASE: &str = "http://localhost:8080";
pub const BOOTSTRAP: &str = "root@example.com";

pub struct TestApp {
    pub app: Router,
    pub state: AppState,
    pub mails: Arc<Mutex<Vec<Outgoing>>>,
    pub dir: tempfile::TempDir,
}

pub struct Res {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Res {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn location(&self) -> Option<&str> {
        self.headers.get(header::LOCATION).and_then(|v| v.to_str().ok())
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

#[derive(Default, Clone)]
pub struct Browser {
    pub cookies: HashMap<String, String>,
}

impl Browser {
    fn cookie_header(&self) -> String {
        self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ")
    }
    fn absorb(&mut self, headers: &HeaderMap) {
        for v in headers.get_all(header::SET_COOKIE) {
            let s = v.to_str().unwrap();
            let first = s.split(';').next().unwrap();
            let (k, val) = first.split_once('=').unwrap();
            if s.contains("Max-Age=0") || val.is_empty() {
                self.cookies.remove(k);
            } else {
                self.cookies.insert(k.to_string(), val.to_string());
            }
        }
    }
}

pub fn test_config(dir: &std::path::Path) -> Config {
    let base_url: url::Url = BASE.parse().unwrap();
    Config {
        base_origin: publicserve::config::origin_of(&base_url),
        base_url,
        master_key: [42u8; 32],
        bootstrap_admin_email: Some(BOOTSTRAP.into()),
        smtp_url: None,
        mail_from: None,
        data_dir: dir.to_path_buf(),
        listen: "127.0.0.1:0".parse().unwrap(),
        trusted_proxies: vec![],
        audit_ip: AuditIp::Full,
        content_allowed_hosts: vec![],
        platform_audit_retention_days: 730,
        content_origin: None,
        store_url: None,
        source_endpoints: vec![],
        require_mfa_platform_admins: false,
        oidc: vec![],
        dev: true,
    }
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    pub async fn with_config(tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        tweak(&mut cfg);
        let db = publicserve::db::open(dir.path()).await.unwrap();
        let mails = Arc::new(Mutex::new(Vec::new()));
        let state = AppState::new(cfg, db, Mailer::Memory(mails.clone())).await.unwrap();
        publicserve::content::startup(&state).await.unwrap();
        let app = publicserve::web::router(state.clone());
        TestApp { app, state, mails, dir }
    }

    /// Starts a fresh app on the same database and data directory, as after a
    /// restart, with a changed config.
    pub async fn restart(self, tweak: impl FnOnce(&mut Config)) -> Self {
        let mut cfg = test_config(self.dir.path());
        tweak(&mut cfg);
        let state = AppState::new(cfg, self.state.db.clone(), Mailer::Memory(self.mails.clone())).await.unwrap();
        let app = publicserve::web::router(state.clone());
        TestApp { app, state, mails: self.mails, dir: self.dir }
    }

    pub async fn send(&self, b: &mut Browser, req: axum::http::request::Builder, body: Body) -> Res {
        let mut req = req;
        if !b.cookies.is_empty() {
            req = req.header(header::COOKIE, b.cookie_header());
        }
        let res = self.app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        b.absorb(&headers);
        let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        Res { status, headers, body }
    }

    pub async fn get(&self, b: &mut Browser, path: &str) -> Res {
        self.send(b, Request::get(path), Body::empty()).await
    }

    pub async fn post(&self, b: &mut Browser, path: &str, form: &[(&str, &str)]) -> Res {
        let body = serde_urlencoded(form);
        self.send(
            b,
            Request::post(path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::ORIGIN, BASE),
            Body::from(body),
        )
        .await
    }

    pub fn last_mail_to(&self, to: &str) -> Option<Outgoing> {
        self.mails.lock().unwrap().iter().rev().find(|m| m.to == to).cloned()
    }

    pub fn mail_count(&self) -> usize {
        self.mails.lock().unwrap().len()
    }

    /// Full magic-link sign-in. Returns a signed-in browser.
    pub async fn login(&self, email: &str) -> Browser {
        let mut b = Browser::default();
        self.get(&mut b, "/login").await;
        let before = self.mail_count();
        let r = self.post(&mut b, "/login", &[("email", email)]).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(self.mail_count() > before, "no sign-in mail sent to {email}");
        let mail = self.last_mail_to(email).unwrap();
        let token = link_token(&mail.body).expect("token in mail");
        let r = self.post(&mut b, "/auth/verify", &[("t", &token)]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "verify failed: {}", r.text());
        b
    }

    /// Reads the CSRF token from any signed-in page.
    pub async fn csrf(&self, b: &mut Browser) -> String {
        let page = self.get(b, "/account").await.text();
        extract_after(&page, r#"name="_csrf" value=""#).expect("csrf token on page")
    }
}

pub fn serde_urlencoded(form: &[(&str, &str)]) -> String {
    form.iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                url::form_urlencoded::byte_serialize(k.as_bytes()).collect::<String>(),
                url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

pub fn link_token(body: &str) -> Option<String> {
    let start = body.find("/auth/verify?t=")? + "/auth/verify?t=".len();
    Some(body[start..].split_whitespace().next()?.to_string())
}

pub fn extract_after(haystack: &str, marker: &str) -> Option<String> {
    let start = haystack.find(marker)? + marker.len();
    Some(haystack[start..].split('"').next()?.to_string())
}
