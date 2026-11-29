//! Password protection (`-a user:pass`).
//!
//! Browsers get an iHost login page and a session cookie instead of the
//! native Basic Auth prompt, which can stay hidden behind another tab and
//! leave the page loading forever. Scripts keep working with
//! `Authorization: Basic` (e.g. `curl -u user:pass`).

use std::{collections::HashSet, sync::Mutex, time::Duration};

use axum::{
    Form,
    body::Body,
    extract::{FromRequest, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::Response,
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::Deserialize;

use crate::{
    config::{AuthConfig, Config, parse_auth},
    phone_ca,
    util::{escape_html, generate_token, upload_redirect_target},
};

pub(crate) const LOGIN_PATH: &str = "/__ihost/login";
pub(crate) const LOGOUT_PATH: &str = "/__ihost/logout";
const COOKIE_NAME: &str = "ihost_session";
const SESSION_TOKEN_LEN: usize = 32;

/// Slows down password guessing; skipped in tests.
const FAILED_LOGIN_DELAY: Duration = if cfg!(test) {
    Duration::ZERO
} else {
    Duration::from_secs(1)
};

/// Signed-in browser sessions. In memory only: restarting iHost signs everyone out.
#[derive(Default)]
pub(crate) struct Sessions(Mutex<HashSet<String>>);

impl Sessions {
    fn insert(&self, token: String) {
        if let Ok(mut set) = self.0.lock() {
            set.insert(token);
        }
    }

    fn remove(&self, token: &str) {
        if let Ok(mut set) = self.0.lock() {
            set.remove(token);
        }
    }

    fn contains(&self, token: &str) -> bool {
        self.0
            .lock()
            .map(|set| set.iter().any(|known| constant_time_eq(known, token)))
            .unwrap_or(false)
    }
}

pub(crate) enum Gate {
    /// Signed in (or no password set): serve the request.
    Pass(Request),
    /// Answer with this instead (login page, redirect after sign-in/out).
    Respond(Response),
}

#[derive(Deserialize)]
struct LoginForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    next: String,
}

pub(crate) async fn guard(config: &Config, req: Request) -> Gate {
    let Some(auth) = &config.auth else {
        return Gate::Pass(req);
    };

    let path = req.uri().path();
    if path == LOGIN_PATH && req.method() == Method::POST {
        return Gate::Respond(sign_in(config, auth, req).await);
    }
    if path == LOGOUT_PATH {
        return Gate::Respond(sign_out(config, req.headers()));
    }

    if has_valid_basic_auth(auth, req.headers()) || has_valid_session(config, req.headers()) {
        return Gate::Pass(req);
    }

    let next = req
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());
    Gate::Respond(login_page(config, &next, "", false))
}

async fn sign_in(config: &Config, auth: &AuthConfig, req: Request) -> Response {
    let form = match Form::<LoginForm>::from_request(req, &()).await {
        Ok(Form(form)) => form,
        Err(_) => return login_page(config, "/", "", true),
    };

    let valid = constant_time_eq(&form.username, &auth.username)
        & constant_time_eq(&form.password, &auth.password);
    if !valid {
        tokio::time::sleep(FAILED_LOGIN_DELAY).await;
        return login_page(config, &form.next, &form.username, true);
    }

    let Ok(token) = generate_token(SESSION_TOKEN_LEN) else {
        return login_page(config, &form.next, &form.username, true);
    };
    let cookie = session_cookie(config, &token, false);
    config.sessions.insert(token);

    let target = upload_redirect_target(&config.base_url, safe_next(&form.next));
    redirect_with_cookie(&target, &cookie)
}

fn sign_out(config: &Config, headers: &HeaderMap) -> Response {
    if let Some(token) = session_token(headers) {
        config.sessions.remove(token);
    }
    redirect_with_cookie(&config.base_url, &session_cookie(config, "", true))
}

fn has_valid_basic_auth(auth: &AuthConfig, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok())
        .and_then(|decoded| String::from_utf8(decoded).ok())
        .and_then(|decoded| parse_auth(&decoded).ok())
        .is_some_and(|given| {
            constant_time_eq(&given.username, &auth.username)
                & constant_time_eq(&given.password, &auth.password)
        })
}

fn has_valid_session(config: &Config, headers: &HeaderMap) -> bool {
    session_token(headers).is_some_and(|token| config.sessions.contains(token))
}

fn session_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE_NAME)
        .map(|(_, value)| value)
        .filter(|value| !value.is_empty())
}

/// `HttpOnly`: scripts can't read it. `SameSite=Lax`: other sites can't send
/// it with POSTs, while links and QR-code scans still sign you in.
fn session_cookie(config: &Config, token: &str, expire: bool) -> String {
    let mut cookie = format!("{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax");
    if config.is_https() {
        cookie.push_str("; Secure");
    }
    if expire {
        cookie.push_str("; Max-Age=0");
    }
    cookie
}

/// Only same-site paths, so the login form can't be used to bounce people
/// to another website, and never iHost's own `/__ihost/` URLs (after a failed
/// attempt the address bar shows the login URL; reloading must not loop).
/// The phone certificate page is the exception: signing in should land there.
fn safe_next(next: &str) -> &str {
    if next == phone_ca::CA_PATH {
        return next;
    }
    if next.starts_with('/')
        && !next.starts_with("//")
        && !next.contains('\\')
        && !next.starts_with("/__ihost/")
    {
        next
    } else {
        "/"
    }
}

/// Compares without stopping at the first different byte, so response time
/// does not reveal how much of a guess was right.
fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    let mut diff = left.len() ^ right.len();
    for (index, byte) in left.iter().enumerate() {
        diff |= usize::from(byte ^ right.get(index).copied().unwrap_or(0));
    }
    diff == 0
}

fn redirect_with_cookie(location: &str, cookie: &str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SEE_OTHER;
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(location) {
        headers.insert(header::LOCATION, value);
    }
    if let Ok(value) = HeaderValue::from_str(cookie) {
        headers.insert(header::SET_COOKIE, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// 401 with an HTML form. No `WWW-Authenticate`, so browsers show this page
/// instead of their own prompt.
fn login_page(config: &Config, next: &str, username: &str, failed: bool) -> Response {
    let folder = config
        .root
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| config.root.to_string_lossy().into_owned());

    let error = if failed {
        r#"<p class="error" role="alert" id="error">Wrong username or password. Check them and try again.</p>"#
    } else {
        ""
    };
    let invalid = if failed {
        r#" aria-invalid="true" aria-describedby="error""#
    } else {
        ""
    };
    let (username_focus, password_focus) = if failed {
        ("", " autofocus")
    } else {
        (" autofocus", "")
    };

    let html = LOGIN_TEMPLATE
        .replace("{folder}", &escape_html(&folder))
        .replace(
            "{action}",
            &escape_html(&format!("{}{}", config.base_url, &LOGIN_PATH[1..])),
        )
        .replace("{next}", &escape_html(safe_next(next)))
        .replace("{error}", error)
        .replace("{invalid}", invalid)
        .replace("{username_focus}", username_focus)
        .replace("{password_focus}", password_focus)
        .replace("{username}", &escape_html(username))
        .replace("{version}", env!("CARGO_PKG_VERSION"));

    let mut response = Response::new(Body::from(html));
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    response
}

const LOGIN_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>Sign in · {folder} · iHost</title>
<style>
:root {
  --bg: #e7edf1;
  --sheet: #ffffff;
  --ink: #15212b;
  --muted: #5e6e7b;
  --line: #cbd5dc;
  --field: #f6f9fa;
  --accent: #0b7a84;
  --accent-ink: #ffffff;
  --danger: #b42318;
  --danger-bg: #fdecea;
  --shadow: drop-shadow(0 1px 1px rgb(21 33 43 / 8%)) drop-shadow(0 14px 22px rgb(21 33 43 / 14%));
  --sans: system-ui, -apple-system, "Segoe UI Variable Text", "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, "SF Mono", "Cascadia Code", "JetBrains Mono", Menlo, Consolas, monospace;
  color-scheme: light;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0d1419;
    --sheet: #16212a;
    --ink: #e3ebf0;
    --muted: #8b9ba8;
    --line: #2a3842;
    --field: #101a21;
    --accent: #46c2cc;
    --accent-ink: #062226;
    --danger: #ff8a80;
    --danger-bg: #3a1715;
    --shadow: drop-shadow(0 1px 1px rgb(0 0 0 / 45%)) drop-shadow(0 16px 26px rgb(0 0 0 / 45%));
    color-scheme: dark;
  }
}
* { box-sizing: border-box; }
html, body { margin: 0; }
body {
  min-height: 100vh;
  min-height: 100dvh;
  display: grid;
  place-items: center;
  padding: max(24px, env(safe-area-inset-top)) 20px max(24px, env(safe-area-inset-bottom));
  background: var(--bg);
  color: var(--ink);
  font: 16px/1.5 var(--sans);
  -webkit-font-smoothing: antialiased;
  -webkit-text-size-adjust: 100%;
}
main { width: 100%; max-width: 380px; }

/* The signature: the form is a folder, its tab names the shared folder. */
/* One shadow for tab + sheet together, so they read as a single shape. */
.folder { filter: var(--shadow); animation: rise .32s cubic-bezier(.2, .8, .2, 1) both; }
.tab {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  max-width: 72%;
  height: 40px;
  padding: 0 18px 0 16px;
  background: var(--sheet);
  border-radius: 14px 14px 0 0;
  position: relative;
  color: var(--muted);
  font: 500 14px/1 var(--mono);
}
.tab::after {
  content: "";
  position: absolute;
  right: -16px;
  bottom: 0;
  width: 16px;
  height: 16px;
  background: radial-gradient(circle at 100% 0, transparent 15.5px, var(--sheet) 16px);
}
.tab svg { flex: none; color: var(--accent); }
.tab span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--ink); }
.sheet {
  background: var(--sheet);
  border-radius: 0 20px 20px 20px;
  padding: 28px 24px 24px;
}
h1 { margin: 0 0 6px; font-size: 26px; line-height: 1.15; font-weight: 700; letter-spacing: -0.02em; }
.lead { margin: 0 0 22px; color: var(--muted); font-size: 15px; }
.error {
  margin: 0 0 18px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--danger-bg);
  color: var(--danger);
  font-size: 14px;
  font-weight: 500;
}
label { display: block; margin: 0 0 6px; font-size: 14px; font-weight: 600; }
.field { position: relative; margin-bottom: 16px; }
input {
  width: 100%;
  height: 48px;
  padding: 0 14px;
  border: 1px solid var(--line);
  border-radius: 12px;
  background: var(--field);
  color: var(--ink);
  font: 16px var(--sans);
  transition: border-color .15s, box-shadow .15s;
}
input:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 28%, transparent); }
input[aria-invalid="true"] { border-color: var(--danger); }
.field.has-toggle input { padding-right: 72px; }
.toggle {
  position: absolute;
  right: 6px;
  bottom: 6px;
  height: 36px;
  min-width: 56px;
  padding: 0 10px;
  border: 0;
  border-radius: 8px;
  background: transparent;
  color: var(--accent);
  font: 600 13px var(--sans);
  cursor: pointer;
}
.toggle:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.submit {
  width: 100%;
  height: 50px;
  margin-top: 8px;
  border: 0;
  border-radius: 12px;
  background: var(--accent);
  color: var(--accent-ink);
  font: 650 16px var(--sans);
  cursor: pointer;
  transition: filter .15s, transform .05s;
}
.submit:hover { filter: brightness(1.06); }
.submit:active { transform: translateY(1px); }
.submit:focus-visible { outline: 3px solid color-mix(in srgb, var(--accent) 45%, transparent); outline-offset: 2px; }
footer { margin-top: 18px; text-align: center; color: var(--muted); font-size: 12.5px; }
footer b { color: var(--ink); font-weight: 650; }
@keyframes rise { from { opacity: 0; transform: translateY(8px); } }
@media (prefers-reduced-motion: reduce) { .folder { animation: none; } input, .submit { transition: none; } }
</style>
</head>
<body>
<main>
  <div class="folder">
    <div class="tab" title="{folder}">
      <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path fill="currentColor" d="M1.5 3.5A1.5 1.5 0 0 1 3 2h3.1c.4 0 .78.16 1.06.44L8.3 3.6c.1.1.22.15.35.15H13A1.5 1.5 0 0 1 14.5 5.25v7.25A1.5 1.5 0 0 1 13 14H3a1.5 1.5 0 0 1-1.5-1.5z"/></svg>
      <span>{folder}</span>
    </div>
    <form class="sheet" method="post" action="{action}">
      <h1>Sign in</h1>
      <p class="lead">Enter the username and password from the person sharing this folder.</p>
      {error}
      <input type="hidden" name="next" value="{next}">
      <div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" value="{username}" autocomplete="username" autocapitalize="none" autocorrect="off" spellcheck="false" required{username_focus}{invalid}>
      </div>
      <div class="field has-toggle">
        <label for="password">Password</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required{password_focus}{invalid}>
        <button class="toggle" type="button" aria-controls="password" aria-pressed="false" hidden>Show</button>
      </div>
      <button class="submit" type="submit">Open folder</button>
    </form>
  </div>
  <footer><b>iHost</b> v{version} · Powered by Khaled Ghallab</footer>
</main>
<script>
(function () {
  var input = document.getElementById("password");
  var toggle = document.querySelector(".toggle");
  toggle.hidden = false;
  toggle.addEventListener("click", function () {
    var show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.textContent = show ? "Hide" : "Show";
    toggle.setAttribute("aria-pressed", String(show));
    input.focus();
  });
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        path::PathBuf,
    };

    use super::*;
    use crate::config::test_config;

    #[test]
    fn session_cookie_is_secure_only_over_https() {
        let mut config = test_config(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(!session_cookie(&config, "t", false).contains("Secure"));

        config.trust = true;
        assert!(session_cookie(&config, "t", false).contains("; Secure"));

        config.trust = false;
        config.cert = Some(PathBuf::from("server.p12"));
        assert!(session_cookie(&config, "t", false).contains("; Secure"));
    }

    #[test]
    fn constant_time_eq_matches_only_equal_strings() {
        assert!(constant_time_eq("secret", "secret"));
        assert!(!constant_time_eq("secret", "secreT"));
        assert!(!constant_time_eq("secret", "secret!"));
        assert!(!constant_time_eq("", "x"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn safe_next_keeps_only_local_paths() {
        assert_eq!(safe_next("/photos/?upload"), "/photos/?upload");
        assert_eq!(safe_next("//evil.example/"), "/");
        assert_eq!(safe_next("https://evil.example/"), "/");
        assert_eq!(safe_next("/\\evil.example"), "/");
        assert_eq!(safe_next(""), "/");
        assert_eq!(safe_next("/__ihost/login"), "/");
        assert_eq!(safe_next("/__ihost/ca"), "/__ihost/ca");
        assert_eq!(safe_next("/__ihost/ca/rootCA.crt"), "/");
    }

    #[test]
    fn reads_session_cookie_among_others() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("theme=dark; ihost_session=abc123; other=1"),
        );
        assert_eq!(session_token(&headers), Some("abc123"));

        headers.insert(header::COOKIE, HeaderValue::from_static("ihost_session="));
        assert_eq!(session_token(&headers), None);
    }
}
