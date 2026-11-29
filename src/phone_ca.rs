//! `/__ihost/ca`: lets a phone install this machine's local CA (from `-T`), so the
//! network URL opens without a certificate warning there too.
//!
//! Only the public certificate is served; the CA key never leaves the data folder.
//! The routes sit behind `-a` like every other page. Because the download is not
//! authenticated by TLS yet (the phone does not trust the CA), the page shows the
//! SHA-256 fingerprint so it can be compared with the terminal and the phone.

use axum::{
    body::Body,
    extract::Request,
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::Response,
};

use crate::{
    config::{Config, LocalCaStatus},
    util::escape_html,
};

pub(crate) const CA_PATH: &str = "/__ihost/ca";
pub(crate) const CA_FILE_PATH: &str = "/__ihost/ca/rootCA.crt";
const DOWNLOAD_NAME: &str = "iHost-local-CA.crt";
/// Bytes per line of the fingerprint: 32 bytes become 4 lines that are easy to compare.
const BYTES_PER_LINE: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Platform {
    Ios,
    Android,
    Other,
}

/// Answers the two `/__ihost/ca` routes, or returns `None` so the request goes on
/// to the folder as usual. Without `-T` there is nothing to offer.
pub(crate) fn respond(config: &Config, req: &Request) -> Option<Response> {
    let path = req.uri().path();
    if path != CA_PATH && path != CA_FILE_PATH {
        return None;
    }
    let local_ca = config.local_ca.as_ref()?;

    if req.method() != Method::GET && req.method() != Method::HEAD {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        response
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return Some(response);
    }

    Some(if path == CA_FILE_PATH {
        certificate_file(local_ca)
    } else {
        page(config, local_ca, platform(req.headers()))
    })
}

fn certificate_file(local_ca: &LocalCaStatus) -> Response {
    let mut response = Response::new(Body::from(local_ca.ca_der.clone()));
    let headers = response.headers_mut();
    // The MIME type iOS and Android recognise as "install a CA certificate".
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-x509-ca-cert"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{DOWNLOAD_NAME}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn platform(headers: &HeaderMap) -> Platform {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if ["iPhone", "iPad", "iPod"]
        .iter()
        .any(|name| agent.contains(name))
    {
        Platform::Ios
    } else if agent.contains("Android") {
        Platform::Android
    } else {
        Platform::Other
    }
}

fn page(config: &Config, local_ca: &LocalCaStatus, platform: Platform) -> Response {
    let open = |wanted: Platform| if platform == wanted { " open" } else { "" };
    let download = format!("{}{}", config.base_url, &CA_FILE_PATH[1..]);

    let html = PAGE_TEMPLATE
        .replace("{download}", &escape_html(&download))
        .replace("{back}", &escape_html(&config.base_url))
        .replace("{fingerprint}", &fingerprint_lines(&local_ca.sha256))
        .replace("{ios_open}", open(Platform::Ios))
        .replace("{android_open}", open(Platform::Android))
        .replace("{version}", env!("CARGO_PKG_VERSION"));

    let mut response = Response::new(Body::from(html));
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
    // The page has no scripts and loads nothing from elsewhere.
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; img-src data:"),
    );
    response
}

/// `AB:CD:…` (32 bytes) as four lines of eight bytes, one `<span>` per line.
fn fingerprint_lines(sha256: &str) -> String {
    let bytes: Vec<&str> = sha256.split(':').collect();
    bytes
        .chunks(BYTES_PER_LINE)
        .map(|line| format!("<span>{}</span>", escape_html(&line.join(" "))))
        .collect()
}

const PAGE_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<meta name="robots" content="noindex">
<title>Trust this computer · iHost</title>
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
main { width: 100%; max-width: 420px; }

/* Same shape as the sign-in page: a sheet with a tab, here naming the file it hands over. */
.file { filter: var(--shadow); animation: rise .32s cubic-bezier(.2, .8, .2, 1) both; }
.tab {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  height: 40px;
  padding: 0 18px 0 16px;
  background: var(--sheet);
  border-radius: 14px 14px 0 0;
  position: relative;
  color: var(--ink);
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
.sheet {
  background: var(--sheet);
  border-radius: 0 20px 20px 20px;
  padding: 28px 24px 24px;
}
h1 { margin: 0 0 6px; font-size: 26px; line-height: 1.15; font-weight: 700; letter-spacing: -0.02em; text-wrap: balance; }
.lead { margin: 0 0 22px; color: var(--muted); font-size: 15px; }
.download {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 10px;
  height: 50px;
  border-radius: 12px;
  background: var(--accent);
  color: var(--accent-ink);
  font: 650 16px var(--sans);
  text-decoration: none;
  transition: filter .15s, transform .05s;
}
.download:hover { filter: brightness(1.06); }
.download:active { transform: translateY(1px); }
.download:focus-visible { outline: 3px solid color-mix(in srgb, var(--accent) 45%, transparent); outline-offset: 2px; }

/* The signature: the fingerprint as a seal to read against the phone and the terminal.
   The first and last lines are the ones people compare, so they carry the ink. */
.check { margin: 26px 0 0; }
h2 { margin: 0 0 4px; font-size: 15px; font-weight: 650; }
.check p { margin: 0 0 12px; color: var(--muted); font-size: 14px; }
.seal {
  margin: 0;
  padding: 14px 16px;
  border: 1px dashed color-mix(in srgb, var(--accent) 55%, var(--line));
  border-radius: 12px;
  background: var(--field);
  font: 500 13.5px/1.75 var(--mono);
  letter-spacing: .02em;
  direction: ltr;
  text-align: left;
  overflow-x: auto;
}
.seal span { display: block; white-space: nowrap; color: var(--muted); }
.seal span:nth-child(2), .seal span:last-child { color: var(--ink); font-weight: 650; }
.seal .label { display: block; white-space: normal; margin-bottom: 4px; color: var(--accent); font: 650 11px/1 var(--sans); letter-spacing: .08em; text-transform: uppercase; }

.steps { margin-top: 22px; border-top: 1px solid var(--line); }
details { border-bottom: 1px solid var(--line); }
summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  min-height: 52px;
  font-weight: 650;
  cursor: pointer;
  list-style: none;
}
summary::-webkit-details-marker { display: none; }
summary::after {
  content: "";
  width: 9px;
  height: 9px;
  margin-right: 4px;
  border-right: 2px solid var(--muted);
  border-bottom: 2px solid var(--muted);
  transform: rotate(45deg) translateY(-3px);
  transition: transform .2s;
}
details[open] summary::after { transform: rotate(225deg) translateY(-1px); }
summary:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 6px; }
ol { margin: 0 0 14px; padding-left: 22px; }
li { margin: 0 0 8px; padding-left: 2px; }
li::marker { color: var(--accent); font-weight: 650; }
.note { margin: 0 0 16px; color: var(--muted); font-size: 14px; }
b { font-weight: 650; }

.scope { margin: 20px 0 0; color: var(--muted); font-size: 13.5px; }
.back {
  display: inline-flex;
  align-items: center;
  min-height: 44px;
  margin-top: 6px;
  color: var(--accent);
  font-weight: 600;
  text-decoration: none;
}
.back:hover { text-decoration: underline; }
.back:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 6px; }
footer { margin-top: 18px; text-align: center; color: var(--muted); font-size: 12.5px; }
footer b { color: var(--ink); }
@keyframes rise { from { opacity: 0; transform: translateY(8px); } }
@media (prefers-reduced-motion: reduce) { .file { animation: none; } .download, summary::after { transition: none; } }
</style>
</head>
<body>
<main>
  <div class="file">
    <div class="tab">
      <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path fill="currentColor" d="M8 1.2 2.5 3.3v4.2c0 3.3 2.3 6.1 5.5 7.3 3.2-1.2 5.5-4 5.5-7.3V3.3zm2.6 5L7.4 9.4 5.6 7.6l-.9.9 2.7 2.7 4.1-4.1z"/></svg>
      <span>rootCA.crt</span>
    </div>
    <div class="sheet">
      <h1>Trust this computer on your phone</h1>
      <p class="lead">Install its certificate once. After that, folders shared from this computer open on your phone without a security warning.</p>
      <a class="download" href="{download}">
        <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true"><path fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="M9 2.5v9m-4-4 4 4 4-4M3 15.5h12"/></svg>
        Download certificate
      </a>

      <section class="check" aria-labelledby="check-title">
        <h2 id="check-title">Check it's the right one</h2>
        <p>While installing, your phone shows a SHA-256 fingerprint. Its first and last lines should match these, and the ones in the terminal running iHost.</p>
        <pre class="seal" aria-label="SHA-256 fingerprint"><span class="label">SHA-256</span>{fingerprint}</pre>
      </section>

      <div class="steps">
        <details{ios_open}>
          <summary>iPhone and iPad</summary>
          <ol>
            <li>Open this page in <b>Safari</b>, tap <b>Download certificate</b>, then <b>Allow</b>.</li>
            <li>Open <b>Settings</b>, tap <b>Profile Downloaded</b>, then <b>Install</b>.</li>
            <li>Go to <b>General → About → Certificate Trust Settings</b> and turn on <b>iHost local CA</b>. Skip this and Safari still warns.</li>
          </ol>
          <p class="note">To remove it: <b>Settings → General → VPN &amp; Device Management</b>, tap <b>iHost local CA</b>, then <b>Remove Profile</b>.</p>
        </details>
        <details{android_open}>
          <summary>Android</summary>
          <ol>
            <li>Tap <b>Download certificate</b>.</li>
            <li>Open <b>Settings</b> and search for <b>CA certificate</b>. The menu name differs between phone makers.</li>
            <li>Tap <b>Install anyway</b> and pick <b>iHost-local-CA.crt</b> from Downloads.</li>
          </ol>
          <p class="note">Chrome and Edge trust it right away. Firefox needs <b>Use third party CA certificates</b>, in its secret settings. To remove it: search Settings for <b>User credentials</b>.</p>
        </details>
      </div>

      <p class="scope">The certificate only works for local addresses: localhost, .local names and your home or office network. It can't vouch for any website on the internet.</p>
      <a class="back" href="{back}">Back to files</a>
    </div>
  </div>
  <footer><b>iHost</b> v{version} · Powered by Khaled Ghallab</footer>
</main>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_four_lines_of_eight_bytes() {
        let sha256: Vec<String> = (0u8..32).map(|byte| format!("{byte:02X}")).collect();
        let html = fingerprint_lines(&sha256.join(":"));
        assert_eq!(html.matches("<span>").count(), 4);
        assert!(html.starts_with("<span>00 01 02 03 04 05 06 07</span>"));
        assert!(html.ends_with("<span>18 19 1A 1B 1C 1D 1E 1F</span>"));
    }

    #[test]
    fn detects_platform_from_user_agent() {
        let with = |agent: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::USER_AGENT, HeaderValue::from_str(agent).unwrap());
            platform(&headers)
        };
        assert_eq!(
            with("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)"),
            Platform::Ios
        );
        assert_eq!(
            with("Mozilla/5.0 (Linux; Android 15; Pixel 9)"),
            Platform::Android
        );
        assert_eq!(
            with("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
            Platform::Other
        );
        assert_eq!(platform(&HeaderMap::new()), Platform::Other);
    }
}
