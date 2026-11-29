use std::{io, net::SocketAddr, sync::Arc};

use axum::{
    Router,
    extract::{DefaultBodyLimit, connect_info::Connected},
    routing::any,
    serve::{IncomingStream, Listener},
};
use tokio::net::TcpListener;

#[cfg(feature = "tls")]
use std::{path::Path, pin::Pin, time::Duration};

#[cfg(feature = "tls")]
use openssl::{
    pkcs12::Pkcs12,
    pkey::{PKey, PKeyRef, Private},
    ssl::{Ssl, SslAcceptor, SslMethod},
    x509::{X509, X509Ref},
};

#[cfg(feature = "tls")]
use crate::local_ca::LocalTls;

#[cfg(feature = "tls")]
use tokio::net::TcpStream;

#[cfg(feature = "tls")]
use tokio_openssl::SslStream;

use crate::{
    config::{Config, browser_url, open_in_browser},
    handlers::handle_request,
};

#[cfg(feature = "tls")]
pub(crate) struct HttpsListener {
    listener: TcpListener,
    acceptor: Arc<SslAcceptor>,
}

#[derive(Clone, Copy)]
pub(crate) struct PeerAddr(pub(crate) SocketAddr);

#[cfg(feature = "tls")]
impl HttpsListener {
    fn new(listener: TcpListener, acceptor: Arc<SslAcceptor>) -> Self {
        Self { listener, acceptor }
    }
}

#[cfg(feature = "tls")]
impl Listener for HttpsListener {
    type Io = SslStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, addr) = match self.listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    eprintln!("accept error: {err}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };

            match accept_tls(&self.acceptor, stream).await {
                Ok(stream) => return (stream, addr),
                Err(err) => {
                    eprintln!("tls handshake error from {addr}: {err}");
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

impl Connected<IncomingStream<'_, TcpListener>> for PeerAddr {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

#[cfg(feature = "tls")]
impl Connected<IncomingStream<'_, HttpsListener>> for PeerAddr {
    fn connect_info(stream: IncomingStream<'_, HttpsListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

/// `local_tls` is the `-T` certificate, prepared by `main` before the banner is printed.
/// Builds the HTTPS acceptor from `-T` or `--cert`, before the banner is printed,
/// so a bad certificate or key is reported on its own and nothing starts.
#[cfg(feature = "tls")]
pub(crate) fn prepare_tls(
    config: &Config,
    local_tls: Option<LocalTls>,
) -> Result<Option<SslAcceptor>, String> {
    if let Some(local_tls) = local_tls {
        return tls_acceptor(&local_tls.cert, &local_tls.key, Vec::new())
            .map(Some)
            .map_err(|err| format!("server certificate: {err}"));
    }
    match &config.cert {
        Some(cert_path) => {
            build_tls_acceptor(cert_path, config.key.as_deref(), config.certpass.as_deref())
                .map(Some)
                .map_err(|err| err.to_string())
        }
        None => Ok(None),
    }
}

/// `acceptor` is the HTTPS setup from `prepare_tls`; without it the server speaks plain HTTP.
pub(crate) async fn run_server(
    config: Arc<Config>,
    #[cfg(feature = "tls")] acceptor: Option<SslAcceptor>,
) -> io::Result<()> {
    let app = build_router(config.clone());
    let bind_addr = SocketAddr::new(config.ip, config.port);

    #[cfg(feature = "tls")]
    if let Some(acceptor) = acceptor {
        let listener = TcpListener::bind(bind_addr).await?;
        let listener = HttpsListener::new(listener, Arc::new(acceptor));
        return serve_with_optional_open(listener, app, config).await;
    }

    let listener = TcpListener::bind(bind_addr).await?;
    serve_with_optional_open(listener, app, config).await
}

fn build_router(config: Arc<Config>) -> Router {
    let body_limit = usize::try_from(config.upload_size_limit).unwrap_or(usize::MAX);

    Router::new()
        .route("/", any(handle_request))
        .route("/{*path}", any(handle_request))
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(config)
}

async fn serve_with_optional_open<L>(
    listener: L,
    app: Router,
    config: Arc<Config>,
) -> io::Result<()>
where
    L: Listener + Send + 'static,
    L::Addr: Send + std::fmt::Debug,
    L::Io: Send + 'static,
    for<'a> PeerAddr: Connected<IncomingStream<'a, L>>,
{
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<PeerAddr>(),
        )
        .await
    });

    maybe_open_browser(config).await;

    match server.await {
        Ok(result) => result,
        Err(err) => Err(io::Error::other(err)),
    }
}

async fn maybe_open_browser(config: Arc<Config>) {
    if !config.open {
        return;
    }

    let url = browser_url(&config);
    let browser_url = url.clone();
    let silent = config.silent;
    let result = tokio::task::spawn_blocking(move || open_in_browser(&browser_url)).await;

    match result {
        Ok(Ok(())) => {
            if !silent {
                println!("Opening {url} in default browser");
            }
        }
        Ok(Err(err)) => {
            if !silent {
                eprintln!("Unable to open in default browser {err}");
            }
        }
        Err(err) => {
            if !silent {
                eprintln!("Unable to open in default browser {err}");
            }
        }
    }
}

/// Certificate, private key and the chain to send with it, however `--cert` stores them.
#[cfg(feature = "tls")]
struct ServerCertificate {
    cert: X509,
    key: PKey<Private>,
    chain: Vec<X509>,
}

#[cfg(feature = "tls")]
fn build_tls_acceptor(
    cert_path: &Path,
    key_path: Option<&Path>,
    password: Option<&str>,
) -> io::Result<SslAcceptor> {
    let loaded = load_certificate(cert_path, key_path, password).map_err(io::Error::other)?;
    tls_acceptor(&loaded.cert, &loaded.key, loaded.chain)
}

/// Reads `--cert` as PEM when it is text starting with `-----BEGIN`, otherwise as PKCS#12.
#[cfg(feature = "tls")]
fn load_certificate(
    cert_path: &Path,
    key_path: Option<&Path>,
    password: Option<&str>,
) -> Result<ServerCertificate, String> {
    let bytes =
        std::fs::read(cert_path).map_err(|err| format!("{}: {err}", cert_path.display()))?;
    let loaded = if bytes.trim_ascii_start().starts_with(b"-----BEGIN") {
        load_pem(cert_path, &bytes, key_path, password)?
    } else {
        if key_path.is_some() {
            return Err(format!(
                "{} is a PKCS#12 file, which already holds the key; --key is only for PEM certificates",
                cert_path.display()
            ));
        }
        load_pkcs12(cert_path, &bytes, password.unwrap_or(""))?
    };

    let matches = loaded
        .cert
        .public_key()
        .is_ok_and(|public| public.public_eq(&loaded.key));
    if !matches {
        let key_file = key_path.unwrap_or(cert_path);
        return Err(format!(
            "the key in {} does not belong to the certificate in {}",
            key_file.display(),
            cert_path.display()
        ));
    }
    Ok(loaded)
}

#[cfg(feature = "tls")]
fn load_pkcs12(path: &Path, der: &[u8], password: &str) -> Result<ServerCertificate, String> {
    let invalid = |err: openssl::error::ErrorStack| format!("{}: {err}", path.display());
    let parsed = Pkcs12::from_der(der)
        .map_err(invalid)?
        .parse2(password)
        .map_err(|_| {
            format!(
                "cannot open {}: wrong --certpass, or not a PKCS#12 file",
                path.display()
            )
        })?;
    Ok(ServerCertificate {
        cert: parsed
            .cert
            .ok_or_else(|| format!("{}: no certificate in the PKCS#12 file", path.display()))?,
        key: parsed
            .pkey
            .ok_or_else(|| format!("{}: no private key in the PKCS#12 file", path.display()))?,
        chain: parsed
            .ca
            .map(|chain| chain.into_iter().collect())
            .unwrap_or_default(),
    })
}

/// The first certificate is the server's, the rest are its chain (as in certbot's
/// `fullchain.pem`). The key comes from `--key`, or from the certificate file itself.
#[cfg(feature = "tls")]
fn load_pem(
    cert_path: &Path,
    pem: &[u8],
    key_path: Option<&Path>,
    password: Option<&str>,
) -> Result<ServerCertificate, String> {
    let mut certs = pem_blocks(pem, "CERTIFICATE")
        .map(|block| X509::from_pem(block).map_err(|err| format!("{}: {err}", cert_path.display())))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter();
    let cert = certs
        .next()
        .ok_or_else(|| format!("no certificate found in {}", cert_path.display()))?;

    let (key_file, key_pem) = match key_path {
        Some(path) => (
            path,
            std::fs::read(path).map_err(|err| format!("{}: {err}", path.display()))?,
        ),
        None => (cert_path, pem.to_vec()),
    };
    let key = pem_private_key(key_file, &key_pem, password, key_path.is_none())?;

    Ok(ServerCertificate {
        cert,
        key,
        chain: certs.collect(),
    })
}

#[cfg(feature = "tls")]
fn pem_private_key(
    path: &Path,
    pem: &[u8],
    password: Option<&str>,
    from_cert_file: bool,
) -> Result<PKey<Private>, String> {
    let text = String::from_utf8_lossy(pem);
    if !text.contains("PRIVATE KEY-----") {
        return Err(if from_cert_file {
            format!(
                "{} has no private key; pass it with --key <FILE>",
                path.display()
            )
        } else {
            format!("no private key found in {}", path.display())
        });
    }
    let encrypted = text.contains("ENCRYPTED");
    if encrypted && password.is_none() {
        return Err(format!(
            "the key in {} is encrypted; give its passphrase with --certpass",
            path.display()
        ));
    }

    // Always the passphrase variant: without one, OpenSSL would prompt on the terminal
    // for an encrypted key instead of failing.
    PKey::private_key_from_pem_passphrase(pem, password.unwrap_or("").as_bytes()).map_err(|err| {
        if encrypted {
            format!(
                "cannot decrypt the key in {}: wrong --certpass",
                path.display()
            )
        } else {
            format!("{}: {err}", path.display())
        }
    })
}

/// Every `-----BEGIN <label>----- … -----END <label>-----` block, in order.
#[cfg(feature = "tls")]
fn pem_blocks<'a>(pem: &'a [u8], label: &str) -> impl Iterator<Item = &'a [u8]> {
    let begin = format!("-----BEGIN {label}-----").into_bytes();
    let end = format!("-----END {label}-----").into_bytes();
    let mut rest = pem;
    std::iter::from_fn(move || {
        let start = find(rest, &begin)?;
        let stop = start + find(&rest[start..], &end)? + end.len();
        let block = &rest[start..stop];
        rest = &rest[stop..];
        Some(block)
    })
}

#[cfg(feature = "tls")]
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(feature = "tls")]
fn tls_acceptor(
    certificate: &X509Ref,
    private_key: &PKeyRef<Private>,
    chain: Vec<X509>,
) -> io::Result<SslAcceptor> {
    let mut builder =
        SslAcceptor::mozilla_intermediate(SslMethod::tls()).map_err(io::Error::other)?;
    builder
        .set_certificate(certificate)
        .map_err(io::Error::other)?;
    builder
        .set_private_key(private_key)
        .map_err(io::Error::other)?;
    builder.check_private_key().map_err(io::Error::other)?;

    for cert in chain {
        builder
            .add_extra_chain_cert(cert)
            .map_err(io::Error::other)?;
    }

    Ok(builder.build())
}

#[cfg(feature = "tls")]
async fn accept_tls(acceptor: &SslAcceptor, stream: TcpStream) -> io::Result<SslStream<TcpStream>> {
    let ssl = Ssl::new(acceptor.context()).map_err(io::Error::other)?;
    let mut stream = SslStream::new(ssl, stream).map_err(io::Error::other)?;
    Pin::new(&mut stream)
        .accept()
        .await
        .map_err(io::Error::other)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use std::{
        env, fs,
        io::Read,
        net::{IpAddr, Ipv4Addr},
        path::PathBuf,
        sync::Arc,
    };

    use axum::{
        Router,
        body::Body,
        extract::connect_info::MockConnectInfo,
        http::{Method, Request, StatusCode, header},
    };
    use flate2::read::GzDecoder;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::config::{AuthConfig, Config, LocalCaStatus, TrustState, UploadConfig};

    use super::{PeerAddr, build_router};

    #[test]
    fn serves_directory_listing() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("hello.txt"), "hello").unwrap();

            let response = send(
                test_app(test_config(root.clone())),
                Request::builder().uri("/").body(Body::empty()).unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::OK);
            let body = response_text(response).await;
            assert!(body.contains("hello.txt"));
            assert!(body.contains("href=\"/hello.txt\""));

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn sorts_directory_listing_from_query_params() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("a.txt"), "a").unwrap();
            fs::write(root.join("b.txt"), "b").unwrap();

            let response = send(
                test_app(test_config(root.clone())),
                Request::builder()
                    .uri("/?sort=name&order=asc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::OK);
            let body = response_text(response).await;
            assert!(body.find("a.txt").unwrap() < body.find("b.txt").unwrap());

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn serves_try_file_for_missing_paths() {
        run_async_test(async {
            let root = make_temp_dir();
            let try_file = root.join("404.html");
            fs::write(&try_file, "fallback page").unwrap();

            let mut config = test_config(root.clone());
            config.try_file_404 = Some(try_file);

            let response = send(
                test_app(config),
                Request::builder()
                    .uri("/missing")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_eq!(response_text(response).await, "fallback page");

            fs::remove_dir_all(root).unwrap();
        });
    }

    fn protected_config(root: PathBuf) -> Config {
        let mut config = test_config(root);
        config.auth = Some(AuthConfig {
            username: "user".to_owned(),
            password: "pass".to_owned(),
        });
        config
    }

    fn get_with(uri: &str, header_name: header::HeaderName, value: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header(header_name, value)
            .body(Body::empty())
            .unwrap()
    }

    fn login_request(body: &str) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri("/__ihost/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.to_owned()))
            .unwrap()
    }

    #[test]
    fn shows_login_page_instead_of_browser_prompt() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("secret.txt"), "classified").unwrap();
            let config = protected_config(root.clone());

            let response = send(
                test_app(config),
                Request::builder()
                    .uri("/secret.txt?x=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            // No WWW-Authenticate: the browser must not show its own prompt.
            assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE).unwrap(),
                "text/html; charset=utf-8"
            );
            let page = response_text(response).await;
            assert!(page.contains(r#"action="/__ihost/login""#));
            assert!(page.contains(r#"name="next" value="/secret.txt?x=1""#));
            assert!(!page.contains("classified"));

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn basic_auth_header_still_works_for_scripts() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("secret.txt"), "classified").unwrap();
            let config = protected_config(root.clone());

            for bad_credentials in [
                "Basic dXNlcjp3cm9uZw==", // user:wrong
                "Basic !!!not-base64!!!",
                "Bearer abc",
            ] {
                let rejected = send(
                    test_app(config.clone()),
                    get_with("/secret.txt", header::AUTHORIZATION, bad_credentials),
                )
                .await;
                assert_eq!(
                    rejected.status(),
                    StatusCode::UNAUTHORIZED,
                    "{bad_credentials}"
                );
            }

            let authorized = send(
                test_app(config),
                get_with("/secret.txt", header::AUTHORIZATION, "Basic dXNlcjpwYXNz"),
            )
            .await;
            assert_eq!(authorized.status(), StatusCode::OK);
            assert_eq!(response_text(authorized).await, "classified");

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn login_sets_session_cookie_and_logout_clears_it() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("secret.txt"), "classified").unwrap();
            let config = protected_config(root.clone());

            // Wrong password: the form again, with an error, nothing set.
            let wrong = send(
                test_app(config.clone()),
                login_request("username=user&password=nope&next=%2Fsecret.txt"),
            )
            .await;
            assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
            assert!(!wrong.headers().contains_key(header::SET_COOKIE));
            let page = response_text(wrong).await;
            assert!(page.contains("Wrong username or password"));
            assert!(page.contains(r#"name="username" value="user""#));
            assert!(page.contains(r#"name="next" value="/secret.txt""#));

            // Right password: cookie + back to where the user was going.
            let ok = send(
                test_app(config.clone()),
                login_request("username=user&password=pass&next=%2Fsecret.txt"),
            )
            .await;
            assert_eq!(ok.status(), StatusCode::SEE_OTHER);
            assert_eq!(ok.headers().get(header::LOCATION).unwrap(), "/secret.txt");
            let cookie = ok
                .headers()
                .get(header::SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax"));
            let session = cookie.split(';').next().unwrap().to_owned();

            let with_cookie = send(
                test_app(config.clone()),
                get_with("/secret.txt", header::COOKIE, &session),
            )
            .await;
            assert_eq!(with_cookie.status(), StatusCode::OK);
            assert_eq!(response_text(with_cookie).await, "classified");

            // A made-up session is rejected.
            let forged = send(
                test_app(config.clone()),
                get_with("/secret.txt", header::COOKIE, "ihost_session=forged"),
            )
            .await;
            assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);

            // Sign out: cookie cleared, session no longer valid.
            let logout = send(
                test_app(config.clone()),
                get_with("/__ihost/logout", header::COOKIE, &session),
            )
            .await;
            assert_eq!(logout.status(), StatusCode::SEE_OTHER);
            assert!(
                logout
                    .headers()
                    .get(header::SET_COOKIE)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("Max-Age=0")
            );
            let after = send(
                test_app(config),
                get_with("/secret.txt", header::COOKIE, &session),
            )
            .await;
            assert_eq!(after.status(), StatusCode::UNAUTHORIZED);

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn login_never_redirects_to_another_site() {
        run_async_test(async {
            let root = make_temp_dir();
            let config = protected_config(root.clone());

            let response = send(
                test_app(config),
                login_request("username=user&password=pass&next=%2F%2Fevil.example%2F"),
            )
            .await;
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/");

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn folder_listing_has_sign_out_link_when_protected() {
        run_async_test(async {
            let root = make_temp_dir();
            let config = protected_config(root.clone());

            let listing = send(
                test_app(config),
                get_with("/", header::AUTHORIZATION, "Basic dXNlcjpwYXNz"),
            )
            .await;
            assert!(
                response_text(listing)
                    .await
                    .contains(r#"href="/__ihost/logout">Sign out"#)
            );

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn serves_byte_ranges() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("hello.txt"), "abcdef").unwrap();

            let response = send(
                test_app(test_config(root.clone())),
                Request::builder()
                    .uri("/hello.txt")
                    .header(header::RANGE, "bytes=2-4")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_RANGE)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "bytes 2-4/6"
            );
            assert_eq!(response_text(response).await, "cde");

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn returns_not_modified_when_if_modified_since_matches() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("hello.txt"), "hello").unwrap();

            let initial = send(
                test_app(test_config(root.clone())),
                Request::builder()
                    .uri("/hello.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            let last_modified = initial
                .headers()
                .get(header::LAST_MODIFIED)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            assert_eq!(initial.status(), StatusCode::OK);

            let cached = send(
                test_app(test_config(root.clone())),
                Request::builder()
                    .uri("/hello.txt")
                    .header(header::IF_MODIFIED_SINCE, last_modified)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;

            assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
            assert!(response_bytes(cached).await.is_empty());

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn responds_to_cors_preflight() {
        run_async_test(async {
            let root = make_temp_dir();
            let mut config = test_config(root.clone());
            config.cors = true;

            let response = send(
                test_app(config),
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            assert_eq!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "*"
            );

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn uploads_files_with_valid_csrf() {
        run_async_test(async {
            let root = make_temp_dir();
            let token = "csrf-token".to_owned();
            let mut config = test_config(root.clone());
            config.upload = Some(UploadConfig {
                csrf_token: token.clone(),
            });

            let boundary = "X-BOUNDARY";
            let body = build_upload_body(boundary, &token, "hello.txt", "uploaded body");

            let response = send(
                test_app(config),
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(
                        header::CONTENT_TYPE,
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::FOUND);
            assert_eq!(response.headers().get(header::LOCATION).unwrap(), "/");
            assert_eq!(
                fs::read_to_string(root.join("hello.txt")).unwrap(),
                "uploaded body"
            );

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn upload_page_shows_form_even_with_index() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("index.html"), "<h1>site</h1>").unwrap();
            fs::create_dir(root.join("sub")).unwrap();
            let token = "csrf-token".to_owned();
            let mut config = test_config(root.clone());
            config.index = true;
            config.upload = Some(UploadConfig {
                csrf_token: token.clone(),
            });

            let get = |uri: &str| {
                send(
                    test_app(config.clone()),
                    Request::builder().uri(uri).body(Body::empty()).unwrap(),
                )
            };

            // Plain URL: the site itself.
            assert_eq!(response_text(get("/").await).await, "<h1>site</h1>");

            // Upload page: listing with the form; links keep ?upload.
            let page = response_text(get("/?upload").await).await;
            assert!(page.contains("action=\"/?upload\" method=\"POST\""));
            assert!(page.contains("href=\"/sub/?upload\""));
            assert!(page.contains("&upload\">Name</a>"));
            assert!(page.contains("index.html"));

            // Uploading from the upload page returns to it.
            let boundary = "X-BOUNDARY";
            let body = build_upload_body(boundary, &token, "hello.txt", "uploaded body");
            let response = send(
                test_app(config.clone()),
                Request::builder()
                    .method(Method::POST)
                    .uri("/?upload")
                    .header(
                        header::CONTENT_TYPE,
                        format!("multipart/form-data; boundary={boundary}"),
                    )
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FOUND);
            assert_eq!(
                response.headers().get(header::LOCATION).unwrap(),
                "/?upload"
            );
            assert_eq!(
                fs::read_to_string(root.join("hello.txt")).unwrap(),
                "uploaded body"
            );

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn upload_page_query_is_ignored_without_upload() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("index.html"), "<h1>site</h1>").unwrap();
            let mut config = test_config(root.clone());
            config.index = true;

            let response = send(
                test_app(config),
                Request::builder()
                    .uri("/?upload")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(response_text(response).await, "<h1>site</h1>");

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn rejects_invalid_multipart_boundary_as_bad_request() {
        run_async_test(async {
            let root = make_temp_dir();
            let token = "csrf-token".to_owned();
            let mut config = test_config(root.clone());
            config.upload = Some(UploadConfig { csrf_token: token });

            let response = send(
                test_app(config),
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(header::CONTENT_TYPE, "multipart/form-data")
                    .body(Body::from("broken"))
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            assert!(
                response_text(response)
                    .await
                    .contains("Invalid `boundary` for `multipart/form-data` request")
            );

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn rejects_oversized_upload_as_payload_too_large_without_partial_files() {
        run_async_test(async {
            let root = make_temp_dir();
            let token = "csrf-token".to_owned();
            let mut config = test_config(root.clone());
            config.upload = Some(UploadConfig {
                csrf_token: token.clone(),
            });
            config.upload_size_limit = 128;

            let response = send(
                test_app(config),
                Request::builder()
                    .method(Method::POST)
                    .uri("/")
                    .header(
                        header::CONTENT_TYPE,
                        "multipart/form-data; boundary=X-BOUNDARY",
                    )
                    .body(Body::from(build_upload_body(
                        "X-BOUNDARY",
                        &token,
                        "hello.txt",
                        &"x".repeat(512),
                    )))
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert!(
                response_text(response)
                    .await
                    .contains("upload size exceeds limit (max 128 B)")
            );
            assert!(!root.join("hello.txt").exists());
            assert_eq!(
                fs::read_dir(&root)
                    .unwrap()
                    .filter_map(Result::ok)
                    .filter(|entry| entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".ihost-upload-"))
                    .count(),
                0
            );

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn compresses_matching_files_with_gzip() {
        run_async_test(async {
            let root = make_temp_dir();
            let contents = "console.log('hello');".repeat(32);
            fs::write(root.join("app.js"), &contents).unwrap();

            let mut config = test_config(root.clone());
            config.compress = vec![".js".to_owned()];

            let response = send(
                test_app(config),
                Request::builder()
                    .uri("/app.js")
                    .header(header::ACCEPT_ENCODING, "gzip, deflate")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_ENCODING)
                    .unwrap()
                    .to_str()
                    .unwrap(),
                "gzip"
            );

            let compressed = response_bytes(response).await;
            let mut decoder = GzDecoder::new(&compressed[..]);
            let mut decoded = String::new();
            decoder.read_to_string(&mut decoded).unwrap();
            assert_eq!(decoded, contents);

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn sandboxes_xml_based_files() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(
                root.join("hello.svg"),
                "<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            )
            .unwrap();
            fs::write(
                root.join("hello.xml"),
                "<?xml-stylesheet type=\"text/xsl\" href=\"hello.xsl\"?><root/>",
            )
            .unwrap();
            fs::write(root.join("hello.xsl"), "<xsl:stylesheet/>").unwrap();
            fs::write(root.join("hello.xhtml"), "<html/>").unwrap();

            for (name, content_type) in [
                ("hello.svg", "image/svg+xml"),
                ("hello.xml", "text/xml"),
                ("hello.xsl", "text/xml"),
                ("hello.xhtml", "application/xhtml+xml"),
            ] {
                let response = send(
                    test_app(test_config(root.clone())),
                    Request::builder()
                        .uri(format!("/{name}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;

                assert_eq!(response.status(), StatusCode::OK, "{name}");
                assert_eq!(
                    response
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .unwrap()
                        .to_str()
                        .unwrap(),
                    content_type,
                    "{name}"
                );
                assert_eq!(
                    response
                        .headers()
                        .get(header::CONTENT_SECURITY_POLICY)
                        .unwrap()
                        .to_str()
                        .unwrap(),
                    "sandbox",
                    "{name}"
                );
                assert_eq!(
                    response
                        .headers()
                        .get(header::X_CONTENT_TYPE_OPTIONS)
                        .unwrap()
                        .to_str()
                        .unwrap(),
                    "nosniff",
                    "{name}"
                );
            }

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn does_not_sandbox_other_files() {
        run_async_test(async {
            let root = make_temp_dir();
            fs::write(root.join("index.html"), "<h1>hello</h1>").unwrap();
            fs::write(root.join("hello.txt"), "hello").unwrap();
            fs::write(root.join("blob.bin"), "hello").unwrap();

            for (name, content_type) in [
                ("index.html", "text/html"),
                ("hello.txt", "text/plain"),
                ("blob.bin", "application/octet-stream"),
            ] {
                let response = send(
                    test_app(test_config(root.clone())),
                    Request::builder()
                        .uri(format!("/{name}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;

                assert_eq!(response.status(), StatusCode::OK, "{name}");
                assert_eq!(
                    response
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .unwrap()
                        .to_str()
                        .unwrap(),
                    content_type,
                    "{name}"
                );
                assert!(
                    !response
                        .headers()
                        .contains_key(header::CONTENT_SECURITY_POLICY),
                    "{name}"
                );
                assert_eq!(
                    response
                        .headers()
                        .get(header::X_CONTENT_TYPE_OPTIONS)
                        .unwrap()
                        .to_str()
                        .unwrap(),
                    "nosniff",
                    "{name}"
                );
            }

            fs::remove_dir_all(root).unwrap();
        });
    }

    /// A config as `-T` leaves it: a CA certificate (fake bytes here) and its fingerprint.
    fn phone_ca_config(root: PathBuf) -> Config {
        let mut config = test_config(root);
        config.trust = true;
        config.local_ca = Some(LocalCaStatus {
            trust: TrustState::Trusted,
            ca_path: PathBuf::from("rootCA.pem"),
            uncovered: Vec::new(),
            ca_der: b"\x30\x82fake-der".to_vec(),
            sha256: (0u8..32)
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(":"),
        });
        config
    }

    #[test]
    fn phone_ca_routes_do_not_exist_without_trust() {
        run_async_test(async {
            let root = make_temp_dir();
            for uri in ["/__ihost/ca", "/__ihost/ca/rootCA.crt"] {
                let response = send(
                    test_app(test_config(root.clone())),
                    Request::builder().uri(uri).body(Body::empty()).unwrap(),
                )
                .await;
                assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
            }
            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn serves_the_ca_certificate_for_phones() {
        run_async_test(async {
            let root = make_temp_dir();
            let response = send(
                test_app(phone_ca_config(root.clone())),
                Request::builder()
                    .uri("/__ihost/ca/rootCA.crt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;

            assert_eq!(response.status(), StatusCode::OK);
            let headers = response.headers();
            assert_eq!(
                headers.get(header::CONTENT_TYPE).unwrap(),
                "application/x-x509-ca-cert"
            );
            assert_eq!(
                headers.get(header::CONTENT_DISPOSITION).unwrap(),
                "attachment; filename=\"iHost-local-CA.crt\""
            );
            assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
            assert_eq!(&response_bytes(response).await[..], b"\x30\x82fake-der");

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn phone_ca_page_shows_fingerprint_and_steps() {
        run_async_test(async {
            let root = make_temp_dir();
            let mut config = phone_ca_config(root.clone());
            config.base_url = "/app/".to_owned();
            let response = send(
                test_app(config),
                get_with(
                    "/__ihost/ca",
                    header::USER_AGENT,
                    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)",
                ),
            )
            .await;

            assert_eq!(response.status(), StatusCode::OK);
            assert!(
                response
                    .headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .is_some()
            );
            let page = response_text(response).await;
            assert!(page.contains(r#"href="/app/__ihost/ca/rootCA.crt""#));
            assert!(page.contains(r#"href="/app/">Back to files"#));
            assert!(page.contains("<span>00 01 02 03 04 05 06 07</span>"));
            assert!(page.contains("<span>18 19 1A 1B 1C 1D 1E 1F</span>"));
            // The iPhone steps open on an iPhone; Android's stay folded.
            assert!(page.contains("<details open>\n          <summary>iPhone and iPad"));
            assert!(page.contains("<details>\n          <summary>Android"));

            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn phone_ca_routes_accept_only_reads() {
        run_async_test(async {
            let root = make_temp_dir();
            let response = send(
                test_app(phone_ca_config(root.clone())),
                Request::builder()
                    .method(Method::POST)
                    .uri("/__ihost/ca")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(response.headers().get(header::ALLOW).unwrap(), "GET, HEAD");
            fs::remove_dir_all(root).unwrap();
        });
    }

    #[test]
    fn phone_ca_page_asks_for_sign_in_and_returns_there() {
        run_async_test(async {
            let root = make_temp_dir();
            let mut config = phone_ca_config(root.clone());
            config.auth = protected_config(root.clone()).auth;

            for uri in ["/__ihost/ca", "/__ihost/ca/rootCA.crt"] {
                let response = send(
                    test_app(config.clone()),
                    Request::builder().uri(uri).body(Body::empty()).unwrap(),
                )
                .await;
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{uri}");
            }

            let signed_in = send(
                test_app(config.clone()),
                login_request("username=user&password=pass&next=%2F__ihost%2Fca"),
            )
            .await;
            assert_eq!(signed_in.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                signed_in.headers().get(header::LOCATION).unwrap(),
                "/__ihost/ca"
            );

            fs::remove_dir_all(root).unwrap();
        });
    }

    fn test_app(config: Config) -> Router {
        build_router(std::sync::Arc::new(config))
            .layer(MockConnectInfo(PeerAddr(([127, 0, 0, 1], 12345).into())))
    }

    fn build_upload_body(boundary: &str, token: &str, filename: &str, contents: &str) -> String {
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{token}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{filename}\"\r\nContent-Type: text/plain\r\n\r\n{contents}\r\n--{boundary}--\r\n"
        )
    }

    fn test_config(root: PathBuf) -> Config {
        Config {
            root,
            index: false,
            upload: None,
            redirect_to: None,
            sort: true,
            cache: true,
            range: true,
            cert: None,
            certpass: None,
            key: None,
            trust: false,
            untrust: false,
            local_ca: None,
            cors: false,
            coop: false,
            coep: false,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 8000,
            upload_size_limit: 8_000_000,
            auth: None,
            compress: Vec::new(),
            threads: 1,
            try_file_404: None,
            silent: true,
            open: false,
            base_url: "/".to_owned(),
            sessions: Arc::default(),
        }
    }

    async fn send(app: Router, request: Request<Body>) -> axum::response::Response {
        app.oneshot(request).await.unwrap()
    }

    async fn response_text(response: axum::response::Response) -> String {
        String::from_utf8(response_bytes(response).await.to_vec()).unwrap()
    }

    async fn response_bytes(response: axum::response::Response) -> axum::body::Bytes {
        response.into_body().collect().await.unwrap().to_bytes()
    }

    fn run_async_test(test: impl std::future::Future<Output = ()>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test);
    }

    fn make_temp_dir() -> PathBuf {
        let mut path = env::temp_dir();
        path.push(format!(
            "axum-server-test-{}-{}",
            std::process::id(),
            crate::util::generate_csrf_token().unwrap()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }
}

#[cfg(all(test, feature = "tls"))]
mod certificate_tests {
    use std::{fs, path::PathBuf};

    use openssl::{pkcs12::Pkcs12, symm::Cipher};

    use super::{build_tls_acceptor, load_certificate};
    use crate::local_ca::{create_ca, issue_leaf};

    /// A CA and a leaf it signed, as PEM: the shape of certbot's and Tailscale's files.
    struct Files {
        dir: PathBuf,
        leaf: Vec<u8>,
        ca: Vec<u8>,
        key: Vec<u8>,
        leaf_der: Vec<u8>,
    }

    impl Files {
        fn new() -> Self {
            let ca = create_ca("test-host").unwrap();
            let (leaf, key) = issue_leaf(&ca, &[]).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "ihost-cert-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self {
                dir,
                leaf: leaf.to_pem().unwrap(),
                ca: ca.cert.to_pem().unwrap(),
                key: key.private_key_to_pem_pkcs8().unwrap(),
                leaf_der: leaf.to_der().unwrap(),
            }
        }

        fn write(&self, name: &str, parts: &[&[u8]]) -> PathBuf {
            let path = self.dir.join(name);
            fs::write(&path, parts.concat()).unwrap();
            path
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn error(result: Result<super::ServerCertificate, String>) -> String {
        match result {
            Ok(_) => panic!("expected an error"),
            Err(message) => message,
        }
    }

    #[test]
    fn separate_pem_certificate_chain_and_key() {
        let files = Files::new();
        let cert = files.write("fullchain.pem", &[&files.leaf, &files.ca]);
        let key = files.write("privkey.pem", &[&files.key]);

        let loaded = load_certificate(&cert, Some(&key), None).unwrap();
        assert_eq!(loaded.cert.to_der().unwrap(), files.leaf_der);
        assert_eq!(loaded.chain.len(), 1);
        assert!(build_tls_acceptor(&cert, Some(&key), None).is_ok());
    }

    #[test]
    fn combined_pem_needs_no_key_flag() {
        let files = Files::new();
        // Leading blank line and the key before the certificate: both are fine.
        let cert = files.write("server.pem", &[b"\n", &files.key, &files.leaf]);

        let loaded = load_certificate(&cert, None, None).unwrap();
        assert_eq!(loaded.cert.to_der().unwrap(), files.leaf_der);
        assert!(loaded.chain.is_empty());
    }

    #[test]
    fn pem_without_key_asks_for_key_flag() {
        let files = Files::new();
        let cert = files.write("cert.pem", &[&files.leaf]);
        let message = error(load_certificate(&cert, None, None));
        assert!(message.contains("pass it with --key"), "{message}");
    }

    #[test]
    fn key_of_another_certificate_is_rejected() {
        let files = Files::new();
        let other = Files::new();
        let cert = files.write("cert.pem", &[&files.leaf]);
        let key = files.write("other-key.pem", &[&other.key]);
        let message = error(load_certificate(&cert, Some(&key), None));
        assert!(
            message.contains("does not belong to the certificate"),
            "{message}"
        );
    }

    #[test]
    fn encrypted_key_uses_certpass() {
        let files = Files::new();
        let pkey = openssl::pkey::PKey::private_key_from_pem(&files.key).unwrap();
        let encrypted = pkey
            .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"s3cret")
            .unwrap();
        let cert = files.write("cert.pem", &[&files.leaf]);
        let key = files.write("key.pem", &[&encrypted]);

        assert!(load_certificate(&cert, Some(&key), Some("s3cret")).is_ok());
        let missing = error(load_certificate(&cert, Some(&key), None));
        assert!(
            missing.contains("give its passphrase with --certpass"),
            "{missing}"
        );
        let wrong = error(load_certificate(&cert, Some(&key), Some("nope")));
        assert!(wrong.contains("wrong --certpass"), "{wrong}");
    }

    #[test]
    fn pkcs12_still_works_and_rejects_key_flag() {
        let files = Files::new();
        let cert = openssl::x509::X509::from_pem(&files.leaf).unwrap();
        let pkey = openssl::pkey::PKey::private_key_from_pem(&files.key).unwrap();
        let p12 = Pkcs12::builder()
            .name("ihost")
            .pkey(&pkey)
            .cert(&cert)
            .build2("changeit")
            .unwrap()
            .to_der()
            .unwrap();
        let path = files.write("localhost.p12", &[&p12]);
        let key = files.write("key.pem", &[&files.key]);

        let loaded = load_certificate(&path, None, Some("changeit")).unwrap();
        assert_eq!(loaded.cert.to_der().unwrap(), files.leaf_der);
        let wrong = error(load_certificate(&path, None, Some("nope")));
        assert!(wrong.contains("wrong --certpass"), "{wrong}");
        let with_key = error(load_certificate(&path, Some(&key), Some("changeit")));
        assert!(with_key.contains("--key is only for PEM"), "{with_key}");
    }
}
