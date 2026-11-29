# ihost

[العربية](README.ar.md)

Share a folder over HTTP: on this machine, or with your phone and other devices on the same Wi-Fi. One command, nothing to install on the other device, only a browser.

```sh
ihost -H ~/Photos
```

```
  iHost v0.8.1 · Powered by Khaled Ghallab

  Folder    /home/me/Photos
  Local     http://127.0.0.1:8000
  Network   http://192.168.1.23:8000

  (QR code)

  Started 2026-11-26 00:01:06 · press Ctrl+C to stop
```

Scan the QR code with your phone's camera to open the **Network** link, then browse and download the files. Settings you change from their defaults (upload, password, HTTPS, …) are listed below the QR code.

## What it does

- **Share files with your phone or another computer.** `-H` makes the folder reachable from devices on the same network; add `-u` to let them upload files back.
- **Preview a built website.** Serve a `dist/` folder, including single-page apps via `--try-file`, and check it on a real phone.
- **Share safely.** It listens on this machine only (`127.0.0.1`) unless you pass `-H`, and `-a user:pass` asks visitors for a password.

Also: folder listings with sorting, `index.html` rendering, resumable downloads and video seeking (Range requests), HTTP caching (`ETag` / `Last-Modified`), `gzip` / `deflate` compression, CORS / COOP / COEP headers, and optional HTTPS.

## Installation

From the project folder:

```sh
cargo install --path .
```

With HTTPS support (`-T`, `--cert`):

```sh
cargo install --path . --features tls
```

## Usage

```text
Share a folder over HTTP: on this machine, or with your phone and other devices on the same network.

Usage: ihost [OPTIONS] [FOLDER]

Arguments:
  [FOLDER]  Folder to serve [default: current folder]

Options:
  -h, --help     Print help
  -V, --version  Print version

Network:
  -H, --host         Share with other devices on the network (binds 0.0.0.0, prints the network URL and a QR code)
  -p, --port <PORT>  Port to listen on [default: 8000]
      --ip <IP>      Bind to a specific IP address instead [default: 127.0.0.1]

Files:
  -i, --index            Show index.html / index.htm instead of the folder listing when present
      --try-file <PATH>  Serve this file for missing paths, e.g. a single-page app's index.html. Relative paths are resolved against the served folder [alias: --try-file-404]
      --nosort           Disable sorting of folder listings (by name, modified, size)
  -b, --base-url <PATH>  URL prefix used in listings and upload redirects, for running behind a reverse proxy [default: /]
      --redirect <URL>   Redirect every request to this URL (HTTP 301)

Uploads:
  -u, --upload                    Allow uploading files from the browser (several at once, CSRF-protected). With -i, upload from the /?upload page
  -l, --upload-size-limit <SIZE>  Maximum upload size, in bytes or with a K/M/G/T suffix (powers of 1024), e.g. 30K, 50M, 1G [default: 8M]
      --csrf <TOKEN>              Use a fixed CSRF token instead of a random one. Unsafe: the token shows up in process listings and shell history

Security:
  -a, --auth <USER:PASS>  Ask visitors to sign in with this username and password (a sign-in page in browsers; scripts can use HTTP Basic Auth, e.g. curl -u)

HTTPS (requires the tls build feature):
      --cert <FILE>          Serve over HTTPS with this certificate: PEM (.pem / .crt) or PKCS#12 (.p12 / .pfx)
      --key <FILE>           Private key for a PEM --cert, when it is in a separate file (e.g. privkey.pem)
      --certpass <PASSWORD>  Password for the .p12 file, or for an encrypted PEM key
  -T, --trust                Serve over HTTPS with a certificate this machine trusts: creates a local certificate authority once and adds it to this machine's trusted certificates
      --untrust              Remove the local certificate authority created by --trust, then exit

Response headers:
      --cors  Allow requests from other origins (Access-Control-Allow-Origin: *)
      --coop  Send Cross-Origin-Opener-Policy: same-origin
      --coep  Send Cross-Origin-Embedder-Policy: require-corp

Performance:
  -c, --compress <EXT>...  Compress files with these extensions (gzip/deflate), e.g. -c=js,d.ts. Skipped for partial (range) requests
      --nocache            Disable HTTP caching
      --norange            Disable partial downloads (Range requests), which resume and video seeking rely on
  -t, --threads <NUM>      Number of worker threads [default: 3]

Output:
  -o, --open    Open the page in the default browser
  -s, --silent  Print nothing

Examples:
  ihost                                   Serve the current folder on this machine
  ihost -H ~/Photos                       Share a folder with your phone (same Wi-Fi)
  ihost -H -u .                           ...and let other devices upload files to it
  ihost -H -a me:secret .                 Ask visitors for a username and password
  ihost -i --try-file dist/index.html dist
                                          Preview a built website (single-page app)
```

## Examples

Share a folder with your phone:

```sh
ihost -H ~/Photos
```

Let other devices upload files, with a 50 MB limit:

```sh
ihost -H -u -l 50M .
```

Require a username and password:

```sh
ihost -H -a me:secret .
```

Browsers get a sign-in page (with a **Sign out** link in folder listings). Scripts can pass the same credentials with HTTP Basic Auth, for example `curl -u me:secret http://192.168.1.23:8000/file.txt`.

Preview a built website and still accept uploads. With `-i` the folder shows its `index.html`, so the upload form lives on a separate page, `/?upload`, printed as **Upload at** on startup:

```sh
ihost -i -H -u dist
```

Preview a built single-page app:

```sh
ihost -i --try-file dist/index.html dist
```

Run behind a reverse proxy that strips `/static/` before forwarding:

```sh
ihost --base-url /static/ .
```

## Trusted HTTPS with `-T`

```sh
ihost -T -H ~/Photos
```

`-T` (`--trust`) serves over HTTPS without a certificate file and without a browser warning on this machine:

1. The first run creates a certificate authority (CA) for this machine only, in `%LOCALAPPDATA%\ihost` (Windows), `~/Library/Application Support/ihost` (macOS) or `~/.local/share/ihost` (Linux). Its private key never leaves the machine.
2. It adds the CA to the certificates the browser trusts: the current user's store on Windows (Windows asks you to confirm), the login keychain on macOS (asks for your password), and Chrome's store `~/.pki/nssdb` on Linux (needs NSS `certutil`, package `libnss3-tools` or `nss-tools`).
3. Every run issues a 30-day server certificate in memory for `localhost`, `127.0.0.1`, `::1` and this machine's network address.

The CA can only sign for `localhost`, `.local` and private network addresses (Name Constraints), so even a stolen key cannot impersonate real websites. A public network address is left out of the certificate and the banner says so.

- **Firefox** keeps its own list: import `rootCA.pem` in Settings → Privacy & Security → View Certificates → Authorities, or on Windows/macOS set `security.enterprise_roots.enabled` to `true` in `about:config`.
- **Phones and other devices** do not trust the CA until it is installed on them. See below.
- **Remove it** with `ihost --untrust`: it takes the CA out of the trust store and deletes its files.

### Trust it on your phone

With `-T -H`, the banner shows a **Phone CA** link and the CA's SHA-256 fingerprint:

```
  HTTPS     on · local CA, trusted by this machine
  Phone CA  https://192.168.1.20:8000/__ihost/ca
  SHA-256   6E:74:BA:B0:BC:59:EC:4A:78:FE:AB:EA:41:42:95:ED
            D5:7C:27:60:F1:A4:86:D4:41:C3:66:06:95:52:BA:BB
```

Open the link on the phone. The phone does not trust the CA yet, so this first visit shows a warning: continue past it once. The page has a **Download certificate** button and the install steps for iPhone/iPad and Android:

- **iPhone and iPad** (Safari): download, then Settings → Profile Downloaded → Install, then turn it on under Settings → General → About → **Certificate Trust Settings**.
- **Android**: download, then search Settings for **CA certificate** and install it. Chrome and Edge trust it; Firefox needs *Use third party CA certificates* in its secret settings.

While installing, compare the fingerprint the phone shows with the one in the terminal: that proves nobody on the network swapped the file. Only the public certificate is served; the CA's key never leaves this machine. With `-a`, the page asks for the password like every other page. To remove it from the phone, delete the *iHost local CA* profile (iPhone) or user credential (Android); `ihost --untrust` only cleans up this computer.

`-T` cannot be combined with `--cert`. Use `--cert` for a real certificate (your own domain, `tailscale cert`, a company CA).

## HTTPS with your own certificate (`--cert`)

`--cert` reads PEM or PKCS#12; the format is detected from the file:

```sh
# Let's Encrypt (certbot)
ihost -H --cert /etc/letsencrypt/live/example.com/fullchain.pem \
         --key  /etc/letsencrypt/live/example.com/privkey.pem

# After `tailscale cert myhost.tailnet.ts.net`
ihost -H --cert myhost.tailnet.ts.net.crt --key myhost.tailnet.ts.net.key

# Certificate and key in one PEM file
ihost -H --cert server.pem

# PKCS#12 (.p12 / .pfx)
ihost -H --cert localhost.p12 --certpass changeit
```

- **PEM:** the first certificate is the server's; the ones after it are sent as the chain, as in `fullchain.pem`. Pass `--key` only when the key is in a separate file. If the key is encrypted, `--certpass` is its passphrase.
- **Errors are caught before the server starts:** a file without a key, a key that belongs to another certificate, or an encrypted key without `--certpass`.
- Files are read once at startup: after a certificate is renewed, restart ihost.

### Try it with a self-signed certificate

In Git Bash on Windows, prefix `openssl req` with `MSYS_NO_PATHCONV=1`, or it turns `/CN=localhost` into a file path.

```sh
mkdir -p /tmp/ihost-tls
cd /tmp/ihost-tls

openssl req \
  -x509 \
  -newkey rsa:2048 \
  -nodes \
  -sha256 \
  -keyout key.pem \
  -out cert.pem \
  -days 7 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost"
```

Start the server:

```sh
ihost \
  -i \
  --ip 127.0.0.1 \
  --port 8443 \
  --cert /tmp/ihost-tls/cert.pem \
  --key /tmp/ihost-tls/key.pem \
  .
```

Need a `.p12` instead? `openssl pkcs12 -export -inkey key.pem -in cert.pem -out localhost.p12 -passout pass:changeit`, then `--cert localhost.p12 --certpass changeit`.

Strict verification:

```sh
curl --fail --silent --show-error \
  --cacert /tmp/ihost-tls/cert.pem \
  https://localhost:8443/
```

Quick local smoke test:

```sh
curl -kI https://localhost:8443/
```

## License

MIT. See [LICENSE](LICENSE). ihost is based on [simple-http-server](https://github.com/TheWaWaR/simple-http-server) by Qian LinFeng.
