# Plan: `-T, --trust` — HTTPS trusted by the browser via a per-machine local CA

Status: **draft, awaiting owner approval**. Branch: `feat/local-ca` (from `main` @ `514206a`).

## Goal

`ihost -T` serves over HTTPS with **no browser warning** on this machine, and with no
need for a ready-made `.p12` file. Same idea as mkcert: a private CA generated on
each machine, whose key never leaves it.

## Why not a certificate bundled in the binary

1. Public CAs do not issue certificates for `localhost` or private IPs, so a bundled
   certificate would be self-signed and still show a warning.
2. Its private key would be public: anyone who extracts it could impersonate other
   users' servers. `local-ip.co` shipped a wildcard key this way and the certificate was revoked.

## Decisions taken

| Item | Decision | Reason |
|---|---|---|
| Short flag | `-T` (capital) | `-t` already belongs to `--threads`; changing it would break existing scripts (owner decision 2026-11-29) |
| Certificate library | **existing `openssl`** (`X509Builder`, `EcKey`), no new dependency | `--trust` needs TLS anyway, so it lives behind the `tls` feature, and openssl is already there |
| Key type | ECDSA P-256 for the CA and the leaf | Small, fast, supported by every browser |

## Behaviour

### `ihost -T [other options]`
1. **CA** (first time only): generates `rootCA.pem` + `rootCA-key.pem` in the data folder:
   - Windows: `%LOCALAPPDATA%\ihost\`
   - macOS: `~/Library/Application Support/ihost/`
   - Linux: `$XDG_DATA_HOME/ihost/` or `~/.local/share/ihost/`
   - The key gets `0600` permissions on Unix (on Windows the user profile ACL is enough).
   - Validity: 10 years. CN: `iHost local CA (<hostname>)`.
   - **Name Constraints** (critical), so that a stolen key cannot sign certificates
     for real sites (`google.com`, for example). Allowed: DNS `localhost` and `.local`, plus IPs `127.0.0.0/8`,
     `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1/128`,
     `fc00::/7`, `fe80::/10`. Chrome and Firefox both honour them. This improves on mkcert, which does not use them.
2. **Install into the trust store** (only if not already installed, checked by fingerprint):
   - Windows: `certutil -user -addstore Root rootCA.pem`. The user store needs no admin
     rights, and Windows shows its own confirmation dialog.
   - macOS: `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db`
     (asks for the user's password).
   - Linux: the NSS store `~/.pki/nssdb` via `certutil` if present (Chrome/Chromium). The system store
     needs `sudo`, so we do not run it ourselves; we print the exact command.
   - Firefox has its own store: we do not touch it. We print a note explaining how to enable
     `security.enterprise_roots.enabled` or how to import the CA manually.
   - On failure: a clear message, and the server still runs over HTTPS (with the warning) instead of stopping.
3. **Leaf**: issued **in memory on every run** and never written to disk. SAN = `localhost`,
   `127.0.0.1`, `::1`, plus the bind address or the detected network address. Validity 30 days.
   No cache is needed: issuing one takes milliseconds and stays correct if the network IP changes.
4. The server runs over HTTPS with the leaf through the existing `SslAcceptor`.

### `ihost --untrust` (long flag only)
Removes the CA from the stores it was added to, deletes the data folder, then exits. The way back
should be as easy as the way in.

### Interaction with other options
- `-T` and `--cert` are mutually exclusive (clap `conflicts_with`).
- In a build without `tls`: clear error message, like the current behaviour of `--cert`.
- The banner shows `HTTPS: on · local CA (trusted)` or `(not trusted: <reason>)`.
- With `-T`, `local_url` stays `https://localhost:…` and `network_url` uses the network IP
  (it is now in the SAN, so it works without a warning on any device that trusts the CA).

## Small refactor along the way

`config.cert.is_some()` is repeated in 5 places (`server_url`, `local_url`, `network_url`,
`auth::session_cookie`, `server::run_server`). It is replaced with `config.https()`, which
returns `Cert(path) | LocalCa | None`, so that `-T` is not forgotten in any of them (for example the `Secure` cookie).

## Files

| File | Change |
|---|---|
| `src/local_ca.rs` (new) | generate/load the CA, issue the leaf, data folder paths |
| `src/trust_store.rs` (new) | install/remove per OS (via `std::process::Command`) |
| `src/config.rs` | `-T/--trust`, `--untrust`, `https()`, conflicts |
| `src/server.rs` | build the acceptor from the leaf in memory |
| `src/banner.rs` | HTTPS line |
| `src/auth.rs` | `Secure` cookie via `https()` |
| `README.md` / `README.ar.md` | section: trusted HTTPS, phones, removal |

## Tests

- Unit tests: generated CA → `basic_constraints CA:TRUE`, the Name Constraints are present; leaf → SAN
  correct, the chain verifies against the CA (`X509StoreContext`), a leaf for `example.com`
  is **rejected** under the constraints.
- Loading an existing CA does not regenerate it (same fingerprint).
- Conflict between `-T --cert`, plus the error without the `tls` feature.
- `https()` in every combination, and the `Secure` cookie with `-T`.
- The trust store installation itself is **not tested automatically** (it changes the machine
  and shows OS dialogs). It is tested manually on Windows and reported, while macOS/Linux
  stay "not verified" unless a machine is available.

## Pre-flight

`cargo fmt --check` · `cargo clippy --all-targets --features tls -- -D warnings` ·
`cargo test` · `cargo test --features tls` · build without `tls` to make sure nothing breaks.

## Phase 2 (not in this task, proposal only)

`/__ihost/ca` page + QR code in the banner for downloading `rootCA.pem` from phones
(the public part only), with installation steps for iOS ("Full Trust") and Android.

## Phase 3 (not in this task, proposal only): `--key` to accept PEM

`--cert` currently accepts PKCS#12 (`.p12`/`.pfx`) only, while Let's Encrypt and `tailscale cert`
produce PEM files. We add `--key <FILE>`: if it is given, `--cert` is read as a PEM chain and `--key` as
a PEM key (`SslAcceptor::set_certificate_chain_file` + `set_private_key_file`), and without it the
current behaviour stays unchanged. Decision 2026-11-29: `--cert` **stays** and is not removed; it covers real
certificates (domain, Tailscale, enterprise CA) that `--trust` does not cover.

## Phase 4 (next, proposal only): certificate lifetime

Recorded 2026-11-30 at the owner's request, after phase 3 (PR #10). Needs its own plan and approval.

### 4a. Expiry in the banner (`--cert`)
- The HTTPS row adds the certificate's end date: `on · fullchain.pem + privkey.pem · expires 2027-02-27 (89 days)`.
- Under 14 days: shown in yellow with "renew soon". Already expired: shown in red, and the server
  still starts (the owner may be testing), with a one-line explanation.
- Read from `X509::not_after()`, which the loader already has. No new dependency.

### 4b. Reload without a restart
- **`--cert`:** check the cert and key files' modification times every 60 s. When they change
  (certbot renews every ~60 days, `tailscale cert` every ~90), rebuild the `SslAcceptor` and swap it in
  for **new** connections; open connections keep the old one. A file that fails to load keeps the old
  certificate and prints one log line, so a half-written renewal cannot take the server down.
- **`-T`:** the in-memory leaf is valid for 30 days. A server left running longer would start failing,
  so it is reissued automatically a few days before it ends, through the same swap.
- Mechanism: `HttpsListener` holds `Arc<RwLock<Arc<SslAcceptor>>>` (std only, no `arc-swap`);
  each accept clones the current `Arc`. A file watcher crate (`notify`) is not needed for a 60 s check.
- Tests: swapping changes the certificate served to the next handshake; a broken file keeps the old one;
  the leaf reissue triggers near its end date (with an injected clock).

### 4c. (Optional) Phase 2b: CA page over plain HTTP on the same port
- Peek at the first byte of each connection (`0x16` = TLS handshake). Plain HTTP gets the
  `/__ihost/ca` page and certificate, and a redirect to `https://` for everything else, so a phone's
  first visit shows no warning. Kept separate because it touches the accept loop.

## Dependency and order

The work touches `auth.rs`, which arrives with `feat/login-page` (not merged yet). Implementation
starts **after that PR is merged**; `main` is then merged into this branch.

## Risks

- Every CA install expands what this machine trusts. The Name Constraints
  limit the impact of a stolen key to local addresses only.
- `certutil` on Windows is part of the system. On Linux, NSS `certutil` may be missing,
  so we fall back to printing instructions.
