# Plan: `--cert` accepts PEM, with `--key` (phase 3 of `local-ca.md`)

Status: **approved 2026-11-29, implemented**. Also: the HTTPS acceptor is now built in `main` before the banner, so certificate errors print alone instead of after "Can not bind on …". Branch: `feat/cert-pem-key` (from `main` @ `a18ac85`).

## Goal

Let `--cert` take the PEM files that real certificate tools produce, with no `openssl pkcs12` conversion:

```sh
ihost -H --cert fullchain.pem --key privkey.pem        # Let's Encrypt / certbot
ihost -H --cert host.ts.net.crt --key host.ts.net.key  # tailscale cert
ihost -H --cert server.pem                             # one PEM with certificate(s) + key
ihost -H --cert localhost.p12 --certpass changeit      # unchanged
```

## Decision: detect the format from the file, not from the flags

| Option | Verdict |
|---|---|
| **A. Detect by content (chosen)** | A file that starts with `-----BEGIN` (after optional whitespace) is PEM; anything else is PKCS#12, as today. `--key` is only needed when the key is in a separate file. Works for the combined-PEM case and keeps every existing `.p12` command unchanged |
| B. "`--key` given ⇒ PEM" | Simpler rule, but a combined PEM (cert + key in one file) would need `--key` pointing at the same file, which is surprising |

## Behaviour

- **PEM certificate file:** every `CERTIFICATE` block, in order. The first is the server certificate,
  the rest are the chain sent to clients (exactly what `fullchain.pem` contains).
- **Key:** from `--key` when given, otherwise from a `PRIVATE KEY` block in the `--cert` file.
  `PKey::private_key_from_pem` reads PKCS#8, RSA and EC keys.
- **Encrypted PEM key:** `--certpass` is its passphrase (the same flag that already unlocks a `.p12`).
- **Checks with clear errors**, all before the server starts:
  - no certificate in the file → `no certificate found in <file>`
  - no key anywhere → `<file> has no private key; pass it with --key <FILE>`
  - key does not match the certificate → `the key in <key> does not belong to the certificate in <cert>`
  - encrypted key without `--certpass` → says so, instead of OpenSSL's raw error
- **Flags:** `--key` requires `--cert` and conflicts with `-T` (clap). In a build without `tls`
  it gives the same "TLS support is not enabled" error as `--cert`.
- **Banner:** `HTTPS  on · fullchain.pem + privkey.pem`; the password is never printed (existing rule).
- **Reload:** files are read once at startup, as today. Renewals need a restart (noted in the README).

### Out of scope (possible follow-ups)
- Showing the certificate's expiry date in the banner, or warning when it is close.
- Reloading renewed certificates without a restart.

## Files

| File | Change |
|---|---|
| `src/config.rs` | `--key <FILE>` (`requires = "cert"`, `conflicts_with = "trust"`), `Config.key: Option<PathBuf>` |
| `src/server.rs` | `build_tls_acceptor` splits into `load_pkcs12` and `load_pem`, chosen by content; the shared `tls_acceptor` stays as is |
| `src/banner.rs` | HTTPS row lists both files when `--key` is used |
| `src/main.rs` | the no-`tls` error also covers `--key` |
| `README.md` / `README.ar.md` | `--cert` section: PEM first (certbot, Tailscale), PKCS#12 still supported, the `openssl pkcs12` recipe moves under it |

No new dependency: `X509::stack_from_pem` and `PKey::private_key_from_pem(_passphrase)` are in the existing `openssl` crate.

## Tests

Certificates are generated in the test with the existing `local_ca` helpers, written as PEM to a temp folder:
- separate cert + key (the certbot/Tailscale shape), with a two-certificate chain → acceptor builds
- combined PEM (cert + key in one file), no `--key` → builds
- PEM without a key and without `--key` → the "pass it with --key" error
- key from another certificate → the mismatch error
- encrypted key with the right `--certpass` → builds; without it → the clear error
- existing PKCS#12 path → still builds (regression)
- clap: `--key` without `--cert` fails; `--key` with `-T` fails
- banner: both file names, no password

Manual: one real handshake with `curl.exe --ssl-no-revoke` against a PEM pair, reported with its output.

## Pre-flight

`cargo fmt --check` · `cargo clippy --all-targets -- -D warnings` (with and without `--features tls`) ·
`cargo test` · `cargo test --features tls` · `cargo build --release`.

## Risks

- A file that starts with `-----BEGIN` is always treated as PEM. A PKCS#12 file is binary DER,
  so the two cannot be confused.
- Reading the key file prints nothing about its contents; error messages name files, never key material.
