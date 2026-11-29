# Plan: `/__ihost/ca`: trust the local CA on phones (phase 2 of `local-ca.md`)

Status: **approved 2026-11-29, implemented**. Owner decision: the routes stay behind `-a` (sign-in page). Branch: `feat/phone-ca` (from `main` @ `0202cb3`).

## Goal

With `ihost -T -H`, a phone on the same network can install the machine's local CA
in under a minute, after which `https://<lan-ip>:<port>/` opens with **no warning**.
Today the CA is only trusted on the machine that runs ihost; phones see a warning on every visit.

## The chicken-and-egg problem, and the chosen answer

The phone does not trust the CA yet, so its first HTTPS visit always shows a warning.

| Option | How | Verdict |
|---|---|---|
| **A. Same HTTPS port (chosen)** | The phone opens `https://<lan-ip>:<port>/__ihost/ca`, taps through the warning **once**, and downloads the CA | No new listener, no new port, no new code path in the TLS layer |
| B. Plain HTTP on the same port | Peek the first byte (`0x16` = TLS); serve the CA page over HTTP, redirect everything else to HTTPS | No warning screen, but adds protocol sniffing to the accept loop. Worth a later phase if A feels rough in practice |
| C. A second plain-HTTP port | Port `+1` serves only the CA | Two ports to explain and to open in firewalls. Rejected |

Neither A nor B nor C authenticates the download: an attacker on the same Wi-Fi could swap the file.
**Mitigation:** the page and the terminal both show the CA's **SHA-256 fingerprint**. iOS and
Android show it on the install screen, so the user compares the first and last groups. The banner
is the trusted side, because it comes from the machine itself.

## Behaviour

### Routes (only when `-T` is active; otherwise they return 404 like any missing file)
| Path | Response |
|---|---|
| `/__ihost/ca` | HTML page: download button, fingerprint, short steps for iOS and Android, detected from `User-Agent` with both sections always available |
| `/__ihost/ca/rootCA.crt` | The CA certificate in **DER**, `Content-Type: application/x-x509-ca-cert`, `Content-Disposition: attachment; filename="iHost-local-CA.crt"`, `Cache-Control: no-store` |

- **Behind `-a`** like every other page (owner decision 2026-11-29). After signing in, the login
  form returns to `/__ihost/ca` (an explicit exception in `safe_next`).
- The certificate bytes come from the `Ca` loaded at startup, kept in `LocalCaStatus` as DER plus the
  fingerprint. **No disk read per request**, and the private key never enters `Config`.
- Paths respect `--base-url` the same way `/__ihost/login` does.

### Terminal banner (`-T` together with `-H`)
A new row under `HTTPS`:
```
  Phone CA  https://192.168.1.20:8000/__ihost/ca
            SHA-256 3F:A1:…:9C:07  (compare with the phone's install screen)
```
The existing QR code keeps pointing at the main network URL; a second QR would push the banner past
one screen. The page itself carries a "back to files" link.

### Steps the page shows (draft wording, final copy at implementation)
- **iOS / iPadOS** (Safari only, other browsers cannot install profiles):
  1. Tap *Download*, then *Allow*.
  2. Settings → *Profile Downloaded* → Install.
  3. Settings → General → About → **Certificate Trust Settings** → turn on *iHost local CA*.
     Without step 3, iOS installs the profile but still warns.
- **Android**:
  1. Tap *Download*.
  2. Settings → Security → *Encryption & credentials* → *Install a certificate* → **CA certificate**.
     The menu name varies by brand; the page says to search Settings for "CA certificate".
  3. Chrome trusts it. Apps do not (Android 7+ ignores user CAs for apps by design), which is fine
     for a browser-based tool. Firefox for Android needs *Settings → About Firefox* (tap the logo 5×)
     → *Use third party CA certificates*.
- **Removal**, in both sections: where to delete it, plus a reminder that `ihost --untrust` only
  cleans up this computer.

### Page design
Same visual language as the login page (`auth.rs`), mobile-first since phones are the only audience:
one column, 44px touch targets, the fingerprint in a monospace block broken into groups so it can be read
aloud, RTL-safe markup. `frontend-design` and `impeccable` run before the HTML is written.

## Files

| File | Change |
|---|---|
| `src/config.rs` | `LocalCaStatus` gains `ca_der: Vec<u8>` and `fingerprint: String` |
| `src/local_ca.rs` | fill both fields in `prepare()` |
| `src/phone_ca.rs` (new) | the two responses and the HTML page (no `cfg`: without `tls`, `local_ca` is always `None`, so the routes fall through to 404) |
| `src/handlers.rs` | route `/__ihost/ca*` right after `auth::guard` |
| `src/auth.rs` | `safe_next` allows returning to `/__ihost/ca` after sign-in |
| `src/banner.rs` | `Phone CA` row + fingerprint |
| `README.md` / `README.ar.md` | "Trusting the CA on your phone" section with the steps above |

No new dependency.

## Tests

- `/__ihost/ca/rootCA.crt` with `-T`: status 200, correct `Content-Type`, the body parses with
  `X509::from_der` and its fingerprint equals the CA's.
- The body never contains `PRIVATE KEY`, in either route.
- Without `-T`: both routes return 404.
- With `-a`: both routes answer 401 without a session; signing in returns to `/__ihost/ca`.
- With `--base-url /app/`: the routes live under `/app/__ihost/ca`.
- Banner: `Phone CA` row only with `-T` and a network URL; absent on loopback-only runs.
- Build without `tls`: compiles and the routes do not exist.

**Manual, reported honestly:** install on one real iPhone and one Android phone if available,
then open the LAN URL with no warning. If no device is available, it is reported as "not verified".

## Pre-flight

`cargo fmt --check` · `cargo clippy --all-targets --features tls -- -D warnings` ·
`cargo test` · `cargo test --features tls` · `cargo build --release` (without `tls`).
On Windows, TLS commands need `OPENSSL_SRC_PERL=C:/Strawberry/perl/bin/perl.exe`.

## Out of scope

- Option B (HTTP sniffing on the same port): a possible phase 2b.
- `--key` PEM support: phase 3 in `local-ca.md`.
- The `Cargo.toml` build profiles: a separate `chore/release-profiles` PR, not this branch.

## Risks

- Every phone that installs the CA trusts certificates this machine signs. The Name Constraints
  already limit that to `localhost`, `.local` and private IP ranges, so a stolen key cannot impersonate real
  websites on the phone either. The page says so in one line.
- Whether iOS and Android Chrome enforce Name Constraints on user-installed roots is **to be
  verified manually** (a leaf for `example.com` signed by a test CA must be rejected). If a platform
  ignores them, the risk there equals mkcert's, which uses none.
