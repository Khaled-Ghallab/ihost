//! Adds the local CA to (and removes it from) the certificate stores browsers read.
//!
//! Each platform's own tool does the work, so iHost never edits a store directly:
//! - Windows: `certutil` on the current user's Root store (no admin rights; Windows asks to confirm).
//! - macOS: `security` on the login keychain (macOS asks for the user's password).
//! - Linux: NSS `certutil` on `~/.pki/nssdb`, the store Chrome and Chromium read.
//!   The system store needs root, so iHost only prints the command for it.

use std::{
    path::Path,
    process::{Command, Stdio},
};

/// Shown after adding the CA: stores this module does not touch.
pub(crate) fn notes(ca_path: &Path) -> Vec<String> {
    let mut notes = vec![format!(
        "Firefox keeps its own certificate list: import {} in Settings → Privacy & Security → View Certificates → Authorities{}.",
        ca_path.display(),
        if cfg!(any(windows, target_os = "macos")) {
            ", or set security.enterprise_roots.enabled to true in about:config"
        } else {
            ""
        }
    )];
    if cfg!(all(unix, not(target_os = "macos"))) {
        notes.push(format!(
            "For other programs (curl, wget), add it to the system store too, e.g. on Debian/Ubuntu: sudo cp {} /usr/local/share/ca-certificates/ihost.crt && sudo update-ca-certificates",
            ca_path.display()
        ));
    }
    notes
}

fn succeeds(command: &mut Command) -> bool {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Runs a command, turning a failure into a message with the tool's own output.
fn run(command: &mut Command, what: &str) -> Result<(), String> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("{what}: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr);
    let detail = if detail.trim().is_empty() {
        String::from_utf8_lossy(&output.stdout)
    } else {
        detail
    };
    let detail = detail.lines().map(str::trim).rfind(|line| !line.is_empty());
    Err(match detail {
        Some(line) => format!("{what}: {line}"),
        None => format!("{what} failed ({})", output.status),
    })
}

#[cfg(windows)]
mod platform {
    use std::{env, path::Path, path::PathBuf, process::Command};

    use super::{run, succeeds};

    /// Full path, so a `certutil.exe` in the current folder or on PATH is never picked up.
    fn certutil() -> Command {
        let root =
            env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        Command::new(root.join(r"System32\certutil.exe"))
    }

    pub(super) fn is_trusted(_ca_path: &Path, fingerprint: &str) -> bool {
        succeeds(certutil().args(["-user", "-store", "Root", fingerprint]))
    }

    pub(super) fn add(ca_path: &Path, _fingerprint: &str) -> Result<(), String> {
        run(
            certutil().args(["-user", "-addstore", "Root"]).arg(ca_path),
            "adding the CA to the Windows certificate store",
        )
    }

    pub(super) fn remove(_ca_path: &Path, fingerprint: &str) -> Result<(), String> {
        run(
            certutil().args(["-user", "-delstore", "Root", fingerprint]),
            "removing the CA from the Windows certificate store",
        )
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{env, path::Path, path::PathBuf, process::Command};

    use super::{run, succeeds};

    fn security() -> Command {
        Command::new("/usr/bin/security")
    }

    fn login_keychain() -> Result<PathBuf, String> {
        env::var_os("HOME")
            .map(|home| PathBuf::from(home).join("Library/Keychains/login.keychain-db"))
            .ok_or_else(|| "HOME is not set".to_owned())
    }

    pub(super) fn is_trusted(ca_path: &Path, _fingerprint: &str) -> bool {
        succeeds(
            security()
                .args(["verify-cert", "-p", "ssl", "-c"])
                .arg(ca_path),
        )
    }

    pub(super) fn add(ca_path: &Path, _fingerprint: &str) -> Result<(), String> {
        run(
            security()
                .args(["add-trusted-cert", "-r", "trustRoot", "-k"])
                .arg(login_keychain()?)
                .arg(ca_path),
            "adding the CA to the login keychain",
        )
    }

    pub(super) fn remove(ca_path: &Path, fingerprint: &str) -> Result<(), String> {
        run(
            security().arg("remove-trusted-cert").arg(ca_path),
            "removing the CA's trust setting",
        )?;
        run(
            security()
                .args(["delete-certificate", "-Z", fingerprint])
                .arg(login_keychain()?),
            "deleting the CA from the login keychain",
        )
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use std::{env, path::Path, path::PathBuf, process::Command};

    use super::{run, succeeds};

    fn nss_db() -> Result<String, String> {
        let dir = env::var_os("HOME")
            .map(|home| PathBuf::from(home).join(".pki/nssdb"))
            .filter(|dir| dir.is_dir())
            .ok_or_else(|| {
                "Chrome's certificate store (~/.pki/nssdb) was not found; open Chrome once, then try again"
                    .to_owned()
            })?;
        Ok(format!("sql:{}", dir.display()))
    }

    fn nickname(fingerprint: &str) -> String {
        format!(
            "iHost local CA {}",
            &fingerprint[..fingerprint.len().min(16)]
        )
    }

    fn certutil() -> Command {
        Command::new("certutil")
    }

    pub(super) fn is_trusted(_ca_path: &Path, fingerprint: &str) -> bool {
        nss_db().is_ok_and(|db| {
            succeeds(certutil().args(["-d", &db, "-L", "-n", &nickname(fingerprint)]))
        })
    }

    pub(super) fn add(ca_path: &Path, fingerprint: &str) -> Result<(), String> {
        let db = nss_db()?;
        run(
            certutil()
                .args([
                    "-d",
                    &db,
                    "-A",
                    "-t",
                    "C,,",
                    "-n",
                    &nickname(fingerprint),
                    "-i",
                ])
                .arg(ca_path),
            "adding the CA with NSS certutil (install libnss3-tools or nss-tools if it is missing)",
        )
    }

    pub(super) fn remove(_ca_path: &Path, fingerprint: &str) -> Result<(), String> {
        let db = nss_db()?;
        run(
            certutil().args(["-d", &db, "-D", "-n", &nickname(fingerprint)]),
            "removing the CA with NSS certutil",
        )
    }
}

pub(crate) fn is_trusted(ca_path: &Path, fingerprint: &str) -> bool {
    platform::is_trusted(ca_path, fingerprint)
}

pub(crate) fn add(ca_path: &Path, fingerprint: &str) -> Result<(), String> {
    platform::add(ca_path, fingerprint)
}

/// Removes the CA; already-absent counts as success, so `--untrust` can be repeated.
pub(crate) fn remove(ca_path: &Path, fingerprint: &str) -> Result<(), String> {
    if !platform::is_trusted(ca_path, fingerprint) {
        return Ok(());
    }
    platform::remove(ca_path, fingerprint)
}
