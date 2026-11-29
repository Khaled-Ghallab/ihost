//! `-T, --trust`: HTTPS that browsers on this machine trust, without a certificate file.
//!
//! A private certificate authority (CA) is created once per machine and its key
//! never leaves it. Every run issues a short-lived server certificate in memory,
//! so a changed network address is always covered. The CA is limited by Name
//! Constraints to `localhost`, `.local` and private addresses: a stolen key
//! cannot sign certificates that browsers would accept for real websites.

use std::{
    env, fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use openssl::{
    asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time},
    bn::{BigNum, MsbOption},
    ec::{EcGroup, EcKey},
    error::ErrorStack,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{
        X509, X509Builder, X509Extension, X509NameBuilder,
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
            SubjectAlternativeName, SubjectKeyIdentifier,
        },
    },
};

use crate::{
    config::{Config, LocalCaStatus, TrustState, detect_network_ip},
    trust_store,
};

const CA_CERT_FILE: &str = "rootCA.pem";
const CA_KEY_FILE: &str = "rootCA-key.pem";
const CA_VALID_DAYS: u32 = 3650;
const LEAF_VALID_DAYS: u32 = 30;
/// Start validity an hour back, so a phone whose clock is a little behind still accepts it.
const CLOCK_SKEW_SECS: i64 = 3600;
const NAME_CONSTRAINTS_OID: &str = "2.5.29.30";

/// Everything `-T` needs at run time: the server certificate and how far it is trusted.
pub(crate) struct LocalTls {
    pub(crate) status: LocalCaStatus,
    pub(crate) cert: X509,
    pub(crate) key: PKey<Private>,
}

pub(crate) struct Ca {
    pub(crate) cert: X509,
    pub(crate) key: PKey<Private>,
}

/// Loads (or creates) the CA, makes sure this machine trusts it, and issues the server certificate.
pub(crate) fn prepare(config: &Config) -> Result<Option<LocalTls>, String> {
    if !config.trust {
        return Ok(None);
    }

    let dir = data_dir()?;
    let ca =
        load_or_create_ca(&dir).map_err(|err| format!("local CA in {}: {err}", dir.display()))?;
    let ca_path = dir.join(CA_CERT_FILE);
    let fingerprint = fingerprint(&ca.cert).map_err(|err| err.to_string())?;

    let trust = if trust_store::is_trusted(&ca_path, &fingerprint) {
        TrustState::Trusted
    } else {
        match trust_store::add(&ca_path, &fingerprint) {
            Ok(()) => TrustState::Added,
            Err(reason) => TrustState::Failed(reason),
        }
    };

    // One name outside the CA's constraints would make browsers reject the whole
    // certificate (localhost included), so such addresses are left out and reported.
    let (ips, uncovered): (Vec<IpAddr>, Vec<IpAddr>) = leaf_ips(config)
        .into_iter()
        .partition(|ip| is_permitted(*ip));
    let (cert, key) = issue_leaf(&ca, &ips).map_err(|err| format!("server certificate: {err}"))?;
    let ca_der = ca.cert.to_der().map_err(|err| err.to_string())?;
    let sha256 = sha256_fingerprint(&ca.cert).map_err(|err| err.to_string())?;

    Ok(Some(LocalTls {
        status: LocalCaStatus {
            trust,
            ca_path,
            uncovered,
            ca_der,
            sha256,
        },
        cert,
        key,
    }))
}

/// `--untrust`: removes the CA from the trust stores, then deletes its files.
pub(crate) fn untrust() -> Result<String, String> {
    let dir = data_dir()?;
    let ca_path = dir.join(CA_CERT_FILE);
    if !ca_path.exists() {
        return Ok(format!(
            "No local CA in {}; nothing to remove.",
            dir.display()
        ));
    }

    let pem = fs::read(&ca_path).map_err(|err| format!("{}: {err}", ca_path.display()))?;
    let cert = X509::from_pem(&pem).map_err(|err| format!("{}: {err}", ca_path.display()))?;
    let fingerprint = fingerprint(&cert).map_err(|err| err.to_string())?;

    // Keep the files when removal fails, so running --untrust again can finish the job.
    trust_store::remove(&ca_path, &fingerprint)?;
    fs::remove_dir_all(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    Ok(format!(
        "Removed the local CA from this machine's trusted certificates and deleted {}.",
        dir.display()
    ))
}

/// Per-user data folder: `%LOCALAPPDATA%\ihost`, `~/Library/Application Support/ihost`,
/// or `$XDG_DATA_HOME/ihost` (default `~/.local/share/ihost`).
pub(crate) fn data_dir() -> Result<PathBuf, String> {
    let non_empty = |name: &str| env::var_os(name).filter(|value| !value.is_empty());

    let base = if cfg!(windows) {
        non_empty("LOCALAPPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        non_empty("HOME").map(|home| PathBuf::from(home).join("Library/Application Support"))
    } else {
        non_empty("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| non_empty("HOME").map(|home| PathBuf::from(home).join(".local/share")))
    };

    base.map(|base| base.join("ihost"))
        .ok_or_else(|| "cannot find a per-user data folder for the local CA".to_owned())
}

pub(crate) fn load_or_create_ca(dir: &Path) -> io::Result<Ca> {
    let cert_path = dir.join(CA_CERT_FILE);
    let key_path = dir.join(CA_KEY_FILE);

    if cert_path.exists() && key_path.exists() {
        let cert = X509::from_pem(&fs::read(&cert_path)?).map_err(io::Error::other)?;
        let key = PKey::private_key_from_pem(&fs::read(&key_path)?).map_err(io::Error::other)?;
        let matches = cert
            .public_key()
            .map(|public| public.public_eq(&key))
            .unwrap_or(false);
        if !matches {
            return Err(io::Error::other(format!(
                "{CA_KEY_FILE} does not belong to {CA_CERT_FILE}; run ihost --untrust, then -T again"
            )));
        }
        return Ok(Ca { cert, key });
    }

    let ca = create_ca(&machine_name()).map_err(io::Error::other)?;
    fs::create_dir_all(dir)?;
    write_private(
        &key_path,
        &ca.key
            .private_key_to_pem_pkcs8()
            .map_err(io::Error::other)?,
    )?;
    fs::write(&cert_path, ca.cert.to_pem().map_err(io::Error::other)?)?;
    Ok(ca)
}

pub(crate) fn create_ca(machine: &str) -> Result<Ca, ErrorStack> {
    let key = new_key()?;

    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::ORGANIZATIONNAME, "iHost")?;
    name.append_entry_by_nid(Nid::COMMONNAME, &format!("iHost local CA ({machine})"))?;
    let name = name.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_serial_number(&*random_serial()?)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(&*not_before()?)?;
    builder.set_not_after(&*Asn1Time::days_from_now(CA_VALID_DAYS)?)?;

    builder.append_extension(BasicConstraints::new().critical().ca().pathlen(0).build()?)?;
    builder.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
    )?;
    let subject_key_id = SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
    builder.append_extension(subject_key_id)?;
    builder.append_extension(name_constraints()?)?;

    builder.sign(&key, MessageDigest::sha256())?;
    Ok(Ca {
        cert: builder.build(),
        key,
    })
}

pub(crate) fn issue_leaf(ca: &Ca, ips: &[IpAddr]) -> Result<(X509, PKey<Private>), ErrorStack> {
    let key = new_key()?;

    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COMMONNAME, "localhost")?;
    let name = name.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    builder.set_serial_number(&*random_serial()?)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(ca.cert.subject_name())?;
    builder.set_pubkey(&key)?;
    builder.set_not_before(&*not_before()?)?;
    builder.set_not_after(&*Asn1Time::days_from_now(LEAF_VALID_DAYS)?)?;

    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;

    let mut san = SubjectAlternativeName::new();
    san.dns("localhost");
    for ip in ips {
        san.ip(&ip.to_string());
    }
    let context = builder.x509v3_context(Some(&ca.cert), None);
    let san = san.build(&context)?;
    let subject_key_id = SubjectKeyIdentifier::new().build(&context)?;
    let authority_key_id = AuthorityKeyIdentifier::new().keyid(true).build(&context)?;
    builder.append_extension(san)?;
    builder.append_extension(subject_key_id)?;
    builder.append_extension(authority_key_id)?;

    builder.sign(&ca.key, MessageDigest::sha256())?;
    Ok((builder.build(), key))
}

/// Loopback addresses, plus the address other devices use to reach this machine.
pub(crate) fn leaf_ips(config: &Config) -> Vec<IpAddr> {
    let mut ips = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    let network_ip = if config.ip.is_unspecified() {
        detect_network_ip(config.ip)
    } else {
        Some(config.ip)
    };
    if let Some(ip) = network_ip.filter(|ip| !ips.contains(ip)) {
        ips.push(ip);
    }
    ips
}

/// SHA-1 thumbprint in upper-case hex: the id Windows and macOS use for a certificate.
pub(crate) fn fingerprint(cert: &X509) -> Result<String, ErrorStack> {
    let digest = cert.digest(MessageDigest::sha1())?;
    Ok(digest.iter().map(|byte| format!("{byte:02X}")).collect())
}

/// SHA-256 as colon-separated upper-case hex, as iOS and Android show it on their install screens.
pub(crate) fn sha256_fingerprint(cert: &X509) -> Result<String, ErrorStack> {
    let digest = cert.digest(MessageDigest::sha256())?;
    let bytes: Vec<String> = digest.iter().map(|byte| format!("{byte:02X}")).collect();
    Ok(bytes.join(":"))
}

/// Address ranges the CA may sign for: loopback, private and link-local.
const PERMITTED_V4: [([u8; 4], [u8; 4]); 5] = [
    ([127, 0, 0, 0], [255, 0, 0, 0]),
    ([10, 0, 0, 0], [255, 0, 0, 0]),
    ([172, 16, 0, 0], [255, 240, 0, 0]),
    ([192, 168, 0, 0], [255, 255, 0, 0]),
    ([169, 254, 0, 0], [255, 255, 0, 0]),
];
const PERMITTED_V6: [(Ipv6Addr, u8); 3] = [
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
];
const PERMITTED_DNS: [&str; 2] = ["localhost", "local"];

pub(crate) fn is_permitted(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            PERMITTED_V4
                .iter()
                .any(|(base, mask)| (0..4).all(|index| octets[index] & mask[index] == base[index]))
        }
        IpAddr::V6(ip) => PERMITTED_V6.iter().any(|(base, prefix)| {
            let mask = u128::MAX.checked_shl(128 - u32::from(*prefix)).unwrap_or(0);
            u128::from(ip) & mask == u128::from(*base)
        }),
    }
}

/// The `nameConstraints` extension (RFC 5280 §4.2.1.10), marked critical.
/// The openssl crate has no builder for it, so the DER is assembled here.
fn name_constraints() -> Result<X509Extension, ErrorStack> {
    let mut subtrees = Vec::new();
    for name in PERMITTED_DNS {
        // GeneralSubtree { base: dNSName [2] IA5String }
        subtrees.extend(der(0x30, &der(0x82, name.as_bytes())));
    }
    for (base, mask) in PERMITTED_V4 {
        // GeneralSubtree { base: iPAddress [7] OCTET STRING (address || mask) }
        subtrees.extend(der(0x30, &der(0x87, &[base, mask].concat())));
    }
    for (base, prefix) in PERMITTED_V6 {
        let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
        let value = [base.octets(), mask.to_be_bytes()].concat();
        subtrees.extend(der(0x30, &der(0x87, &value)));
    }
    // NameConstraints { permittedSubtrees [0] GeneralSubtrees }
    let value = der(0x30, &der(0xA0, &subtrees));

    let oid = Asn1Object::from_str(NAME_CONSTRAINTS_OID)?;
    let contents = Asn1OctetString::new_from_bytes(&value)?;
    X509Extension::new_from_der(&oid, true, &contents)
}

/// One DER tag-length-value. Lengths here stay far below 64 KiB.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.extend([0x81, len as u8]);
    } else {
        out.extend([0x82, (len >> 8) as u8, len as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn new_key() -> Result<PKey<Private>, ErrorStack> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    PKey::from_ec_key(EcKey::generate(&group)?)
}

fn random_serial() -> Result<Asn1Integer, ErrorStack> {
    let mut serial = BigNum::new()?;
    serial.rand(127, MsbOption::MAYBE_ZERO, false)?;
    serial.to_asn1_integer()
}

fn not_before() -> Result<Asn1Time, ErrorStack> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    Asn1Time::from_unix((now - CLOCK_SKEW_SECS).max(0))
}

/// Shown in the CA's name, so the user can tell which machine a CA in a store came from.
fn machine_name() -> String {
    let name = env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .ok()
        .or_else(|| fs::read_to_string("/etc/hostname").ok())
        .unwrap_or_default();
    let name: String = name
        .trim()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_'))
        .take(40)
        .collect();
    if name.is_empty() {
        "this machine".to_owned()
    } else {
        name
    }
}

/// Writes the CA key readable by the current user only (Unix). On Windows the
/// per-user data folder already carries a user-only ACL.
fn write_private(path: &Path, contents: &[u8]) -> io::Result<()> {
    use std::io::Write;

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(contents)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use openssl::{
        stack::Stack,
        x509::{
            X509, X509StoreContext,
            store::{X509Store, X509StoreBuilder},
        },
    };

    use super::*;

    fn store_with(ca: &Ca) -> X509Store {
        let mut builder = X509StoreBuilder::new().unwrap();
        builder.add_cert(ca.cert.clone()).unwrap();
        builder.build()
    }

    fn verifies(ca: &Ca, leaf: &X509) -> bool {
        let store = store_with(ca);
        let chain = Stack::new().unwrap();
        let mut context = X509StoreContext::new().unwrap();
        context
            .init(&store, leaf, &chain, |context| context.verify_cert())
            .unwrap()
    }

    /// A leaf for names the CA is not allowed to sign, built by hand (issue_leaf would never make one).
    fn leaf_for(ca: &Ca, dns: Option<&str>, ip: Option<&str>) -> X509 {
        let key = new_key().unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, dns.unwrap_or("test"))
            .unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&random_serial().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(ca.cert.subject_name()).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.set_not_before(&not_before().unwrap()).unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let mut san = SubjectAlternativeName::new();
        if let Some(dns) = dns {
            san.dns(dns);
        }
        if let Some(ip) = ip {
            san.ip(ip);
        }
        let san = san
            .build(&builder.x509v3_context(Some(&ca.cert), None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&ca.key, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    fn san_ips(cert: &X509) -> Vec<IpAddr> {
        cert.subject_alt_names()
            .unwrap()
            .iter()
            .filter_map(|name| name.ipaddress())
            .map(|bytes| match bytes.len() {
                4 => IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap()),
                _ => IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap()),
            })
            .collect()
    }

    #[test]
    fn ca_is_a_constrained_authority() {
        let ca = create_ca("test-host").unwrap();
        let text = String::from_utf8(ca.cert.to_text().unwrap()).unwrap();

        assert!(text.contains("CA:TRUE"), "{text}");
        assert!(text.contains("pathlen:0"), "{text}");
        assert!(text.contains("X509v3 Name Constraints: critical"), "{text}");
        assert!(text.contains("DNS:localhost"), "{text}");
        assert!(text.contains("IP:192.168.0.0/255.255.0.0"), "{text}");
        assert!(text.contains("iHost local CA (test-host)"), "{text}");
    }

    #[test]
    fn phones_get_the_public_certificate_and_its_sha256() {
        let ca = create_ca("test-host").unwrap();
        let der = ca.cert.to_der().unwrap();
        let sha256 = sha256_fingerprint(&ca.cert).unwrap();

        let parsed = X509::from_der(&der).unwrap();
        assert_eq!(sha256_fingerprint(&parsed).unwrap(), sha256);
        assert_eq!(sha256.len(), 32 * 3 - 1);
        assert!(
            sha256
                .split(':')
                .all(|byte| byte.len() == 2 && byte.chars().all(|c| c.is_ascii_hexdigit()))
        );
        assert!(!String::from_utf8_lossy(&der).contains("PRIVATE KEY"));
    }

    #[test]
    fn leaf_verifies_against_the_ca() {
        let ca = create_ca("test-host").unwrap();
        let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let (leaf, key) = issue_leaf(&ca, &[IpAddr::V4(Ipv4Addr::LOCALHOST), lan]).unwrap();

        assert!(verifies(&ca, &leaf));
        assert!(leaf.public_key().unwrap().public_eq(&key));
        assert_eq!(san_ips(&leaf), vec![IpAddr::V4(Ipv4Addr::LOCALHOST), lan]);
    }

    #[test]
    fn ca_cannot_sign_for_real_websites() {
        let ca = create_ca("test-host").unwrap();

        assert!(!verifies(&ca, &leaf_for(&ca, Some("example.com"), None)));
        assert!(!verifies(&ca, &leaf_for(&ca, None, Some("8.8.8.8"))));
        assert!(verifies(&ca, &leaf_for(&ca, Some("printer.local"), None)));
        assert!(verifies(&ca, &leaf_for(&ca, None, Some("10.1.2.3"))));
    }

    #[test]
    fn existing_ca_is_reused() {
        let dir = std::env::temp_dir().join(format!(
            "ihost-ca-test-{}-{}",
            std::process::id(),
            fingerprint(&create_ca("x").unwrap().cert).unwrap()
        ));
        let first = load_or_create_ca(&dir).unwrap();
        let second = load_or_create_ca(&dir).unwrap();
        let same = fingerprint(&first.cert).unwrap() == fingerprint(&second.cert).unwrap();
        fs::remove_dir_all(&dir).unwrap();

        assert!(same);
    }

    #[test]
    fn permitted_ranges() {
        assert!(is_permitted(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_permitted(IpAddr::V4(Ipv4Addr::new(172, 31, 255, 1))));
        assert!(!is_permitted(IpAddr::V4(Ipv4Addr::new(172, 32, 0, 1))));
        assert!(!is_permitted(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_permitted(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_permitted("fd12:3456::1".parse().unwrap()));
        assert!(is_permitted("fe80::1".parse().unwrap()));
        assert!(!is_permitted("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn der_lengths() {
        assert_eq!(der(0x04, &[1, 2]), vec![0x04, 2, 1, 2]);
        assert_eq!(der(0x04, &[0; 200])[..3], [0x04, 0x81, 200]);
        assert_eq!(der(0x04, &[0; 300])[..4], [0x04, 0x82, 0x01, 0x2C]);
    }
}
