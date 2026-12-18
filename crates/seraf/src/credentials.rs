//! `credentials.pem`: this machine's private key and certificate in one file
//! (ADR 0019 B5), and the CA bundle `ca.pem`.
//!
//! The file is refused unless it is a regular file, the effective user owns it and neither
//! the group nor others have any access (C5, C4). Permissions are read from the open file,
//! not from its path, and the file is opened without blocking. The bytes are read into one
//! zeroizing buffer that never grows, the key is decoded into another, and rustls only
//! ever gets a signer built from a borrow of it.
//!
//! An expired certificate is found here, before any connection (C2).

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs::sign::any_ecdsa_type;
use rustls::sign::SigningKey;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use seraf_pki::{
    CaCertificate, CertIdentity, ClientKey, PkiError, certificates_from_pem,
    parse_client_certificate,
};
use zeroize::Zeroizing;

use crate::config::{CA_PEM, CREDENTIALS_PEM};
use crate::exit::Failure;
use crate::messages;
use crate::trust::{open_nonblocking, open_trusted, read_small};

const MAX_CREDENTIALS_BYTES: usize = 64 * 1024;
const KEY_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const KEY_END: &str = "-----END PRIVATE KEY-----";

/// This machine's identity, ready for TLS.
pub struct Credentials {
    /// The certificate chain: the leaf only.
    pub chain: Vec<CertificateDer<'static>>,
    signer: Arc<dyn SigningKey>,
    /// What the leaf certificate says.
    pub identity: CertIdentity,
}

impl Credentials {
    /// The chain and the signer, for rustls, which takes ownership of them.
    #[must_use]
    pub fn into_tls(self) -> (Vec<CertificateDer<'static>>, Arc<dyn SigningKey>) {
        (self.chain, self.signer)
    }

    /// True when less than a third of the lifetime is left.
    #[must_use]
    pub fn renewal_due(&self, now: UnixTime) -> bool {
        self.identity.validity.renewal_due(now)
    }

    /// The expiry, in Unix seconds.
    #[must_use]
    pub fn not_after(&self) -> i64 {
        i64::try_from(self.identity.validity.not_after.as_secs()).unwrap_or(i64::MAX)
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("identity", &self.identity.id)
            .field("certificates", &self.chain.len())
            .field("key", &"[REDACTED]")
            .field("signer", &"[REDACTED]")
            .finish()
    }
}

/// Checks type, owner and mode of an open file.
///
/// # Errors
///
/// A refusal if it is not a regular file, C5 if another user owns it, C4 if the group or
/// others can access it.
pub fn check_permissions(file: &File, path: &Path) -> Result<(), Failure> {
    let meta = file
        .metadata()
        .map_err(|e| messages::cannot_read(path, &e))?;
    if !meta.file_type().is_file() {
        return Err(messages::wrong_file_type(path, false));
    }
    check_owner_and_mode(
        meta.uid(),
        meta.mode(),
        nix::unistd::geteuid().as_raw(),
        path,
    )
}

/// The rule of [`check_permissions`], on plain numbers.
///
/// # Errors
///
/// C5, then C4.
pub fn check_owner_and_mode(owner: u32, mode: u32, euid: u32, path: &Path) -> Result<(), Failure> {
    if owner != euid {
        return Err(messages::wrong_owner(path, owner));
    }
    if mode & 0o077 != 0 {
        return Err(messages::readable_by_others(path));
    }
    Ok(())
}

/// Reads and checks `credentials.pem` in `dir`, at time `now`.
///
/// # Errors
///
/// C1 without the file, C4 or C5 for its permissions, C28 if it is damaged or its key is
/// not the certificate's, and C2 if the certificate has expired.
pub fn load(dir: &Path, now: UnixTime) -> Result<Credentials, Failure> {
    let path = dir.join(CREDENTIALS_PEM);
    let file = match open_nonblocking(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(messages::not_enrolled(dir));
        }
        Err(e) => return Err(messages::cannot_read(&path, &e)),
    };
    check_permissions(&file, &path)?;
    // One allocation, never grown: no stray copies of the key are left behind.
    let mut buffer = Zeroizing::new(vec![0_u8; MAX_CREDENTIALS_BYTES + 1]);
    let mut len = 0;
    let mut file = file;
    while len < buffer.len() {
        match file.read(&mut buffer[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(messages::cannot_read(&path, &e)),
        }
    }
    let bytes = &buffer[..len];
    let damaged = || messages::credentials_damaged(&path);
    if len > MAX_CREDENTIALS_BYTES {
        return Err(damaged());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| damaged())?;
    let (key_block, certificates) = split(text).ok_or_else(damaged)?;

    let chain = certificates_from_pem(certificates.as_bytes()).map_err(|_| damaged())?;
    let [leaf] = chain.as_slice() else {
        return Err(damaged());
    };
    let identity = parse_client_certificate(leaf).map_err(|_| damaged())?;
    let client_key = ClientKey::from_pkcs8_pem(key_block).map_err(|_| damaged())?;
    if !client_key.matches(leaf) {
        return Err(damaged());
    }
    // The DER lives in a zeroizing buffer; the signer is built from a borrow of it.
    let signer = {
        let der = client_key.to_pkcs8_der();
        let borrowed = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_slice()));
        any_ecdsa_type(&borrowed).map_err(|_| damaged())?
    };

    match identity.validity.check(now) {
        Ok(()) => {}
        Err(PkiError::NotYetValid) => {
            return Err(messages::cert_not_yet_valid(
                i64::try_from(identity.validity.not_before.as_secs()).unwrap_or(i64::MAX),
            ));
        }
        Err(_) => {
            return Err(messages::cert_expired(
                i64::try_from(identity.validity.not_after.as_secs()).unwrap_or(i64::MAX),
            ));
        }
    }
    Ok(Credentials {
        chain,
        signer,
        identity,
    })
}

/// Splits the file into its one private key block and the rest (the certificates).
fn split(text: &str) -> Option<(&str, String)> {
    let begin = text.find(KEY_BEGIN)?;
    let end = text[begin..].find(KEY_END)? + begin + KEY_END.len();
    // Only certificates besides the one key: another label (an EC key, say) is refused
    // before anything is copied into a buffer that is not wiped.
    let known = |line: &str| {
        !line.starts_with("-----BEGIN ")
            || line == KEY_BEGIN
            || line == "-----BEGIN CERTIFICATE-----"
    };
    if !text.lines().map(str::trim_end).all(known) {
        return None;
    }
    // Exactly one key.
    if text[end..].contains(KEY_BEGIN) || text[..begin].contains(KEY_BEGIN) {
        return None;
    }
    let rest = format!("{}{}", &text[..begin], &text[end..]);
    Some((&text[begin..end], rest))
}

/// The CA bundle of this machine.
#[derive(Debug)]
pub struct CaBundle {
    /// The certificates, as trust anchors for the server's certificate.
    pub roots: RootCertStore,
    /// The certificates themselves, for `status`.
    pub certificates: Vec<CaCertificate>,
}

/// Reads `ca.pem` in `dir`.
///
/// # Errors
///
/// C1 without the file, C29 if it holds no usable CA certificate.
pub fn load_ca_bundle(dir: &Path) -> Result<CaBundle, Failure> {
    let path = dir.join(CA_PEM);
    let Some(file) = open_trusted(&path)? else {
        return Err(messages::not_enrolled(dir));
    };
    let bytes = read_small(file).map_err(|e| messages::cannot_read(&path, &e))?;
    let unusable = || messages::ca_bundle_unusable(&path);
    let ders = certificates_from_pem(&bytes).map_err(|_| unusable())?;
    let mut roots = RootCertStore::empty();
    let mut certificates = Vec::new();
    for der in ders {
        certificates.push(CaCertificate::from_der(der.as_ref()).map_err(|_| unusable())?);
        roots.add(der).map_err(|_| unusable())?;
    }
    Ok(CaBundle {
        roots,
        certificates,
    })
}

#[cfg(test)]
pub(crate) mod testing {
    //! Makes credentials the way a server would, for tests of this crate.

    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::time::Duration;

    use rustls_pki_types::UnixTime;
    use seraf_core::{IdentityId, IdentityKind, IdentityName};
    use seraf_pki::{Ca, ClientCertRequest, ClientKey, VerifiedCsr, certificates_to_pem};

    /// A CA and a runner certificate issued by it at `issued_at`.
    pub(crate) struct Issued {
        pub ca: Ca,
        pub pem_b: String,
        pub pem_a: String,
        pub id: IdentityId,
    }

    pub(crate) fn at(secs: u64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(secs))
    }

    pub(crate) fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    pub(crate) fn issue(ca: Ca, issued_at: u64) -> Issued {
        let key = ClientKey::generate().unwrap();
        let csr = VerifiedCsr::from_der(&key.csr_der().unwrap()).unwrap();
        let id = IdentityId::generate().unwrap();
        let name = IdentityName::new("runner-1").unwrap();
        let issued = ca
            .issue_client(
                &ClientCertRequest {
                    csr: &csr,
                    identity: id,
                    kind: IdentityKind::Runner,
                    name: &name,
                    not_after_cap: None,
                },
                at(issued_at),
            )
            .unwrap();
        Issued {
            pem_b: certificates_to_pem(&[issued.der]),
            pem_a: key.to_pkcs8_pem().as_str().to_owned(),
            id,
            ca,
        }
    }

    /// A certificate from `ca` for `key`, issued at `issued_at`, as PEM.
    pub(crate) fn issue_for(ca: &Ca, key: &ClientKey, issued_at: u64) -> String {
        let csr = VerifiedCsr::from_der(&key.csr_der().unwrap()).unwrap();
        let name = IdentityName::new("runner-1").unwrap();
        let issued = ca
            .issue_client(
                &ClientCertRequest {
                    csr: &csr,
                    identity: IdentityId::generate().unwrap(),
                    kind: IdentityKind::Runner,
                    name: &name,
                    not_after_cap: None,
                },
                at(issued_at),
            )
            .unwrap();
        certificates_to_pem(&[issued.der])
    }

    /// A new CA whose certificate is valid from `secs`.
    pub(crate) fn new_ca(secs: u64) -> Ca {
        Ca::generate(at(secs)).unwrap()
    }

    /// Writes `client.toml`, `ca.pem` and `credentials.pem` (mode 0600) into `dir`.
    pub(crate) fn write_dir(dir: &Path, server: &str, issued: &Issued) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(dir.join("client.toml"), format!("server = \"{server}\"\n")).unwrap();
        std::fs::write(
            dir.join("ca.pem"),
            certificates_to_pem(&[issued.ca.certificate().der().clone()]),
        )
        .unwrap();
        let creds = dir.join("credentials.pem");
        std::fs::write(&creds, format!("{}{}", issued.pem_a, issued.pem_b)).unwrap();
        std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::testing::*;
    use super::*;
    use crate::exit;

    fn dir_with(issued_at: u64) -> (tempfile::TempDir, testing::Issued) {
        let tmp = tempfile::tempdir().unwrap();
        let issued = issue(new_ca(issued_at), issued_at);
        write_dir(tmp.path(), "localhost:8443", &issued);
        (tmp, issued)
    }

    #[test]
    fn a_good_file_loads() {
        let (tmp, issued) = dir_with(now_secs());
        let c = load(tmp.path(), at(now_secs())).unwrap();
        assert!(c.identity.id == issued.id);
        assert!(c.chain.len() == 1);
        assert!(!c.renewal_due(at(now_secs())));
        assert!(format!("{c:?}").contains("REDACTED"));
        // The warning threshold: under a third of 30 days left.
        assert!(c.renewal_due(at(now_secs() + 21 * 86_400)));
    }

    // ADR 0023: a crash between writing `ca.pem` and `credentials.pem` in a phase-2
    // renewal leaves `ca.pem` = [B] with a certificate signed by A. Both files still load:
    // the client does not check its own certificate against `ca.pem`, and the server
    // still has A in its roots, so the machine keeps working.
    #[test]
    fn a_new_bundle_with_a_certificate_of_the_old_ca_still_loads() {
        let now = now_secs();
        let ca_a = new_ca(now);
        let ca_b = new_ca(now);
        let issued = issue(ca_a, now);
        let tmp = tempfile::tempdir().unwrap();
        write_dir(tmp.path(), "localhost:8443", &issued);
        // ca.pem was written first: it holds only B.
        std::fs::write(
            tmp.path().join("ca.pem"),
            seraf_pki::certificates_to_pem(&[ca_b.certificate().der().clone()]),
        )
        .unwrap();
        let c = load(tmp.path(), at(now)).unwrap();
        assert!(c.identity.id == issued.id);
        let bundle = load_ca_bundle(tmp.path()).unwrap();
        assert!(bundle.certificates.len() == 1);
        assert!(bundle.certificates[0].pin() == ca_b.certificate().pin());
        assert!(bundle.certificates[0].pin() != issued.ca.certificate().pin());
        // And the client TLS config builds from them, as `Prepared::load` does.
        let (chain, key) = c.into_tls();
        assert!(crate::tls::client_config(bundle.roots, Some((chain, key))).is_ok());
    }

    // Test 61: C4 and C5.
    #[test]
    fn modes_that_let_others_in_are_refused() {
        for mode in [0o640, 0o604, 0o644, 0o660, 0o666, 0o601, 0o710] {
            let (tmp, _) = dir_with(now_secs());
            let path = tmp.path().join("credentials.pem");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = load(tmp.path(), at(now_secs())).unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(err.message.contains("can be read by other users"));
            assert!(err.message.contains("chmod 600"));
            assert!(err.message.contains(path.to_str().unwrap()));
        }
        // 0400 is fine.
        let (tmp, _) = dir_with(now_secs());
        let path = tmp.path().join("credentials.pem");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(load(tmp.path(), at(now_secs())).is_ok());
    }

    #[test]
    fn another_owner_is_refused() {
        let path = Path::new("/c/credentials.pem");
        let err = check_owner_and_mode(1234, 0o100_600, 1000, path).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("belongs to uid 1234, not to you"));
        // The owner is judged before the mode.
        let err = check_owner_and_mode(1234, 0o100_644, 1000, path).unwrap_err();
        assert!(err.message.contains("belongs to uid"));
        assert!(check_owner_and_mode(1000, 0o100_600, 1000, path).is_ok());
        assert!(check_owner_and_mode(1000, 0o100_644, 1000, path).is_err());
    }

    // Test 66: C2 before any connection.
    #[test]
    fn an_expired_certificate_is_c2() {
        // Issued 60 days ago: valid for 30.
        let (tmp, _) = dir_with(now_secs() - 60 * 86_400);
        let err = load(tmp.path(), at(now_secs())).unwrap_err();
        assert!(err.code == exit::DENIED);
        assert!(err.message.starts_with("certificate expired on "));
        assert!(err.message.contains("seraf enroll"));
    }

    #[test]
    fn a_certificate_from_the_future_is_refused() {
        let (tmp, _) = dir_with(now_secs() + 30 * 86_400);
        let err = load(tmp.path(), at(now_secs())).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("not valid until"));
        assert!(err.message.contains("clock"));
    }

    #[test]
    fn missing_files_mean_not_enrolled() {
        let tmp = tempfile::tempdir().unwrap();
        let err = load(tmp.path(), at(now_secs())).unwrap_err();
        assert!(err.code == exit::DENIED);
        assert!(err.message.contains("seraf enroll"));
        assert!(load_ca_bundle(tmp.path()).unwrap_err().code == exit::DENIED);
    }

    #[test]
    fn damaged_files_are_refused() {
        let (tmp, issued) = dir_with(now_secs());
        let path = tmp.path().join("credentials.pem");
        let other = issue(new_ca(now_secs()), now_secs());
        let write = |text: String| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        for text in [
            String::new(),
            "not pem".to_owned(),
            issued.pem_b.clone(),
            issued.pem_a.clone(),
            // The key of another certificate.
            format!("{}{}", other.pem_a, issued.pem_b),
            // Two certificates.
            format!("{}{}{}", issued.pem_a, issued.pem_b, issued.pem_b),
            // Another kind of key block is refused before it is copied anywhere.
            format!(
                "-----BEGIN EC PRIVATE KEY-----\nAQID\n-----END EC PRIVATE KEY-----\n{}{}",
                issued.pem_a, issued.pem_b
            ),
            // Two keys.
            format!("{}{}{}", issued.pem_a, issued.pem_a, issued.pem_b),
        ] {
            write(text);
            let err = load(tmp.path(), at(now_secs())).unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(err.message.contains("is not usable"));
            assert!(err.message.contains("seraf enroll"));
        }
        // The certificate first, the key after, also works.
        write(format!("{}{}", issued.pem_b, issued.pem_a));
        assert!(load(tmp.path(), at(now_secs())).is_ok());
    }

    #[test]
    fn a_fifo_as_credentials_is_refused_without_hanging() {
        let (tmp, _) = dir_with(now_secs());
        let path = tmp.path().join("credentials.pem");
        std::fs::remove_file(&path).unwrap();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let err = load(tmp.path(), at(now_secs())).unwrap_err();
        assert!(err.message.contains("is not a regular file"));
    }

    #[test]
    fn a_ca_bundle_others_can_write_is_refused() {
        let (tmp, _) = dir_with(now_secs());
        let path = tmp.path().join("ca.pem");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let err = load_ca_bundle(tmp.path()).unwrap_err();
        assert!(err.message.contains("can be changed by other users"));
        assert!(err.message.contains("chmod go-w"));
    }

    #[test]
    fn the_ca_bundle_loads() {
        let (tmp, issued) = dir_with(now_secs());
        let bundle = load_ca_bundle(tmp.path()).unwrap();
        assert!(bundle.certificates.len() == 1);
        assert!(bundle.roots.len() == 1);
        assert!(bundle.certificates[0].pin() == issued.ca.certificate().pin());
        for bad in [
            "",
            "garbage",
            "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
        ] {
            std::fs::write(tmp.path().join("ca.pem"), bad).unwrap();
            let err = load_ca_bundle(tmp.path()).unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(err.message.contains("ca.pem"));
        }
    }
}
