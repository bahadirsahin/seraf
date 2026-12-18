//! The internal CA in the daemon: creating it, rebuilding it after unseal and
//! describing it to operators (ADRs 0018 and 0019).
//!
//! The store keeps the CA's certificate in plain text and its key as an encrypted value.
//! [`load_active`] decrypts the key, rebuilds the CA with [`Ca::from_parts`] and so
//! checks that the certificate and the key belong together. A CA that fails any check is
//! never used: the runner API stays closed until an operator has fixed it.
//!
//! The key is decrypted only where that check is needed: at unseal, at `init`, at `ca init`
//! and at `ca show`. The result is kept as a [`CaState`] with the store (see
//! [`refresh`]), and `status` only reads it, so a health probe never touches the CA key.

use std::any::Any;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use seraf_core::format_utc;
use seraf_pki::{Ca, CaCertificate, CaKeyMaterial, CaPin, PkiError, UnixTime};
use seraf_store::{AccessError, CaKey, CaRecord, CaState as StoredState, Store, StoreError};
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use crate::control::cas::CaListEntry;
use crate::control::records::ca_line;

/// The number of the first CA.
pub const FIRST_CA_ID: u32 = 1;

/// Why the CA cannot be used. Messages are for operators and never repeat the PKI
/// crate's text, which is advice for a client.
#[derive(Debug, thiserror::Error)]
pub enum CaError {
    /// The store refused: sealed, or the access data failed its check.
    #[error("{}", access_text(.0))]
    Access(AccessError),
    /// The stored certificate or key is not a valid pair.
    #[error(
        "the stored CA certificate or key is damaged: the runner API stays closed; run `serafd ca replace`, or restore the database from a backup"
    )]
    Damaged(PkiError),
    /// A CA could not be generated.
    #[error("{0}: see the serafd log, then run `serafd ca init` again")]
    Generate(PkiError),
    /// The store has no active CA.
    #[error("no CA yet: run `serafd ca init`")]
    Missing,
}

/// Only commands that exist are named.
fn access_text(err: &AccessError) -> String {
    match err {
        AccessError::Store(StoreError::Integrity) => {
            "the stored CA key does not decrypt: restore the database from a backup".into()
        }
        AccessError::Store(StoreError::NotInitialized) => {
            "the store is not initialized: run `serafd init` first".into()
        }
        other => other.to_string(),
    }
}

impl From<AccessError> for CaError {
    fn from(err: AccessError) -> Self {
        Self::Access(err)
    }
}

/// The active CA, rebuilt from the store.
pub struct LoadedCa {
    /// The CA's number.
    pub ca_id: u32,
    /// The CA, with its key.
    pub ca: Ca,
}

impl std::fmt::Debug for LoadedCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedCa")
            .field("ca_id", &self.ca_id)
            .finish_non_exhaustive()
    }
}

/// What an operator is told about the CA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaSummary {
    /// The pin of the CA's public key.
    pub pin: CaPin,
    /// When the certificate expires, Unix seconds.
    pub not_after: i64,
}

impl CaSummary {
    /// The pin, then the expiry on the next line.
    #[must_use]
    pub fn describe(&self) -> String {
        format!(
            "pin: {}\nexpires: {} UTC",
            self.pin,
            format_utc(self.not_after)
        )
    }

    /// One line for `status`; warns when less than a year of validity is left.
    #[must_use]
    pub fn one_line(&self, now: i64) -> String {
        ca_line(&self.pin.to_string(), self.not_after, now)
    }
}

/// What was found when the CA was last checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaState {
    /// The store has no active CA.
    Missing,
    /// The active CA rebuilt from its certificate and key.
    Ready(CaSummary),
    /// The CA cannot be used; the text says why and what to do.
    Damaged(String),
}

/// The current time as the PKI crate wants it.
#[must_use]
pub fn now() -> UnixTime {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    UnixTime::since_unix_epoch(since)
}

/// The current time in Unix seconds.
#[must_use]
pub fn now_secs() -> i64 {
    i64::try_from(now().as_secs()).unwrap_or(i64::MAX)
}

/// Generates a new active CA for the store: its record, its key and what to tell the
/// operator about it.
///
/// # Errors
///
/// [`CaError::Generate`] if no key or certificate could be made.
pub fn generate(ca_id: u32, now: UnixTime) -> Result<(CaRecord, CaKey, CaSummary), CaError> {
    let ca = Ca::generate(now).map_err(CaError::Generate)?;
    let material = ca.export_key();
    let record = CaRecord {
        ca_id,
        state: StoredState::Active,
        cert_der: ca.certificate().der().as_ref().to_vec(),
        created_at: i64::try_from(now.as_secs()).unwrap_or(i64::MAX),
    };
    let summary = summarize(&ca);
    Ok((
        record,
        CaKey::new(material.as_pkcs8_der().to_vec()),
        summary,
    ))
}

/// Rebuilds the CA from a stored record and key, checking that they belong together.
///
/// # Errors
///
/// [`CaError::Damaged`] if the certificate is not a valid CA certificate, or the key is not
/// the certificate's key.
pub fn rebuild(record: &CaRecord, key: &CaKey) -> Result<Ca, CaError> {
    let certificate = CaCertificate::from_der(&record.cert_der).map_err(CaError::Damaged)?;
    let material = CaKeyMaterial::from_pkcs8_der(Zeroizing::new(key.as_bytes().to_vec()));
    Ca::from_parts(certificate, &material).map_err(CaError::Damaged)
}

/// Rebuilds the active CA from the store, decrypting its key.
///
/// Returns `Ok(None)` if the store has no active CA. A missing CA is never created here.
///
/// # Errors
///
/// [`CaError::Access`] while sealed, after a failed integrity check or if the key does not
/// decrypt, and [`CaError::Damaged`] if the active CA's certificate and key do not match.
pub fn load_active(store: &Store) -> Result<Option<LoadedCa>, CaError> {
    let cas = store.cas()?;
    let Some((record, key)) = cas.iter().find(|(r, _)| r.state == StoredState::Active) else {
        return Ok(None);
    };
    Ok(Some(LoadedCa {
        ca_id: record.ca_id,
        ca: rebuild(record, key)?,
    }))
}

/// The pin and expiry of a CA.
#[must_use]
pub fn summarize(ca: &Ca) -> CaSummary {
    let cert = ca.certificate();
    CaSummary {
        pin: cert.pin(),
        not_after: i64::try_from(cert.validity().not_after.as_secs()).unwrap_or(i64::MAX),
    }
}

/// The pin and expiry of a stored CA certificate, or `None` if it cannot be parsed. Reads
/// no key.
#[must_use]
pub fn certificate_pin(cert_der: &[u8]) -> Option<(CaPin, i64)> {
    let cert = CaCertificate::from_der(cert_der).ok()?;
    let not_after = i64::try_from(cert.validity().not_after.as_secs()).unwrap_or(i64::MAX);
    Some((cert.pin(), not_after))
}

/// Every stored CA with its state, pin and expiry, by number, and what the rows say about the
/// rollover at `now` (how ready the next CA is, until when the retired CA is trusted and
/// kept). Decrypts nothing.
///
/// # Errors
///
/// [`AccessError`] while sealed or after a failed integrity check.
pub fn list(store: &Store, now: i64) -> Result<Vec<CaListEntry>, AccessError> {
    let records = store.ca_records()?;
    let view = store.ca_rollover_view(now).unwrap_or_default();
    Ok(records
        .iter()
        .map(|r| CaListEntry::from_record(r).with_view(&view))
        .collect())
}

/// The lines for every CA, active first, then the next, then the retired one (ADR 0023,
/// section 5). Empty if the list cannot be read.
#[must_use]
pub fn lines(store: &Store, now: i64) -> Vec<String> {
    let mut cas = list(store, now).unwrap_or_default();
    cas.sort_by_key(|c| {
        (
            match c.state {
                StoredState::Active => 0,
                StoredState::Next => 1,
                StoredState::Retired => 2,
            },
            c.ca_id,
        )
    });
    cas.iter().map(|c| c.line(now)).collect()
}

/// The number for a new CA: one more than the highest stored. Reads no key.
///
/// # Errors
///
/// [`CaError::Access`] while sealed.
pub fn next_id(store: &Store) -> Result<u32, CaError> {
    let highest = store.ca_records()?.iter().map(|r| r.ca_id).max();
    Ok(highest.map_or(FIRST_CA_ID, |id| id.saturating_add(1)))
}

/// Keeps the outcome of a [`load_active`] with the store and returns it as a state.
pub fn remember(store: &Store, result: &Result<Option<LoadedCa>, CaError>) -> CaState {
    let state = match result {
        Ok(Some(loaded)) => CaState::Ready(summarize(&loaded.ca)),
        Ok(None) => CaState::Missing,
        Err(e) => {
            log_damage(e);
            CaState::Damaged(e.to_string())
        }
    };
    let note: Arc<dyn Any + Send + Sync> = Arc::new(state.clone());
    store.set_note(Some(note));
    state
}

/// Checks the CA now (this decrypts its key), keeps the result with the store and returns it.
/// Call it after unseal, `init` and `ca init`; the store drops it at seal.
pub fn refresh(store: &Store) -> CaState {
    remember(store, &load_active(store))
}

/// The result of the last check, without touching the CA key.
#[must_use]
pub fn cached(store: &Store) -> Option<CaState> {
    store
        .note()
        .and_then(|note| note.downcast_ref::<CaState>().cloned())
}

/// Checks the CA after the store was unsealed and logs the result once, so an operator
/// sees it in the log.
pub fn check_after_unseal(store: &Store) {
    match refresh(store) {
        CaState::Ready(summary) => {
            info!(pin = %summary.pin, "CA loaded");
            // One line per CA, from the stored certificates; no key is read.
            for line in lines(store, now_secs()) {
                info!("{line}");
            }
        }
        CaState::Missing => {
            error!("no CA in the store: the runner API stays closed; run `serafd ca init`");
        }
        CaState::Damaged(why) => error!("cannot use the CA: {why}"),
    }
}

/// Logs the technical reason a CA was refused. Server side only.
pub fn log_damage(err: &CaError) {
    if let CaError::Damaged(pki) = err {
        warn!(
            reason = %pki,
            "the stored CA was refused: run `serafd ca replace`, or restore the database from a backup"
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fmt::Write;

    use aws_lc_rs::digest::{SHA256, digest};
    use seraf_store::{AccessStatus, KdfParams, Passphrase, RecoveryKey};
    use x509_parser::prelude::{FromDer, X509Certificate};

    use super::*;
    use crate::control::protocol::{Request, Status, WireState};
    use crate::control::records::{CaInfo, CaWire, StatusInfo};
    use crate::control::server::dispatch;

    const PW: &[u8] = b"a long enough test passphrase";

    fn kdf() -> KdfParams {
        KdfParams::insecure_for_tests()
    }

    fn pass() -> Passphrase {
        Passphrase::from_bytes(PW).unwrap()
    }

    /// A store made the way M1 made it: keystore, no CA.
    fn store_without_ca() -> Store {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(&pass(), &RecoveryKey::generate().unwrap(), kdf())
            .unwrap();
        // What unseal does.
        check_after_unseal(&store);
        store
    }

    /// The pin the way `openssl x509 -pubkey -noout | openssl pkey -pubin -outform DER |
    /// openssl dgst -sha256` computes it: SHA-256 over the DER `SubjectPublicKeyInfo`.
    fn independent_pin(cert_der: &[u8]) -> String {
        let (_, cert) = X509Certificate::from_der(cert_der).unwrap();
        let hash = digest(&SHA256, cert.public_key().raw);
        // Hex-encoded here, not with the pin's own formatting.
        let hex = hash.as_ref().iter().fold(String::new(), |mut out, b| {
            write!(out, "{b:02x}").unwrap();
            out
        });
        format!("sha256:{hex}")
    }

    /// The CA as `status` reports it.
    fn status_ca(store: &Store) -> CaWire {
        let status = dispatch(store, kdf(), Request::Status);
        StatusInfo::decode(&status.body).unwrap().ca
    }

    fn pin_in(message: &str) -> &str {
        message
            .lines()
            .find_map(|l| l.strip_prefix("pin: "))
            .unwrap()
    }

    // Test 29: `serafd init` creates exactly one active CA and generation 1.
    #[test]
    fn init_creates_one_active_ca_at_generation_1() {
        let store = Store::open_in_memory().unwrap();
        let key = RecoveryKey::generate().unwrap();
        let init = Request::Init {
            passphrase: zeroize::Zeroizing::new(PW.to_vec()),
            recovery_key: zeroize::Zeroizing::new(
                key.to_text().expose_secret().as_bytes().to_vec(),
            ),
        };
        let r = dispatch(&store, kdf(), init);
        assert!(r.status == Status::Ok, "expected an ok response");
        let cas = store.cas().unwrap();
        assert_eq!(cas.len(), 1);
        assert_eq!(cas[0].0.ca_id, FIRST_CA_ID);
        assert_eq!(cas[0].0.state, StoredState::Active);
        assert_eq!(
            store.access_status(),
            AccessStatus::Verified { generation: 1 }
        );
        assert!(r.message.contains(&independent_pin(&cas[0].0.cert_der)));
    }

    // Test 30: `ca init` on a store from before M2, a second one, and `ca show`.
    #[test]
    fn ca_init_creates_once_and_show_matches_the_openssl_pin() {
        let store = store_without_ca();
        assert!(store.cas().unwrap().is_empty());
        let before = dispatch(&store, kdf(), Request::CaShow);
        assert_eq!(before.status, Status::NotFound);
        assert!(before.message.contains("run `serafd ca init`"));
        assert_eq!(status_ca(&store), CaWire::Missing);

        let first = dispatch(&store, kdf(), Request::CaInit);
        assert!(first.status == Status::Ok, "expected an ok response");
        assert!(first.message.starts_with("CA created"));
        let second = dispatch(&store, kdf(), Request::CaInit);
        assert_eq!(second.status, Status::Ok);
        assert!(second.message.contains("nothing to do"));
        assert!(second.message.contains("`serafd ca show`"));
        let cas = store.cas().unwrap();
        assert_eq!(cas.len(), 1, "a second `ca init` must not add a CA");

        let shown = dispatch(&store, kdf(), Request::CaShow);
        assert_eq!(shown.status, Status::Ok);
        assert_eq!(pin_in(&shown.message), independent_pin(&cas[0].0.cert_der));
        assert!(shown.message.contains("expires: "));
        assert!(
            second
                .message
                .contains(&independent_pin(&cas[0].0.cert_der))
        );
        let CaWire::Ready { pin, .. } = status_ca(&store) else {
            panic!("the CA is not ready")
        };
        assert_eq!(pin, independent_pin(&cas[0].0.cert_der));
        // The structured answers carry the same pin and expiry as the text.
        for r in [&shown, &first] {
            let info = CaInfo::decode(&r.body).unwrap();
            assert_eq!(info.pin, independent_pin(&cas[0].0.cert_der));
            assert!(
                r.message
                    .contains(&format!("expires: {} UTC", format_utc(info.not_after)))
            );
        }
        assert!(second.body.is_empty() || CaInfo::decode(&second.body).is_ok());
    }

    #[test]
    fn ca_commands_need_an_unsealed_store() {
        let store = store_without_ca();
        store.seal();
        for req in [Request::CaInit, Request::CaShow] {
            let r = dispatch(&store, kdf(), req);
            assert_eq!(
                (r.status, r.state),
                (Status::InvalidState, WireState::Sealed)
            );
            assert!(
                r.message.contains("serafd unseal"),
                "unexpected response message"
            );
        }
        let uninitialized = Store::open_in_memory().unwrap();
        let r = dispatch(&uninitialized, kdf(), Request::CaShow);
        assert_eq!(r.status, Status::InvalidState);
        assert_eq!(
            dispatch(&uninitialized, kdf(), Request::Status).message,
            "ok"
        );
    }

    // Test 31: the CA is rebuilt after unseal.
    #[test]
    fn the_ca_is_rebuilt_after_unseal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let (record, key, summary) = generate(FIRST_CA_ID, now()).unwrap();
        {
            let store = Store::open(&path).unwrap();
            store
                .initialize_with_ca(
                    &pass(),
                    &RecoveryKey::generate().unwrap(),
                    kdf(),
                    Some((&record, &key)),
                )
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert!(matches!(
            load_active(&store),
            Err(CaError::Access(AccessError::Sealed))
        ));
        store.unseal(&pass()).unwrap();
        let loaded = load_active(&store).unwrap().unwrap();
        assert_eq!(loaded.ca_id, FIRST_CA_ID);
        assert_eq!(summarize(&loaded.ca), summary);
        assert!(loaded.ca.export_key().as_pkcs8_der().eq(key.as_bytes()));
    }

    // Test 31: a row whose certificate and key do not match is reported, and nothing uses it.
    #[test]
    fn a_ca_row_with_the_wrong_key_is_reported() {
        let (record, _, _) = generate(FIRST_CA_ID, now()).unwrap();
        let (_, other_key, _) = generate(FIRST_CA_ID, now()).unwrap();
        let store = store_without_ca();
        store.put_ca(&record, &other_key).unwrap();

        assert!(matches!(
            load_active(&store),
            Err(CaError::Damaged(PkiError::CaKeyMismatch))
        ));
        assert!(matches!(
            rebuild(&record, &other_key),
            Err(CaError::Damaged(PkiError::CaKeyMismatch))
        ));
        let shown = dispatch(&store, kdf(), Request::CaShow);
        assert_eq!(shown.status, Status::Error);
        assert!(shown.message.contains("runner API stays closed"));
        assert!(!shown.message.contains("pin:"));
        assert!(matches!(status_ca(&store), CaWire::Damaged(_)));
        // `ca init` does not paper over a damaged CA with a new one.
        let init = dispatch(&store, kdf(), Request::CaInit);
        assert_eq!(init.status, Status::Error);
        assert_eq!(store.cas().unwrap().len(), 1);
    }

    #[test]
    fn a_certificate_that_is_not_a_ca_is_refused() {
        let (mut record, key, _) = generate(FIRST_CA_ID, now()).unwrap();
        record.cert_der = vec![0x30, 0x00];
        assert!(matches!(
            rebuild(&record, &key),
            Err(CaError::Damaged(PkiError::CaCertificate))
        ));
    }

    #[test]
    fn every_ca_error_names_the_next_step() {
        // Commands that exist today, or a backup.
        let known = [
            "`serafd unseal`",
            "`serafd init`",
            "`serafd ca init`",
            "`serafd ca show`",
            "`serafd access verify`",
            "backup",
            "retry",
        ];
        for e in [
            CaError::Missing,
            CaError::Access(AccessError::Sealed),
            CaError::Access(AccessError::AccessIntegrity),
            CaError::Access(AccessError::Store(StoreError::Integrity)),
            CaError::Access(AccessError::Store(StoreError::NotInitialized)),
            CaError::Damaged(PkiError::CaKeyMismatch),
            CaError::Generate(PkiError::Generate),
            CaError::Generate(PkiError::Random),
        ] {
            let text = e.to_string();
            assert!(known.iter().any(|k| text.contains(k)), "{text}");
            // No client-side advice.
            assert!(!text.contains("seraf enroll"), "{text}");
        }
        let text = CaError::Access(AccessError::Store(StoreError::Integrity)).to_string();
        assert_eq!(
            text,
            "the stored CA key does not decrypt: restore the database from a backup"
        );
    }

    #[test]
    fn status_warns_when_less_than_a_year_of_validity_is_left() {
        let (_, _, summary) = generate(FIRST_CA_ID, now()).unwrap();
        let now = summary.not_after - 400 * 86_400;
        assert!(!summary.one_line(now).contains("warning"));
        let now = summary.not_after - 364 * 86_400;
        let line = summary.one_line(now);
        assert!(line.contains("warning: less than a year left"), "{line}");
        assert!(line.contains("`serafd ca rotate`"), "{line}");
        // Expired counts too.
        assert!(summary.one_line(summary.not_after + 1).contains("warning"));
    }

    // L1: status reads the state kept at unseal and never decrypts the CA key again.
    #[test]
    fn status_reads_the_cached_state_and_seal_clears_it() {
        let store = store_without_ca();
        assert_eq!(cached(&store), Some(CaState::Missing));
        // A state nobody computed from the store shows that `status` only reads it.
        let note: Arc<dyn Any + Send + Sync> = Arc::new(CaState::Damaged("test state".into()));
        store.set_note(Some(note));
        assert_eq!(status_ca(&store), CaWire::Damaged("test state".into()));
        // Seal drops it; the status says nothing about the CA again.
        store.seal();
        assert_eq!(cached(&store), None);
        assert_eq!(dispatch(&store, kdf(), Request::Status).message, "ok");
        assert_eq!(status_ca(&store), CaWire::Unknown);
        // Unseal computes it again.
        let r = dispatch(
            &store,
            kdf(),
            Request::Unseal(zeroize::Zeroizing::new(PW.to_vec())),
        );
        assert_eq!(r.status, Status::Ok);
        assert_eq!(cached(&store), Some(CaState::Missing));
    }

    #[test]
    fn next_id_reads_no_key() {
        let store = store_without_ca();
        assert_eq!(next_id(&store).unwrap(), FIRST_CA_ID);
        let (record, key, _) = generate(7, now()).unwrap();
        store.put_ca(&record, &key).unwrap();
        assert_eq!(next_id(&store).unwrap(), 8);
        assert_eq!(store.ca_records().unwrap().len(), 1);
    }

    // I1: a second `init` is refused before any CA key is generated or stored.
    #[test]
    fn init_on_an_initialized_store_changes_nothing() {
        let store = store_without_ca();
        let key = RecoveryKey::generate().unwrap();
        let r = dispatch(
            &store,
            kdf(),
            Request::Init {
                passphrase: zeroize::Zeroizing::new(PW.to_vec()),
                recovery_key: zeroize::Zeroizing::new(
                    key.to_text().expose_secret().as_bytes().to_vec(),
                ),
            },
        );
        assert_eq!(r.status, Status::InvalidState);
        assert!(store.cas().unwrap().is_empty());
    }
}
