//! `ca replace`, the store side (ADR 0023, section 2): every CA and every certificate
//! record is deleted, active identities must enroll again, and a new CA is stored, in one
//! change of the access data. Nothing here decrypts a CA key, so it works when the active
//! CA's key is damaged.

use super::{
    AccessData, AccessError, CONTAINER, CaKey, CaRecord, CaRow, CaState, Done, IdentityStatus,
    MasterKey, Store, action, ca_key_context, hex, seal_value, wall_clock,
};
use crate::audit::AuditOutcome;
use crate::store::checkpoint;

use super::super::ca::{CaInvariant, CaReplaceOutcome, CaReplacePins, CaReplacePlan};

/// The most bytes of a CA certificate (as for `put_ca`).
pub(super) const MAX_CERT_BYTES: usize = 16_384;
/// The longest pin text accepted for the audit entry.
const MAX_PIN_CHARS: usize = 100;

/// The new highest number: the highest stored number plus one.
pub(super) fn next_ca_id(data: &AccessData) -> Result<u32, AccessError> {
    data.cas
        .keys()
        .max()
        .map_or(Some(1), |m| m.checked_add(1))
        .ok_or(AccessError::CaSetDamaged(CaInvariant::IdExhausted))
}

pub(super) fn pin_ok(pin: &str) -> bool {
    !pin.is_empty() && pin.len() <= MAX_PIN_CHARS && pin.bytes().all(|b| b.is_ascii_graphic())
}

fn plan_of(data: &AccessData, generation: u64) -> Result<CaReplacePlan, AccessError> {
    let mut identities: Vec<_> = data
        .identities
        .values()
        .filter(|i| i.status == IdentityStatus::Active && i.kind.has_certificate())
        .map(|i| i.name.clone())
        .collect();
    identities.sort();
    let unused_tokens = data
        .tokens
        .values()
        .filter(|t| t.used_at.is_none())
        .filter_map(|t| {
            data.identities
                .get(&t.identity_id)
                .map(|i| (i.name.clone(), hex(&t.id)))
        })
        .collect();
    Ok(CaReplacePlan {
        cas: data
            .cas
            .values()
            .map(|row| CaRecord {
                ca_id: row.ca_id,
                state: row.state,
                cert_der: row.cert_der.clone(),
                created_at: row.created_at,
            })
            .collect(),
        next_ca_id: next_ca_id(data)?,
        identities_to_enroll_again: identities,
        unused_tokens,
        certificates: u32::try_from(data.certs.len()).unwrap_or(u32::MAX),
        generation,
    })
}

impl Store {
    /// What [`Store::ca_replace`] would do now, without writing anything and without any
    /// secret: the CA rows, the number the new CA needs, the identities that must enroll
    /// again, the unused tokens that are deleted and the generation.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] while sealed, [`AccessError::AccessIntegrity`] unless the
    /// access data is verified, and [`AccessError::NoCa`] if there is no CA row.
    pub fn ca_replace_plan(&self) -> Result<CaReplacePlan, AccessError> {
        self.with_unsealed_as(|_mk, _conn| {
            let snap = self.ready()?;
            if snap.data.cas.is_empty() {
                return Err(AccessError::NoCa);
            }
            plan_of(&snap.data, snap.generation)
        })
    }

    /// Replaces every CA with `new` (ADR 0023, section 2). In one change: all CA rows and
    /// all certificate records are deleted, active identities become pending (revoked and
    /// pending ones stay, and so do jobs and all rules), unused enrollment tokens are deleted (used
    /// ones stay), the new CA is stored as the active one, the generation goes up by one,
    /// and the audit log gets one `ca.replace` entry with the old numbers and pins, the new
    /// number and pin, and the counts. After the commit the write-ahead log is truncated,
    /// so the old key ciphertext is not left in it.
    ///
    /// `planned_ids` are the CA numbers [`Store::ca_replace_plan`] showed; `new.ca_id` must
    /// be one above the highest of them. `pins` are the pins of the old and new CA
    /// certificates for the audit entry; the store holds certificates as opaque bytes, so
    /// the caller computes them. No old key is decrypted.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] while sealed, [`AccessError::AccessIntegrity`] unless the
    /// access data is verified, [`AccessError::NoCa`] without a CA row,
    /// [`AccessError::CaPlanChanged`] if the stored numbers are not `planned_ids`, or the
    /// new number is not the highest plus one, [`AccessError::CaReplaceRequestInvalid`] for a
    /// new CA that is not an active, non-empty record, or pins that do not fit, and
    /// [`AccessError::CaSetDamaged`] if the CA numbers are used up.
    pub fn ca_replace(
        &self,
        new: &CaRecord,
        key: &CaKey,
        planned_ids: &[u32],
        pins: &CaReplacePins,
    ) -> Result<CaReplaceOutcome, AccessError> {
        if new.ca_id == 0
            || new.state != CaState::Active
            || new.cert_der.is_empty()
            || new.cert_der.len() > MAX_CERT_BYTES
            || key.as_bytes().is_empty()
            || !pin_ok(&pins.new)
            || pins.old.iter().any(|(_, p)| !pin_ok(p))
        {
            return Err(AccessError::CaReplaceRequestInvalid);
        }
        self.with_unsealed_as(|mk, conn| {
            let blob = seal_value(mk, &ca_key_context(new.ca_id), key.as_bytes())?;
            let now = wall_clock();
            let outcome = self.replace_change(mk, conn, now, new, blob, planned_ids, pins)?;
            // The deleted key ciphertext may still sit in the write-ahead log.
            checkpoint(conn);
            Ok(outcome)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn replace_change(
        &self,
        mk: &MasterKey,
        conn: &mut rusqlite::Connection,
        now: i64,
        new: &CaRecord,
        blob: Vec<u8>,
        planned_ids: &[u32],
        pins: &CaReplacePins,
    ) -> Result<CaReplaceOutcome, AccessError> {
        let generation_before = self.ready()?.generation;
        self.change(mk, conn, now, |data| {
            if data.cas.is_empty() {
                return Err(AccessError::NoCa);
            }
            let old_ids: Vec<u32> = data.cas.keys().copied().collect();
            let mut planned = planned_ids.to_vec();
            planned.sort_unstable();
            planned.dedup();
            let mut pinned: Vec<u32> = pins.old.iter().map(|(id, _)| *id).collect();
            pinned.sort_unstable();
            if planned != old_ids || pinned != old_ids || new.ca_id != next_ca_id(data)? {
                return Err(AccessError::CaPlanChanged);
            }

            let certificates_deleted = u32::try_from(data.certs.len()).unwrap_or(u32::MAX);
            data.certs.clear();
            data.cas.clear();
            let mut identities_reset = 0_u32;
            for identity in data.identities.values_mut() {
                // A job has no certificate, so a new CA changes nothing for it, and it could not
                // enroll again.
                if identity.status == IdentityStatus::Active && identity.kind.has_certificate() {
                    identity.status = IdentityStatus::Pending;
                    identities_reset = identities_reset.saturating_add(1);
                }
            }
            let tokens_before = data.tokens.len();
            data.tokens.retain(|_, t| t.used_at.is_some());
            let tokens_deleted =
                u32::try_from(tokens_before - data.tokens.len()).unwrap_or(u32::MAX);
            data.cas.insert(
                new.ca_id,
                CaRow {
                    ca_id: new.ca_id,
                    state: CaState::Active,
                    cert_der: new.cert_der.clone(),
                    key_blob: blob,
                    created_at: new.created_at,
                },
            );

            let mut old = pins.old.clone();
            old.sort_unstable();
            let old_text = old
                .iter()
                .map(|(id, pin)| format!("ca {id} {pin}"))
                .collect::<Vec<_>>()
                .join(", ");
            Ok(Done {
                suffix: String::new(),
                value: CaReplaceOutcome {
                    generation: generation_before + 1,
                    old_ca_ids: old_ids,
                    new_ca_id: new.ca_id,
                    identities_reset,
                    certificates_deleted,
                    tokens_deleted,
                },
                actor: CONTAINER.to_owned(),
                action: action::CA_REPLACE,
                outcome: AuditOutcome::Success,
                detail: format!(
                    "replaced [{old_text}] with ca {} {}; {identities_reset} {} set to pending, {certificates_deleted} certificate records and {tokens_deleted} unused tokens deleted",
                    new.ca_id,
                    pins.new,
                    if identities_reset == 1 {
                        "identity"
                    } else {
                        "identities"
                    }
                ),
                subject: None,
            })
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::net::SocketAddr;
    use std::path::Path;

    use seraf_core::{IdentityKind, IdentityName};

    use super::super::super::ca::ca_certificate_fingerprint;
    use super::super::super::integrity::{AccessKey, ca_mac};
    use super::super::super::snapshot::load;
    use super::super::super::{
        AccessStatus, AuthFailure, CaInvariant, PresentedCertificate, Table,
    };
    use super::*;
    use crate::access::NewCertificate;
    use crate::audit::AuditOutcome;
    use crate::error::StoreError;
    use crate::kdf::KdfParams;
    use crate::passphrase::Passphrase;
    use crate::recovery::RecoveryKey;

    const T0: i64 = 1_800_000_000;

    fn pass() -> Passphrase {
        Passphrase::from_bytes(b"correct horse battery staple").unwrap()
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:4000".parse().unwrap()
    }

    fn name(s: &str) -> IdentityName {
        IdentityName::new(s).unwrap()
    }

    fn file_store(path: &Path) -> Store {
        let store = Store::open(path).unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        store
    }

    fn reopen(path: &Path) -> Store {
        let store = Store::open(path).unwrap();
        store.unseal(&pass()).unwrap();
        store
    }

    fn der(id: u32) -> Vec<u8> {
        vec![0x30, 0x03, id.to_le_bytes()[0]]
    }

    fn add_ca(store: &Store, id: u32, state: CaState) {
        let record = CaRecord {
            ca_id: id,
            state,
            cert_der: der(id),
            created_at: T0,
        };
        let key = CaKey::new(vec![0xa0 + id.to_le_bytes()[0]; 64]);
        if state == CaState::Next {
            // Only a rotate makes a next CA.
            let ids: Vec<u32> = store
                .ca_records()
                .unwrap()
                .iter()
                .map(|c| c.ca_id)
                .collect();
            let pins = crate::CaReplacePins {
                old: ids.iter().map(|i| (*i, format!("sha256:{i}"))).collect(),
                new: format!("sha256:{id}"),
            };
            store.ca_rotate(&record, &key, &ids, &pins).unwrap();
        } else {
            store.put_ca(&record, &key).unwrap();
        }
    }

    /// Edits the stored CA rows as the change path would, bypassing its refusals.
    fn force(store: &Store, edit: impl FnOnce(&mut AccessData)) {
        store
            .with_unsealed_as::<_, AccessError>(|mk, conn| {
                store.change(mk, conn, T0, |data| {
                    edit(data);
                    Ok(Done {
                        suffix: String::new(),
                        value: (),
                        actor: CONTAINER.to_owned(),
                        action: action::CA_CREATE,
                        outcome: AuditOutcome::Success,
                        detail: "test".to_owned(),
                        subject: None,
                    })
                })
            })
            .unwrap();
    }

    /// CA 1 retired (no key), CA 2 active: the state after an activation.
    fn retire_first(store: &Store) {
        force(store, |data| {
            let one = data.cas.get_mut(&1).unwrap();
            one.state = CaState::Retired;
            one.key_blob = Vec::new();
            data.cas.get_mut(&2).unwrap().state = CaState::Active;
        });
    }

    fn enroll(store: &Store, who: &str, serial: u8, ca_id: u32) -> crate::access::IdentityInfo {
        if store
            .list_identities()
            .unwrap()
            .iter()
            .all(|i| i.name != name(who))
        {
            store
                .create_identity(&name(who), IdentityKind::Runner)
                .unwrap();
        }
        store
            .put_enrollment_token(
                &name(who),
                [serial; 10],
                &[9; 32],
                IdentityKind::Runner,
                T0,
                T0 + 900,
            )
            .unwrap();
        store
            .complete_enrollment(
                [serial; 10],
                &NewCertificate {
                    serial: [serial; 16],
                    ca_id,
                    issued_at: T0,
                    not_after: T0 + 86_400,
                },
                T0,
                peer(),
            )
            .unwrap()
    }

    fn pins() -> CaReplacePins {
        CaReplacePins {
            old: vec![(1, "sha256:a".to_owned())],
            new: "sha256:b".to_owned(),
        }
    }

    #[test]
    fn replace_works_when_the_active_key_does_not_decrypt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = file_store(&path);
        add_ca(&store, 1, CaState::Active);
        enroll(&store, "r1", 1, 1);
        // The key blob is garbage, and the rows carry valid MACs: the data verifies.
        store
            .with_unsealed(|mk, conn| {
                let key = AccessKey::derive(mk)?;
                let mut loaded = load(conn, &key)?;
                let row = loaded.data.cas.get_mut(&1).unwrap();
                row.key_blob = vec![1; 60];
                let mac = ca_mac(&key, row)?;
                conn.execute(
                    "UPDATE certificate_authorities SET key_blob = ?1, mac = ?2 WHERE ca_id = 1",
                    rusqlite::params![vec![1_u8; 60], mac.as_slice()],
                )?;
                let tx = conn.transaction()?;
                let generation = loaded.report.generation.unwrap();
                let set =
                    crate::access::integrity::set_mac(&key, generation, &loaded.data.macs(&key)?)?;
                crate::access::snapshot::write_integrity(&tx, generation, &set, T0)?;
                tx.commit()?;
                Ok(())
            })
            .unwrap();
        drop(store);
        let store = reopen(&path);
        assert!(matches!(
            store.access_status(),
            AccessStatus::Verified { .. }
        ));
        assert!(matches!(
            store.cas(),
            Err(AccessError::Store(StoreError::Integrity))
        ));
        let plan = store.ca_replace_plan().unwrap();
        assert_eq!(plan.next_ca_id, 2);
        let outcome = store
            .ca_replace(
                &CaRecord {
                    ca_id: 2,
                    state: CaState::Active,
                    cert_der: der(2),
                    created_at: T0,
                },
                &CaKey::new(vec![0xb2; 64]),
                &[1],
                &pins(),
            )
            .unwrap();
        assert_eq!(outcome.identities_reset, 1);
        assert_eq!(store.cas().unwrap()[0].0.ca_id, 2);
        drop(store);
        assert!(reopen(&path).verify_access().unwrap().is_ok());
    }

    #[test]
    fn a_retired_ca_loads_without_a_key_and_rekey_skips_it() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        add_ca(&store, 1, CaState::Active);
        add_ca(&store, 2, CaState::Next);
        retire_first(&store);
        // Loading decrypts the active key only; the retired CA gives its certificate.
        let cas = store.cas().unwrap();
        assert_eq!(cas.len(), 1);
        assert_eq!((cas[0].0.ca_id, cas[0].0.state), (2, CaState::Active));
        let records = store.ca_records().unwrap();
        assert_eq!(
            records
                .iter()
                .map(|r| (r.ca_id, r.state))
                .collect::<Vec<_>>(),
            [(1, CaState::Retired), (2, CaState::Active)]
        );
        // The rekey plan counts one key; the rekey re-seals it and leaves the empty blob.
        assert_eq!(store.rekey_plan().unwrap().ca_keys, 1);
        let new_pass = Passphrase::from_bytes(b"another correct horse battery").unwrap();
        let outcome = store
            .rekey(
                &pass(),
                &new_pass,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        assert_eq!(outcome.ca_keys, 1);
        assert!(store.verify_access().unwrap().is_ok());
        assert_eq!(store.cas().unwrap()[0].1.as_bytes(), [0xa2; 64].as_slice());
        let blob_len: i64 = store.with_conn_raw(|c| {
            c.query_row(
                "SELECT length(key_blob) FROM certificate_authorities WHERE ca_id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap()
        });
        assert_eq!(blob_len, 0);
    }

    #[test]
    fn a_ca_key_that_does_not_decrypt_is_a_rekey_blocker() {
        // Accepting damaged CA rows is refused, so the damage is written with valid MACs.
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        add_ca(&store, 1, CaState::Active);
        add_ca(&store, 2, CaState::Next);
        force(&store, |d| {
            d.cas.get_mut(&2).unwrap().key_blob = vec![0; 120];
        });
        let plan = store.rekey_plan().unwrap();
        assert_eq!(plan.blockers, vec![crate::RekeyBlocker::CaKey { ca_id: 2 }]);
        let new_pass = Passphrase::from_bytes(b"another correct horse battery").unwrap();
        let err = store
            .rekey(
                &pass(),
                &new_pass,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::RekeyRefused(crate::RekeyBlocker::CaKey { ca_id: 2 })
        ));
        assert!(store.cas().is_err());
    }

    #[test]
    fn a_stored_set_that_breaks_a_rule_is_damaged() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        add_ca(&store, 1, CaState::Active);
        add_ca(&store, 2, CaState::Next);
        let damaged = |expected: CaInvariant| {
            assert!(
                matches!(store.cas(), Err(AccessError::CaSetDamaged(i)) if i == expected),
                "expected {expected:?}"
            );
        };
        // A retired CA that holds a key.
        force(&store, |d| {
            d.cas.get_mut(&2).unwrap().state = CaState::Retired;
        });
        damaged(CaInvariant::KeyState);
        // Two retired.
        force(&store, |d| {
            let one = d.cas.get_mut(&1).unwrap();
            one.state = CaState::Retired;
            one.key_blob = Vec::new();
            d.cas.get_mut(&2).unwrap().key_blob = Vec::new();
        });
        damaged(CaInvariant::SecondRetired);
        // No active CA.
        force(&store, |d| {
            d.cas.remove(&2);
        });
        damaged(CaInvariant::NoActive);
        // Active without a key.
        force(&store, |d| {
            let one = d.cas.get_mut(&1).unwrap();
            one.state = CaState::Active;
        });
        damaged(CaInvariant::KeyState);
        // Two next.
        force(&store, |d| {
            d.cas.clear();
            for id in [1, 2] {
                d.cas.insert(
                    id,
                    CaRow {
                        ca_id: id,
                        state: CaState::Next,
                        cert_der: der(id),
                        key_blob: vec![1; 40],
                        created_at: T0,
                    },
                );
            }
        });
        damaged(CaInvariant::SecondNext);
        // A damaged set can still be replaced, because nothing is decrypted.
        let plan = store.ca_replace_plan().unwrap();
        assert_eq!(plan.next_ca_id, 3);
        store
            .ca_replace(
                &CaRecord {
                    ca_id: 3,
                    state: CaState::Active,
                    cert_der: der(3),
                    created_at: T0,
                },
                &CaKey::new(vec![0xb3; 64]),
                &[1, 2],
                &CaReplacePins {
                    old: vec![(1, "p1".to_owned()), (2, "p2".to_owned())],
                    new: "p3".to_owned(),
                },
            )
            .unwrap();
        assert_eq!(store.cas().unwrap().len(), 1);
    }

    #[test]
    fn a_certificate_of_a_retired_ca_cannot_ride_on_a_record_of_the_new_one() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        add_ca(&store, 1, CaState::Active);
        add_ca(&store, 2, CaState::Next);
        let first = enroll(&store, "r1", 1, 1);
        retire_first(&store);
        let second = enroll(&store, "r2", 2, 2);
        let present =
            |info: &crate::access::IdentityInfo, serial: u8, ca: u32| PresentedCertificate {
                identity: info.id,
                kind: info.kind,
                serial: [serial; 16],
                not_after: T0 + 86_400,
                issuer_fingerprint: ca_certificate_fingerprint(&der(ca)),
            };
        // Each record works with the certificate of its own CA.
        assert!(
            store
                .authenticate(&present(&first, 1, 1), T0 + 5, peer())
                .is_ok()
        );
        assert!(
            store
                .authenticate(&present(&second, 2, 2), T0 + 5, peer())
                .is_ok()
        );
        // A certificate of retired CA 1 that carries the serial of the record of CA 2.
        let refused = store
            .authenticate(&present(&second, 2, 1), T0 + 6, peer())
            .unwrap_err();
        assert!(matches!(
            refused,
            AccessError::Unauthenticated(AuthFailure::UnknownCertificate { .. })
        ));
        // And the other way round.
        assert!(
            store
                .authenticate(&present(&first, 1, 2), T0 + 6, peer())
                .is_err()
        );
    }

    #[test]
    fn accept_refuses_a_ca_row_that_differs_from_the_last_verified_set() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        add_ca(&store, 1, CaState::Active);
        // Someone writes a CA row with a valid MAC (they hold the master key or an older
        // copy) and moves the integrity row, behind the running server's back.
        store
            .with_unsealed(|mk, conn| {
                let key = AccessKey::derive(mk)?;
                let mut loaded = load(conn, &key)?;
                let row = loaded.data.cas.get_mut(&1).unwrap();
                row.cert_der = vec![0x30, 0x03, 0xee];
                let mac = ca_mac(&key, row)?;
                conn.execute(
                    "UPDATE certificate_authorities SET cert_der = ?1, mac = ?2 WHERE ca_id = 1",
                    rusqlite::params![vec![0x30_u8, 0x03, 0xee], mac.as_slice()],
                )?;
                conn.execute(
                    "UPDATE access_integrity SET generation = generation + 1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        // The next change notices, and the server stops using the data.
        assert!(matches!(
            store.create_identity(&name("r1"), IdentityKind::Runner),
            Err(AccessError::AccessIntegrity)
        ));
        let AccessStatus::Failed(report) = store.access_status() else {
            panic!("expected a failed check");
        };
        assert!(
            report
                .failed_rows
                .iter()
                .all(|(t, _)| *t != Table::CertificateAuthorities)
        );
        assert!(
            report
                .differences_from_memory
                .iter()
                .flatten()
                .any(|d| d.starts_with("certificate_authorities 1"))
        );
        let current = store.verify_access().unwrap();
        assert!(matches!(
            store.accept_access(current.generation.unwrap(), &current.fingerprint()),
            Err(AccessError::CaRowsChanged)
        ));
    }

    #[test]
    fn accept_refuses_a_retired_row_whose_certificate_changed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = file_store(&path);
        add_ca(&store, 1, CaState::Active);
        add_ca(&store, 2, CaState::Next);
        retire_first(&store);
        drop(store);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "UPDATE certificate_authorities SET cert_der = x'3003ee' WHERE ca_id = 1",
            [],
        )
        .unwrap();
        drop(conn);
        let store = reopen(&path);
        let AccessStatus::Failed(report) = store.access_status() else {
            panic!("expected a failed check");
        };
        assert!(matches!(
            store.accept_access(report.generation.unwrap(), &report.fingerprint()),
            Err(AccessError::CaRowsFailed)
        ));
    }

    /// Detects a non-CA tamper, then splices a CA row with a valid MAC (as someone holding
    /// the master key or an older copy could), and returns the store, failed.
    fn spliced_after_detection() -> Store {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        add_ca(&store, 1, CaState::Active);
        // A change that is not to a CA row: the integrity row moves behind the server.
        store
            .with_unsealed(|_, conn| {
                conn.execute(
                    "UPDATE access_integrity SET generation = generation + 1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            store.create_identity(&name("r1"), IdentityKind::Runner),
            Err(AccessError::AccessIntegrity)
        ));
        // Only now is the CA row changed, with a valid MAC.
        store
            .with_unsealed(|mk, conn| {
                let key = AccessKey::derive(mk)?;
                let mut loaded = load(conn, &key)?;
                let row = loaded.data.cas.get_mut(&1).unwrap();
                row.cert_der = vec![0x30, 0x03, 0xee];
                let mac = ca_mac(&key, row)?;
                conn.execute(
                    "UPDATE certificate_authorities SET cert_der = ?1, mac = ?2 WHERE ca_id = 1",
                    rusqlite::params![vec![0x30_u8, 0x03, 0xee], mac.as_slice()],
                )?;
                Ok(())
            })
            .unwrap();
        store
    }

    #[test]
    fn a_ca_row_changed_after_the_detection_is_not_accepted() {
        let store = spliced_after_detection();
        let report = store.verify_access().unwrap();
        assert!(report.failed_rows.is_empty(), "the spliced row verifies");
        assert!(matches!(
            store.accept_access(report.generation.unwrap(), &report.fingerprint()),
            Err(AccessError::CaRowsChanged)
        ));
        let text = AccessError::CaRowsChanged.to_string();
        assert!(text.contains("serafd access reset") && text.contains("serafd ca replace"));
    }

    #[test]
    fn reset_drops_a_ca_row_that_differs_from_the_last_verified_copy() {
        let store = spliced_after_detection();
        let outcome = store.reset_access().unwrap();
        assert_eq!(outcome.dropped_cas, [1]);
        assert_eq!(store.ca_records().unwrap(), vec![]);
        assert!(matches!(
            store.access_status(),
            AccessStatus::Verified { .. }
        ));
    }

    #[test]
    fn reset_drops_every_ca_when_what_is_left_breaks_a_rule() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        add_ca(&store, 1, CaState::Active);
        add_ca(&store, 2, CaState::Next);
        // The active CA's row fails its check; a next CA alone would break a rule.
        store
            .with_unsealed(|_, conn| {
                conn.execute(
                    "UPDATE certificate_authorities SET cert_der = X'00' WHERE ca_id = 1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let outcome = store.reset_access().unwrap();
        assert_eq!(outcome.dropped_cas, [1, 2]);
        assert_eq!(store.ca_records().unwrap(), vec![]);
        assert!(matches!(
            store.access_status(),
            AccessStatus::Verified { .. }
        ));
    }

    #[test]
    fn accept_refuses_a_stored_set_that_breaks_a_rule() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = file_store(&path);
        add_ca(&store, 1, CaState::Active);
        add_ca(&store, 2, CaState::Next);
        // Valid MACs, but a retired CA that holds a key.
        force(&store, |d| {
            d.cas.get_mut(&2).unwrap().state = CaState::Retired;
        });
        // Something else fails the check, so that accept is asked.
        store
            .with_unsealed(|_, conn| {
                conn.execute(
                    "UPDATE access_integrity SET generation = generation + 1",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        drop(store);
        let store = reopen(&path);
        let AccessStatus::Failed(report) = store.access_status() else {
            panic!("expected a failed check");
        };
        assert_eq!(report.failed_rows, vec![]);
        assert!(matches!(
            store.accept_access(report.generation.unwrap(), &report.fingerprint()),
            Err(AccessError::CaSetDamaged(CaInvariant::KeyState))
        ));
        assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    }

    #[test]
    fn rekey_decides_by_key_presence() {
        for damage in 0..2 {
            let store = Store::open_in_memory().unwrap();
            store
                .initialize(
                    &pass(),
                    &RecoveryKey::generate().unwrap(),
                    KdfParams::insecure_for_tests(),
                )
                .unwrap();
            add_ca(&store, 1, CaState::Active);
            add_ca(&store, 2, CaState::Next);
            if damage == 0 {
                // A next CA with an empty blob.
                force(&store, |d| d.cas.get_mut(&2).unwrap().key_blob = Vec::new());
            } else {
                // A retired CA with a key.
                force(&store, |d| {
                    d.cas.get_mut(&2).unwrap().state = CaState::Retired;
                });
            }
            assert_eq!(
                store.rekey_plan().unwrap().blockers,
                vec![crate::RekeyBlocker::CaSet]
            );
            let new_pass = Passphrase::from_bytes(b"another correct horse battery").unwrap();
            let err = store
                .rekey(
                    &pass(),
                    &new_pass,
                    &RecoveryKey::generate().unwrap(),
                    KdfParams::insecure_for_tests(),
                )
                .unwrap_err();
            assert!(matches!(
                err,
                StoreError::RekeyRefused(crate::RekeyBlocker::CaSet)
            ));
            assert!(err.to_string().contains("run `serafd ca show`"));
        }
    }

    #[test]
    fn put_ca_refuses_a_next_ca_and_writes_nothing() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        add_ca(&store, 1, CaState::Active);
        let before = store.ready().unwrap().generation;
        // A next CA is made by a rotate only, with whatever else is stored.
        let rec = CaRecord {
            ca_id: 2,
            state: CaState::Next,
            cert_der: der(2),
            created_at: T0,
        };
        let err = store.put_ca(&rec, &CaKey::new(vec![3; 64])).unwrap_err();
        assert!(matches!(err, AccessError::CaUseRotate));
        assert!(err.to_string().contains("run `serafd ca rotate`"));
        assert_eq!(store.ready().unwrap().generation, before);
        assert_eq!(store.ca_records().unwrap().len(), 1);
        assert!(
            store
                .audit_events(100)
                .unwrap()
                .iter()
                .all(|e| e.action != "ca.rotate")
        );
    }

    #[test]
    fn old_key_ciphertext_is_in_the_log_before_and_gone_after_without_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = file_store(&path);
        add_ca(&store, 1, CaState::Active);
        add_ca(&store, 2, CaState::Next);
        let blobs: Vec<Vec<u8>> = (1_i64..=2)
            .map(|id| {
                store.with_conn_raw(|c| {
                    c.query_row(
                        "SELECT key_blob FROM certificate_authorities WHERE ca_id = ?1",
                        [id],
                        |r| r.get(0),
                    )
                    .unwrap()
                })
            })
            .collect();
        let wal_path = format!("{}-wal", path.display());
        let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
        // Control: the writes so far are in the log, not yet in the main file.
        let wal = std::fs::read(&wal_path).unwrap();
        for blob in &blobs {
            assert!(find(&wal, &blob[8..40]) && find(&wal, &blob[49..]));
        }
        store
            .ca_replace(
                &CaRecord {
                    ca_id: 3,
                    state: CaState::Active,
                    cert_der: der(3),
                    created_at: T0,
                },
                &CaKey::new(vec![0xb3; 64]),
                &[1, 2],
                &CaReplacePins {
                    old: vec![(1, "p1".to_owned()), (2, "p2".to_owned())],
                    new: "p3".to_owned(),
                },
            )
            .unwrap();
        let wal = std::fs::read(&wal_path).unwrap_or_default();
        let file = std::fs::read(&path).unwrap();
        for blob in &blobs {
            for part in [&blob[8..40], &blob[49..]] {
                assert!(!find(&wal, part) && !find(&file, part));
            }
        }
    }
}
