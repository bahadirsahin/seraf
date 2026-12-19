//! The planned CA rollover, the store side (ADR 0023, section 1): `ca rotate` creates the
//! next CA, `ca activate` promotes it once the store is ready and destroys the old key. Each
//! is one change of the access data. The retired CA is deleted by the change path itself, at the first later change
//! (see `prune_retired_ca`). No CA key is ever returned or written to the audit log.

use std::collections::BTreeMap;

use seraf_core::IdentityName;

use super::ca_replace::{MAX_CERT_BYTES, next_ca_id, pin_ok};
use super::{
    AccessData, AccessError, CONTAINER, CaKey, CaRecord, CaRow, CaState, Done, MasterKey,
    RETENTION_SECS, Store, action, ca_key_context, check_ca_set, evaluate, hex, open_value, prune,
    prune_retired_ca, seal_value, wall_clock,
};
use crate::audit::AuditOutcome;
use crate::store::checkpoint;

use super::super::ca::{
    CaActivateOutcome, CaActivatePins, CaActivatePlan, CaBlocker, CaInvariant, CaNextView,
    CaReplacePins, CaRetiredView, CaRolloverView, CaRotateOutcome, CaRotatePlan, READY_MARGIN_SECS,
    next_ca_ready_by,
};

fn records_of(data: &AccessData) -> Vec<CaRecord> {
    data.cas
        .values()
        .map(|row| CaRecord {
            ca_id: row.ca_id,
            state: row.state,
            cert_der: row.cert_der.clone(),
            created_at: row.created_at,
        })
        .collect()
}

fn pins_match(ids: &[(u32, String)], data: &AccessData) -> bool {
    let mut pinned: Vec<u32> = ids.iter().map(|(id, _)| *id).collect();
    pinned.sort_unstable();
    ids.iter().all(|(_, p)| pin_ok(p)) && pinned == data.cas.keys().copied().collect::<Vec<_>>()
}

fn pin_text(pins: &[(u32, String)], id: u32) -> &str {
    pins.iter()
        .find(|(i, _)| *i == id)
        .map_or("", |(_, p)| p.as_str())
}

fn ids_match(data: &AccessData, planned_ids: &[u32]) -> bool {
    let mut planned = planned_ids.to_vec();
    planned.sort_unstable();
    planned.dedup();
    planned == data.cas.keys().copied().collect::<Vec<_>>()
}

fn of_state(data: &AccessData, state: CaState) -> Option<&CaRow> {
    data.cas.values().find(|c| c.state == state)
}

/// The key of `row` must decrypt under its number: a damaged CA must be replaced, not
/// rotated.
fn key_opens(mk: &MasterKey, row: &CaRow) -> Result<(), AccessError> {
    open_value(mk, &ca_key_context(row.ca_id), &row.key_blob)
        .map(|_| ())
        .map_err(|_| AccessError::CaSetDamaged(CaInvariant::KeyUnreadable))
}

/// The rules every rollover step starts from: there is a CA, the set keeps its rules, and
/// the active CA's key opens.
fn healthy_active<'a>(mk: &MasterKey, data: &'a AccessData) -> Result<&'a CaRow, AccessError> {
    if data.cas.is_empty() {
        return Err(AccessError::NoCa);
    }
    check_ca_set(&data.cas).map_err(AccessError::CaSetDamaged)?;
    let active =
        of_state(data, CaState::Active).ok_or(AccessError::CaSetDamaged(CaInvariant::NoActive))?;
    key_opens(mk, active)?;
    Ok(active)
}

/// When the retired CA is deleted at the latest: its last certificate record is pruned
/// [`RETENTION_SECS`] after that certificate ends.
fn retired_delete_after(data: &AccessData, retired: u32) -> Option<i64> {
    data.certs
        .values()
        .filter(|c| c.ca_id == retired)
        .map(|c| c.not_after.saturating_add(RETENTION_SECS))
        .max()
}

/// The retired CA that the change at `now` would delete: no record names it once the records
/// that ended long ago are pruned. A rotate deletes it in its own transaction, so a retired
/// CA that is already deletable never blocks it.
fn retired_deletable(data: &AccessData, now: i64) -> Option<u32> {
    let mut probe = data.clone();
    prune(&mut probe, now);
    prune_retired_ca(&mut probe, data)
}

fn rotate_checks(mk: &MasterKey, data: &AccessData, now: i64) -> Result<(), AccessError> {
    healthy_active(mk, data)?;
    if of_state(data, CaState::Next).is_some() {
        return Err(AccessError::CaRolloverInProgress);
    }
    if retired_deletable(data, now).is_some() {
        return Ok(());
    }
    if let Some(retired) = of_state(data, CaState::Retired) {
        return Err(AccessError::CaRetiredPresent {
            delete_after: retired_delete_after(data, retired.ca_id),
        });
    }
    Ok(())
}

/// The next CA and the active one, after the checks every activation starts from.
fn activate_checks<'a>(
    mk: &MasterKey,
    data: &'a AccessData,
) -> Result<(&'a CaRow, &'a CaRow), AccessError> {
    let active = healthy_active(mk, data)?;
    let next = of_state(data, CaState::Next).ok_or(AccessError::CaNoNext)?;
    key_opens(mk, next)?;
    Ok((active, next))
}

/// The identities that block an activation, and when they all stop at the latest.
struct Readiness {
    blocking: Vec<CaBlocker>,
    ready_by: Option<i64>,
}

/// A certificate blocks if the server would still accept it (`evaluate`, and it has not
/// ended) and it was issued before the rotate time plus [`READY_MARGIN_SECS`]. A certificate
/// issued later came with a bundle that holds the next CA.
fn readiness(data: &AccessData, next: &CaRow, now: i64) -> Readiness {
    let cutoff = next.created_at.saturating_add(READY_MARGIN_SECS);
    let mut by_name: BTreeMap<IdentityName, i64> = BTreeMap::new();
    for cert in data.certs.values() {
        if cert.issued_at >= cutoff || cert.not_after <= now {
            continue;
        }
        let Some(identity) = data.identities.get(&cert.identity_id) else {
            continue;
        };
        if evaluate(data, cert, identity, now).is_err() {
            continue;
        }
        by_name
            .entry(identity.name.clone())
            .and_modify(|t| *t = (*t).max(cert.not_after))
            .or_insert(cert.not_after);
    }
    let ready_by = by_name.values().copied().max();
    // While nothing is ready, the first hour after the rotate can still add old certificates.
    let ready_by = if by_name.is_empty() {
        ready_by
    } else {
        next_ca_ready_by(next.created_at, now, ready_by)
    };
    Readiness {
        blocking: by_name
            .into_iter()
            .map(|(identity, not_after)| CaBlocker {
                identity,
                not_after,
            })
            .collect(),
        ready_by,
    }
}

fn unused_tokens(data: &AccessData) -> Vec<(IdentityName, String)> {
    data.tokens
        .values()
        .filter(|t| t.used_at.is_none())
        .filter_map(|t| {
            data.identities
                .get(&t.identity_id)
                .map(|i| (i.name.clone(), hex(&t.id)))
        })
        .collect()
}

impl Store {
    /// What [`Store::ca_rotate`] would do now, without writing anything and without any
    /// secret. It refuses what a rotate would refuse, so the operator reads the reason
    /// before being asked to confirm. A retired CA that no record names any more is not a
    /// refusal: the rotate deletes it, and the plan says so.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] while sealed, [`AccessError::AccessIntegrity`] unless the
    /// access data is verified, [`AccessError::NoCa`] without a CA,
    /// [`AccessError::CaSetDamaged`] if the CA set breaks a rule or the active key does not
    /// decrypt, [`AccessError::CaRolloverInProgress`] with a next CA, and
    /// [`AccessError::CaRetiredPresent`] with a retired CA that a record still names.
    pub fn ca_rotate_plan(&self) -> Result<CaRotatePlan, AccessError> {
        self.with_unsealed_as(|mk, _conn| {
            let snap = self.ready()?;
            let now = wall_clock();
            rotate_checks(mk, &snap.data, now)?;
            Ok(CaRotatePlan {
                retired_to_delete: retired_deletable(&snap.data, now),
                cas: records_of(&snap.data),
                next_ca_id: next_ca_id(&snap.data)?,
                generation: snap.generation,
            })
        })
    }

    /// Stores `record` as the next CA (ADR 0023, section 1), in one change: the row (its key
    /// sealed under `lp8("ca-key") | ca_id`), the generation plus one, and the audit entry
    /// `ca.rotate`. The store takes the commit time itself and stores it as the CA's
    /// `created_at`, replacing whatever the caller put there: the readiness of the
    /// activation counts from it.
    ///
    /// `planned_ids` are the CA numbers [`Store::ca_rotate_plan`] showed; `record.ca_id` must
    /// be one above the highest of them. `pins` are the pins of the existing CAs (`old`, one
    /// for each planned number) and of the new CA (`new`), for the audit entry: the store
    /// holds certificates as opaque bytes, so the caller computes them.
    ///
    /// # Errors
    ///
    /// As [`Store::ca_rotate_plan`], plus [`AccessError::CaPlanChanged`] if the stored
    /// numbers are not `planned_ids` or the new number is not the highest plus one, and
    /// [`AccessError::CaRequestInvalid`] for a record that is not a next CA with a
    /// certificate and a key, or pins that do not fit.
    pub fn ca_rotate(
        &self,
        record: &CaRecord,
        key: &CaKey,
        planned_ids: &[u32],
        pins: &CaReplacePins,
    ) -> Result<CaRotateOutcome, AccessError> {
        if record.ca_id == 0
            || record.state != CaState::Next
            || record.cert_der.is_empty()
            || record.cert_der.len() > MAX_CERT_BYTES
            || key.as_bytes().is_empty()
            || !pin_ok(&pins.new)
            || pins.old.iter().any(|(_, p)| !pin_ok(p))
        {
            return Err(AccessError::CaRequestInvalid);
        }
        self.with_unsealed_as(|mk, conn| {
            let blob = seal_value(mk, &ca_key_context(record.ca_id), key.as_bytes())?;
            let now = wall_clock();
            let generation_before = self.ready()?.generation;
            self.change(mk, conn, now, |data| {
                rotate_checks(mk, data, now)?;
                if !ids_match(data, planned_ids)
                    || !pins_match(&pins.old, data)
                    || record.ca_id != next_ca_id(data)?
                {
                    return Err(AccessError::CaPlanChanged);
                }
                let active = of_state(data, CaState::Active).map_or(0, |c| c.ca_id);
                data.cas.insert(
                    record.ca_id,
                    CaRow {
                        ca_id: record.ca_id,
                        state: CaState::Next,
                        cert_der: record.cert_der.clone(),
                        key_blob: blob,
                        created_at: now,
                    },
                );
                Ok(Done {
                    suffix: String::new(),
                    value: CaRotateOutcome {
                        generation: generation_before + 1,
                        ca_id: record.ca_id,
                        rotated_at: now,
                    },
                    actor: CONTAINER.to_owned(),
                    action: action::CA_ROTATE,
                    outcome: AuditOutcome::Success,
                    detail: format!(
                        "ca {} {} created as the next CA; ca {active} {} stays active",
                        record.ca_id,
                        pins.new,
                        pin_text(&pins.old, active)
                    ),
                    subject: None,
                })
            })
        })
    }

    /// What [`Store::ca_activate`] would do at `now`, without writing and without any secret:
    /// whether the store is ready, which identities block it and the latest time they all
    /// stop, and the unused enrollment tokens that are kept (their holders need the new
    /// pin). A store that is not ready still has a plan; the activation refuses.
    ///
    /// # Errors
    ///
    /// [`AccessError::Sealed`] while sealed, [`AccessError::AccessIntegrity`] unless the
    /// access data is verified, [`AccessError::NoCa`] without a CA,
    /// [`AccessError::CaSetDamaged`] if the CA set breaks a rule or the active or next key
    /// does not decrypt, and [`AccessError::CaNoNext`] without a next CA.
    pub fn ca_activate_plan(&self, now: i64) -> Result<CaActivatePlan, AccessError> {
        self.with_unsealed_as(|mk, _conn| {
            let snap = self.ready()?;
            let (active, next) = activate_checks(mk, &snap.data)?;
            let ready = readiness(&snap.data, next, now);
            Ok(CaActivatePlan {
                cas: records_of(&snap.data),
                activate_ca_id: next.ca_id,
                retire_ca_id: active.ca_id,
                rotated_at: next.created_at,
                ready: ready.blocking.is_empty(),
                blocking: ready.blocking,
                ready_by: ready.ready_by,
                unused_tokens: unused_tokens(&snap.data),
                generation: snap.generation,
            })
        })
    }

    /// Activates the next CA at the wall clock (see `activate_at`).
    ///
    /// # Errors
    ///
    /// As [`Store::ca_activate_plan`], plus the refusals of the activation itself.
    pub fn ca_activate(
        &self,
        planned_ids: &[u32],
        pins: &CaActivatePins,
    ) -> Result<CaActivateOutcome, AccessError> {
        self.activate_at(planned_ids, pins, wall_clock())
    }

    /// [`Store::ca_activate`] at a time the caller chooses. Only for tests: a skewed `now`
    /// would pass the readiness check early and prune live records.
    ///
    /// # Errors
    ///
    /// As [`Store::ca_activate`].
    #[cfg(any(test, feature = "test-util"))]
    pub fn ca_activate_at(
        &self,
        planned_ids: &[u32],
        pins: &CaActivatePins,
        now: i64,
    ) -> Result<CaActivateOutcome, AccessError> {
        self.activate_at(planned_ids, pins, now)
    }

    /// Promotes the next CA (ADR 0023, section 1) in one change: the active CA becomes
    /// retired and **its key blob is replaced by an empty blob** (the key is destroyed), the
    /// next CA becomes active, the generation goes up by one, and the audit log gets
    /// `ca.activate`. Unused enrollment tokens are kept. After the
    /// commit the write-ahead log is truncated, so the old key ciphertext is not left in it.
    ///
    /// Readiness is checked again inside the transaction at `now`: no certificate that the
    /// server would still accept may have been issued before the rotate time plus one hour.
    /// There is no way to force it.
    ///
    /// `planned_ids` are the CA numbers [`Store::ca_activate_plan`] showed. `pins` has the pin
    /// of each of them, for the audit entry; the store checks them against the numbers.
    ///
    /// # Errors
    ///
    /// As [`Store::ca_activate_plan`], plus [`AccessError::CaPlanChanged`] if the stored
    /// numbers are not `planned_ids` or the pins do not fit, and [`AccessError::CaNotReady`] while an accepted
    /// certificate was issued too early (the plan lists them).
    fn activate_at(
        &self,
        planned_ids: &[u32],
        pins: &CaActivatePins,
        now: i64,
    ) -> Result<CaActivateOutcome, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let generation_before = self.ready()?.generation;
            let outcome = self.change(mk, conn, now, |data| {
                let (active, next) = activate_checks(mk, data)?;
                if !ids_match(data, planned_ids) || !pins_match(&pins.pins, data) {
                    return Err(AccessError::CaPlanChanged);
                }
                let (retire, activate) = (active.ca_id, next.ca_id);
                let ready = readiness(data, next, now);
                if !ready.blocking.is_empty() {
                    return Err(AccessError::CaNotReady {
                        blocking: u32::try_from(ready.blocking.len()).unwrap_or(u32::MAX),
                        ready_by: ready.ready_by,
                    });
                }
                let tokens_kept = unused_tokens(data).len();
                if let Some(a) = data.cas.get_mut(&retire) {
                    a.state = CaState::Retired;
                    a.key_blob = Vec::new();
                }
                if let Some(b) = data.cas.get_mut(&activate) {
                    b.state = CaState::Active;
                }
                Ok(Done {
                    suffix: String::new(),
                    value: CaActivateOutcome {
                        generation: generation_before + 1,
                        activated_ca_id: activate,
                        retired_ca_id: retire,
                    },
                    actor: CONTAINER.to_owned(),
                    action: action::CA_ACTIVATE,
                    outcome: AuditOutcome::Success,
                    detail: format!(
                        "ca {activate} {} activated; ca {retire} {} retired and its key destroyed; {tokens_kept} unused tokens kept",
                        pin_text(&pins.pins, activate),
                        pin_text(&pins.pins, retire)
                    ),
                    subject: None,
                })
            })?;
            // The destroyed key's ciphertext may still sit in the write-ahead log.
            checkpoint(conn);
            Ok(outcome)
        })
    }

    /// The rollover state for `status` and `ca show` at `now`: how ready the next CA is and
    /// when the retired CA stops being trusted and is deleted. It reads the stored rows
    /// only: no key is decrypted, so it works while a key is damaged.
    ///
    /// # Errors
    ///
    /// The usual refusals while sealed or after a failed integrity check.
    pub fn ca_rollover_view(&self, now: i64) -> Result<CaRolloverView, AccessError> {
        self.with_unsealed_as(|_mk, _conn| {
            let snap = self.ready()?;
            let data = &snap.data;
            let next = of_state(data, CaState::Next).map(|row| {
                let ready = readiness(data, row, now);
                CaNextView {
                    ca_id: row.ca_id,
                    ready: ready.blocking.is_empty(),
                    ready_by: ready.ready_by,
                    blocking: u32::try_from(ready.blocking.len()).unwrap_or(u32::MAX),
                }
            });
            let retired = of_state(data, CaState::Retired).map(|row| CaRetiredView {
                ca_id: row.ca_id,
                trusted_until: data
                    .certs
                    .values()
                    .filter(|c| c.ca_id == row.ca_id && c.not_after > now)
                    .filter(|c| {
                        data.identities
                            .get(&c.identity_id)
                            .is_some_and(|i| evaluate(data, c, i, now).is_ok())
                    })
                    .map(|c| c.not_after)
                    .max(),
                delete_after: retired_delete_after(data, row.ca_id),
            });
            Ok(CaRolloverView { next, retired })
        })
    }

    /// The numbers of the CAs that a certificate record names which the server would still
    /// accept at `now` (`evaluate`, and the certificate has not ended), sorted. A retired CA
    /// that is not in this list is not needed as a root for client certificates: it can
    /// leave the roots before its row is deleted. Nothing is decrypted.
    ///
    /// # Errors
    ///
    /// The usual refusals while sealed or after a failed integrity check.
    pub fn ca_ids_in_use(&self, now: i64) -> Result<Vec<u32>, AccessError> {
        self.with_unsealed_as(|_mk, _conn| {
            let snap = self.ready()?;
            let mut ids: Vec<u32> = snap
                .data
                .certs
                .values()
                .filter(|cert| cert.not_after > now)
                .filter(|cert| {
                    snap.data
                        .identities
                        .get(&cert.identity_id)
                        .is_some_and(|i| evaluate(&snap.data, cert, i, now).is_ok())
                })
                .map(|cert| cert.ca_id)
                .collect();
            ids.sort_unstable();
            ids.dedup();
            Ok(ids)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::path::Path;

    use seraf_core::IdentityKind;

    use super::super::super::NewCertificate;
    use super::super::super::integrity::{AccessKey, ca_mac, set_mac};
    use super::super::super::snapshot::{load, write_integrity};
    use super::*;
    use crate::error::StoreError;
    use crate::kdf::KdfParams;
    use crate::passphrase::Passphrase;
    use crate::recovery::RecoveryKey;

    const T0: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;

    fn pass() -> Passphrase {
        Passphrase::from_bytes(b"correct horse battery staple").unwrap()
    }

    fn open_new(path: Option<&Path>) -> Store {
        let store = match path {
            Some(p) => Store::open(p).unwrap(),
            None => Store::open_in_memory().unwrap(),
        };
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

    fn rp(old: &[u32], new: u32) -> CaReplacePins {
        CaReplacePins {
            old: old.iter().map(|i| (*i, format!("sha256:p{i}"))).collect(),
            new: format!("sha256:p{new}"),
        }
    }

    fn ap(ids: &[u32]) -> CaActivatePins {
        CaActivatePins {
            pins: ids.iter().map(|i| (*i, format!("sha256:p{i}"))).collect(),
        }
    }

    fn rec(id: u32, state: CaState) -> CaRecord {
        CaRecord {
            ca_id: id,
            state,
            cert_der: vec![0x30, 0x03, id.to_le_bytes()[0]],
            created_at: 1,
        }
    }

    fn key(id: u32) -> CaKey {
        CaKey::new(vec![0xa0 + id.to_le_bytes()[0]; 64])
    }

    /// CA 1 active with a runner whose only certificate (from CA 1) ended at `T0 + 20 days`,
    /// and CA 2 next. Returns a time at which an activation is ready.
    fn world(store: &Store) -> i64 {
        store.put_ca(&rec(1, CaState::Active), &key(1)).unwrap();
        let name = IdentityName::new("r1").unwrap();
        store.create_identity(&name, IdentityKind::Runner).unwrap();
        let now = wall_clock();
        store
            .put_enrollment_token(
                &name,
                [1; 10],
                &[9; 32],
                IdentityKind::Runner,
                now,
                now + 900,
            )
            .unwrap();
        store
            .complete_enrollment(
                [1; 10],
                &NewCertificate {
                    serial: [1; 16],
                    ca_id: 1,
                    issued_at: now - DAY,
                    not_after: now + 20 * DAY,
                },
                now,
                "127.0.0.1:4000".parse().unwrap(),
            )
            .unwrap();
        store
            .ca_rotate(&rec(2, CaState::Next), &key(2), &[1], &rp(&[1], 2))
            .unwrap();
        // Ready once the certificate has ended; it is not pruned for another 7 days.
        now + 20 * DAY
    }

    /// Writes `blob` and a valid MAC to CA `id`: only the context binding can catch it.
    fn write_blob(store: &Store, id: u32, blob: &[u8]) {
        store
            .with_unsealed(|mk, conn| {
                let key = AccessKey::derive(mk)?;
                let mut loaded = load(conn, &key)?;
                let row = loaded.data.cas.get_mut(&id).unwrap();
                row.key_blob = blob.to_vec();
                let mac = ca_mac(&key, row)?;
                conn.execute(
                    "UPDATE certificate_authorities SET key_blob = ?1, mac = ?2 WHERE ca_id = ?3",
                    rusqlite::params![blob, mac.as_slice(), id],
                )?;
                let tx = conn.transaction()?;
                let generation = loaded.report.generation.unwrap();
                let set = set_mac(&key, generation, &loaded.data.macs(&key)?)?;
                write_integrity(&tx, generation, &set, T0)?;
                tx.commit()?;
                Ok(())
            })
            .unwrap();
    }

    fn blob(store: &Store, id: u32) -> Vec<u8> {
        store.with_conn_raw(|c| {
            c.query_row(
                "SELECT key_blob FROM certificate_authorities WHERE ca_id = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap()
        })
    }

    fn generation_of(store: &Store) -> u64 {
        store.ready().unwrap().generation
    }

    fn actions(store: &Store, action: &str) -> usize {
        store
            .audit_events(1000)
            .unwrap()
            .iter()
            .filter(|e| e.action == action)
            .count()
    }

    #[test]
    fn activate_is_atomic_under_a_fault_at_each_step() {
        let faults = [
            (
                "retire the active CA",
                "CREATE TRIGGER fault BEFORE UPDATE ON certificate_authorities \
                 WHEN NEW.state = 3 BEGIN SELECT RAISE(ABORT, 'fault'); END;",
            ),
            (
                "promote the next CA",
                "CREATE TRIGGER fault BEFORE UPDATE ON certificate_authorities \
                 WHEN NEW.state = 1 BEGIN SELECT RAISE(ABORT, 'fault'); END;",
            ),
            (
                "write the generation and the set MAC",
                "CREATE TRIGGER fault BEFORE UPDATE ON access_integrity \
                 BEGIN SELECT RAISE(ABORT, 'fault'); END;",
            ),
            (
                "write the audit entry",
                "CREATE TRIGGER fault BEFORE INSERT ON audit_log \
                 WHEN NEW.action = 'ca.activate' BEGIN SELECT RAISE(ABORT, 'fault'); END;",
            ),
        ];
        for (step, trigger) in faults {
            let store = open_new(None);
            let ready = world(&store);
            let (before, rows, key_before) = (
                generation_of(&store),
                store.ca_records().unwrap(),
                blob(&store, 1),
            );
            assert_ne!(key_before.len(), 0);
            store.with_conn_raw(|c| c.execute_batch(trigger).unwrap());
            assert!(
                store.ca_activate_at(&[1, 2], &ap(&[1, 2]), ready).is_err(),
                "{step}: the fault must stop the activation"
            );
            // Nothing changed, in memory or in the file, and the key is still there.
            assert_eq!(generation_of(&store), before, "{step}");
            assert_eq!(store.ca_records().unwrap(), rows, "{step}");
            assert_eq!(store.cas().unwrap().len(), 2, "{step}");
            assert_eq!(blob(&store, 1), key_before, "{step}");
            assert_eq!(actions(&store, "ca.activate"), 0, "{step}");
            assert!(store.verify_access().unwrap().is_ok(), "{step}");
            // Without the fault the same activation works, in one generation.
            store.with_conn_raw(|c| c.execute_batch("DROP TRIGGER fault;").unwrap());
            let outcome = store.ca_activate_at(&[1, 2], &ap(&[1, 2]), ready).unwrap();
            assert_eq!(outcome.generation, before + 1, "{step}");
            assert!(blob(&store, 1).is_empty(), "{step}");
            assert_eq!(actions(&store, "ca.activate"), 1, "{step}");
            assert!(store.verify_access().unwrap().is_ok(), "{step}");
        }
    }

    #[test]
    fn a_fault_while_deleting_the_retired_ca_rolls_back_the_change() {
        let store = open_new(None);
        store.put_ca(&rec(1, CaState::Active), &key(1)).unwrap();
        store
            .ca_rotate(&rec(2, CaState::Next), &key(2), &[1], &rp(&[1], 2))
            .unwrap();
        // No record names CA 1: the first change after the activation deletes it.
        store.ca_activate_at(&[1, 2], &ap(&[1, 2]), T0).unwrap();
        assert_eq!(store.ca_records().unwrap().len(), 2);
        let before = generation_of(&store);
        store.with_conn_raw(|c| {
            c.execute_batch(
                "CREATE TRIGGER fault BEFORE INSERT ON audit_log WHEN NEW.action = 'ca.delete' \
                 BEGIN SELECT RAISE(ABORT, 'fault'); END;",
            )
            .unwrap();
        });
        let name = IdentityName::new("r1").unwrap();
        assert!(store.create_identity(&name, IdentityKind::Runner).is_err());
        assert_eq!(generation_of(&store), before);
        assert_eq!(store.ca_records().unwrap().len(), 2);
        assert_eq!(store.list_identities().unwrap().len(), 0);
        store.with_conn_raw(|c| c.execute_batch("DROP TRIGGER fault;").unwrap());
        store.create_identity(&name, IdentityKind::Runner).unwrap();
        assert_eq!(store.ca_records().unwrap().len(), 1);
        assert_eq!(actions(&store, "ca.delete"), 1);
    }

    #[test]
    fn the_rollover_view_reads_the_rows_without_a_key() {
        let store = open_new(None);
        let ready = world(&store);
        let view = store.ca_rollover_view(wall_clock()).unwrap();
        let next = view.next.unwrap();
        assert_eq!((next.ca_id, next.ready, next.blocking), (2, false, 1));
        assert!(next.ready_by.is_some());
        assert!(view.retired.is_none());
        // Once the certificate has ended the store is ready, and after activation CA 1 is
        // retired: its last record ends the trust and, after the retention, the row.
        let view = store.ca_rollover_view(ready).unwrap();
        assert!(view.next.unwrap().ready);
        store.ca_activate_at(&[1, 2], &ap(&[1, 2]), ready).unwrap();
        let view = store.ca_rollover_view(ready - DAY).unwrap();
        let retired = view.retired.unwrap();
        assert_eq!(retired.ca_id, 1);
        assert!(retired.trusted_until.is_some());
        assert!(retired.delete_after.unwrap() > retired.trusted_until.unwrap());
        let later = store.ca_rollover_view(ready + DAY).unwrap();
        assert!(later.retired.unwrap().trusted_until.is_none());
        assert!(later.next.is_none());
    }

    #[test]
    fn a_damaged_active_key_blocks_rotate_and_activate() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = open_new(Some(&path));
        store.put_ca(&rec(1, CaState::Active), &key(1)).unwrap();
        // Garbage with a valid MAC: the access data verifies, but the key does not open.
        write_blob(&store, 1, &[1; 60]);
        drop(store);
        let store = reopen(&path);
        for e in [
            store.ca_rotate_plan().unwrap_err(),
            store
                .ca_rotate(&rec(2, CaState::Next), &key(2), &[1], &rp(&[1], 2))
                .unwrap_err(),
        ] {
            assert!(
                matches!(e, AccessError::CaSetDamaged(CaInvariant::KeyUnreadable)),
                "{e:?}"
            );
            assert!(e.to_string().contains("serafd ca replace"));
        }
        assert_eq!(store.ca_records().unwrap().len(), 1);

        // The same with a next CA that cannot be opened: activation refuses.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = open_new(Some(&path));
        store.put_ca(&rec(1, CaState::Active), &key(1)).unwrap();
        store
            .ca_rotate(&rec(2, CaState::Next), &key(2), &[1], &rp(&[1], 2))
            .unwrap();
        write_blob(&store, 2, &[1; 60]);
        drop(store);
        let store = reopen(&path);
        assert!(matches!(
            store.ca_activate_plan(T0),
            Err(AccessError::CaSetDamaged(CaInvariant::KeyUnreadable))
        ));
        assert!(matches!(
            store.ca_activate_at(&[1, 2], &ap(&[1, 2]), T0),
            Err(AccessError::CaSetDamaged(CaInvariant::KeyUnreadable))
        ));
        assert_eq!(store.ca_records().unwrap()[1].state, CaState::Next);
    }

    #[test]
    fn the_blob_of_ca_2_moved_into_ca_3_with_a_valid_mac_does_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = open_new(Some(&path));
        store.put_ca(&rec(1, CaState::Active), &key(1)).unwrap();
        store
            .ca_rotate(&rec(2, CaState::Next), &key(2), &[1], &rp(&[1], 2))
            .unwrap();
        store.ca_activate_at(&[1, 2], &ap(&[1, 2]), T0).unwrap();
        let name = IdentityName::new("x").unwrap();
        store.create_identity(&name, IdentityKind::Runner).unwrap();
        store
            .ca_rotate(&rec(3, CaState::Next), &key(3), &[2], &rp(&[2], 3))
            .unwrap();
        let moved = blob(&store, 2);
        write_blob(&store, 3, &moved);
        drop(store);
        // The row MACs verify. The key is bound to the number it was sealed for.
        let store = reopen(&path);
        assert!(store.verify_access().unwrap().is_ok());
        assert!(matches!(
            store.cas(),
            Err(AccessError::Store(StoreError::Integrity))
        ));
        assert!(matches!(
            store.ca_activate_plan(T0),
            Err(AccessError::CaSetDamaged(CaInvariant::KeyUnreadable))
        ));
    }

    #[test]
    fn an_active_ca_without_a_key_is_damaged() {
        // The invariants hold on load: an active CA with an empty blob stops the rollover.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        let store = open_new(Some(&path));
        store.put_ca(&rec(1, CaState::Active), &key(1)).unwrap();
        write_blob(&store, 1, &[]);
        drop(store);
        let store = reopen(&path);
        assert!(matches!(
            store.ca_rotate_plan(),
            Err(AccessError::CaSetDamaged(CaInvariant::KeyState))
        ));
    }

    #[test]
    fn a_certificate_issued_at_the_cutoff_second_is_not_a_blocker() {
        // `readiness` itself: issued at the cutoff does not block, one second before does.
        let store = open_new(None);
        let ready = world(&store);
        let created = store
            .ca_records()
            .unwrap()
            .iter()
            .find(|c| c.state == CaState::Next)
            .unwrap()
            .created_at;
        let snap = store.ready().unwrap();
        let next = snap.data.cas.get(&2).unwrap();
        assert_eq!(next.created_at, created);
        let mut data = snap.data.clone();
        let serial = *data.certs.keys().next().unwrap();
        for (issued, blocks) in [
            (created + READY_MARGIN_SECS - 1, true),
            (created + READY_MARGIN_SECS, false),
        ] {
            let cert = data.certs.get_mut(&serial).unwrap();
            cert.issued_at = issued;
            cert.not_after = ready + DAY;
            assert_eq!(
                !readiness(&data, next, ready).blocking.is_empty(),
                blocks,
                "issued at {issued}"
            );
        }
    }

    #[test]
    fn the_longest_certificate_lifetime_covers_every_kind_of_certificate() {
        use seraf_pki::{PERSONAL_CERT_LIFETIME, RUNNER_CERT_LIFETIME};
        let longest = i64::try_from(
            PERSONAL_CERT_LIFETIME
                .as_secs()
                .max(RUNNER_CERT_LIFETIME.as_secs()),
        )
        .unwrap();
        assert_eq!(longest, 30 * DAY);
        // The time of the first hour is built from that lifetime.
        assert_eq!(
            next_ca_ready_by(0, 0, None),
            Some(READY_MARGIN_SECS + longest)
        );
    }

    #[test]
    fn the_ready_time_is_the_later_one_during_the_first_hour_and_only_ready_by_after() {
        let (rotated, late, early) = (1_000_000_i64, 1_000_000 + 40 * 86_400, 1_000_000 + 86_400);
        let latest = rotated + READY_MARGIN_SECS + 30 * 86_400;
        // Before the hour is over: the later of `ready_by` and the end of a certificate
        // issued in the hour, whatever `ready_by` is.
        for now in [rotated, rotated + READY_MARGIN_SECS - 1] {
            assert_eq!(next_ca_ready_by(rotated, now, Some(early)), Some(latest));
            assert_eq!(next_ca_ready_by(rotated, now, Some(late)), Some(late));
            assert_eq!(next_ca_ready_by(rotated, now, None), Some(latest));
        }
        // At the end of the hour and after, `ready_by` alone.
        for now in [rotated + READY_MARGIN_SECS, rotated + READY_MARGIN_SECS + 1] {
            assert_eq!(next_ca_ready_by(rotated, now, Some(early)), Some(early));
            assert_eq!(next_ca_ready_by(rotated, now, None), None);
        }
    }

    #[test]
    fn plan_and_view_show_the_same_time_in_the_first_hour_and_ready_by_after_it() {
        let store = open_new(None);
        world(&store);
        let snap = store.ready().unwrap();
        let next = snap.data.cas.get(&2).unwrap();
        let created = next.created_at;
        let latest = created + READY_MARGIN_SECS + 30 * 86_400;
        let end_of_old = readiness(&snap.data, next, created).blocking[0].not_after;
        assert!(
            end_of_old < latest,
            "the test needs a certificate that ends earlier"
        );
        let seen = |at: i64| {
            let plan = store.ca_activate_plan(at).unwrap();
            let view = store.ca_rollover_view(at).unwrap().next.unwrap();
            assert!(!plan.ready && !view.ready, "at {at}");
            assert_eq!(plan.ready_by, view.ready_by, "at {at}");
            plan.ready_by
        };
        assert_eq!(seen(created), Some(latest));
        assert_eq!(seen(created + READY_MARGIN_SECS - 1), Some(latest));
        assert_eq!(seen(created + READY_MARGIN_SECS), Some(end_of_old));
        assert_eq!(seen(created + READY_MARGIN_SECS + 1), Some(end_of_old));
    }
}
