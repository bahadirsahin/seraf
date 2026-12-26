//! The access data during a master-key rotation (ADR 0019): the CA keys are re-sealed,
//! unused enrollment tokens are deleted (their secret is not stored, so a verifier cannot be
//! recomputed under the new key), and every row MAC and the set MAC are recomputed under the
//! new master key's access key with the generation raised by one.

use std::sync::Arc;

use rusqlite::Transaction;
use seraf_core::IdentityName;

use super::ca::check_ca_set;
use super::integrity::{AccessKey, set_mac};
use super::ops::{ca_key_context, prune};
use super::snapshot::{
    AccessData, AccessSnapshot, hex, read_integrity, rewrite_all_macs, write_diff, write_integrity,
};
use super::{AccessError, AccessState, CaState};
use crate::crypto::{MasterKey, open_value, reseal_value};
use crate::error::StoreError;
use crate::rekey::RekeyBlocker;
use crate::store::Store;

/// What the access part of a rekey did.
#[derive(Debug, Default)]
pub(crate) struct AccessRekey {
    /// The generation written (0 when there is no access data).
    pub generation: u64,
    /// CA keys re-sealed.
    pub cas: u32,
    /// Rows whose MAC was recomputed.
    pub rows: u32,
    /// Unused enrollment tokens that were deleted, by identity and token id.
    pub tokens_deleted: Vec<(IdentityName, String)>,
}

/// What a rekey would do to the access data, found without writing: the number of CA keys,
/// the ones that do not decrypt, the unused tokens by identity, and the generation.
#[derive(Debug, Default)]
pub(crate) struct AccessPlan {
    pub cas: u32,
    pub blockers: Vec<RekeyBlocker>,
    pub unused_tokens: Vec<(IdentityName, String)>,
    pub generation: u64,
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

/// Describes a rekey of the verified access data `snap` under the current key `mk`.
pub(crate) fn plan_access(snap: &AccessSnapshot, mk: &MasterKey) -> AccessPlan {
    let mut plan = AccessPlan {
        generation: snap.generation,
        unused_tokens: unused_tokens(&snap.data),
        ..AccessPlan::default()
    };
    // A set that breaks a rule (key presence included) blocks the rekey: the state alone
    // does not say which blobs are keys.
    if check_ca_set(&snap.data.cas).is_err() {
        plan.blockers.push(RekeyBlocker::CaSet);
        return plan;
    }
    // A retired CA holds no key (ADR 0023): there is nothing to open or to re-seal.
    for row in snap
        .data
        .cas
        .values()
        .filter(|r| r.state != CaState::Retired)
    {
        if open_value(mk, &ca_key_context(row.ca_id), &row.key_blob).is_ok() {
            plan.cas = plan.cas.saturating_add(1);
        } else {
            plan.blockers.push(RekeyBlocker::CaKey { ca_id: row.ca_id });
        }
    }
    plan
}

/// Rewrites the access data inside `tx` from `old` to `new`. Returns the verified copy to
/// install once `tx` commits, or `None` if there is no access data yet.
///
/// # Errors
///
/// [`AccessError::AccessIntegrity`] if the access data is not verified or the database no
/// longer matches the verified copy, [`StoreError::RekeyRefused`] (inside
/// [`AccessError::Store`]) if a CA key does not decrypt.
pub(crate) fn rekey_access(
    store: &Store,
    tx: &Transaction<'_>,
    old: &MasterKey,
    new: &MasterKey,
    now: i64,
) -> Result<(Option<AccessSnapshot>, AccessRekey), AccessError> {
    let snap = store.ready()?;
    if snap.generation == 0 {
        return Ok((None, AccessRekey::default()));
    }
    let new_key = AccessKey::derive(new)?;
    // A mismatch is noticed by `Store::rekey` after this transaction is rolled back, so that
    // the finding and its audit entry are not rolled back with it.
    if read_integrity(tx)? != Some((snap.generation, snap.set_mac)) {
        return Err(AccessError::AccessIntegrity);
    }

    check_ca_set(&snap.data.cas)
        .map_err(|_| AccessError::Store(StoreError::RekeyRefused(RekeyBlocker::CaSet)))?;
    let mut data = snap.data.clone();
    let mut cas = 0_u32;
    for row in data
        .cas
        .values_mut()
        .filter(|r| r.state != CaState::Retired)
    {
        row.key_blob = match reseal_value(old, new, &ca_key_context(row.ca_id), &row.key_blob) {
            Ok(blob) => blob,
            Err(StoreError::Random) => return Err(StoreError::Random.into()),
            Err(_) => {
                return Err(AccessError::Store(StoreError::RekeyRefused(
                    RekeyBlocker::CaKey { ca_id: row.ca_id },
                )));
            }
        };
        cas = cas.saturating_add(1);
    }
    let tokens_deleted = unused_tokens(&data);
    data.tokens.retain(|_, t| t.used_at.is_some());
    prune(&mut data, now);

    let generation = snap
        .generation
        .checked_add(1)
        .ok_or(StoreError::Integrity)?;
    write_diff(tx, &snap.data, &data, &new_key)?;
    rewrite_all_macs(tx, &data, &new_key)?;
    let set = set_mac(&new_key, generation, &data.macs(&new_key)?)?;
    write_integrity(tx, generation, &set, now)?;

    let rows = data.cas.len()
        + data.identities.len()
        + data.rules.len()
        + data.protected.len()
        + data.certs.len()
        + data.tokens.len()
        + data.lifecycle.len()
        + data.oidc_len();
    let rekey = AccessRekey {
        generation,
        cas,
        rows: u32::try_from(rows).unwrap_or(u32::MAX),
        tokens_deleted,
    };
    Ok((
        Some(AccessSnapshot {
            data,
            generation,
            set_mac: set,
        }),
        rekey,
    ))
}

impl Store {
    /// Installs the verified copy a rekey wrote. Called after the commit, with the `keys`
    /// write guard still held.
    pub(crate) fn install_access(&self, snap: Option<AccessSnapshot>) {
        if let Some(snap) = snap {
            *self
                .access
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                AccessState::Ready(Arc::new(snap));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::assert_is_empty)]
mod tests {
    use seraf_core::{IdentityKind, IdentityName};

    use super::super::snapshot::load;
    use super::*;
    use crate::access::{CaKey, CaRecord, CaState};
    use crate::kdf::KdfParams;
    use crate::passphrase::Passphrase;
    use crate::recovery::RecoveryKey;

    fn pass() -> Passphrase {
        Passphrase::from_bytes(b"correct horse battery staple").unwrap()
    }

    #[test]
    fn after_a_rekey_every_row_and_the_set_fail_under_the_old_access_key() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        store
            .put_ca(
                &CaRecord {
                    ca_id: 1,
                    state: CaState::Active,
                    cert_der: vec![0x30, 0x03, 0x01],
                    created_at: 1,
                },
                &CaKey::new(vec![7; 64]),
            )
            .unwrap();
        let name = IdentityName::new("r1").unwrap();
        store.create_identity(&name, IdentityKind::Runner).unwrap();
        let t = crate::keystore::now();
        store
            .put_enrollment_token(&name, [1; 10], &[2; 32], IdentityKind::Runner, t, t + 900)
            .unwrap();
        let (old_mk, _) = Store::open_keystore(
            &pass(),
            store.keystore_record().unwrap(),
            &store.derivation(),
        )
        .unwrap();
        store
            .rekey(
                &pass(),
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();

        let old_key = AccessKey::derive(&old_mk).unwrap();
        let (old_report, new_report) = store
            .with_unsealed(|mk, conn| {
                let new_key = AccessKey::derive(mk).unwrap();
                Ok((
                    load(conn, &old_key).unwrap().report,
                    load(conn, &new_key).unwrap().report,
                ))
            })
            .unwrap();
        assert!(new_report.is_ok());
        assert!(!old_report.set_mac_ok);
        // Rows: one CA, one identity (its unused token was deleted).
        assert_eq!(
            old_report.failed_rows.len(),
            2,
            "{:?}",
            old_report.failed_rows
        );
    }

    #[test]
    fn plan_access_reports_unused_tokens_and_unreadable_cas() {
        let store = Store::open_in_memory().unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        store
            .put_ca(
                &CaRecord {
                    ca_id: 1,
                    state: CaState::Active,
                    cert_der: vec![0x30, 0x03, 0x01],
                    created_at: 1,
                },
                &CaKey::new(vec![7; 64]),
            )
            .unwrap();
        let name = IdentityName::new("r1").unwrap();
        store.create_identity(&name, IdentityKind::Runner).unwrap();
        let t = crate::keystore::now();
        store
            .put_enrollment_token(&name, [1; 10], &[2; 32], IdentityKind::Runner, t, t + 900)
            .unwrap();
        let snap = store.ready().unwrap();
        let other = MasterKey::generate(1).unwrap();
        let plan = store
            .with_unsealed(|mk, _| Ok(plan_access(&snap, mk)))
            .unwrap();
        assert_eq!(plan.cas, 1);
        assert!(plan.blockers.is_empty());
        assert_eq!(plan.unused_tokens, vec![(name, hex(&[1; 10]))]);
        let bad = plan_access(&snap, &other);
        assert_eq!(bad.cas, 0);
        assert_eq!(bad.blockers, vec![RekeyBlocker::CaKey { ca_id: 1 }]);
    }
}
