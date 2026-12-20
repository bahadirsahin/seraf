//! Test support for the OIDC rows: builders of valid rows, and a way to put rows (valid or not)
//! into the access data with correct MACs before the normal operations exist.

#![cfg_attr(
    not(test),
    allow(dead_code, reason = "used by the tests of this crate")
)]
#![allow(
    clippy::unwrap_used,
    reason = "test support: a bad fixture must stop the test"
)]

use std::collections::BTreeSet;
use std::sync::Arc;

use rusqlite::TransactionBehavior;
use seraf_core::{
    EnvironmentName, IdentityId, IdentityKind, IdentityName, OidcIssuerName, OidcTrigger,
    RepositorySlug,
};
use seraf_oidc::Field;

use super::{
    ClaimSpec, ClaimSpecs, EnvironmentCondition, IssuerKeys, IssuerRow, RefCondition,
    RepositoryRow, TrustRow, field_code,
};
use crate::access::integrity::{AccessKey, set_mac};
use crate::access::snapshot::{
    AccessData, AccessSnapshot, IdentityRow, write_diff, write_integrity,
};
use crate::access::{AccessState, IdentityStatus};
use crate::store::Store;

/// An id of 16 equal bytes, as the golden vectors use.
pub(crate) fn id(b: u8) -> IdentityId {
    IdentityId::from_random([b; 16])
}

pub(crate) fn claims(list: &[(Field, bool, &str)]) -> ClaimSpecs {
    let mut specs = ClaimSpecs::default();
    for (field, required, claim) in list {
        specs.0[usize::from(field_code(*field)) - 1] = Some(ClaimSpec {
            claim: (*claim).to_owned(),
            required: *required,
        });
    }
    specs
}

pub(crate) fn triggers(list: &[&str]) -> BTreeSet<OidcTrigger> {
    list.iter().map(|t| OidcTrigger::new(*t).unwrap()).collect()
}

/// A valid issuer: owner, ref, environment and trigger claims mapped.
pub(crate) fn issuer(seed: u8) -> IssuerRow {
    IssuerRow {
        id: id(seed),
        name: OidcIssuerName::new(format!("issuer-{seed}")).unwrap(),
        url: format!("https://ci{seed}.example.com"),
        preset: None,
        enabled: true,
        audience: "https://seraf.example".to_owned(),
        algorithms: 1,
        skew: 60,
        max_token_age: 900,
        max_lifetime: 86_400,
        keys: IssuerKeys::Fetched {
            allow_private: false,
        },
        claims: claims(&[
            (Field::Repository, true, "repository_id"),
            (Field::Owner, true, "repository_owner_id"),
            (Field::Ref, true, "ref"),
            (Field::Environment, false, "environment"),
            (Field::Trigger, true, "event_name"),
        ]),
        triggers: triggers(&["push"]),
        created_at: 10_000,
        updated_at: 10_001,
    }
}

pub(crate) fn mapping(issuer: IdentityId, external: &str) -> RepositoryRow {
    RepositoryRow {
        issuer_id: issuer,
        external_id: external.to_owned(),
        owner_id: "65".to_owned(),
        repository: RepositorySlug::new("web").unwrap(),
        created_at: 11_000,
    }
}

/// A policy for the exact ref `git_ref` and no environment named by a ref.
pub(crate) fn policy(
    seed: u8,
    issuer: IdentityId,
    external: &str,
    job: IdentityId,
    git_ref: &str,
) -> TrustRow {
    TrustRow {
        id: id(seed),
        issuer_id: issuer,
        external_id: external.to_owned(),
        identity_id: job,
        git_ref: RefCondition::Exact(git_ref.to_owned()),
        environment: EnvironmentCondition::Any,
        step: None,
        triggers: BTreeSet::new(),
        created_at: 12_000,
    }
}

pub(crate) fn exact_env(claim: &str, environment: &str) -> EnvironmentCondition {
    EnvironmentCondition::Exact {
        claim: claim.to_owned(),
        environment: EnvironmentName::new(environment).unwrap(),
    }
}

pub(crate) fn job_row(seed: u8, name: &str) -> IdentityRow {
    IdentityRow {
        id: id(seed),
        kind: IdentityKind::Job,
        name: IdentityName::new(name).unwrap(),
        status: IdentityStatus::Active,
        expires_at: Some(1_900_000_000),
        created_at: 2000,
        enrolled_at: None,
    }
}

impl Store {
    /// Stores `edit`'s result as the access data with valid MACs and one generation more. It
    /// does not run the link checks, so a test can store what a load refuses. The access data
    /// must be verified.
    pub(crate) fn plant(&self, edit: impl FnOnce(&mut AccessData)) {
        self.with_unsealed(|mk, conn| {
            let key = AccessKey::derive(mk)?;
            let snap = self.ready().unwrap();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut data = snap.data.clone();
            edit(&mut data);
            let generation = snap.generation + 1;
            let set = set_mac(&key, generation, &data.macs(&key)?)?;
            write_diff(&tx, &snap.data, &data, &key)?;
            write_integrity(&tx, generation, &set, 1_800_000_000)?;
            tx.commit()?;
            self.set_state(AccessState::Ready(Arc::new(AccessSnapshot {
                data,
                generation,
                set_mac: set,
            })));
            Ok(())
        })
        .unwrap();
    }

    /// Stores an active job identity `name` (the store cannot create one yet) and returns its
    /// id. For tests of other crates, so that they can check what a stored job does to the
    /// paths that meet identities.
    ///
    /// # Panics
    ///
    /// If the store is not unsealed with verified access data, or `name` is not valid.
    pub fn store_job_for_tests(&self, name: &str) -> IdentityId {
        let seed = u8::try_from(self.ready().unwrap().data.identities.len() % 200 + 40).unwrap();
        let row = job_row(seed, name);
        let job = row.id;
        self.plant(|data| {
            data.identities.insert(job, row);
        });
        job
    }

    /// Stores an issuer, a mapping and a policy for `refs/heads/main` that give `job` (a stored
    /// job identity) access. For tests of other crates.
    ///
    /// # Panics
    ///
    /// If the store is not unsealed with verified access data.
    pub fn store_job_token_rows_for_tests(&self, job: IdentityId) {
        self.plant(|data| {
            data.issuers.insert(id(0x66), issuer(0x66));
            data.repositories
                .insert((id(0x66), "74".to_owned()), mapping(id(0x66), "74"));
            data.trust.insert(
                id(0x77),
                policy(0x77, id(0x66), "74", job, "refs/heads/main"),
            );
        });
    }

    /// Stores `count` more policies for `job` (exact refs `refs/heads/p0`, `refs/heads/p1`,
    /// ...) under the issuer and mapping of [`Store::store_job_token_rows_for_tests`], which must
    /// have been called first. At most 250.
    ///
    /// # Panics
    ///
    /// If the store is not unsealed with verified access data, or `count` is over 250.
    pub fn store_more_policies_for_tests(&self, job: IdentityId, count: usize) {
        assert!(count <= 250);
        self.plant(|data| {
            let seeds = (1_u8..=255).filter(|s| *s != 0x66 && *s != 0x77);
            for (n, seed) in seeds.take(count).enumerate() {
                let row = policy(seed, id(0x66), "74", job, &format!("refs/heads/p{n}"));
                data.trust.insert(id(seed), row);
            }
        });
    }

    /// Stores a second mapping under the issuer of [`Store::store_job_token_rows_for_tests`]
    /// (which must have been called first) whose external id holds a comma and a quote, a
    /// policy under it, and a policy under the first mapping whose ref is written with the
    /// pieces of the second mapping's external id: each must still be shown with the mapping
    /// that it belongs to.
    ///
    /// # Panics
    ///
    /// If the store is not unsealed with verified access data.
    pub fn store_job_token_lookalikes_for_tests(&self, job: IdentityId) {
        const SECOND: &str = "9,\"9";
        self.plant(|data| {
            data.repositories
                .insert((id(0x66), SECOND.to_owned()), mapping(id(0x66), SECOND));
            data.trust.insert(
                id(0x78),
                policy(0x78, id(0x66), SECOND, job, "refs/heads/b"),
            );
            data.trust.insert(
                id(0x79),
                policy(0x79, id(0x66), "74", job, "refs/heads/9,\"9\",ref"),
            );
        });
    }

    /// Stores `count` more policies, each for a job identity of its own, under the issuer of
    /// [`Store::store_job_token_rows_for_tests`] (which must have been called first): all
    /// under its mapping if `per_mapping` is 0, else `per_mapping` under each of as many new
    /// mappings as that takes. Every policy of a mapping can match the same token as every other,
    /// so that they all break the overlap rule, unless `distinct_refs` gives each its own exact
    /// ref. The store's limits do not apply: this is what someone who can write to the file
    /// can make of a store.
    ///
    /// # Panics
    ///
    /// If the store is not unsealed with verified access data.
    pub fn store_planted_policies_for_tests(
        &self,
        count: usize,
        per_mapping: usize,
        distinct_refs: bool,
    ) {
        let numbered = |kind: u8, n: usize| {
            let mut bytes = [kind; 16];
            bytes[..4].copy_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
            IdentityId::from_random(bytes)
        };
        self.plant(|data| {
            for n in 0..count {
                let job = numbered(0x31, n);
                let mut identity = job_row(0x40, &format!("planted-{n}"));
                identity.id = job;
                data.identities.insert(job, identity);
                let group = n.checked_div(per_mapping);
                let external = group.map_or_else(|| "74".to_owned(), |g| format!("m{g}"));
                if group.is_some() && n % per_mapping == 0 {
                    data.repositories
                        .insert((id(0x66), external.clone()), mapping(id(0x66), &external));
                }
                let mut row = policy(0x77, id(0x66), &external, job, "refs/heads/main");
                row.id = numbered(0x32, n);
                row.git_ref = if distinct_refs {
                    RefCondition::Exact(format!("refs/heads/branch-{n}"))
                } else {
                    RefCondition::Any
                };
                data.trust.insert(row.id, row);
            }
        });
    }

    /// Stores `count` more mappings (without policies) under the issuer of
    /// [`Store::store_job_token_rows_for_tests`], which must have been called first. The store's
    /// limits do not apply.
    ///
    /// # Panics
    ///
    /// If the store is not unsealed with verified access data.
    pub fn store_planted_mappings_for_tests(&self, count: usize) {
        self.plant(|data| {
            for n in 0..count {
                let external = format!("planted-{n}");
                data.repositories
                    .insert((id(0x66), external.clone()), mapping(id(0x66), &external));
            }
        });
    }
}
