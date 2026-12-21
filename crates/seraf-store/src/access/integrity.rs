//! The MACs that protect the access data (ADR 0019, "Integrity of the access data").
//!
//! Integers are big-endian; `lp8` and `lp16` are length-prefixed; `opt(x)` is `0x00`
//! or `0x01 | x`. Every field is length-delimited or fixed-size, so an encoding has
//! one reading. The MAC is keyed `BLAKE2b` with a 32-byte output.
//!
//! ```text
//! row_mac = MAC(lp8("seraf/access-row") | 0x01 | table | fields)
//!  1 certificate_authorities  ca_id (u32) | state (u8) | lp16(cert_der) | lp16(key_blob) | created_at
//!  2 identities               id (16) | kind (u8) | lp8(name) | status (u8) | opt(expires_at) | created_at | opt(enrolled_at)
//!  3 access_rules             identity_id (16) | kind (u8) | lp8(repository) | lp8(environment) | allow_protected (u8) | created_at
//!  4 protected_environments   lp8(repository) | lp8(environment) | created_at
//!  5 certificates             serial (16) | identity_id (16) | ca_id (u32) | state (u8) | issued_at | not_after | opt(first_used_at) | opt(revoked_at)
//!  6 enrollment_tokens        id (10) | identity_id (16) | kind (u8) | verifier (32) | created_at | expires_at | opt(used_at) | lp8(created_by)
//!  7 variable_lifecycle       scope (u8) | lp8(repository) | lp8(environment) | lp8(name) | enabled (u8) | opt(expires_at) | remind_mask (u8) | updated_at
//!  8 oidc_issuers             id (16) | lp16(name) | lp16(url) | lp16(preset) | enabled (u8) | lp16(audience) | algorithms (u8)
//!                             | skew (i64) | max_token_age (i64) | max_lifetime (i64) | keys | claims | set(triggers) | created_at | updated_at
//!                             keys   = 0x01 | allow_private (u8)   or   0x02 | lp32(key set bytes)
//!                             claims = count (u8) | per mapped field, by code: field (u8) | required (u8) | lp16(claim)
//!  9 oidc_repositories        issuer_id (16) | lp16(external_id) | lp16(owner_id) | lp16(repository) | created_at
//! 10 oidc_trust               id (16) | issuer_id (16) | lp16(external_id) | identity_id (16) | ref_kind (u8) | lp16(ref_value)
//!                             | environment_kind (u8) | lp16(environment_claim) | lp16(environment)
//!                             | step_kind (u8) | lp16(step_value) | set(triggers) | created_at
//!                             set(x) = count (u16) | lp16(item), items sorted bytewise, no duplicates
//! set_mac = MAC(lp8("seraf/access-set") | 0x01 | generation (u64)
//!               | for each table 1..=10 with rows: table (u8) | count (u32) | row MACs sorted bytewise)
//! ```
//!
//! Empty tables contribute nothing, so a later table can be added without changing
//! existing MACs. Sorting by MAC avoids any dependence on SQLite collation. The field codes of
//! the claim map and the algorithm bits are in `oidc.rs`.

use std::fmt;

use blake2::Blake2bMac;
use blake2::digest::typenum::U32;
use blake2::digest::{FixedOutput, KeyInit, Update};
use secrecy::{ExposeSecret, SecretBox};
use subtle::ConstantTimeEq;

use super::oidc::{IssuerKeys, IssuerRow, RepositoryRow, TrustRow, field_code};
use super::snapshot::{CaRow, CertRow, IdentityRow, LifecycleRow, ProtectedRow, RuleRow, TokenRow};
use crate::crypto::MasterKey;
use crate::error::StoreError;

/// A 32-byte MAC.
pub(crate) type Mac = [u8; 32];

const ACCESS_KEY_LABEL: &[u8] = b"seraf/access-mac-key";
pub(crate) const TOKEN_KEY_LABEL: &[u8] = b"seraf/enrollment-token-key";
const ROW_LABEL: &[u8] = b"seraf/access-row";
const SET_LABEL: &[u8] = b"seraf/access-set";
const LISTING_LABEL: &[u8] = b"seraf/access-listing";
const REFUSAL_LABEL: &[u8] = b"seraf/access-refusal";
const ROW_ID_LABEL: &[u8] = b"seraf/oidc-row-id";
const VERSION: u8 = 0x01;

/// The ten protected tables, in MAC order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Table {
    /// `certificate_authorities`.
    CertificateAuthorities,
    /// `identities`.
    Identities,
    /// `access_rules`.
    AccessRules,
    /// `protected_environments`.
    ProtectedEnvironments,
    /// `certificates`.
    Certificates,
    /// `enrollment_tokens`.
    EnrollmentTokens,
    /// `variable_lifecycle` (ADR 0024).
    VariableLifecycle,
    /// `oidc_issuers` (ADR 0027).
    OidcIssuers,
    /// `oidc_repositories` (ADR 0027).
    OidcRepositories,
    /// `oidc_trust` (ADR 0027).
    OidcTrust,
}

impl Table {
    /// How many protected tables there are.
    pub const COUNT: usize = 10;

    /// All tables, in order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::CertificateAuthorities,
        Self::Identities,
        Self::AccessRules,
        Self::ProtectedEnvironments,
        Self::Certificates,
        Self::EnrollmentTokens,
        Self::VariableLifecycle,
        Self::OidcIssuers,
        Self::OidcRepositories,
        Self::OidcTrust,
    ];

    /// The table's tag in the MAC encodings: 1 to 10.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::CertificateAuthorities => 1,
            Self::Identities => 2,
            Self::AccessRules => 3,
            Self::ProtectedEnvironments => 4,
            Self::Certificates => 5,
            Self::EnrollmentTokens => 6,
            Self::VariableLifecycle => 7,
            Self::OidcIssuers => 8,
            Self::OidcRepositories => 9,
            Self::OidcTrust => 10,
        }
    }

    /// The SQL table name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CertificateAuthorities => "certificate_authorities",
            Self::Identities => "identities",
            Self::AccessRules => "access_rules",
            Self::ProtectedEnvironments => "protected_environments",
            Self::Certificates => "certificates",
            Self::EnrollmentTokens => "enrollment_tokens",
            Self::VariableLifecycle => "variable_lifecycle",
            Self::OidcIssuers => "oidc_issuers",
            Self::OidcRepositories => "oidc_repositories",
            Self::OidcTrust => "oidc_trust",
        }
    }

    /// Position in [`Table::ALL`].
    pub(crate) const fn index(self) -> usize {
        self.tag() as usize - 1
    }
}

impl fmt::Display for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The key of the row and set MACs. Exists only while the store is unsealed.
pub(crate) struct AccessKey(SecretBox<[u8; 32]>);

impl AccessKey {
    /// Derives the key from the master key; it is used for nothing else.
    pub(crate) fn derive(mk: &MasterKey) -> Result<Self, StoreError> {
        Ok(Self(mk.derive_key(ACCESS_KEY_LABEL)?))
    }

    #[cfg(test)]
    pub(crate) fn from_bytes_for_tests(bytes: [u8; 32]) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    #[cfg(test)]
    pub(crate) fn bytes_for_tests(&self) -> [u8; 32] {
        *self.0.expose_secret()
    }
}

/// A MAC being built: fields are streamed in, so nothing secret is copied around.
struct Enc(Blake2bMac<U32>);

impl Enc {
    fn new(key: &AccessKey, label: &[u8]) -> Result<Self, StoreError> {
        let mac = Blake2bMac::<U32>::new_from_slice(key.0.expose_secret())
            .map_err(|_| StoreError::Integrity)?;
        let mut enc = Self(mac);
        enc.lp8(label)?;
        enc.u8(VERSION);
        Ok(enc)
    }

    fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    fn u8(&mut self, v: u8) -> &mut Self {
        self.put(&[v])
    }

    fn u32(&mut self, v: u32) -> &mut Self {
        self.put(&v.to_be_bytes())
    }

    fn u64(&mut self, v: u64) -> &mut Self {
        self.put(&v.to_be_bytes())
    }

    fn i64(&mut self, v: i64) -> &mut Self {
        self.put(&v.to_be_bytes())
    }

    fn opt_i64(&mut self, v: Option<i64>) -> &mut Self {
        match v {
            None => self.u8(0),
            Some(v) => self.u8(1).i64(v),
        }
    }

    fn lp8(&mut self, bytes: &[u8]) -> Result<&mut Self, StoreError> {
        let len = u8::try_from(bytes.len()).map_err(|_| StoreError::Integrity)?;
        Ok(self.u8(len).put(bytes))
    }

    fn lp16(&mut self, bytes: &[u8]) -> Result<&mut Self, StoreError> {
        let len = u16::try_from(bytes.len()).map_err(|_| StoreError::Integrity)?;
        Ok(self.put(&len.to_be_bytes()).put(bytes))
    }

    fn lp32(&mut self, bytes: &[u8]) -> Result<&mut Self, StoreError> {
        let len = u32::try_from(bytes.len()).map_err(|_| StoreError::Integrity)?;
        Ok(self.put(&len.to_be_bytes()).put(bytes))
    }

    /// `count (u16) | lp16(item)`; the items come sorted bytewise and without duplicates (a
    /// `BTreeSet` of strings is).
    fn set<'a>(
        &mut self,
        items: impl ExactSizeIterator<Item = &'a str>,
    ) -> Result<&mut Self, StoreError> {
        let count = u16::try_from(items.len()).map_err(|_| StoreError::Integrity)?;
        self.put(&count.to_be_bytes());
        for item in items {
            self.lp16(item.as_bytes())?;
        }
        Ok(self)
    }

    fn finish(self) -> Mac {
        self.0.finalize_fixed().into()
    }
}

fn row_enc(key: &AccessKey, table: Table) -> Result<Enc, StoreError> {
    let mut enc = Enc::new(key, ROW_LABEL)?;
    enc.u8(table.tag());
    Ok(enc)
}

pub(crate) fn ca_mac(key: &AccessKey, r: &CaRow) -> Result<Mac, StoreError> {
    let mut e = row_enc(key, Table::CertificateAuthorities)?;
    e.u32(r.ca_id).u8(r.state.code());
    e.lp16(&r.cert_der)?.lp16(&r.key_blob)?.i64(r.created_at);
    Ok(e.finish())
}

pub(crate) fn identity_mac(key: &AccessKey, r: &IdentityRow) -> Result<Mac, StoreError> {
    let mut e = row_enc(key, Table::Identities)?;
    e.put(&r.id.to_bytes()).u8(r.kind.code());
    e.lp8(r.name.as_str().as_bytes())?
        .u8(r.status.code())
        .opt_i64(r.expires_at)
        .i64(r.created_at)
        .opt_i64(r.enrolled_at);
    Ok(e.finish())
}

pub(crate) fn rule_mac(key: &AccessKey, r: &RuleRow) -> Result<Mac, StoreError> {
    let (kind, repository, environment, allow_protected) = r.rule.columns();
    let mut e = row_enc(key, Table::AccessRules)?;
    e.put(&r.identity_id.to_bytes()).u8(kind);
    e.lp8(repository.as_bytes())?
        .lp8(environment.as_bytes())?
        .u8(u8::from(allow_protected))
        .i64(r.created_at);
    Ok(e.finish())
}

pub(crate) fn protected_mac(key: &AccessKey, r: &ProtectedRow) -> Result<Mac, StoreError> {
    let mut e = row_enc(key, Table::ProtectedEnvironments)?;
    e.lp8(r.repository.as_bytes())?
        .lp8(r.environment.as_bytes())?
        .i64(r.created_at);
    Ok(e.finish())
}

pub(crate) fn cert_mac(key: &AccessKey, r: &CertRow) -> Result<Mac, StoreError> {
    let mut e = row_enc(key, Table::Certificates)?;
    e.put(&r.serial).put(&r.identity_id.to_bytes());
    e.u32(r.ca_id)
        .u8(r.state.code())
        .i64(r.issued_at)
        .i64(r.not_after)
        .opt_i64(r.first_used_at)
        .opt_i64(r.revoked_at);
    Ok(e.finish())
}

pub(crate) fn token_mac(key: &AccessKey, r: &TokenRow) -> Result<Mac, StoreError> {
    let mut e = row_enc(key, Table::EnrollmentTokens)?;
    e.put(&r.id)
        .put(&r.identity_id.to_bytes())
        .u8(r.kind.code());
    e.put(r.verifier.expose())
        .i64(r.created_at)
        .i64(r.expires_at)
        .opt_i64(r.used_at);
    e.lp8(r.created_by.as_bytes())?;
    Ok(e.finish())
}

pub(crate) fn lifecycle_mac(key: &AccessKey, r: &LifecycleRow) -> Result<Mac, StoreError> {
    let mut e = row_enc(key, Table::VariableLifecycle)?;
    e.u8(r.key.scope);
    e.lp8(r.key.repository.as_bytes())?
        .lp8(r.key.environment.as_bytes())?
        .lp8(r.key.name.as_bytes())?
        .u8(u8::from(r.enabled))
        .opt_i64(r.expires_at)
        .u8(r.remind_mask)
        .i64(r.updated_at);
    Ok(e.finish())
}

pub(crate) fn issuer_mac(key: &AccessKey, r: &IssuerRow) -> Result<Mac, StoreError> {
    let mut e = row_enc(key, Table::OidcIssuers)?;
    e.put(&r.id.to_bytes());
    e.lp16(r.name.as_str().as_bytes())?
        .lp16(r.url.as_bytes())?
        .lp16(r.preset.as_ref().map_or("", |p| p.as_str()).as_bytes())?;
    e.u8(u8::from(r.enabled))
        .lp16(r.audience.as_bytes())?
        .u8(r.algorithms)
        .i64(i64::from(r.skew))
        .i64(i64::from(r.max_token_age))
        .i64(i64::from(r.max_lifetime));
    match &r.keys {
        IssuerKeys::Fetched { allow_private } => {
            e.u8(1).u8(u8::from(*allow_private));
        }
        IssuerKeys::Pinned(keys) => {
            e.u8(2).lp32(keys.as_bytes())?;
        }
    }
    let mapped: Vec<_> = r.claims.iter().collect();
    e.u8(u8::try_from(mapped.len()).map_err(|_| StoreError::Integrity)?);
    for (field, spec) in mapped {
        e.u8(field_code(field)).u8(u8::from(spec.required));
        e.lp16(spec.claim.as_bytes())?;
    }
    e.set(r.triggers.iter().map(seraf_core::OidcTrigger::as_str))?;
    e.i64(r.created_at).i64(r.updated_at);
    Ok(e.finish())
}

pub(crate) fn repository_mac(key: &AccessKey, r: &RepositoryRow) -> Result<Mac, StoreError> {
    let mut e = row_enc(key, Table::OidcRepositories)?;
    e.put(&r.issuer_id.to_bytes());
    e.lp16(r.external_id.as_bytes())?
        .lp16(r.owner_id.as_bytes())?
        .lp16(r.repository.as_str().as_bytes())?
        .i64(r.created_at);
    Ok(e.finish())
}

pub(crate) fn trust_mac(key: &AccessKey, r: &TrustRow) -> Result<Mac, StoreError> {
    let c = r.columns();
    let mut e = row_enc(key, Table::OidcTrust)?;
    e.put(&r.id.to_bytes()).put(&r.issuer_id.to_bytes());
    e.lp16(r.external_id.as_bytes())?;
    e.put(&r.identity_id.to_bytes()).u8(c.ref_kind);
    e.lp16(c.ref_value.as_bytes())?.u8(c.environment_kind);
    e.lp16(c.environment_claim.as_bytes())?
        .lp16(c.environment.as_bytes())?
        .u8(c.step_kind);
    e.lp16(c.step_value.as_bytes())?;
    e.set(r.triggers.iter().map(seraf_core::OidcTrigger::as_str))?;
    e.i64(r.created_at);
    Ok(e.finish())
}

/// A keyed hash of the raw columns of an OIDC row, for the safe id of a row to remove. Its own
/// label keeps it apart from every MAC.
pub(crate) struct RowIdHasher(Enc);

impl RowIdHasher {
    pub(crate) fn new(key: &AccessKey, table: Table) -> Result<Self, StoreError> {
        let mut enc = Enc::new(key, ROW_ID_LABEL)?;
        enc.u8(table.tag());
        Ok(Self(enc))
    }

    /// One column: a type byte, then the value, length-prefixed where it has a length.
    pub(crate) fn column(
        &mut self,
        value: rusqlite::types::ValueRef<'_>,
    ) -> Result<(), StoreError> {
        use rusqlite::types::ValueRef;
        match value {
            ValueRef::Null => {
                self.0.u8(0);
            }
            ValueRef::Integer(v) => {
                self.0.u8(1).i64(v);
            }
            ValueRef::Real(v) => {
                self.0.u8(2).put(&v.to_bits().to_be_bytes());
            }
            ValueRef::Text(t) => {
                self.0.u8(3).lp32(t)?;
            }
            ValueRef::Blob(b) => {
                self.0.u8(4).lp32(b)?;
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Mac {
        self.0.finish()
    }
}

/// Everything a listing of the failed rows depends on, as stored: the MACs as read, the stored
/// generation and set MAC (or that they cannot be read), the restore evidence, how many rows of
/// each table cannot be read, and the failed rows in the order they are listed. Two listings of
/// the same file give the same value; a change to any stored MAC gives another.
pub(crate) fn listing_mac(
    key: &AccessKey,
    stored: &[Vec<Mac>; Table::COUNT],
    integrity: Option<(u64, Mac)>,
    integrity_unreadable: bool,
    restored_evidence: Option<Mac>,
    unreadable_by: &[u32; Table::COUNT],
    failed: &[(Table, String)],
) -> Result<Mac, StoreError> {
    let mut e = Enc::new(key, LISTING_LABEL)?;
    e.put(&set_mac(key, 0, stored)?);
    match integrity {
        None => e.u8(0),
        Some((generation, mac)) => e.u8(1).u64(generation).put(&mac),
    };
    e.u8(u8::from(integrity_unreadable));
    match restored_evidence {
        None => e.u8(0),
        Some(mac) => e.u8(1).put(&mac),
    };
    for n in unreadable_by {
        e.u32(*n);
    }
    e.u64(u64::try_from(failed.len()).unwrap_or(u64::MAX));
    for (table, row) in failed {
        let len = u32::try_from(row.len()).unwrap_or(u32::MAX);
        e.u8(table.tag()).u32(len).put(row.as_bytes());
    }
    Ok(e.finish())
}

/// The set MAC over the row MACs of every table (`macs[table.index()]`).
pub(crate) fn set_mac(
    key: &AccessKey,
    generation: u64,
    macs: &[Vec<Mac>; Table::COUNT],
) -> Result<Mac, StoreError> {
    let mut e = Enc::new(key, SET_LABEL)?;
    e.u64(generation);
    for table in Table::ALL {
        let rows = &macs[table.index()];
        if rows.is_empty() {
            continue;
        }
        let mut sorted = rows.clone();
        sorted.sort_unstable();
        let count = u32::try_from(sorted.len()).map_err(|_| StoreError::Integrity)?;
        e.u8(table.tag()).u32(count);
        for mac in &sorted {
            e.put(mac);
        }
    }
    Ok(e.finish())
}

/// The MAC of the saved refusal (ADR 0029): `MAC(lp8("seraf/access-refusal") | 0x01 |
/// lp16(every byte of the file before its `mac` line))`.
pub(crate) fn refusal_mac(key: &AccessKey, body: &[u8]) -> Result<Mac, StoreError> {
    let mut e = Enc::new(key, REFUSAL_LABEL)?;
    e.lp16(body)?;
    Ok(e.finish())
}

/// Constant-time equality of two MACs.
pub(crate) fn macs_equal(a: &Mac, b: &[u8]) -> bool {
    bool::from(a.as_slice().ct_eq(b))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use seraf_core::{IdentityId, IdentityKind, IdentityName};

    use super::*;
    use crate::access::policy::{Pattern, Rule};
    use crate::access::snapshot::TokenVerifier;
    use crate::access::{CaState, CertificateState, IdentityStatus};

    // The expected values below were computed with Python's hashlib.blake2b, an
    // implementation independent of this crate, from the encodings in the module
    // documentation. Fixed keys stay inside this test module.
    const KEY: [u8; 32] = [0x11; 32];

    fn key() -> AccessKey {
        AccessKey::from_bytes_for_tests(KEY)
    }

    fn id() -> IdentityId {
        IdentityId::from_random([0x22; 16])
    }

    fn hex(mac: &Mac) -> String {
        crate::access::snapshot::hex(mac)
    }

    #[test]
    fn row_mac_of_a_certificate_authority() {
        let row = CaRow {
            ca_id: 1,
            state: CaState::Active,
            cert_der: vec![1, 2, 3],
            key_blob: vec![4, 5, 6, 7],
            created_at: 1000,
        };
        assert_eq!(
            hex(&ca_mac(&key(), &row).unwrap()),
            "6e0907a41a34f9ea855b11dc93bd263e9d80d84111daa1a6ec86aa7bd73f9406"
        );
    }

    #[test]
    fn row_mac_of_an_identity() {
        let row = IdentityRow {
            id: id(),
            kind: IdentityKind::Runner,
            name: IdentityName::new("runner-1").unwrap(),
            status: IdentityStatus::Active,
            expires_at: None,
            created_at: 2000,
            enrolled_at: Some(3000),
        };
        assert_eq!(
            hex(&identity_mac(&key(), &row).unwrap()),
            "9d8d4d9926dd507ff116d0beb2f65f7d760cdb4092747c95d79ab2cf4d5c564f"
        );
    }

    #[test]
    fn row_mac_of_a_rule() {
        let row = RuleRow {
            identity_id: id(),
            rule: Rule::Environment {
                repository: Pattern::Exact(seraf_core::RepositorySlug::new("web").unwrap()),
                environment: Pattern::Exact(seraf_core::EnvironmentName::new("prod").unwrap()),
                allow_protected: true,
            },
            created_at: 4000,
        };
        assert_eq!(
            hex(&rule_mac(&key(), &row).unwrap()),
            "871d7604457c3e4c1faec7ef4ee00b9f247a311f01729cfbfe8936e26c50261d"
        );
    }

    #[test]
    fn row_mac_of_a_protected_environment() {
        let row = ProtectedRow {
            repository: "web".to_owned(),
            environment: "prod".to_owned(),
            created_at: 5000,
        };
        assert_eq!(
            hex(&protected_mac(&key(), &row).unwrap()),
            "15db6ce8e533b84f8f0f4ddefb7fe002487019329f502fe74071b3fd81f3fdbd"
        );
    }

    #[test]
    fn row_mac_of_a_certificate() {
        let row = CertRow {
            serial: [0x33; 16],
            identity_id: id(),
            ca_id: 1,
            state: CertificateState::Current,
            issued_at: 6000,
            not_after: 7000,
            first_used_at: Some(6500),
            revoked_at: None,
        };
        assert_eq!(
            hex(&cert_mac(&key(), &row).unwrap()),
            "12a9632643e899afdfe00a363fd06a7e8d2e1a401a8aa292ac9c4fc5af79f9de"
        );
    }

    #[test]
    fn row_mac_of_an_enrollment_token() {
        let row = TokenRow {
            id: [0x44; 10],
            identity_id: id(),
            kind: IdentityKind::Runner,
            verifier: TokenVerifier::new([0x55; 32]),
            created_at: 8000,
            expires_at: 8900,
            used_at: None,
            created_by: "container".to_owned(),
        };
        assert_eq!(
            hex(&token_mac(&key(), &row).unwrap()),
            "2b629c40d03d9ce59c85aafdcbc0cceed1c6cdc47efd395f422109a4527ba40a"
        );
    }

    #[test]
    fn row_mac_of_a_variable_lifecycle() {
        use crate::access::snapshot::LifecycleKey;
        let row = LifecycleRow {
            key: LifecycleKey {
                scope: 3,
                repository: "web".to_owned(),
                environment: "prod".to_owned(),
                name: "API_KEY".to_owned(),
            },
            enabled: true,
            expires_at: Some(1_900_000_000),
            remind_mask: 0b10101,
            updated_at: 9000,
        };
        assert_eq!(
            hex(&lifecycle_mac(&key(), &row).unwrap()),
            "525215fdfce2a9c1d1997ac60de06219f0a3cbd8b6c22b823a961c74a3373a46"
        );
        let off = LifecycleRow {
            key: LifecycleKey {
                scope: 1,
                repository: String::new(),
                environment: String::new(),
                name: "LOG".to_owned(),
            },
            enabled: false,
            expires_at: None,
            remind_mask: 0,
            updated_at: 9100,
        };
        assert_eq!(
            hex(&lifecycle_mac(&key(), &off).unwrap()),
            "8fd09d440a6533d3c028500b459a2e04711fa6afd4d53945cc9c61d0b994ad57"
        );
        // Every field is covered.
        let mut moved = row.clone();
        moved.key.name = "API_KEY2".to_owned();
        let mut other_scope = row.clone();
        other_scope.key.scope = 2;
        let mut disabled = row.clone();
        disabled.enabled = false;
        let mut later = row.clone();
        later.expires_at = Some(1_900_000_001);
        let mut mask = row.clone();
        mask.remind_mask = 1;
        let mut touched = row.clone();
        touched.updated_at = 9001;
        let base = lifecycle_mac(&key(), &row).unwrap();
        for changed in [moved, other_scope, disabled, later, mask, touched] {
            assert_ne!(base, lifecycle_mac(&key(), &changed).unwrap());
        }
    }

    #[test]
    fn set_mac_skips_empty_tables_and_sorts_row_macs() {
        let mut macs: [Vec<Mac>; Table::COUNT] = Default::default();
        macs[1] = vec![[0x90; 32], [0x10; 32]];
        macs[2] = vec![[0x50; 32]];
        let expected = "1c31892283730fab0b937cd767c2ec8d5676298ce779997b35e68ab7184d42e9";
        assert_eq!(hex(&set_mac(&key(), 7, &macs).unwrap()), expected);
        // The order the rows were listed in does not matter.
        macs[1].reverse();
        assert_eq!(hex(&set_mac(&key(), 7, &macs).unwrap()), expected);
        // The generation does.
        assert_ne!(hex(&set_mac(&key(), 8, &macs).unwrap()), expected);
        // With no rows at all only the generation is covered.
        assert_eq!(
            hex(&set_mac(&key(), 1, &Default::default()).unwrap()),
            "c4eb563d6bb12320979d3be17c7a1f886b378ffe50e82fbf9c27f4d0ee9a7f85"
        );
    }

    #[test]
    fn the_access_key_and_the_token_key_derive_from_the_master_key() {
        let mk = MasterKey::from_bytes_for_tests(1, [0x42; 32]);
        let access = AccessKey::derive(&mk).unwrap();
        assert_eq!(
            crate::access::snapshot::hex(&access.bytes_for_tests()),
            "c276cca76a6e7273725286d06a905fee090fa2aa901afbe1fc123f17c6b019e4"
        );
        let token = crate::access::derive_token_key(&mk).unwrap();
        assert_eq!(
            crate::access::snapshot::hex(token.as_bytes()),
            "789efbcfe1f29139d4400798f3a92bcc75a5aa3b2821f337210979265d17c397"
        );
        assert!(access.bytes_for_tests().ne(token.as_bytes()));
        // A different master key gives different keys.
        let other = MasterKey::from_bytes_for_tests(1, [0x43; 32]);
        assert!(
            AccessKey::derive(&other)
                .unwrap()
                .bytes_for_tests()
                .ne(&access.bytes_for_tests())
        );
    }

    #[test]
    fn a_row_mac_depends_on_its_table_and_every_field() {
        let a = ProtectedRow {
            repository: "web".to_owned(),
            environment: "prod".to_owned(),
            created_at: 5000,
        };
        let b = ProtectedRow {
            repository: "web".to_owned(),
            environment: "prod".to_owned(),
            created_at: 5001,
        };
        let c = ProtectedRow {
            repository: "webp".to_owned(),
            environment: "rod".to_owned(),
            created_at: 5000,
        };
        let macs: Vec<Mac> = [&a, &b, &c]
            .iter()
            .map(|r| protected_mac(&key(), r).unwrap())
            .collect();
        assert_ne!(macs[0], macs[1]);
        // Length prefixes keep "web"+"prod" apart from "webp"+"rod".
        assert_ne!(macs[0], macs[2]);
        // The same MAC under another key does not verify.
        let other = AccessKey::from_bytes_for_tests([0x12; 32]);
        assert!(!macs_equal(&macs[0], &protected_mac(&other, &a).unwrap()));
    }
}
