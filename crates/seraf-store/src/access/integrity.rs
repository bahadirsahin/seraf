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
//! set_mac = MAC(lp8("seraf/access-set") | 0x01 | generation (u64)
//!               | for each table 1..=7 with rows: table (u8) | count (u32) | row MACs sorted bytewise)
//! ```
//!
//! Empty tables contribute nothing, so a later table can be added without changing
//! existing MACs. Sorting by MAC avoids any dependence on SQLite collation.

use std::fmt;

use blake2::Blake2bMac;
use blake2::digest::typenum::U32;
use blake2::digest::{FixedOutput, KeyInit, Update};
use secrecy::{ExposeSecret, SecretBox};
use subtle::ConstantTimeEq;

use super::snapshot::{CaRow, CertRow, IdentityRow, LifecycleRow, ProtectedRow, RuleRow, TokenRow};
use crate::crypto::MasterKey;
use crate::error::StoreError;

/// A 32-byte MAC.
pub(crate) type Mac = [u8; 32];

const ACCESS_KEY_LABEL: &[u8] = b"seraf/access-mac-key";
pub(crate) const TOKEN_KEY_LABEL: &[u8] = b"seraf/enrollment-token-key";
const ROW_LABEL: &[u8] = b"seraf/access-row";
const SET_LABEL: &[u8] = b"seraf/access-set";
const REFUSAL_LABEL: &[u8] = b"seraf/access-refusal";
const VERSION: u8 = 0x01;

/// The seven protected tables, in MAC order.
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
}

impl Table {
    /// All tables, in order.
    pub const ALL: [Self; 7] = [
        Self::CertificateAuthorities,
        Self::Identities,
        Self::AccessRules,
        Self::ProtectedEnvironments,
        Self::Certificates,
        Self::EnrollmentTokens,
        Self::VariableLifecycle,
    ];

    /// The table's tag in the MAC encodings: 1 to 7.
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

/// The set MAC over the row MACs of every table (`macs[table.index()]`).
pub(crate) fn set_mac(
    key: &AccessKey,
    generation: u64,
    macs: &[Vec<Mac>; 7],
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
        let mut macs: [Vec<Mac>; 7] = Default::default();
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
