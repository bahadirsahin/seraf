//! The rules of the CA set and the plan and outcome of `ca replace` (ADR 0023).

use std::collections::BTreeMap;
use std::fmt;

use seraf_core::IdentityName;

use super::CaRecord;
use super::CaState;
use super::snapshot::CaRow;

/// A rule of the CA set that a change or the stored rows would break (ADR 0023,
/// section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaInvariant {
    /// More than one CA would be active.
    SecondActive,
    /// More than one CA would be next.
    SecondNext,
    /// More than one CA would be retired.
    SecondRetired,
    /// CAs exist but none is active.
    NoActive,
    /// A retired CA holds a key, or an active or next CA holds none.
    KeyState,
    /// A certificate record would name a CA that is not the active one.
    NotActive,
    /// A next CA would be created while a retired one still exists.
    RetiredExists,
    /// The CA numbers are used up.
    IdExhausted,
}

impl fmt::Display for CaInvariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SecondActive => "there would be two active CAs",
            Self::SecondNext => "there would be two next CAs",
            Self::SecondRetired => "there would be two retired CAs",
            Self::NoActive => "CAs exist but none is active",
            Self::KeyState => {
                "a retired CA must hold no key and an active or next CA must hold one"
            }
            Self::NotActive => "only the active CA signs certificates",
            Self::RetiredExists => "a retired CA still exists",
            Self::IdExhausted => "the CA numbers are used up",
        })
    }
}

/// Checks the rules of the CA set over the stored rows: at most one CA per state, one
/// active CA if there is any, and a key if and only if the CA is not retired.
pub(crate) fn check_ca_set(cas: &BTreeMap<u32, CaRow>) -> Result<(), CaInvariant> {
    let count = |s: CaState| cas.values().filter(|c| c.state == s).count();
    if count(CaState::Active) > 1 {
        return Err(CaInvariant::SecondActive);
    }
    if count(CaState::Next) > 1 {
        return Err(CaInvariant::SecondNext);
    }
    if count(CaState::Retired) > 1 {
        return Err(CaInvariant::SecondRetired);
    }
    if !cas.is_empty() && count(CaState::Active) == 0 {
        return Err(CaInvariant::NoActive);
    }
    if cas
        .values()
        .any(|c| (c.state == CaState::Retired) != c.key_blob.is_empty())
    {
        return Err(CaInvariant::KeyState);
    }
    Ok(())
}

/// The fingerprint of a CA certificate, BLAKE2b-256 of its DER. A caller that found the CA
/// that issued a client certificate gives this in [`super::PresentedCertificate`].
#[must_use]
pub fn ca_certificate_fingerprint(der: &[u8]) -> [u8; 32] {
    use blake2::Digest;
    blake2::Blake2b::<blake2::digest::typenum::U32>::digest(der).into()
}

/// What `ca replace` would do, found without writing. It holds no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaReplacePlan {
    /// Every CA row, by number. All of them are deleted by a replace.
    pub cas: Vec<CaRecord>,
    /// The number the new CA must have: the highest number above plus one.
    pub next_ca_id: u32,
    /// The active identities, which become pending and must enroll again, by name.
    pub identities_to_enroll_again: Vec<IdentityName>,
    /// The unused enrollment tokens, which are deleted: identity name and token id.
    pub unused_tokens: Vec<(IdentityName, String)>,
    /// How many certificate records are deleted.
    pub certificates: u32,
    /// The generation of the access data now.
    pub generation: u64,
}

/// The pins that a `ca replace` writes to its audit entry. The store holds certificates as
/// opaque bytes, so the caller computes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaReplacePins {
    /// The pin of each CA the plan showed, by number.
    pub old: Vec<(u32, String)>,
    /// The pin of the new CA.
    pub new: String,
}

/// What a `ca replace` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaReplaceOutcome {
    /// The new generation.
    pub generation: u64,
    /// The numbers of the CAs that were deleted.
    pub old_ca_ids: Vec<u32>,
    /// The number of the new CA.
    pub new_ca_id: u32,
    /// Identities that were active and are now pending.
    pub identities_reset: u32,
    /// Certificate records that were deleted.
    pub certificates_deleted: u32,
    /// Unused enrollment tokens that were deleted.
    pub tokens_deleted: u32,
}
