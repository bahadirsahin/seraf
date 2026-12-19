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
    /// A CA key does not decrypt under the master key.
    KeyUnreadable,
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
            Self::KeyUnreadable => "a CA key does not decrypt under the master key",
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

/// The pins that a `ca activate` writes to its audit entry: one for every CA the plan showed.
/// The store holds certificates as opaque bytes, so the caller computes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaActivatePins {
    /// The pin of each CA the plan showed, by number.
    pub pins: Vec<(u32, String)>,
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

/// What `ca rotate` would do, found without writing. It holds no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaRotatePlan {
    /// Every CA row, by number. A rotate keeps them all.
    pub cas: Vec<CaRecord>,
    /// The number the next CA must have: the highest number above plus one.
    pub next_ca_id: u32,
    /// A retired CA that no record names any more: the rotate deletes it in the same
    /// change, with its own audit entry.
    pub retired_to_delete: Option<u32>,
    /// The generation of the access data now.
    pub generation: u64,
}

/// What a `ca rotate` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaRotateOutcome {
    /// The new generation.
    pub generation: u64,
    /// The number of the new next CA.
    pub ca_id: u32,
    /// When the store committed the rotate, Unix seconds. The readiness of an activation
    /// counts from here, and it is stored as the CA's `created_at`.
    pub rotated_at: i64,
}

/// An identity whose certificate the server would still accept and that was issued before
/// the next CA was trusted, so it blocks an activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaBlocker {
    /// The identity.
    pub identity: IdentityName,
    /// When its latest blocking certificate ends: the identity stops blocking then at the
    /// latest, Unix seconds.
    pub not_after: i64,
}

/// What `ca activate` would do now, found without writing. It holds no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaActivatePlan {
    /// Every CA row, by number.
    pub cas: Vec<CaRecord>,
    /// The next CA, which becomes active.
    pub activate_ca_id: u32,
    /// The active CA, which becomes retired: its key is destroyed.
    pub retire_ca_id: u32,
    /// When the rotate committed, Unix seconds.
    pub rotated_at: i64,
    /// Whether an activation would be accepted now.
    pub ready: bool,
    /// The identities that block it, by name.
    pub blocking: Vec<CaBlocker>,
    /// The latest time they all stop blocking, if any block. A revoked identity stops at
    /// once.
    pub ready_by: Option<i64>,
    /// The unused enrollment tokens, which are kept: identity name and token id. Their
    /// holders need the new pin.
    pub unused_tokens: Vec<(IdentityName, String)>,
    /// The generation of the access data now.
    pub generation: u64,
}

/// An activation waits until every certificate that the server would still accept was
/// issued at least this long after the rotate committed: the time that requests on the old
/// listener cycle may still need (ADR 0023).
pub(crate) const READY_MARGIN_SECS: i64 = 3600;

/// The longest life of a certificate the server issues: the runner certificate's, which is
/// longer than the personal one's (a test against `seraf-pki` keeps it that way).
const LONGEST_CERT_LIFETIME_SECS: i64 = 30 * 86_400;

/// The time by which the next CA, made at `rotated_at`, is ready at the latest, as `status`,
/// `ca show`, the activate plan and `ca rotate` show it. `ready_by` is the latest end of the
/// certificates that block now. While `now` is before `rotated_at` plus the margin, a
/// certificate issued in that first hour still counts as old, so the time is the later of
/// `ready_by` and the end of such a certificate (margin plus the longest certificate
/// lifetime); after that hour `ready_by` alone is right.
#[must_use]
pub fn next_ca_ready_by(rotated_at: i64, now: i64, ready_by: Option<i64>) -> Option<i64> {
    let margin_end = rotated_at.saturating_add(READY_MARGIN_SECS);
    if now >= margin_end {
        return ready_by;
    }
    let latest = margin_end.saturating_add(LONGEST_CERT_LIFETIME_SECS);
    Some(ready_by.map_or(latest, |t| t.max(latest)))
}

/// What a `ca activate` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaActivateOutcome {
    /// The new generation.
    pub generation: u64,
    /// The CA that is active now.
    pub activated_ca_id: u32,
    /// The CA that was retired, and whose key was destroyed.
    pub retired_ca_id: u32,
}

/// How far the next CA is from activation, for `status` and `ca show`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaNextView {
    /// The next CA's number.
    pub ca_id: u32,
    /// Whether an activation would be accepted now.
    pub ready: bool,
    /// The latest time the blocking identities all stop blocking, if any block.
    pub ready_by: Option<i64>,
    /// How many identities block.
    pub blocking: u32,
}

/// What `status` says about the retired CA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaRetiredView {
    /// The retired CA's number.
    pub ca_id: u32,
    /// Until when a certificate that the server would still accept names it, Unix seconds;
    /// `None` if none does, so it is no longer a root for client certificates.
    pub trusted_until: Option<i64>,
    /// When it is deleted at the latest (the last record that names it is pruned), if a
    /// record names it.
    pub delete_after: Option<i64>,
}

/// The rollover state of the CA set, read from the stored rows without decrypting any key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CaRolloverView {
    /// The next CA, if there is one.
    pub next: Option<CaNextView>,
    /// The retired CA, if there is one.
    pub retired: Option<CaRetiredView>,
}
