//! Identities, access rules, certificate records and the integrity of the access data
//! (ADR 0019). The store treats CA certificates and keys, serials, token ids and
//! verifiers as opaque bytes: it links neither `seraf-pki` nor a TLS library.

mod ca;
mod integrity;
mod oidc;
mod ops;
pub(crate) use ops::OidcMark;
mod policy;
pub(crate) mod refusal;
mod rekey;
mod snapshot;
#[cfg(test)]
mod tests;

use std::fmt;
use std::sync::Arc;

use secrecy::{ExposeSecret, SecretBox};
use seraf_core::{
    Context, EnvironmentName, IdentityId, IdentityKind, IdentityName, RepositorySlug, format_utc,
};
use zeroize::Zeroizing;

pub(crate) use ops::lifecycle_ops::Mode;
pub(crate) use ops::write_initial_ca;
pub(crate) use rekey::{AccessPlan, plan_access, rekey_access};

pub use ca::{
    CaActivateOutcome, CaActivatePins, CaActivatePlan, CaBlocker, CaInvariant, CaNextView,
    CaReplaceOutcome, CaReplacePins, CaReplacePlan, CaRetiredView, CaRolloverView, CaRotateOutcome,
    CaRotatePlan, ca_certificate_fingerprint, next_ca_ready_by,
};
pub use integrity::Table;
pub use oidc::proof::{InvalidRowId, OidcProof, OidcRowId, OidcRowInfo, OidcRowState};
pub use oidc::{
    ClaimSpec, ClaimSpecs, ClaimValue, EnvironmentCondition, EnvironmentProtection,
    IdentityRefusal, IssuerKeys, IssuerRow, JobReinstatement, JobTokenRefusal, LinkRule,
    MAX_OIDC_ISSUERS, MAX_OIDC_POLICIES, MAX_OIDC_REPOSITORIES, MissReason, OidcError,
    OidcIssuerChange, OidcIssuerInfo, OidcIssuerSpec, OidcRepositoryInfo, OidcRepositorySpec,
    OidcTrustId, OidcTrustInfo, OidcTrustSpec, PinnedKeys, PolicyMiss, ProtectedWhy, RefCondition,
    ReinstatedPolicy, RepositoryRow, StepCondition, TokenIssuer, TokenMatch, TrustConditions,
    TrustRow,
};
pub use ops::{OidcPlannedRow, OidcRemoval, OidcRemovalOutcome, OidcRemovalPlan};
pub use policy::{DenyReason, Pattern, Rule};
#[cfg(any(test, feature = "test-util"))]
pub use refusal::RefusalFault;
pub use refusal::{RefusalFacts, RefusalKind};
pub use snapshot::{
    FileProblem, IntegrityReport, MAX_ACCESS_ROWS, MAX_LISTED_ROWS, OverLimit, TokenVerifier,
    WARN_ACCESS_ROWS,
};

use crate::crypto::MasterKey;
use crate::error::StoreError;
use crate::lifecycle::LifecycleError;
use crate::store::Store;
pub(crate) use snapshot::{AccessSnapshot, LifecycleKey, LifecycleRow};

/// How long a replaced certificate keeps working after the new one is first used.
pub(crate) const GRACE_SECS: i64 = 3600;
/// Records are deleted this long after they expire.
pub(crate) const RETENTION_SECS: i64 = 7 * 86_400;
/// How long a personal identity lives after enrollment.
pub const PERSONAL_LIFETIME_SECS: i64 = 30 * 86_400;
/// `last_seen_at` is written at most this often.
pub(crate) const LAST_SEEN_SECS: i64 = 3600;

/// An identity's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityStatus {
    /// Created, not enrolled yet.
    Pending,
    /// Enrolled.
    Active,
    /// Revoked; enrolling again with a new token brings it back.
    Revoked,
}

impl IdentityStatus {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Pending => 1,
            Self::Active => 2,
            Self::Revoked => 3,
        }
    }

    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Pending),
            2 => Some(Self::Active),
            3 => Some(Self::Revoked),
            _ => None,
        }
    }

    /// The word shown to operators.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

/// A certificate record's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateState {
    /// The newest certificate.
    Current,
    /// The one before it; works during the grace period.
    Previous,
    /// Replaced by a newer renewal; refused.
    Replaced,
    /// Revoked; refused.
    Revoked,
}

impl CertificateState {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Current => 1,
            Self::Previous => 2,
            Self::Replaced => 3,
            Self::Revoked => 4,
        }
    }

    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Current),
            2 => Some(Self::Previous),
            3 => Some(Self::Replaced),
            4 => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// A CA's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaState {
    /// Signs new certificates.
    Active,
    /// Prepared for a rollover.
    Next,
    /// No longer signs.
    Retired,
}

impl CaState {
    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Next => 2,
            Self::Retired => 3,
        }
    }

    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Active),
            2 => Some(Self::Next),
            3 => Some(Self::Retired),
            _ => None,
        }
    }
}

/// A stored CA, without its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaRecord {
    /// The CA's number, 1 or more.
    pub ca_id: u32,
    /// Its state.
    pub state: CaState,
    /// Its certificate, DER (1 to 16384 bytes).
    pub cert_der: Vec<u8>,
    /// When it was created, Unix seconds.
    pub created_at: i64,
}

/// A CA's private key, PKCS#8 bytes. Zeroized on drop; `Debug` is redacted.
pub struct CaKey(Zeroizing<Vec<u8>>);

impl CaKey {
    /// Wraps the key bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The key bytes. Handle with care.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for CaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CaKey([REDACTED])")
    }
}

/// The key that enrollment-token verifiers are derived under (ADR 0018). Zeroized on
/// drop; `Debug` is redacted.
pub struct TokenKey(SecretBox<[u8; 32]>);

impl TokenKey {
    /// The 32 key bytes. Handle with care.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

impl fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenKey([REDACTED])")
    }
}

/// The state of the access data.
// One value per call, and the failed report grows with every kind of row it lists.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessStatus {
    /// The store is sealed or not initialized.
    Sealed,
    /// Verified, and nothing has been stored yet.
    Empty,
    /// Verified at this generation.
    Verified {
        /// The generation of the verified data.
        generation: u64,
    },
    /// A check failed; the runner API refuses every call.
    Failed(IntegrityReport),
}

/// The in-memory state behind [`AccessStatus`]. `Ready` with generation 0 is `Empty`.
// One value per store, behind a lock: the size of the failed state does not matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum AccessState {
    Sealed,
    Ready(Arc<AccessSnapshot>),
    /// A check failed. The copy that was verified last is kept, if there was one in this
    /// process, so that `accept` and `reset` can tell which CA rows changed since. After a
    /// restart there is none, and `note` says what the saved refusal (ADR 0029) knows.
    /// `reference` is the OIDC reference that a removal leaves: the rows that were proven
    /// current, minus the removed ones. It exists only here, so seal, restart, `accept`,
    /// `reset` and every move to `Ready` drop it.
    Failed {
        report: IntegrityReport,
        last: Option<Arc<AccessSnapshot>>,
        note: refusal::Note,
        reference: Option<Arc<oidc::proof::OidcReference>>,
    },
}

/// Why job-token rows were not removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OidcRemovalError {
    /// The access data has not failed its check.
    #[error(
        "the access data has not failed its check, so job-token rows are not removed this way: change them with the normal commands, or run `serafd access verify`"
    )]
    CheckNotFailed,
    /// No row was named.
    #[error("no job-token row was named: pass the ids that `serafd access verify` lists")]
    NothingNamed,
    /// No row has this id.
    #[error(
        "no job-token row has one of these ids: run `serafd access verify` for the current ids"
    )]
    UnknownRow,
    /// Two rows have one id.
    #[error(
        "two job-token rows have the same id, so nothing was removed: run `serafd access reset`"
    )]
    AmbiguousRow,
    /// The rows changed after the list was shown.
    #[error(
        "the job-token rows changed since the list was shown, so nothing was removed: run `serafd access verify`, then review the list again"
    )]
    PlanChanged,
    /// Every row is proven current, so none is in doubt.
    #[error(
        "no job-token row is in doubt: remove single rows by the ids that `serafd access verify` lists"
    )]
    NoRowInDoubt,
    /// The access data has more rows than it may, so it was not loaded.
    #[error(
        "the access data has {} rows, but at most {} are allowed, so it was not loaded and no job-token row can be removed this way: run `serafd access reset`, or restore a backup into a new volume",
        .0.rows,
        .0.max
    )]
    OverLimit(OverLimit),
}

/// What an identity looks like to an operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityInfo {
    /// The identity's id.
    pub id: IdentityId,
    /// Its name.
    pub name: IdentityName,
    /// Its kind.
    pub kind: IdentityKind,
    /// Its status.
    pub status: IdentityStatus,
    /// When it expires, if it does (personal identities).
    pub expires_at: Option<i64>,
    /// When it was created.
    pub created_at: i64,
    /// When it last enrolled.
    pub enrolled_at: Option<i64>,
    /// When a request last used it. Outside the MAC; at most one write an hour.
    pub last_seen_at: Option<i64>,
    /// When its current certificate expires.
    pub certificate_not_after: Option<i64>,
    /// The serial of its current certificate (the one `certificate_not_after` belongs to).
    pub certificate_serial: Option<[u8; 16]>,
    /// Whether the row passed its integrity check. Only `false` after a failed check.
    pub verified: bool,
}

/// A rule as an operator sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleInfo {
    /// The identity the rule belongs to.
    pub identity: IdentityName,
    /// The rule.
    pub rule: Rule,
    /// Whether the row passed its integrity check. Only `false` after a failed check.
    pub verified: bool,
}

/// A protected environment as an operator sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedEnvironmentInfo {
    /// The repository.
    pub repository: RepositorySlug,
    /// The environment.
    pub environment: EnvironmentName,
    /// Whether the row passed its integrity check. Only `false` after a failed check.
    pub verified: bool,
}

/// What a reset did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetOutcome {
    /// The new generation.
    pub generation: u64,
    /// CAs that failed their row check and were deleted, by number: the first
    /// [`MAX_LISTED_ROWS`] that have one.
    pub dropped_cas: Vec<u32>,
    /// How many CA rows were deleted, also those without a number.
    pub dropped_cas_total: usize,
    /// Variables whose lifecycle row passed its check and was kept, as audit subjects
    /// (`variable:<scope>:<repository>:<environment>:<name>`).
    pub lifecycle_kept: Vec<String>,
    /// Variables whose lifecycle row is now disabled, as audit subjects: the row failed its
    /// check or could not be read, or it passed but may be an older copy (it differs from the
    /// last verified data, or the set check failed). A passing row keeps its expiry.
    pub lifecycle_disabled: Vec<String>,
    /// The ones of those whose variable is not stored at the row's own scope, as audit
    /// subjects: they only keep a broader variable with the same name from being served there.
    /// Counted in `lifecycle_disabled`, and listed under their own heading.
    pub lifecycle_unstored: Vec<String>,
    /// Lifecycle rows that could not be trusted and were deleted, as audit subjects: no stored
    /// variable was found for them (or their key names none), or they were extra copies of a
    /// key. The first [`MAX_LISTED_ROWS`].
    pub lifecycle_removed: Vec<String>,
    /// How many lifecycle rows were deleted, also those not listed.
    pub lifecycle_removed_total: usize,
    /// Whether there was no verified data to compare the lifecycle rows with, so that a
    /// deleted row went unseen.
    pub lifecycle_unproven: bool,
    /// Whether there was no verified data to compare the kept CAs with: one whose row passes
    /// its check can still be from an older copy.
    pub cas_unproven: bool,
    /// How many rows of each table could not be read; the tables with none are left out. They
    /// were deleted, except the settings of variables listed as disabled.
    pub unreadable: Vec<(Table, u32)>,
    /// How many protected environments were deleted.
    pub protected_deleted: u64,
    /// Whether the old generation could not be read and nothing else says what it was, so that
    /// counting starts again at 1.
    pub generation_unknown: bool,
}

impl ResetOutcome {
    /// What the operator must do next, one text for each thing the reset did that needs it.
    #[must_use]
    pub fn parts(&self) -> Vec<String> {
        let mut parts = Vec::new();
        if self.dropped_cas_total > 0 {
            parts.push(format!(
                "{} CA(s) failed their integrity check, or may be older copies, and were deleted: run `serafd ca init` to create a new CA, then enroll the machines again",
                self.dropped_cas_total
            ));
        }
        if !self.lifecycle_disabled.is_empty() {
            parts.push(format!(
                "{} variable(s) were disabled by the reset (the row failed its integrity check, or may be an older copy) and are not served; they are listed below. Check the expiry of each, then re-enable the ones that should be served in the admin UI or with `serafd var enable`, once available. A deleted row cannot always be detected, so also check which variables should have an expiry",
                self.lifecycle_disabled.len()
            ));
        }
        if !self.lifecycle_unstored.is_empty() {
            parts.push(format!(
                "{} of them have no variable stored at that place and only keep a broader variable with the same name from being served there: to remove such a setting, create the variable there and delete it again",
                self.lifecycle_unstored.len()
            ));
        }
        if self.lifecycle_unproven {
            parts.push("the reset had no verified data to compare with, so a variable that was disabled or got an expiry may have lost that setting: check every variable before you enroll the machines again".to_owned());
        }
        if self.cas_unproven {
            parts.push("the CAs could not be compared either: check with `serafd ca show` that the pin is the one you expect before you enroll a machine, and run `serafd ca replace` if it is not".to_owned());
        }
        if self.lifecycle_removed_total > 0 {
            parts.push(format!(
                "{} lifecycle row(s) that could not be trusted were removed (they are listed below): no stored variable was found for them, or they were extra copies. If one of your variables should be switched off or have an expiry, set it again in the admin UI",
                self.lifecycle_removed_total
            ));
        }
        let unreadable: u32 = self.unreadable.iter().map(|(_, n)| n).sum();
        if unreadable > 0 {
            let by_table: Vec<String> = self
                .unreadable
                .iter()
                .map(|(table, n)| format!("{}: {n}", table.name()))
                .collect();
            parts.push(format!(
                "{unreadable} row(s) could not be read ({}); they were deleted, except the settings of variables listed as disabled",
                by_table.join(", ")
            ));
        }
        if self.protected_deleted > 0 {
            parts.push(format!(
                "{} protected environment(s) were deleted: protect them again with `serafd env protect` before you add rules",
                self.protected_deleted
            ));
        }
        if self.generation_unknown {
            parts.push("the old generation could not be read, so counting starts again at 1; older backups can show a higher number".to_owned());
        }
        parts
    }

    /// What the operator must do next, if the reset removed a CA or disabled a variable.
    #[must_use]
    pub fn notice(&self) -> Option<String> {
        let parts = self.parts();
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    /// The names of the variables the reset disabled, and of the lifecycle rows it removed, as
    /// lines: a heading, then one name on each line. The message says how many there are and
    /// that they are listed.
    #[must_use]
    pub fn name_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let unstored: std::collections::HashSet<&str> =
            self.lifecycle_unstored.iter().map(String::as_str).collect();
        let own: Vec<&String> = self
            .lifecycle_disabled
            .iter()
            .filter(|n| !unstored.contains(n.as_str()))
            .collect();
        if !own.is_empty() {
            out.push("variables that were disabled:\n".to_owned());
            out.extend(own.iter().map(|n| format!("  {n}\n")));
        }
        if !self.lifecycle_unstored.is_empty() {
            out.push("disabled settings without a variable of their own:\n".to_owned());
            out.extend(self.lifecycle_unstored.iter().map(|n| format!("  {n}\n")));
        }
        if !self.lifecycle_removed.is_empty() {
            out.push("lifecycle rows that were removed:\n".to_owned());
            out.extend(self.lifecycle_removed.iter().map(|n| format!("  {n}\n")));
            if self.lifecycle_removed_total > self.lifecycle_removed.len() {
                out.push(format!(
                    "  and {} more line(s)\n",
                    self.lifecycle_removed_total - self.lifecycle_removed.len()
                ));
            }
        }
        out
    }
}

/// Whether adding a rule changed anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleChange {
    /// A new rule.
    Added,
    /// The rule existed with another `allow_protected`; it now has the new one.
    Updated,
    /// The same rule already existed.
    Unchanged,
}

/// A certificate as presented by a client, parsed by `seraf-pki`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresentedCertificate {
    /// The identity id from the certificate's URI.
    pub identity: IdentityId,
    /// The kind from the URI.
    pub kind: IdentityKind,
    /// The serial number.
    pub serial: [u8; 16],
    /// The end of validity, Unix seconds.
    pub not_after: i64,
    /// [`ca_certificate_fingerprint`] of the CA certificate that issued this certificate,
    /// as found by the caller with `seraf-pki` (`CaCertificate::issued`). The store
    /// requires it to be the fingerprint of the certificate of the CA that the
    /// certificate's record names, so a certificate from one CA cannot ride on a record of
    /// another (ADR 0023). All zeros if no CA issued it.
    pub issuer_fingerprint: [u8; 32],
}

/// A certificate that was just issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewCertificate {
    /// The serial number.
    pub serial: [u8; 16],
    /// The CA that signed it.
    pub ca_id: u32,
    /// When it was issued, Unix seconds.
    pub issued_at: i64,
    /// The end of validity, Unix seconds.
    pub not_after: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    Current,
    PreviousInGrace,
}

/// What proved a request's identity: a client certificate, or a verified job token.
///
/// A certificate has a serial and a standing; a token has neither, and has the issuer, the
/// token and what the decision gave at sign-in. The two cannot be mixed.
#[derive(Clone, Debug)]
pub(crate) enum Credential {
    Certificate {
        serial: [u8; 16],
        standing: Standing,
    },
    Token(oidc::token_auth::TokenCredential),
}

/// An authenticated request's identity and the credential that proved it.
#[derive(Clone, Debug)]
pub struct Principal {
    pub(crate) identity: IdentityId,
    pub(crate) name: IdentityName,
    pub(crate) kind: IdentityKind,
    pub(crate) credential: Credential,
}

impl Principal {
    /// The identity's id.
    #[must_use]
    pub const fn identity(&self) -> IdentityId {
        self.identity
    }

    /// The identity's name, for logs and audit entries.
    #[must_use]
    pub const fn name(&self) -> &IdentityName {
        &self.name
    }

    /// The identity's kind.
    #[must_use]
    pub const fn kind(&self) -> IdentityKind {
        self.kind
    }

    /// The serial of the certificate it presented; `None` for a job token.
    #[must_use]
    pub const fn serial(&self) -> Option<[u8; 16]> {
        match &self.credential {
            Credential::Certificate { serial, .. } => Some(*serial),
            Credential::Token(_) => None,
        }
    }

    /// Whether the certificate was replaced and is only working in its grace period. Always
    /// `false` for a job token.
    #[must_use]
    pub const fn is_in_grace(&self) -> bool {
        matches!(
            self.credential,
            Credential::Certificate {
                standing: Standing::PreviousInGrace,
                ..
            }
        )
    }

    /// The only context a job token may read: the repository of its mapping and the environment
    /// of its policy. `None` for a certificate, whose context the caller chooses among its rules.
    #[must_use]
    pub const fn token_context(&self) -> Option<&Context> {
        match &self.credential {
            Credential::Token(t) => Some(&t.context),
            Credential::Certificate { .. } => None,
        }
    }

    /// What `GetStatus` says about a job token; `None` for a certificate.
    #[must_use]
    pub fn token_status(&self) -> Option<TokenStatus> {
        let Credential::Token(t) = &self.credential else {
            return None;
        };
        let age_end = t
            .token
            .issued_at()
            .saturating_add(u64::from(t.issuer.max_token_age));
        let end = t.token.expires_at().min(age_end);
        Some(TokenStatus {
            issuer: t.issuer.name.clone(),
            valid_until: i64::try_from(end).unwrap_or(i64::MAX),
            context: t.context.clone(),
        })
    }
}

/// What `GetStatus` says about a caller with a job token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenStatus {
    /// The issuer's configured name.
    pub issuer: seraf_core::OidcIssuerName,
    /// The moment the server stops accepting the token, Unix seconds: the earlier of its `exp`
    /// and its `iat` plus the issuer's longest age, without the clock skew.
    pub valid_until: i64,
    /// The repository and environment the token is for.
    pub context: Context,
}

/// What `GetStatus` says about the caller's certificate. A job token has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateStatus {
    /// The serial of the certificate presented.
    pub serial: [u8; 16],
    /// Its state.
    pub state: CertificateState,
    /// Its end of validity.
    pub not_after: i64,
}

/// What `GetStatus` reports about the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalStatus {
    /// The identity's name.
    pub name: IdentityName,
    /// Its id.
    pub id: IdentityId,
    /// Its kind.
    pub kind: IdentityKind,
    /// Its status.
    pub status: IdentityStatus,
    /// When it enrolled, if it did.
    pub enrolled_at: Option<i64>,
    /// When it expires, if it does.
    pub expires_at: Option<i64>,
    /// The certificate presented; `None` for a job token.
    pub certificate: Option<CertificateStatus>,
    /// The identity's rules, sorted. For a job token only those that apply to its context: a
    /// job identity shared by several repositories shows nothing about the others.
    pub rules: Vec<Rule>,
}

/// An enrollment token as stored. The store never sees the token, only its verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredTokenRecord {
    /// The token's public id.
    pub id: [u8; 10],
    /// The identity it enrolls.
    pub identity_id: IdentityId,
    /// That identity's kind.
    pub kind: IdentityKind,
    /// The verifier to check a presented token against.
    pub verifier: TokenVerifier,
    /// When it was created.
    pub created_at: i64,
    /// When it expires.
    pub expires_at: i64,
    /// When it was used, if it was.
    pub used_at: Option<i64>,
    /// Who created it.
    pub created_by: String,
}

/// Why a certificate is not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthFailure {
    /// The server has no record of the certificate (or its record names someone else).
    UnknownCertificate {
        /// Whether a record exists but disagrees with the certificate.
        recorded_mismatch: bool,
    },
    /// The identity or the certificate was revoked.
    Revoked,
    /// A replaced certificate was used after its grace period.
    Superseded,
    /// The identity expired.
    IdentityExpired,
}

/// Why an enrollment token was not accepted. The caller always gets one answer;
/// the exact reason goes to the log and the audit log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenRefusal {
    /// The text is not an enrollment token, so there was no id to look up.
    Malformed,
    /// No token with this id.
    Unknown,
    /// The id exists but the secret does not match.
    WrongSecret,
    /// The token was used before.
    AlreadyUsed {
        /// When.
        at: i64,
    },
    /// The token expired.
    Expired {
        /// When.
        at: i64,
    },
}

impl TokenRefusal {
    pub(crate) fn describe(self) -> String {
        match self {
            Self::Malformed => "malformed token text".to_owned(),
            Self::Unknown => "unknown token id".to_owned(),
            Self::WrongSecret => "wrong secret".to_owned(),
            Self::AlreadyUsed { at } => format!("already used at {}", format_utc(at)),
            Self::Expired { at } => format!("expired at {}", format_utc(at)),
        }
    }
}

/// Everything the access operations can refuse or fail with. The `Display` text says
/// what to do next and never says why a context was refused.
#[derive(thiserror::Error)]
#[non_exhaustive]
pub enum AccessError {
    /// The store is sealed.
    #[error("the store is sealed: run `serafd unseal` first")]
    Sealed,
    /// The access data failed its integrity check.
    #[error("access data failed its integrity check: run `serafd access verify`")]
    AccessIntegrity,
    /// The certificate is not accepted.
    #[error("{}", .0.message())]
    Unauthenticated(AuthFailure),
    /// The context is not allowed. The reason is for the log, never for the caller.
    #[error(
        "no access to the requested context: ask an operator to check the identity's access rules"
    )]
    ContextDenied(DenyReason),
    /// A personal identity is too close to its expiry to renew.
    #[error(
        "the identity expires on {} and cannot renew: ask an operator for a new enrollment token, then run `seraf enroll`",
        format_utc(*.expires_at)
    )]
    ReenrollmentRequired {
        /// When the identity expires.
        expires_at: i64,
    },
    /// The enrollment token was not accepted.
    #[error(
        "enrollment token not accepted (wrong, expired or already used): ask an operator for a new token"
    )]
    EnrollmentRefused(TokenRefusal),
    /// No identity has this name.
    #[error("no such identity: see `serafd identity ls`")]
    NoSuchIdentity,
    /// An identity with this name exists.
    #[error("the identity already exists: choose another name, or see `serafd identity ls`")]
    IdentityExists,
    /// The identity is not the one expected, or it has rules or certificates.
    #[error(
        "the identity changed or is in use, so it was not deleted: see `serafd identity ls` and `serafd rule ls`"
    )]
    IdentityInUse,
    /// A job token is not accepted. The reason is for the log, never for the caller: the text is
    /// the same whether the repository is not mapped, no policy matches, several do, the
    /// environment is protected, the identity is revoked, or the call is not one a token may make.
    #[error(
        "no policy lets this job in: run `seraf claims` in the job and give its output to an operator, who can add one with `serafd oidc trust add`"
    )]
    TokenRefused(JobTokenRefusal),
    /// A job identity was asked to do something only certificate identities do.
    #[error(
        "job identities are not supported by this version: use a runner or personal identity, see `serafd identity ls`"
    )]
    JobIdentity,
    /// `access accept` is refused because the access data has more rows than it may.
    #[error("{}", .0.accept_text())]
    AccessOverLimit(OverLimit),
    /// `access reset` would have to leave out settings of variables, which could switch a
    /// disabled variable on again; nothing was changed.
    #[error(
        "access reset changed nothing: there are more disabled or unreadable variable settings to keep than the limit allows, and leaving some out could switch a disabled variable on again: restore a backup into a new volume"
    )]
    ResetWouldDropSettings,
    /// `access accept` never accepts rows that cannot be read.
    #[error(
        "{rows} row(s) cannot be read, and `access accept` never accepts those: run `serafd access reset`, which deletes them (the settings of stored variables are kept as disabled), or restore a backup into a new volume"
    )]
    RowsUnreadable {
        /// How many rows cannot be read.
        rows: u32,
    },
    /// `access accept` never accepts OIDC rows that failed their check.
    #[error(
        "a job-token row (issuer, repository mapping or trust policy) failed its check, and `access accept` never accepts that: run `serafd access verify`, then remove the rows it lists as failed with `serafd access remove-rows ID...`, or run `serafd access reset`"
    )]
    OidcRowsFailed,
    /// `access accept` never accepts OIDC rows that differ from the last verified set or that
    /// nothing proves current.
    #[error(
        "a job-token row (issuer, repository mapping or trust policy) differs from the data the server verified, or may be an old copy, and `access accept` never accepts that: run `serafd access verify`, then remove the rows it lists with `serafd access remove-rows ID...`, or run `serafd access reset`"
    )]
    OidcRowsChanged,
    /// A change would break a link rule of the job-token data.
    #[error(
        "this change would break a rule of the job-token data ({}): remove or change the job-token rows that use it first",
        .0.text()
    )]
    OidcLink(LinkRule),
    /// Removing job-token rows was refused.
    #[error("{0}")]
    OidcRemoval(OidcRemovalError),
    /// A job-token operation was refused; the message says what to do next.
    #[error("{0}")]
    Oidc(OidcError),
    /// A CA with this number, or another active CA, exists.
    #[error("a CA already exists: nothing to do, or see `serafd ca show`")]
    CaExists,
    /// There is no CA to replace.
    #[error("there is no CA: run `serafd ca init` first")]
    NoCa,
    /// The CAs are not the ones the plan showed.
    #[error("the CAs changed since the plan was shown: run `serafd ca show`, then try again")]
    CaPlanChanged,
    /// A change would break a rule of the CA set.
    #[error(
        "this would break a rule of the CA set ({0}): run `serafd ca show` to see the CAs, then change them with a command that keeps the rule"
    )]
    CaInvariant(CaInvariant),
    /// The stored CAs break a rule of the CA set.
    #[error(
        "the stored CAs break a rule of the CA set ({0}): run `serafd ca replace`, or restore a backup"
    )]
    CaSetDamaged(CaInvariant),
    /// `access accept` never accepts CA rows that failed their check.
    #[error(
        "a CA row failed its check, and `access accept` never accepts that: run `serafd access reset`, then `serafd ca init` if no CA is left"
    )]
    CaRowsFailed,
    /// `access accept` never accepts CA rows that differ from the last verified set.
    ///
    /// The last verified set is held only in memory: after a restart there is none, so a CA
    /// row with a valid MAC from an older copy under the same master key is not caught here
    /// (ADR 0023 §3; `access verify` lists every CA with its pin for review).
    #[error(
        "a CA row differs from the last verified set, and `access accept` never accepts that: run `serafd access reset` (it drops those CA rows), then `serafd ca init` if no CA is left; if a CA is left and its key may have leaked, run `serafd rekey`, then `serafd ca replace`"
    )]
    CaRowsChanged,
    /// A request to replace the CA was malformed: a bug in the caller.
    #[error("the request to replace the CA was invalid and nothing was changed: report a bug")]
    CaReplaceRequestInvalid,
    /// A rotate was asked for while a next CA exists.
    #[error(
        "a rollover is already in progress (a next CA exists): run `serafd ca activate` when `serafd status` says it is ready"
    )]
    CaRolloverInProgress,
    /// A rotate was asked for while a retired CA still exists.
    #[error(
        "the retired CA is still trusted for its certificates ({}): run `serafd ca rotate` again after that",
        .delete_after.map_or_else(|| "see `serafd ca show`".to_owned(), |t| format!("it is deleted after {}", format_utc(t)))
    )]
    CaRetiredPresent {
        /// When the retired CA is deleted at the latest, if known.
        delete_after: Option<i64>,
    },
    /// An activation was asked for without a next CA.
    #[error("there is no next CA: start one with `serafd ca rotate`")]
    CaNoNext,
    /// An activation was asked for before the store is ready.
    #[error(
        "not ready to activate: {blocking} identities still hold certificates issued before the next CA was trusted: wait until {}, or revoke the listed identities with `serafd identity revoke NAME` and enroll them again after activation",
        .ready_by.map_or_else(|| "they renew".to_owned(), format_utc)
    )]
    CaNotReady {
        /// How many identities block.
        blocking: u32,
        /// The latest time they all stop blocking.
        ready_by: Option<i64>,
    },
    /// `put_ca` was asked for a next CA.
    #[error("a next CA is made by a rotate only: run `serafd ca rotate`")]
    CaUseRotate,
    /// A request to rotate or activate was malformed: a bug in the caller.
    #[error("the request to change the CAs was invalid and nothing was changed: report a bug")]
    CaRequestInvalid,
    /// The reviewed generation is not the current one.
    #[error(
        "the reviewed generation is not the current one (it is {current}): run `serafd access verify` again and review it"
    )]
    GenerationMismatch {
        /// The generation in the database now.
        current: u64,
    },
    /// The rows changed after they were reviewed, or the fingerprint is wrong.
    #[error(
        "the access data is not the data that was reviewed: run `serafd access verify` again and review it"
    )]
    FingerprintMismatch,
    /// The fingerprint is not in the form `serafd access verify` shows.
    #[error(
        "the fingerprint must be 32 hex characters as shown by `serafd access verify`: copy it from there"
    )]
    InvalidFingerprint,
    /// Accepting only makes sense after a failed check.
    #[error(
        "the access data has not failed its check, so there is nothing to accept: change it with the normal commands, or run `serafd access verify`"
    )]
    NothingToAccept,
    /// A lifecycle change was refused; the message says what to choose instead.
    #[error("{0}")]
    Lifecycle(LifecycleError),
    /// Another store error.
    #[error(transparent)]
    Store(StoreError),
}

/// Hand-written so that no `{:?}` of a refusal can print why a context was denied or
/// which token check failed.
impl fmt::Debug for AccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sealed => f.write_str("Sealed"),
            Self::AccessIntegrity => f.write_str("AccessIntegrity"),
            Self::Unauthenticated(failure) => {
                f.debug_tuple("Unauthenticated").field(failure).finish()
            }
            Self::ContextDenied(_) => f.write_str("ContextDenied"),
            Self::ReenrollmentRequired { expires_at } => f
                .debug_struct("ReenrollmentRequired")
                .field("expires_at", expires_at)
                .finish(),
            Self::EnrollmentRefused(_) => f.write_str("EnrollmentRefused"),
            Self::NoSuchIdentity => f.write_str("NoSuchIdentity"),
            Self::IdentityExists => f.write_str("IdentityExists"),
            Self::IdentityInUse => f.write_str("IdentityInUse"),
            Self::TokenRefused(_) => f.write_str("TokenRefused"),
            Self::JobIdentity => f.write_str("JobIdentity"),
            Self::AccessOverLimit(limit) => f.debug_tuple("AccessOverLimit").field(limit).finish(),
            Self::ResetWouldDropSettings => f.write_str("ResetWouldDropSettings"),
            Self::RowsUnreadable { rows } => f
                .debug_struct("RowsUnreadable")
                .field("rows", rows)
                .finish(),
            Self::OidcRowsFailed => f.write_str("OidcRowsFailed"),
            Self::OidcRowsChanged => f.write_str("OidcRowsChanged"),
            Self::OidcLink(rule) => f.debug_tuple("OidcLink").field(rule).finish(),
            Self::OidcRemoval(e) => f.debug_tuple("OidcRemoval").field(e).finish(),
            Self::Oidc(e) => f.debug_tuple("Oidc").field(e).finish(),
            Self::CaExists => f.write_str("CaExists"),
            Self::NoCa => f.write_str("NoCa"),
            Self::CaPlanChanged => f.write_str("CaPlanChanged"),
            Self::CaInvariant(i) => f.debug_tuple("CaInvariant").field(i).finish(),
            Self::CaSetDamaged(i) => f.debug_tuple("CaSetDamaged").field(i).finish(),
            Self::CaRowsFailed => f.write_str("CaRowsFailed"),
            Self::CaRowsChanged => f.write_str("CaRowsChanged"),
            Self::CaReplaceRequestInvalid => f.write_str("CaReplaceRequestInvalid"),
            Self::CaRolloverInProgress => f.write_str("CaRolloverInProgress"),
            Self::CaRetiredPresent { delete_after } => f
                .debug_struct("CaRetiredPresent")
                .field("delete_after", delete_after)
                .finish(),
            Self::CaNoNext => f.write_str("CaNoNext"),
            Self::CaUseRotate => f.write_str("CaUseRotate"),
            Self::CaNotReady { blocking, ready_by } => f
                .debug_struct("CaNotReady")
                .field("blocking", blocking)
                .field("ready_by", ready_by)
                .finish(),
            Self::CaRequestInvalid => f.write_str("CaRequestInvalid"),
            Self::GenerationMismatch { current } => f
                .debug_struct("GenerationMismatch")
                .field("current", current)
                .finish(),
            Self::FingerprintMismatch => f.write_str("FingerprintMismatch"),
            Self::InvalidFingerprint => f.write_str("InvalidFingerprint"),
            Self::NothingToAccept => f.write_str("NothingToAccept"),
            Self::Lifecycle(e) => f.debug_tuple("Lifecycle").field(e).finish(),
            // The text of this refusal names no secret and says what happened: it is what a
            // log line with the id of an internal error needs.
            Self::Store(e @ StoreError::AccessFull { .. }) => write!(f, "Store({e})"),
            Self::Store(e) => f.debug_tuple("Store").field(e).finish(),
        }
    }
}

impl AuthFailure {
    fn message(self) -> &'static str {
        match self {
            Self::UnknownCertificate { .. } => {
                "this certificate is not known to the server: ask an operator for a new enrollment token, then run `seraf enroll`"
            }
            Self::Revoked => {
                "the identity or this certificate was revoked: if this machine should have access, ask an operator for a new enrollment token"
            }
            Self::Superseded => {
                "this certificate was replaced by a renewal: start the job again to load the new one; if this machine did not renew, ask an operator to revoke the identity"
            }
            Self::IdentityExpired => {
                "the identity expired: ask an operator for a new enrollment token"
            }
        }
    }
}

impl From<StoreError> for AccessError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::Sealed => Self::Sealed,
            StoreError::AccessIntegrity => Self::AccessIntegrity,
            other => Self::Store(other),
        }
    }
}

impl From<LifecycleError> for AccessError {
    fn from(err: LifecycleError) -> Self {
        Self::Lifecycle(err)
    }
}

impl AccessError {
    /// The same refusal as a [`StoreError`], for operations that answer with one. Only the
    /// refusals that can come out of a variable write have a counterpart; the rest cannot
    /// happen there and read as an integrity failure.
    pub(crate) fn into_store(self) -> StoreError {
        match self {
            Self::Sealed => StoreError::Sealed,
            Self::AccessIntegrity => StoreError::AccessIntegrity,
            Self::Store(e) => e,
            _ => StoreError::Integrity,
        }
    }
}

impl From<rusqlite::Error> for AccessError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.into())
    }
}

/// What the log says when the access data holds `rows` rows, which is half of what it may.
pub(crate) fn fullness_text(rows: u64) -> String {
    format!(
        "the access data has {rows} of at most {MAX_ACCESS_ROWS} rows. Delete identities that are not used any more with `serafd identity rm NAME`"
    )
}

/// The enrollment-token key: bytes 0 to 31 of `BLAKE2b-512(key = master key,
/// lp8("seraf/enrollment-token-key") | 0x01)` (ADR 0018).
pub(crate) fn derive_token_key(mk: &MasterKey) -> Result<TokenKey, StoreError> {
    Ok(TokenKey(mk.derive_key(integrity::TOKEN_KEY_LABEL)?))
}

/// The report of a load at unseal, with the proof of the OIDC rows that the database alone
/// gives, decided by [`oidc::proof::assess`] together with the saved refusal (ADR 0029).
fn with_stored_proof(mut loaded: snapshot::Loaded, note: &refusal::Note) -> IntegrityReport {
    let assessed = oidc::proof::assess(&loaded, &oidc::proof::Held::Nothing, Some(note));
    loaded.report.oidc_rows = assessed.rows;
    loaded.report.oidc_proof = assessed.proof;
    loaded.report
}

impl Store {
    /// Loads and checks the access data after the master key is available. Never
    /// fails: a failed check leaves the store unsealed with the access data
    /// [`AccessStatus::Failed`], so that an operator can work.
    pub(crate) fn load_access(&self, mk: &MasterKey) {
        let state = self.with_conn_raw(|conn| {
            // The saved refusal (ADR 0029) decides first: with it the data is refused even
            // if the database verifies on its own.
            let note = refusal::read_note(self.open_files.db_path(), mk);
            log_refusal(&note);
            let failed = |mut report: IntegrityReport| {
                if note.is_refusal() {
                    report.refused = true;
                }
                report.refusal = note.facts(None);
                AccessState::Failed {
                    report,
                    last: None,
                    note: note.clone(),
                    reference: None,
                }
            };
            let loaded = integrity::AccessKey::derive(mk)
                .and_then(|key| snapshot::load(conn, &key).map(|l| (key, l)));
            match loaded {
                Ok((key, loaded)) if loaded.report.is_ok() => {
                    let generation = loaded.report.generation.unwrap_or(0);
                    match loaded
                        .data
                        .macs(&key)
                        .and_then(|m| integrity::set_mac(&key, generation, &m))
                    {
                        Ok(_) if note.is_refusal() => failed(with_stored_proof(loaded, &note)),
                        Ok(set_mac) => {
                            let changed = snapshot::read_integrity_changed_at(conn)
                                .ok()
                                .flatten()
                                .map_or_else(String::new, |t| {
                                    format!(", last change {} UTC", format_utc(t))
                                });
                            tracing::info!(
                                "access data verified, generation {generation}{changed}"
                            );
                            let rows = snapshot::total_rows(&loaded.data);
                            if rows >= WARN_ACCESS_ROWS {
                                tracing::warn!("{}", fullness_text(rows));
                            }
                            AccessState::Ready(Arc::new(AccessSnapshot {
                                data: loaded.data,
                                generation,
                                set_mac,
                            }))
                        }
                        Err(_) => failed(IntegrityReport::unreadable()),
                    }
                }
                Ok((_, loaded)) => {
                    log_failure(&loaded.report);
                    failed(with_stored_proof(loaded, &note))
                }
                Err(_) => {
                    tracing::error!(
                        "cannot read the access data: the runner API refuses every call; run `serafd access verify`"
                    );
                    failed(IntegrityReport::unreadable())
                }
            }
        });
        *self
            .access
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = state;
    }

    /// Forgets the verified copy and throttle state, at seal.
    pub(crate) fn clear_access(&self) {
        *self
            .access
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = AccessState::Sealed;
        *self
            .note
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.oidc_throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.withheld
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// When the access data was last changed (`access_integrity.updated_at`), Unix
    /// seconds; `None` if nothing has been stored yet. Needs no key.
    ///
    /// # Errors
    ///
    /// A database error.
    pub fn access_changed_at(&self) -> Result<Option<i64>, StoreError> {
        self.with_conn_raw(snapshot::read_integrity_changed_at)
    }

    /// The state of the access data.
    pub fn access_status(&self) -> AccessStatus {
        match &*self
            .access
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            AccessState::Sealed => AccessStatus::Sealed,
            AccessState::Ready(s) if s.generation == 0 => AccessStatus::Empty,
            AccessState::Ready(s) => AccessStatus::Verified {
                generation: s.generation,
            },
            AccessState::Failed { report, note, .. } => {
                let mut report = report.clone();
                report.refusal = note.facts(None);
                AccessStatus::Failed(report)
            }
        }
    }
}

/// The log line of a saved refusal found at unseal.
fn log_refusal(note: &refusal::Note) {
    let Some(facts) = note.facts(None) else {
        return;
    };
    match facts.kind {
        RefusalKind::Finding {
            noticed_at,
            verified_generation,
            ..
        } => tracing::error!(
            "access data refused: on {} UTC this server noticed that it was not the data it verified last (generation {verified_generation}): the runner API refuses every call; run serafd access verify",
            format_utc(noticed_at)
        ),
        RefusalKind::Unusable { reason, .. } => tracing::error!(
            "access data refused: {} exists but cannot be used ({reason}): the runner API refuses every call; run serafd access verify",
            facts.path
        ),
    }
}

fn log_failure(report: &IntegrityReport) {
    if let Some(limit) = &report.over_limit {
        tracing::error!("{}", limit.text());
        return;
    }
    for (table, row_id) in report.failed_rows.iter().take(MAX_LISTED_ROWS) {
        tracing::error!("access data row failed its check: {table} {row_id}");
    }
    if report.failed_total > MAX_LISTED_ROWS {
        tracing::error!(
            "and {} more rows failed their check",
            report.failed_total - MAX_LISTED_ROWS
        );
    }
    tracing::error!(
        "access data failed its integrity check ({} rows, set MAC {}): the runner API refuses every call; run `serafd access verify` and review the rows: {}",
        report.failed_total,
        if report.set_mac_ok {
            "matches"
        } else {
            "does not match"
        },
        report.advice()
    );
}

/// Whether the access data of the database in `conn` is the data of `snap`.
pub(crate) fn matches_snapshot(
    conn: &rusqlite::Connection,
    mk: &MasterKey,
    snap: &snapshot::AccessSnapshot,
) -> Result<bool, StoreError> {
    let key = integrity::AccessKey::derive(mk)?;
    Ok(snapshot::load(conn, &key)?.report.is_snapshot(snap))
}

/// Stored generation, whether it was verified (needs the key), and when it last changed.
pub(crate) type SummaryFacts = (Option<u64>, Option<bool>, Option<i64>);

/// What a backup or restore summary says about the access data of the database in
/// `conn`: the stored generation, whether it was verified (only with the access key) and
/// when it last changed.
pub(crate) fn summary_facts(
    conn: &rusqlite::Connection,
    mk: Option<&MasterKey>,
) -> Result<SummaryFacts, StoreError> {
    // An integrity row that cannot be read has no generation to tell.
    let stored = match snapshot::read_integrity_state(conn)? {
        snapshot::IntegrityRead::Row(g, _) => Some(g),
        _ => None,
    };
    let verified = match mk {
        Some(mk) => {
            let key = integrity::AccessKey::derive(mk)?;
            Some(snapshot::load(conn, &key)?.report.is_ok())
        }
        None => None,
    };
    Ok((stored, verified, snapshot::read_integrity_changed_at(conn)?))
}
