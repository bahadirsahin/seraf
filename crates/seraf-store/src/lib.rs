//! Seraf's encrypted store: key hierarchy, sealing and the SQLite database layer.
//!
//! See ADR 0015 for the design and the normative byte formats, and ADR 0016
//! for the recovery key and the audit log. This crate is
//! used only by the server (`serafd`); the runner CLI never links it.

mod aad;
mod access;
mod audit;
mod auth;
mod auth_rekey;
mod backup;
mod crypto;
mod db;
mod derive;
mod error;
mod file_check;
#[cfg(fuzzing)]
pub mod fuzzing;
mod kdf;
mod keystore;
mod lifecycle;
mod notes;
mod notices;
mod passphrase;
#[cfg(any(test, feature = "test-util"))]
pub mod probe;
mod recovery;
mod rekey;
mod restore;
mod role_merge;
mod stop;
mod store;
#[cfg(test)]
mod test_log;
#[cfg(test)]
mod v6_upgrade_tests;
mod variables;
mod webhook;

#[cfg(any(test, feature = "test-util"))]
pub use access::RefusalFault;
pub use access::{
    AccessError, AccessStatus, AuthFailure, CaActivateOutcome, CaActivatePins, CaActivatePlan,
    CaBlocker, CaInvariant, CaKey, CaNextView, CaRecord, CaReplaceOutcome, CaReplacePins,
    CaReplacePlan, CaRetiredView, CaRolloverView, CaRotateOutcome, CaRotatePlan, CaState,
    CertificateState, CertificateStatus, ClaimSpec, ClaimSpecs, ClaimValue, DenyReason,
    EnvironmentCondition, EnvironmentProtection, FileProblem, IdentityInfo, IdentityRefusal,
    IdentityStatus, IntegrityReport, InvalidRowId, IssuerKeys, IssuerRow, JobReinstatement,
    JobTokenRefusal, LinkRule, MAX_OIDC_ISSUERS, MAX_OIDC_POLICIES, MAX_OIDC_REPOSITORIES,
    MissReason, NewCertificate, OidcError, OidcIssuerChange, OidcIssuerInfo, OidcIssuerSpec,
    OidcPlannedRow, OidcProof, OidcRemoval, OidcRemovalError, OidcRemovalOutcome, OidcRemovalPlan,
    OidcRepositoryInfo, OidcRepositorySpec, OidcRowId, OidcRowInfo, OidcRowState, OidcTrustId,
    OidcTrustInfo, OidcTrustSpec, OverLimit, PERSONAL_LIFETIME_SECS, Pattern, PinnedKeys,
    PolicyMiss, PresentedCertificate, Principal, PrincipalStatus, ProtectedEnvironmentInfo,
    ProtectedWhy, RefCondition, RefusalFacts, RefusalKind, ReinstatedPolicy, RepositoryRow,
    ResetOutcome, Rule, RuleChange, RuleInfo, StepCondition, StoredTokenRecord, Table, TokenIssuer,
    TokenKey, TokenMatch, TokenRefusal, TokenStatus, TokenVerifier, TrustConditions, TrustRow,
    ca_certificate_fingerprint, next_ca_ready_by,
};
pub use audit::{Acting, AuditDetail, AuditDetailError, AuditEvent, AuditOutcome};
pub use auth::AuthStore;
pub use backup::{BackupSummary, StoreCounts, clean_stale_backups};
pub use derive::DerivationDoor;
pub use error::StoreError;
pub use kdf::KdfParams;
pub use lifecycle::{
    EXPIRY_PRESET_DAYS, ExpirySpec, Lifecycle, LifecycleChange, LifecycleEntry, LifecycleError,
    LifecycleOutcome, MAX_EXPIRY_SECS, REMINDER_DAYS, Reminders, Withheld,
};
pub use notes::{NoteChange, NoteDone, NoteOutcome, NoteState, VariableNote};
pub use notices::{Delivery, EXPIRY_NOTICE_DAYS, Notice, NoticePlan, NoticeState, SkipReason};
pub use passphrase::{Passphrase, PassphraseError};
pub use recovery::{RecoveryKey, RecoveryKeyError, RecoveryKeyId, RecoveryKeyText};
#[cfg(any(test, feature = "test-util"))]
pub use rekey::RekeyFault;
pub use rekey::{RekeyBlocker, RekeyOutcome, RekeyPlan};
pub use restore::{RestoreSummary, clean_stale_restores, restore};
pub use role_merge::{FormerRole, RoleMergeReport};
pub use stop::ExitGuard;
#[cfg(any(test, feature = "test-util"))]
pub use stop::{BackupHook, BackupStage};
pub use store::{RecoveryOutcome, RecoveryRotation, RecoveryStatus, SealState, Store};
pub use variables::{
    DamagedVariable, EnvironmentId, ListedVariable, ReadVariable, RepositoryId, RepositoryListing,
    SecuredChoice, SeenVariable, SetOutcome, Target, TargetName, ValueChange, Variable,
    VariableInfo, WriteWhen, variable_audit_subject,
};
pub use webhook::{
    Attempt, AttemptOutcome, DeliveryRecord, DeliveryState, HISTORY_LEN, MAX_ATTEMPTS, MAX_URL_LEN,
    NewSecret, PendingNotice, Recorded, SigningMaterial, WebhookError, WebhookSet, WebhookStatus,
    WebhookView, key_id as webhook_key_id, random_event_id, redact_webhook_url,
};
