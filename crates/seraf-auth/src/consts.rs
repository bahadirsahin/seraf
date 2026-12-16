//! Fixed limits and lifetimes from ADR 0020.

/// Idle lifetime of a full session, in seconds (30 minutes).
pub const SESSION_IDLE: i64 = 1_800;
/// Absolute lifetime of a full session, in seconds (8 hours).
pub const SESSION_MAX: i64 = 28_800;
/// Idle lifetime of a setup session, in seconds.
pub const SETUP_IDLE: i64 = 600;
/// Absolute lifetime of a setup session, in seconds.
pub const SETUP_MAX: i64 = 1_200;
/// How long a step-up stays valid, in seconds.
pub const REAUTH_VALID: i64 = 300;
/// Sessions per user; the oldest is dropped beyond this.
pub const MAX_SESSIONS_PER_USER: usize = 5;
/// Sessions in total.
pub const MAX_SESSIONS: usize = 1_000;

/// Default validity of a temporary password, in seconds.
pub const TEMP_DEFAULT: i64 = 86_400;
/// Shortest validity of a temporary password, in seconds.
pub const TEMP_MIN: i64 = 300;
/// Longest validity of a temporary password, in seconds.
pub const TEMP_MAX: i64 = 86_400;
/// Characters in a temporary password.
pub const TEMP_PASSWORD_CHARS: usize = 24;

/// Minimum characters of a new password.
pub const PASSWORD_MIN_CHARS: usize = 12;
/// Maximum bytes of a password after normalization.
pub const PASSWORD_MAX_BYTES: usize = 1024;

/// Digits of a TOTP code.
pub const TOTP_DIGITS: u32 = 6;
/// TOTP time step in seconds.
pub const TOTP_PERIOD: i64 = 30;
/// Accepted steps before and after the current one.
pub const TOTP_SKEW: u64 = 1;
/// Length of a TOTP key in bytes.
pub const TOTP_SECRET_LEN: usize = 20;

/// Recovery codes per set.
pub const RECOVERY_CODE_COUNT: usize = 10;
/// Characters in a recovery code.
pub const RECOVERY_CODE_CHARS: usize = 16;
/// The account page warns when this many codes or fewer are left.
pub const RECOVERY_WARN_AT: u8 = 3;

/// Wrong codes during TOTP setup before the pending key is replaced.
pub const ENROLL_MAX_WRONG: u8 = 10;
/// Failed step-ups before the session is ended.
pub const REAUTH_MAX_WRONG: u8 = 5;

/// Failures per username that carry no wait.
pub const USER_FREE_FAILURES: u32 = 5;
/// Failures per peer that carry no wait.
pub const PEER_FREE_FAILURES: u32 = 10;
/// Longest wait of the backoff, in seconds.
pub const BACKOFF_CAP: i64 = 900;
/// Size of the global attempt bucket.
pub const GLOBAL_BUCKET: u32 = 30;
/// Seconds per refilled token of the global bucket.
pub const GLOBAL_REFILL_SECS: i64 = 2;
/// Entries in the per-username table.
pub const USER_TABLE_CAP: usize = 4096;
/// Failure counters are forgotten after this many seconds.
pub const FORGET_AFTER: i64 = 86_400;

/// Password hashes that may wait behind the running one.
pub const MAX_WAITING_HASHES: usize = 4;

/// Domain label of session identifiers.
pub const LABEL_SESSION: &[u8] = b"seraf/ui-session";
/// Domain label of recovery-code hashes.
pub const LABEL_RECOVERY: &[u8] = b"seraf/ui-recovery-code";
