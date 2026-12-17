//! The UI's read-only view of runner and personal identities (R1).

/// Whether an identity is a machine or a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerKind {
    /// A CI runner.
    Runner,
    /// A person's identity.
    Personal,
}

impl RunnerKind {
    /// The word shown in the table.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Runner => "runner",
            Self::Personal => "personal",
        }
    }
}

/// Where an identity is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerStatus {
    /// Created, not enrolled yet.
    Pending,
    /// Enrolled.
    Active,
    /// Revoked.
    Revoked,
}

impl RunnerStatus {
    /// The word shown in the table.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

/// What one access rule covers. A name of `*` means any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerScope {
    /// Everything.
    Global,
    /// One repository (or `*`).
    Repository(String),
    /// One environment of a repository.
    Environment(String, String),
}

impl RunnerScope {
    /// `Global`, `repo` or `repo / env`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Global => "Global".to_owned(),
            Self::Repository(r) => r.clone(),
            Self::Environment(r, e) => format!("{r} / {e}"),
        }
    }
}

/// One identity as the UI sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerRow {
    /// Name.
    pub name: String,
    /// Machine or person.
    pub kind: RunnerKind,
    /// Status.
    pub status: RunnerStatus,
    /// Serial of the current certificate, as hex.
    pub serial: Option<String>,
    /// When the current certificate expires, Unix seconds.
    pub certificate_not_after: Option<i64>,
    /// When a request last used the identity, Unix seconds.
    pub last_seen_at: Option<i64>,
    /// False when the row failed its integrity check.
    pub verified: bool,
    /// The rules of the identity.
    pub scopes: Vec<RunnerScope>,
}

/// Why the store refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RunnerStoreError {
    /// The store is sealed.
    #[error("the store is sealed")]
    Sealed,
    /// Any other failure.
    #[error("the store is unavailable")]
    Unavailable,
}

/// Synchronous, read-only access to identities. The UI calls it on blocking threads.
pub trait RunnerStore: Send + Sync {
    /// All identities, sorted by name.
    fn list(&self) -> Result<Vec<RunnerRow>, RunnerStoreError>;
}

/// `first4…last4` of a hex serial; a short one is shown whole.
#[must_use]
pub fn short_serial(serial: &str) -> String {
    let n = serial.chars().count();
    if n <= 8 {
        return serial.to_owned();
    }
    let head: String = serial.chars().take(4).collect();
    let tail: String = serial.chars().skip(n - 4).collect();
    format!("{head}\u{2026}{tail}")
}

#[cfg(any(test, feature = "test-util"))]
pub use memory::MemoryRunners;

#[cfg(any(test, feature = "test-util"))]
mod memory {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::{RunnerRow, RunnerStore, RunnerStoreError};

    /// Identities in memory, for tests.
    #[derive(Default)]
    pub struct MemoryRunners {
        rows: Mutex<Vec<RunnerRow>>,
        fail: Mutex<Option<RunnerStoreError>>,
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl MemoryRunners {
        /// An empty list.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Replaces the identities.
        pub fn set(&self, rows: Vec<RunnerRow>) {
            *lock(&self.rows) = rows;
        }

        /// Makes `list` fail (or work again with `None`).
        pub fn set_error(&self, e: Option<RunnerStoreError>) {
            *lock(&self.fail) = e;
        }
    }

    impl RunnerStore for MemoryRunners {
        fn list(&self) -> Result<Vec<RunnerRow>, RunnerStoreError> {
            if let Some(e) = *lock(&self.fail) {
                return Err(e);
            }
            Ok(lock(&self.rows).clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::short_serial;

    #[test]
    fn serials_are_shortened_to_first_and_last_four() {
        assert_eq!(short_serial(""), "");
        assert_eq!(short_serial("abcd"), "abcd");
        assert_eq!(short_serial("abcdefgh"), "abcdefgh");
        assert_eq!(short_serial("abcdefghi"), "abcd\u{2026}fghi");
        assert_eq!(short_serial("0123456789ab"), "0123\u{2026}89ab");
        // Characters, not bytes: no split inside a multibyte character.
        assert_eq!(
            short_serial("ééééé\u{00e8}\u{00e8}\u{00e8}\u{00e8}"),
            "éééé\u{2026}\u{00e8}\u{00e8}\u{00e8}\u{00e8}"
        );
    }
}
