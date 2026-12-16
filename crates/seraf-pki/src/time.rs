//! Validity periods and the lifetimes of the certificates Seraf issues.

use std::time::Duration;

use rustls_pki_types::UnixTime;
use time::OffsetDateTime;

use crate::error::PkiError;

const DAY: u64 = 86_400;

/// Lifetime of the CA certificate: 3650 days.
pub const CA_LIFETIME: Duration = Duration::from_secs(3650 * DAY);
/// Lifetime of server certificates: 30 days.
pub const SERVER_CERT_LIFETIME: Duration = Duration::from_secs(30 * DAY);
/// Lifetime of runner certificates: 30 days.
pub const RUNNER_CERT_LIFETIME: Duration = Duration::from_secs(30 * DAY);
/// Lifetime of personal certificates: 7 days.
pub const PERSONAL_CERT_LIFETIME: Duration = Duration::from_secs(7 * DAY);
/// How far `not_before` is set in the past, to absorb clock skew: 1 hour.
pub const BACKDATE: Duration = Duration::from_secs(3600);
/// Longest certificate request accepted, in bytes.
pub const MAX_CSR_LEN: usize = 4096;

/// A certificate's validity period. Valid when `not_before <= now <= not_after`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    /// First second at which the certificate is valid.
    pub not_before: UnixTime,
    /// Last second at which the certificate is valid.
    pub not_after: UnixTime,
}

impl Validity {
    /// Checks that `now` lies inside the period.
    ///
    /// # Errors
    ///
    /// [`PkiError::NotYetValid`] before `not_before`, [`PkiError::Expired`] after `not_after`.
    pub fn check(&self, now: UnixTime) -> Result<(), PkiError> {
        if now < self.not_before {
            Err(PkiError::NotYetValid)
        } else if now > self.not_after {
            Err(PkiError::Expired)
        } else {
            Ok(())
        }
    }

    /// True when less than one third of the lifetime is left (or the period is over).
    #[must_use]
    pub fn renewal_due(&self, now: UnixTime) -> bool {
        let total = self
            .not_after
            .as_secs()
            .saturating_sub(self.not_before.as_secs());
        let left = self.not_after.as_secs().saturating_sub(now.as_secs());
        u128::from(left) * 3 < u128::from(total)
    }
}

pub(crate) fn add(t: UnixTime, d: Duration) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(t.as_secs().saturating_add(d.as_secs())))
}

pub(crate) fn sub(t: UnixTime, d: Duration) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(t.as_secs().saturating_sub(d.as_secs())))
}

pub(crate) fn from_secs(secs: i64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(secs).unwrap_or(0)))
}

pub(crate) fn to_offset(t: UnixTime) -> Result<OffsetDateTime, PkiError> {
    let secs = i64::try_from(t.as_secs()).map_err(|_| PkiError::Generate)?;
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| PkiError::Generate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: u64) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(s))
    }

    #[test]
    fn boundaries_are_inclusive() {
        let v = Validity {
            not_before: t(100),
            not_after: t(200),
        };
        assert_eq!(v.check(t(99)), Err(PkiError::NotYetValid));
        assert_eq!(v.check(t(100)), Ok(()));
        assert_eq!(v.check(t(200)), Ok(()));
        assert_eq!(v.check(t(201)), Err(PkiError::Expired));
    }

    #[test]
    fn renewal_is_due_below_one_third() {
        let v = Validity {
            not_before: t(0),
            not_after: t(300),
        };
        assert!(!v.renewal_due(t(0)));
        assert!(!v.renewal_due(t(200)));
        assert!(v.renewal_due(t(201)));
        assert!(v.renewal_due(t(400)));
    }
}
