//! Per-issuer rules that tokens are checked against.

use crate::claims::ClaimMap;
use crate::error::RulesError;

/// Longest accepted issuer or audience, in bytes.
pub const MAX_TEXT_BYTES: usize = 2048;
/// Default clock skew, in seconds.
pub const DEFAULT_SKEW_SECS: u64 = 60;
/// Largest clock skew, in seconds.
pub const MAX_SKEW_SECS: u64 = 300;
/// Default maximum token age, in seconds.
pub const DEFAULT_MAX_TOKEN_AGE_SECS: u64 = 900;
/// Default maximum `exp - iat`, in seconds.
pub const DEFAULT_MAX_LIFETIME_SECS: u64 = 86_400;
/// Largest accepted maximum token age or lifetime, in seconds (seven days).
pub const MAX_AGE_LIMIT_SECS: u64 = 7 * 86_400;

/// A signature algorithm that issuers may allow. Nothing else is ever accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
    /// RSASSA-PSS with SHA-256.
    Ps256,
    /// ECDSA P-256 with SHA-256, fixed 64-byte signature.
    Es256,
}

impl Algorithm {
    /// The JOSE name, as in the token header.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Rs256 => "RS256",
            Algorithm::Ps256 => "PS256",
            Algorithm::Es256 => "ES256",
        }
    }

    /// Parses a JOSE name. The match is exact and case-sensitive.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "RS256" => Some(Algorithm::Rs256),
            "PS256" => Some(Algorithm::Ps256),
            "ES256" => Some(Algorithm::Es256),
            _ => None,
        }
    }
}

/// What one configured issuer requires of a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerRules {
    issuer: String,
    audience: String,
    algorithms: Vec<Algorithm>,
    claim_map: ClaimMap,
    skew: u64,
    max_token_age: u64,
    max_lifetime: u64,
}

impl IssuerRules {
    /// Rules with the default skew (60 s), maximum token age (900 s) and maximum
    /// lifetime (86400 s).
    ///
    /// # Errors
    /// [`RulesError::BadIssuer`] or [`RulesError::BadAudience`] if the text is empty or
    /// over 2048 bytes; [`RulesError::NoAlgorithm`] if `algorithms` is empty.
    pub fn new(
        issuer: &str,
        audience: &str,
        algorithms: &[Algorithm],
        claim_map: ClaimMap,
    ) -> Result<Self, RulesError> {
        if issuer.is_empty() || issuer.len() > MAX_TEXT_BYTES {
            return Err(RulesError::BadIssuer);
        }
        if audience.is_empty() || audience.len() > MAX_TEXT_BYTES {
            return Err(RulesError::BadAudience);
        }
        let mut list: Vec<Algorithm> = Vec::new();
        for alg in algorithms {
            if !list.contains(alg) {
                list.push(*alg);
            }
        }
        if list.is_empty() {
            return Err(RulesError::NoAlgorithm);
        }
        Ok(IssuerRules {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            algorithms: list,
            claim_map,
            skew: DEFAULT_SKEW_SECS,
            max_token_age: DEFAULT_MAX_TOKEN_AGE_SECS,
            max_lifetime: DEFAULT_MAX_LIFETIME_SECS,
        })
    }

    /// Replaces the time limits (all in seconds).
    ///
    /// # Errors
    /// [`RulesError::SkewTooLarge`] if `skew` is over 300;
    /// [`RulesError::BadMaxTokenAge`] or [`RulesError::BadMaxLifetime`] if the value is
    /// zero or over seven days.
    pub fn with_time_limits(
        mut self,
        skew: u64,
        max_token_age: u64,
        max_lifetime: u64,
    ) -> Result<Self, RulesError> {
        if skew > MAX_SKEW_SECS {
            return Err(RulesError::SkewTooLarge);
        }
        if max_token_age == 0 || max_token_age > MAX_AGE_LIMIT_SECS {
            return Err(RulesError::BadMaxTokenAge);
        }
        if max_lifetime == 0 || max_lifetime > MAX_AGE_LIMIT_SECS {
            return Err(RulesError::BadMaxLifetime);
        }
        self.skew = skew;
        self.max_token_age = max_token_age;
        self.max_lifetime = max_lifetime;
        Ok(self)
    }

    /// The configured issuer.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The configured audience.
    #[must_use]
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The allowed algorithms.
    #[must_use]
    pub fn algorithms(&self) -> &[Algorithm] {
        &self.algorithms
    }

    /// The claim map.
    #[must_use]
    pub fn claim_map(&self) -> &ClaimMap {
        &self.claim_map
    }

    /// Clock skew in seconds.
    #[must_use]
    pub fn skew(&self) -> u64 {
        self.skew
    }

    /// Maximum token age in seconds.
    #[must_use]
    pub fn max_token_age(&self) -> u64 {
        self.max_token_age
    }

    /// Maximum `exp - iat` in seconds.
    #[must_use]
    pub fn max_lifetime(&self) -> u64 {
        self.max_lifetime
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> ClaimMap {
        ClaimMap::new("repo").unwrap()
    }

    #[test]
    fn defaults() {
        let r = IssuerRules::new("https://i", "aud", &[Algorithm::Rs256], map()).unwrap();
        assert_eq!(r.skew(), 60);
        assert_eq!(r.max_token_age(), 900);
        assert_eq!(r.max_lifetime(), 86_400);
        assert_eq!(r.issuer(), "https://i");
        assert_eq!(r.audience(), "aud");
    }

    #[test]
    fn validates_text_and_algorithms() {
        let a = [Algorithm::Rs256];
        assert_eq!(
            IssuerRules::new("", "aud", &a, map()).err(),
            Some(RulesError::BadIssuer)
        );
        assert_eq!(
            IssuerRules::new("i", "", &a, map()).err(),
            Some(RulesError::BadAudience)
        );
        assert_eq!(
            IssuerRules::new("i", "a", &[], map()).err(),
            Some(RulesError::NoAlgorithm)
        );
        let long = "x".repeat(MAX_TEXT_BYTES + 1);
        assert_eq!(
            IssuerRules::new(&long, "a", &a, map()).err(),
            Some(RulesError::BadIssuer)
        );
        assert_eq!(
            IssuerRules::new("i", &long, &a, map()).err(),
            Some(RulesError::BadAudience)
        );
        let ok = "x".repeat(MAX_TEXT_BYTES);
        assert!(IssuerRules::new(&ok, &ok, &a, map()).is_ok());
        let dup = IssuerRules::new("i", "a", &[Algorithm::Es256, Algorithm::Es256], map()).unwrap();
        assert_eq!(dup.algorithms(), &[Algorithm::Es256]);
    }

    #[test]
    fn validates_time_limits() {
        let base = IssuerRules::new("i", "a", &[Algorithm::Rs256], map()).unwrap();
        assert!(base.clone().with_time_limits(0, 1, 1).is_ok());
        assert!(
            base.clone()
                .with_time_limits(300, MAX_AGE_LIMIT_SECS, MAX_AGE_LIMIT_SECS)
                .is_ok()
        );
        assert_eq!(
            base.clone().with_time_limits(301, 900, 900).err(),
            Some(RulesError::SkewTooLarge)
        );
        assert_eq!(
            base.clone().with_time_limits(0, 0, 900).err(),
            Some(RulesError::BadMaxTokenAge)
        );
        assert_eq!(
            base.clone()
                .with_time_limits(0, MAX_AGE_LIMIT_SECS + 1, 900)
                .err(),
            Some(RulesError::BadMaxTokenAge)
        );
        assert_eq!(
            base.clone().with_time_limits(0, u64::MAX, 900).err(),
            Some(RulesError::BadMaxTokenAge)
        );
        assert_eq!(
            base.clone().with_time_limits(0, 900, 0).err(),
            Some(RulesError::BadMaxLifetime)
        );
        assert_eq!(
            base.with_time_limits(0, 900, u64::MAX).err(),
            Some(RulesError::BadMaxLifetime)
        );
    }

    #[test]
    fn algorithm_names_are_exact() {
        for a in [Algorithm::Rs256, Algorithm::Ps256, Algorithm::Es256] {
            assert_eq!(Algorithm::from_name(a.name()), Some(a));
        }
        for bad in [
            "none", "None", "HS256", "rs256", "Rs256", "RS384", "ES384", "PS512", "EdDSA", "",
            "RS256 ",
        ] {
            assert_eq!(Algorithm::from_name(bad), None, "{bad}");
        }
    }
}
