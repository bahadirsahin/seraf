//! The generic claim fields and the map from a platform's claim names to them.

use crate::error::{RulesError, TokenError};
use crate::json::{Object, Value};

/// Longest accepted claim name in a claim map, in bytes.
pub const MAX_CLAIM_NAME_BYTES: usize = 256;
/// Longest accepted value of a mapped claim, in bytes.
pub const MAX_CLAIM_VALUE_BYTES: usize = 1024;

/// A generic field that a platform's claims are mapped to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    /// The immutable repository identifier. Always required.
    Repository,
    /// The owner (organisation or workspace) of the repository.
    Owner,
    /// The git ref the job runs for.
    Ref,
    /// The deployment environment.
    Environment,
    /// The pipeline or run.
    Pipeline,
    /// The step or job.
    Step,
    /// What triggered the run.
    Trigger,
    /// A name for people to read, such as `owner/repository`. It can change, and it is
    /// chosen by the issuer or the repository owner. It is never used for matching:
    /// only show it, after [`sanitize_claim`](crate::sanitize_claim).
    DisplayName,
}

impl Field {
    /// Every field, repository first.
    pub const ALL: [Field; 8] = [
        Field::Repository,
        Field::Owner,
        Field::Ref,
        Field::Environment,
        Field::Pipeline,
        Field::Step,
        Field::Trigger,
        Field::DisplayName,
    ];

    /// The generic name of the field, for logs and messages.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Field::Repository => "repository",
            Field::Owner => "owner",
            Field::Ref => "ref",
            Field::Environment => "environment",
            Field::Pipeline => "pipeline",
            Field::Step => "step",
            Field::Trigger => "trigger",
            Field::DisplayName => "display name",
        }
    }

    pub(crate) fn index(self) -> usize {
        match self {
            Field::Repository => 0,
            Field::Owner => 1,
            Field::Ref => 2,
            Field::Environment => 3,
            Field::Pipeline => 4,
            Field::Step => 5,
            Field::Trigger => 6,
            Field::DisplayName => 7,
        }
    }
}

/// Whether a mapped claim must be present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// A token without the claim is refused.
    Required,
    /// A token without the claim gets `None` for the field. A claim that is present
    /// must still be a valid string.
    Optional,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Spec {
    claim: String,
    presence: Presence,
}

/// Names the token claim for each generic field and says which are required.
///
/// Only top-level claims can be named. A field without an entry is always `None`; a
/// missing claim never turns into a wildcard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimMap {
    specs: [Option<Spec>; 8],
}

fn check_name(name: &str) -> Result<(), RulesError> {
    if name.is_empty() || name.len() > MAX_CLAIM_NAME_BYTES {
        Err(RulesError::BadClaimName)
    } else {
        Ok(())
    }
}

impl ClaimMap {
    /// Starts a map with the mandatory, required repository claim.
    ///
    /// # Errors
    /// [`RulesError::BadClaimName`] if the name is empty or too long.
    pub fn new(repository_claim: &str) -> Result<Self, RulesError> {
        check_name(repository_claim)?;
        let mut specs: [Option<Spec>; 8] = Default::default();
        specs[Field::Repository.index()] = Some(Spec {
            claim: repository_claim.to_owned(),
            presence: Presence::Required,
        });
        Ok(ClaimMap { specs })
    }

    /// Maps `field` to the claim named `claim`, replacing an earlier entry.
    ///
    /// # Errors
    /// [`RulesError::BadClaimName`] if the name is empty or too long;
    /// [`RulesError::RepositoryNotRequired`] if `field` is the repository and
    /// `presence` is optional.
    pub fn with(
        mut self,
        field: Field,
        claim: &str,
        presence: Presence,
    ) -> Result<Self, RulesError> {
        check_name(claim)?;
        if field == Field::Repository && presence != Presence::Required {
            return Err(RulesError::RepositoryNotRequired);
        }
        self.specs[field.index()] = Some(Spec {
            claim: claim.to_owned(),
            presence,
        });
        Ok(self)
    }

    /// The claim name and presence for `field`, if it is mapped.
    #[must_use]
    pub fn get(&self, field: Field) -> Option<(&str, Presence)> {
        self.specs[field.index()]
            .as_ref()
            .map(|s| (s.claim.as_str(), s.presence))
    }

    /// Reads every mapped field from the (verified) payload.
    pub(crate) fn extract(&self, payload: &Object) -> Result<[Option<String>; 8], TokenError> {
        let mut out: [Option<String>; 8] = Default::default();
        for field in Field::ALL {
            let Some(spec) = &self.specs[field.index()] else {
                continue;
            };
            match payload.get(&spec.claim) {
                None => {
                    if spec.presence == Presence::Required {
                        return Err(TokenError::MissingClaim(field));
                    }
                }
                Some(Value::Str(s)) if !s.is_empty() && s.len() <= MAX_CLAIM_VALUE_BYTES => {
                    out[field.index()] = Some(s.clone());
                }
                Some(_) => return Err(TokenError::InvalidClaim(field)),
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    fn payload(text: &str) -> Object {
        json::parse(text.as_bytes()).unwrap().into_object().unwrap()
    }

    fn map() -> ClaimMap {
        ClaimMap::new("repo_id")
            .unwrap()
            .with(Field::Owner, "owner_id", Presence::Required)
            .unwrap()
            .with(Field::Ref, "ref", Presence::Optional)
            .unwrap()
    }

    #[test]
    fn extracts_required_and_optional() {
        let got = map()
            .extract(&payload(
                r#"{"repo_id":"1","owner_id":"2","ref":"refs/heads/main","other":5}"#,
            ))
            .unwrap();
        assert_eq!(got[Field::Repository.index()].as_deref(), Some("1"));
        assert_eq!(got[Field::Owner.index()].as_deref(), Some("2"));
        assert_eq!(got[Field::Ref.index()].as_deref(), Some("refs/heads/main"));
        assert_eq!(got[Field::Environment.index()], None);
        let got = map()
            .extract(&payload(r#"{"repo_id":"1","owner_id":"2"}"#))
            .unwrap();
        assert_eq!(got[Field::Ref.index()], None);
    }

    #[test]
    fn missing_required_claim_is_refused() {
        assert_eq!(
            map().extract(&payload(r#"{"owner_id":"2"}"#)).err(),
            Some(TokenError::MissingClaim(Field::Repository))
        );
        assert_eq!(
            map().extract(&payload(r#"{"repo_id":"1"}"#)).err(),
            Some(TokenError::MissingClaim(Field::Owner))
        );
    }

    #[test]
    fn wrong_type_empty_or_long_is_refused_even_when_optional() {
        for bad in ["5", "true", "null", "[\"x\"]", "{}", "\"\"", "1.5"] {
            let text = format!(r#"{{"repo_id":"1","owner_id":"2","ref":{bad}}}"#);
            assert_eq!(
                map().extract(&payload(&text)).err(),
                Some(TokenError::InvalidClaim(Field::Ref)),
                "{bad}"
            );
        }
        let long = "x".repeat(MAX_CLAIM_VALUE_BYTES);
        let text = format!(r#"{{"repo_id":"{long}","owner_id":"2"}}"#);
        assert!(map().extract(&payload(&text)).is_ok());
        let long = "x".repeat(MAX_CLAIM_VALUE_BYTES + 1);
        let text = format!(r#"{{"repo_id":"{long}","owner_id":"2"}}"#);
        assert_eq!(
            map().extract(&payload(&text)).err(),
            Some(TokenError::InvalidClaim(Field::Repository))
        );
        // Bytes, not characters.
        let wide = "\u{e9}".repeat(MAX_CLAIM_VALUE_BYTES / 2 + 1);
        let text = format!(r#"{{"repo_id":"{wide}","owner_id":"2"}}"#);
        assert_eq!(
            map().extract(&payload(&text)).err(),
            Some(TokenError::InvalidClaim(Field::Repository))
        );
    }

    #[test]
    fn only_top_level_claims_are_read() {
        let m = ClaimMap::new("repo_id").unwrap();
        assert_eq!(
            m.extract(&payload(r#"{"nested":{"repo_id":"1"}}"#)).err(),
            Some(TokenError::MissingClaim(Field::Repository))
        );
    }

    #[test]
    fn map_validation() {
        assert_eq!(ClaimMap::new("").err(), Some(RulesError::BadClaimName));
        assert_eq!(
            ClaimMap::new(&"x".repeat(MAX_CLAIM_NAME_BYTES + 1)).err(),
            Some(RulesError::BadClaimName)
        );
        assert!(ClaimMap::new(&"x".repeat(MAX_CLAIM_NAME_BYTES)).is_ok());
        let m = ClaimMap::new("r").unwrap();
        assert_eq!(
            m.clone()
                .with(Field::Repository, "r", Presence::Optional)
                .err(),
            Some(RulesError::RepositoryNotRequired)
        );
        assert_eq!(
            m.clone().with(Field::Step, "", Presence::Optional).err(),
            Some(RulesError::BadClaimName)
        );
        assert_eq!(m.get(Field::Repository), Some(("r", Presence::Required)));
        assert_eq!(m.get(Field::Step), None);
    }

    #[test]
    fn field_names_and_indexes_are_distinct() {
        for (i, f) in Field::ALL.iter().enumerate() {
            assert_eq!(f.index(), i);
        }
        assert_eq!(Field::Ref.name(), "ref");
        assert_eq!(Field::ALL.len(), 8);
        assert_eq!(Field::ALL[7], Field::DisplayName);
        assert_eq!(Field::DisplayName.name(), "display name");
    }
}
