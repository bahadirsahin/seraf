//! The CA records of the control protocol (ADR 0023): the list of CAs in `status`, the plan
//! of a `ca replace` and its outcome. None of them holds key material.
//!
//! | Body | Layout |
//! |---|---|
//! | CA entry | `ca_id` (u32), state (u8: 1 active, 2 next, 3 retired), `lp8(pin)`, `not_after` (`i64`) |
//! | CA list | count (u32), then the entries |
//! | replace plan | the CA list, `next_ca_id` (u32), identities to enroll again (count u32, then a text list), identities with an unused token (count u32, then a text list), certificate records (u32), generation (u64) |
//! | replace outcome | count (u32) and the numbers (u32 each) of the CAs that were deleted, `new_ca_id` (u32), `lp8(new pin)`, `new_not_after` (`i64`), identities reset, certificate records deleted, tokens deleted (u32 each), generation (u64) |

use seraf_store::{CaRecord, CaReplaceOutcome, CaReplacePlan, CaState};

use super::protocol::{Cursor, MAX_CA_IDS, ProtocolError, put_lp8};
use super::records::{
    MAX_LISTED, bad, finished, get_i64, get_text, get_texts, get_u32, get_u64, put_count, put_i64,
    put_texts,
};
use crate::ca;

/// What `ca replace` says when it refuses, in one place so that the message catalogue can
/// check each text. Every one ends with the next step.
pub mod texts {
    /// The store is sealed.
    pub const SEALED: &str =
        "the store is sealed: run `serafd unseal`, then run `serafd ca replace` again";
    /// The store has no keystore.
    pub const NOT_INITIALIZED: &str =
        "the store is not initialized: there is no CA to replace; run `serafd init`";
    /// The access data failed its check.
    pub const ACCESS_FAILED: &str = "access data failed its integrity check, and a replace never builds on rows that failed it: run `serafd access verify`, then `serafd access accept` or `serafd access reset`, then run `serafd ca replace` again";
    /// There is no CA.
    pub const NO_CA: &str = "there is no CA to replace: run `serafd ca init`";
    /// The CAs are not the ones the plan showed.
    pub const PLAN_CHANGED: &str = "the CAs changed since the plan was shown, so nothing was changed: run `serafd ca replace` again to see the new plan";
    /// The store failed for a reason that is only in the log.
    pub const FAILED: &str = "the CA replace failed and nothing was changed: see the serafd log, check free space on the volume, then run `serafd ca replace` again";
    /// The new CA could not be generated.
    pub const CANNOT_GENERATE: &str = "cannot generate the new CA and nothing was changed: see the serafd log, then run `serafd ca replace` again";
    /// The plan does not fit in an answer.
    pub const PLAN_TOO_LARGE: &str =
        "the plan is too large to send: run `serafd status`, then try again";
    /// The answer to the plan did not parse.
    pub const MALFORMED_PLAN: &str = "bad answer from serafd: the plan is malformed: use the `serafd` command of the same version as the daemon, then try again";

    /// More CA rows than a replace can name.
    #[must_use]
    pub fn too_many_rows(rows: usize) -> String {
        format!(
            "the store holds {rows} CA rows, more than a replace can name: restore the database from a backup"
        )
    }
}

/// The shortest entry: number, state, an empty pin length and the expiry.
const MIN_ENTRY: usize = 4 + 1 + 1 + 8;

/// One CA as an operator sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaListEntry {
    /// The CA's number.
    pub ca_id: u32,
    /// Whether it signs, is prepared, or is retired.
    pub state: CaState,
    /// Its pin, `sha256:` and 64 hex characters, or a word if the certificate is unreadable.
    pub pin: String,
    /// When its certificate expires, Unix seconds; zero if the certificate is unreadable.
    pub not_after: i64,
}

const fn state_code(state: CaState) -> u8 {
    match state {
        CaState::Active => 1,
        CaState::Next => 2,
        CaState::Retired => 3,
    }
}

const fn state_from_code(code: u8) -> Option<CaState> {
    match code {
        1 => Some(CaState::Active),
        2 => Some(CaState::Next),
        3 => Some(CaState::Retired),
        _ => None,
    }
}

impl CaListEntry {
    /// The entry for a stored CA, read from its certificate alone (no key is decrypted).
    #[must_use]
    pub fn from_record(record: &CaRecord) -> Self {
        let (pin, not_after) = ca::certificate_pin(&record.cert_der)
            .map_or_else(|| (UNREADABLE.to_owned(), 0), |(p, n)| (p.to_string(), n));
        Self {
            ca_id: record.ca_id,
            state: record.state,
            pin,
            not_after,
        }
    }

    /// The line `status` and `ca show` print for a CA that is not the active one, which
    /// has its own line.
    #[must_use]
    pub fn line(&self, now: i64) -> String {
        let id = self.ca_id;
        let pin = &self.pin;
        let expires = format!("expires {} UTC", seraf_core::format_utc(self.not_after));
        let mut line = match self.state {
            CaState::Active => format!("ca: active   ca {id} {pin}, {expires}"),
            CaState::Next => format!("ca: next     ca {id} {pin}, prepared, not signing yet"),
            CaState::Retired => {
                format!("ca: retired  ca {id} {pin}, no longer signs; {expires}")
            }
        };
        if self.state != CaState::Next && self.not_after != 0 && self.not_after < now {
            line.push_str(" (expired)");
        }
        line
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtocolError> {
        out.extend_from_slice(&self.ca_id.to_be_bytes());
        out.push(state_code(self.state));
        put_lp8(out, self.pin.as_bytes())?;
        put_i64(out, self.not_after);
        Ok(())
    }

    fn decode(cursor: &mut Cursor<'_>) -> Result<Self, ProtocolError> {
        let ca_id = get_u32(cursor)?;
        let state = state_from_code(bad(cursor.u8())?).ok_or(ProtocolError::BadBody)?;
        let pin = get_text(cursor)?;
        let not_after = get_i64(cursor)?;
        if ca_id == 0 || pin.is_empty() {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self {
            ca_id,
            state,
            pin,
            not_after,
        })
    }
}

/// What a pin says when the certificate cannot be read.
pub const UNREADABLE: &str = "unreadable-certificate";

/// Writes a list of CAs (at most [`MAX_CA_IDS`]).
pub(super) fn put_cas(out: &mut Vec<u8>, cas: &[CaListEntry]) -> Result<(), ProtocolError> {
    let cas = &cas[..cas.len().min(MAX_CA_IDS)];
    put_count(out, cas.len())?;
    for entry in cas {
        entry.encode(out)?;
    }
    Ok(())
}

/// Reads a list of CAs.
pub(super) fn get_cas(cursor: &mut Cursor<'_>) -> Result<Vec<CaListEntry>, ProtocolError> {
    let count = usize::try_from(get_u32(cursor)?).map_err(|_| ProtocolError::BadBody)?;
    if count > MAX_CA_IDS || count > cursor.rest.len() / MIN_ENTRY {
        return Err(ProtocolError::BadBody);
    }
    (0..count).map(|_| CaListEntry::decode(cursor)).collect()
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// What a `ca replace` would do, as the `CA_PLAN` answer carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaPlanRecord {
    /// Every CA row. All of them are deleted.
    pub cas: Vec<CaListEntry>,
    /// The number of the new CA.
    pub next_ca_id: u32,
    /// How many active identities become pending and must enroll again.
    pub identities_count: u32,
    /// Their names (at most 200 are listed).
    pub identities: Vec<String>,
    /// How many unused enrollment tokens are deleted.
    pub unused_tokens: u32,
    /// The identities those tokens belong to (at most 200 are listed).
    pub token_identities: Vec<String>,
    /// How many certificate records are deleted.
    pub certificates: u32,
    /// The access generation now.
    pub generation: u64,
}

impl CaPlanRecord {
    /// The record for the store's plan.
    #[must_use]
    pub fn from_plan(plan: &CaReplacePlan) -> Self {
        let mut token_identities: Vec<String> = plan
            .unused_tokens
            .iter()
            .map(|(name, _)| name.to_string())
            .collect();
        token_identities.sort();
        token_identities.dedup();
        Self {
            cas: plan.cas.iter().map(CaListEntry::from_record).collect(),
            next_ca_id: plan.next_ca_id,
            identities_count: count(plan.identities_to_enroll_again.len()),
            identities: plan
                .identities_to_enroll_again
                .iter()
                .map(ToString::to_string)
                .collect(),
            unused_tokens: count(plan.unused_tokens.len()),
            token_identities,
            certificates: plan.certificates,
            generation: plan.generation,
        }
    }

    /// The numbers of the CAs the plan lists: what `CA_REPLACE` must carry back.
    #[must_use]
    pub fn ca_ids(&self) -> Vec<u32> {
        self.cas.iter().map(|c| c.ca_id).collect()
    }

    /// Encodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] if a count does not fit.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(160);
        put_cas(&mut out, &self.cas)?;
        out.extend_from_slice(&self.next_ca_id.to_be_bytes());
        out.extend_from_slice(&self.identities_count.to_be_bytes());
        put_texts(&mut out, &self.identities, MAX_LISTED)?;
        out.extend_from_slice(&self.unused_tokens.to_be_bytes());
        put_texts(&mut out, &self.token_identities, MAX_LISTED)?;
        out.extend_from_slice(&self.certificates.to_be_bytes());
        out.extend_from_slice(&self.generation.to_be_bytes());
        Ok(out)
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for a body that is not exactly one record.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut c = Cursor { rest: body };
        let cas = get_cas(&mut c)?;
        let next_ca_id = get_u32(&mut c)?;
        let identities_count = get_u32(&mut c)?;
        let identities = get_texts(&mut c)?;
        let unused_tokens = get_u32(&mut c)?;
        let token_identities = get_texts(&mut c)?;
        let certificates = get_u32(&mut c)?;
        let generation = get_u64(&mut c)?;
        finished(&c)?;
        Ok(Self {
            cas,
            next_ca_id,
            identities_count,
            identities,
            unused_tokens,
            token_identities,
            certificates,
            generation,
        })
    }
}

/// What a finished `ca replace` did, as the `CA_REPLACE` answer carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaReplaceRecord {
    /// The numbers of the CAs that were deleted.
    pub old_ca_ids: Vec<u32>,
    /// The number of the new CA.
    pub new_ca_id: u32,
    /// The new CA's pin: what the runners enroll with.
    pub new_pin: String,
    /// When the new CA's certificate expires, Unix seconds.
    pub new_not_after: i64,
    /// Identities that were active and are now pending.
    pub identities_reset: u32,
    /// Certificate records that were deleted.
    pub certificates_deleted: u32,
    /// Unused enrollment tokens that were deleted.
    pub tokens_deleted: u32,
    /// The access generation now.
    pub generation: u64,
}

impl CaReplaceRecord {
    /// The record for the store's outcome and the new CA's pin and expiry.
    #[must_use]
    pub fn from_outcome(outcome: &CaReplaceOutcome, new_pin: String, new_not_after: i64) -> Self {
        Self {
            old_ca_ids: outcome.old_ca_ids.clone(),
            new_ca_id: outcome.new_ca_id,
            new_pin,
            new_not_after,
            identities_reset: outcome.identities_reset,
            certificates_deleted: outcome.certificates_deleted,
            tokens_deleted: outcome.tokens_deleted,
            generation: outcome.generation,
        }
    }

    /// Encodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] if a count does not fit, [`ProtocolError::BadLength`] for
    /// a pin over 255 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(128);
        put_count(&mut out, self.old_ca_ids.len())?;
        for id in &self.old_ca_ids {
            out.extend_from_slice(&id.to_be_bytes());
        }
        out.extend_from_slice(&self.new_ca_id.to_be_bytes());
        put_lp8(&mut out, self.new_pin.as_bytes())?;
        put_i64(&mut out, self.new_not_after);
        for n in [
            self.identities_reset,
            self.certificates_deleted,
            self.tokens_deleted,
        ] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.extend_from_slice(&self.generation.to_be_bytes());
        Ok(out)
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for a body that is not exactly one record.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut c = Cursor { rest: body };
        let n = usize::try_from(get_u32(&mut c)?).map_err(|_| ProtocolError::BadBody)?;
        if n > MAX_CA_IDS || n > c.rest.len() / 4 {
            return Err(ProtocolError::BadBody);
        }
        let old_ca_ids = (0..n)
            .map(|_| get_u32(&mut c))
            .collect::<Result<Vec<_>, _>>()?;
        let new_ca_id = get_u32(&mut c)?;
        let new_pin = get_text(&mut c)?;
        let new_not_after = get_i64(&mut c)?;
        let identities_reset = get_u32(&mut c)?;
        let certificates_deleted = get_u32(&mut c)?;
        let tokens_deleted = get_u32(&mut c)?;
        let generation = get_u64(&mut c)?;
        finished(&c)?;
        if new_pin.is_empty() || new_ca_id == 0 {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self {
            old_ca_ids,
            new_ca_id,
            new_pin,
            new_not_after,
            identities_reset,
            certificates_deleted,
            tokens_deleted,
            generation,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn entry(id: u32, state: CaState) -> CaListEntry {
        CaListEntry {
            ca_id: id,
            state,
            pin: format!("sha256:{}", "ab".repeat(32)),
            not_after: 2_100_000_000,
        }
    }

    fn plan() -> CaPlanRecord {
        CaPlanRecord {
            cas: vec![entry(1, CaState::Active), entry(2, CaState::Next)],
            next_ca_id: 3,
            identities_count: 2,
            identities: vec!["ci-1".into(), "ci-2".into()],
            unused_tokens: 1,
            token_identities: vec!["ci-3".into()],
            certificates: 5,
            generation: 42,
        }
    }

    #[test]
    fn the_plan_round_trips_and_has_one_encoding() {
        let record = plan();
        let body = record.encode().unwrap();
        assert_eq!(CaPlanRecord::decode(&body).unwrap(), record);
        assert_eq!(record.ca_ids(), vec![1, 2]);
        // Trailing bytes, a cut body and an empty one are refused.
        let mut longer = body.clone();
        longer.push(0);
        assert!(CaPlanRecord::decode(&longer).is_err());
        assert!(CaPlanRecord::decode(&body[..body.len() - 1]).is_err());
        assert!(CaPlanRecord::decode(b"").is_err());
        for cut in 0..body.len() {
            assert!(CaPlanRecord::decode(&body[..cut]).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn a_list_with_an_unknown_state_a_zero_number_or_too_many_entries_is_refused() {
        let mut body = plan().encode().unwrap();
        // The first entry's state byte follows the count and the number.
        body[4 + 4] = 9;
        assert!(CaPlanRecord::decode(&body).is_err());
        let mut body = plan().encode().unwrap();
        body[4..8].copy_from_slice(&0_u32.to_be_bytes());
        assert!(CaPlanRecord::decode(&body).is_err());
        let many = CaPlanRecord {
            cas: (1..=17).map(|i| entry(i, CaState::Retired)).collect(),
            ..plan()
        };
        // The encoder cuts the list, and the cut list is still a valid body.
        let decoded = CaPlanRecord::decode(&many.encode().unwrap()).unwrap();
        assert_eq!(decoded.cas.len(), MAX_CA_IDS);
        let mut count_too_big = plan().encode().unwrap();
        count_too_big[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(CaPlanRecord::decode(&count_too_big).is_err());
    }

    #[test]
    fn the_outcome_round_trips_and_refuses_a_malformed_body() {
        let record = CaReplaceRecord {
            old_ca_ids: vec![1, 2],
            new_ca_id: 3,
            new_pin: format!("sha256:{}", "cd".repeat(32)),
            new_not_after: 2_100_000_000,
            identities_reset: 4,
            certificates_deleted: 9,
            tokens_deleted: 1,
            generation: 7,
        };
        let body = record.encode().unwrap();
        assert_eq!(CaReplaceRecord::decode(&body).unwrap(), record);
        for cut in 0..body.len() {
            assert!(CaReplaceRecord::decode(&body[..cut]).is_err(), "cut {cut}");
        }
        let mut longer = body.clone();
        longer.push(0);
        assert!(CaReplaceRecord::decode(&longer).is_err());
        let mut big = body;
        big[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(CaReplaceRecord::decode(&big).is_err());
    }

    #[test]
    fn lines_name_the_state_and_the_expiry() {
        let now = 1_900_000_000;
        assert!(
            entry(1, CaState::Active)
                .line(now)
                .starts_with("ca: active   ca 1 sha256:")
        );
        assert!(
            entry(2, CaState::Next)
                .line(now)
                .contains("not signing yet")
        );
        let retired = entry(1, CaState::Retired).line(now);
        assert!(retired.contains("no longer signs"), "{retired}");
        assert!(!retired.contains("(expired)"));
        assert!(
            entry(1, CaState::Active)
                .line(2_200_000_000)
                .contains("(expired)")
        );
    }
}
