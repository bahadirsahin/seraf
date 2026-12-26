//! The CA records of the control protocol (ADR 0023): the list of CAs in `status`, the plan
//! of a `ca replace` and its outcome. None of them holds key material.
//!
//! | Body | Layout |
//! |---|---|
//! | CA entry | `ca_id` (u32), state (u8: 1 active, 2 next, 3 retired), `lp8(pin)`, `not_after` (`i64`), then a detail: tag (u8) and for a next CA (tag 1, state 2 only) ready (u8: 0 or 1), ready by (`i64`, 0 for none), blocking identities (u32), for a retired CA (tag 2, state 3 only) trusted until (`i64`, 0 for none), deleted after (`i64`, 0 for none); tag 0 has nothing more |
//! | CA list | count (u32), then the entries |
//! | plan (rotate, activate, replace) | the CA list, `next_ca_id` (u32), identities to enroll again (count u32, then a text list), identities with an unused token (count u32, then a text list; a replace deletes those tokens, an activate keeps them), certificate records (u32), generation (u64), then the rollover part: retired CA to delete (u32, 0 for none), CA to activate (u32, 0 for none), CA to retire (u32, 0 for none), rotated at (`i64`), ready (u8: 0 or 1), ready by (`i64`, 0 for none), blocking identities (u32), then the listed blockers (count u32, each `lp8(name)` and the time their latest certificate ends as `i64`) |
//! | rotate outcome | `ca_id` (u32), `lp8(pin)`, `not_after` (`i64`), rotated at (`i64`), activation possible from (`i64`), retired CA deleted (u32, 0 for none), generation (u64) |
//! | activate outcome | activated `ca_id` (u32), retired `ca_id` (u32), `lp8(new pin)`, `not_after` (`i64`), tokens kept (u32), then a text list of their identities, generation (u64) |
//! | replace outcome | count (u32) and the numbers (u32 each) of the CAs that were deleted, `new_ca_id` (u32), `lp8(new pin)`, `new_not_after` (`i64`), identities reset, certificate records deleted, tokens deleted (u32 each), generation (u64) |

use seraf_store::{
    CaActivateOutcome, CaActivatePlan, CaRecord, CaReplaceOutcome, CaReplacePlan, CaRolloverView,
    CaRotateOutcome, CaRotatePlan, CaState,
};

use super::protocol::{Cursor, MAX_CA_IDS, ProtocolError, put_lp8};
use super::records::{
    EXPIRY_WARNING_SECS, MAX_LISTED, bad, finished, get_i64, get_text, get_texts, get_u32, get_u64,
    put_count, put_i64, put_texts,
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

    /// The store is sealed, for `ca rotate` and `ca activate` (`command` is `rotate` or
    /// `activate`).
    #[must_use]
    pub fn sealed(command: &str) -> String {
        format!("the store is sealed: run `serafd unseal`, then run `serafd ca {command}` again")
    }

    /// The store has no keystore.
    #[must_use]
    pub fn not_initialized(command: &str) -> String {
        format!(
            "the store is not initialized: there is no CA to {command}; run `serafd init`, then run `serafd ca {command}` again"
        )
    }

    /// The access data failed its check.
    #[must_use]
    pub fn access_failed(command: &str) -> String {
        format!(
            "access data failed its integrity check, and a CA {command} never builds on rows that failed it: run `serafd access verify`, then `serafd access accept` or `serafd access reset`, then run `serafd ca {command}` again"
        )
    }

    /// The CAs are not the ones the plan showed.
    #[must_use]
    pub fn plan_changed(command: &str) -> String {
        format!(
            "the CAs changed since the plan was shown, so nothing was changed: run `serafd ca {command}` again to see the new plan"
        )
    }

    /// The store failed for a reason that is only in the log.
    #[must_use]
    pub fn failed(command: &str) -> String {
        format!(
            "the CA {command} failed and nothing was changed: see the serafd log, check free space on the volume, then run `serafd ca {command}` again"
        )
    }

    /// The next CA could not be generated.
    pub const CANNOT_GENERATE_NEXT: &str = "cannot generate the next CA and nothing was changed: see the serafd log, then run `serafd ca rotate` again";

    /// The CAs do not allow the command: a rule of the CA set is broken, or the active key
    /// does not open.
    #[must_use]
    pub fn damaged(command: &str) -> String {
        format!(
            "the stored CAs are damaged, so a CA {command} cannot go ahead: run `serafd ca replace`, or restore the database from a backup"
        )
    }

    /// The activation is refused because identities still hold certificates issued before the
    /// next CA was trusted: the plan lists them.
    #[must_use]
    pub fn not_ready(blocking: u32, ready_by: Option<i64>) -> String {
        seraf_store::AccessError::CaNotReady { blocking, ready_by }.to_string()
    }

    /// The command was declined, or there is no terminal to ask on.
    #[must_use]
    pub fn not_confirmed(command: &str) -> String {
        format!(
            "nothing was changed: run `serafd ca {command}` again in `docker exec -it` and confirm, or add `--yes` if it runs from a timer"
        )
    }

    /// The answer after the connection broke: how to tell whether the rotate finished. The
    /// new CA's key is made by the daemon, so its pin is not known here: the rotate finished
    /// if `ca show` lists a next CA with a pin that is none of the `known_pins`.
    #[must_use]
    pub fn rotate_unknown_outcome(next_ca_id: u32, known_pins: &[String]) -> String {
        format!(
            "the outcome is unknown: the daemon may have finished the rotate. Run `serafd ca show`: it finished if it lists a next CA (ca {next_ca_id}) whose pin is none of {}; if not, nothing was changed, so run `serafd ca rotate` again",
            known_pins.join(", ")
        )
    }

    /// The same for the activation.
    #[must_use]
    pub fn activate_unknown_outcome(next_ca_id: u32, pin: &str) -> String {
        format!(
            "the outcome is unknown: the daemon may have finished the activation. Run `serafd ca show`: it finished if the active CA is now ca {next_ca_id} (pin {pin}); if not, nothing was changed, so run `serafd ca activate` again"
        )
    }

    /// More CA rows than a replace can name.
    #[must_use]
    pub fn too_many_rows(rows: usize) -> String {
        format!(
            "the store holds {rows} CA rows, more than a replace can name: restore the database from a backup"
        )
    }
}

/// The shortest entry: number, state, an empty pin length, the expiry and the detail tag.
const MIN_ENTRY: usize = 4 + 1 + 1 + 8 + 1;

/// What is known about a CA beyond its state: how ready the next one is, and until when the
/// retired one is trusted and kept. Read from the stored rows, never from a key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CaDetail {
    /// Nothing more is known (the active CA, or a list made without the rows).
    #[default]
    None,
    /// A next CA.
    Next {
        /// Whether an activation would be accepted now.
        ready: bool,
        /// The latest time the blocking identities stop blocking, Unix seconds.
        ready_by: Option<i64>,
        /// How many identities block.
        blocking: u32,
    },
    /// The retired CA.
    Retired {
        /// Until when a certificate that the server would still accept names it; `None` if
        /// none does and it is no longer a root.
        trusted_until: Option<i64>,
        /// When it is deleted at the latest; `None` if no record names it.
        delete_after: Option<i64>,
    },
}

fn opt_secs(value: Option<i64>) -> i64 {
    value.unwrap_or(0)
}

fn some_secs(value: i64) -> Option<i64> {
    (value != 0).then_some(value)
}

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
    /// What the stored rows say about its rollover.
    pub detail: CaDetail,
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
            detail: CaDetail::None,
        }
    }

    /// The same entry with what the rollover view says about it.
    #[must_use]
    pub fn with_view(mut self, view: &CaRolloverView) -> Self {
        self.detail =
            match self.state {
                CaState::Next => view.next.as_ref().filter(|n| n.ca_id == self.ca_id).map_or(
                    CaDetail::None,
                    |n| CaDetail::Next {
                        ready: n.ready,
                        ready_by: n.ready_by,
                        blocking: n.blocking,
                    },
                ),
                CaState::Retired => view
                    .retired
                    .as_ref()
                    .filter(|r| r.ca_id == self.ca_id)
                    .map_or(CaDetail::None, |r| CaDetail::Retired {
                        trusted_until: r.trusted_until,
                        delete_after: r.delete_after,
                    }),
                CaState::Active => CaDetail::None,
            };
        self
    }

    /// The line `status` and `ca show` print for this CA (ADR 0023, section 5).
    #[must_use]
    pub fn line(&self, now: i64) -> String {
        let id = self.ca_id;
        let pin = &self.pin;
        let utc = |t: i64| format!("{} UTC", seraf_core::format_utc(t));
        let mut line = match (self.state, self.detail) {
            (CaState::Active, _) => {
                let mut line = format!(
                    "ca: active   ca {id} {pin}, expires {}",
                    utc(self.not_after)
                );
                if self.not_after != 0 && self.not_after.saturating_sub(now) < EXPIRY_WARNING_SECS {
                    line.push_str(
                        " (warning: less than a year left: run `serafd ca rotate`, at least 60 days before it expires)",
                    );
                }
                line
            }
            (CaState::Next, CaDetail::Next { ready: true, .. }) => {
                format!("ca: next     ca {id} {pin}, ready to activate (run `serafd ca activate`)")
            }
            (
                CaState::Next,
                CaDetail::Next {
                    ready: false,
                    ready_by,
                    blocking,
                },
            ) => format!(
                "ca: next     ca {id} {pin}, ready once every machine has renewed{} ({})",
                ready_by.map_or_else(String::new, |t| format!(", by {} at the latest", utc(t))),
                if blocking == 1 {
                    "1 identity uses an older certificate".to_owned()
                } else {
                    format!("{blocking} identities use older certificates")
                }
            ),
            (CaState::Next, _) => {
                format!("ca: next     ca {id} {pin}, prepared, not signing yet")
            }
            (
                CaState::Retired,
                CaDetail::Retired {
                    trusted_until,
                    delete_after,
                },
            ) => format!(
                "ca: retired  ca {id} {pin}, no longer signs; {}; {}",
                trusted_until.map_or_else(
                    || "no certificate it issued is accepted any more".to_owned(),
                    |t| format!("trusted for its certificates until {}", utc(t))
                ),
                delete_after.map_or_else(
                    || "deleted at the next change of the access data".to_owned(),
                    |t| format!("deleted after {}", utc(t))
                )
            ),
            (CaState::Retired, _) => format!(
                "ca: retired  ca {id} {pin}, no longer signs; expires {}",
                utc(self.not_after)
            ),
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
        match self.detail {
            CaDetail::None => out.push(0),
            CaDetail::Next {
                ready,
                ready_by,
                blocking,
            } => {
                out.push(1);
                out.push(u8::from(ready));
                put_i64(out, opt_secs(ready_by));
                out.extend_from_slice(&blocking.to_be_bytes());
            }
            CaDetail::Retired {
                trusted_until,
                delete_after,
            } => {
                out.push(2);
                put_i64(out, opt_secs(trusted_until));
                put_i64(out, opt_secs(delete_after));
            }
        }
        Ok(())
    }

    fn decode(cursor: &mut Cursor<'_>) -> Result<Self, ProtocolError> {
        let ca_id = get_u32(cursor)?;
        let state = state_from_code(bad(cursor.u8())?).ok_or(ProtocolError::BadBody)?;
        let pin = get_text(cursor)?;
        let not_after = get_i64(cursor)?;
        let detail = match (bad(cursor.u8())?, state) {
            (0, _) => CaDetail::None,
            (1, CaState::Next) => {
                let ready = get_flag(cursor)?;
                CaDetail::Next {
                    ready,
                    ready_by: some_secs(get_i64(cursor)?),
                    blocking: get_u32(cursor)?,
                }
            }
            (2, CaState::Retired) => CaDetail::Retired {
                trusted_until: some_secs(get_i64(cursor)?),
                delete_after: some_secs(get_i64(cursor)?),
            },
            _ => return Err(ProtocolError::BadBody),
        };
        if ca_id == 0 || pin.is_empty() {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self {
            ca_id,
            state,
            pin,
            not_after,
            detail,
        })
    }
}

fn get_flag(cursor: &mut Cursor<'_>) -> Result<bool, ProtocolError> {
    match bad(cursor.u8())? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ProtocolError::BadBody),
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

/// An identity that blocks an activation, as the plan lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockerEntry {
    /// The identity's name.
    pub identity: String,
    /// When its latest blocking certificate ends, Unix seconds.
    pub not_after: i64,
}

/// What a `ca rotate`, `ca activate` or `ca replace` would do, as the `CA_PLAN` answer
/// carries it. Which fields mean what depends on the action: see each constructor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaPlanRecord {
    /// Every CA row. A replace deletes all of them, a rotate and an activate keep them.
    pub cas: Vec<CaListEntry>,
    /// The number of the new CA (a replace) or of the next CA (a rotate).
    pub next_ca_id: u32,
    /// How many active identities become pending and must enroll again (a replace).
    pub identities_count: u32,
    /// Their names (at most 200 are listed).
    pub identities: Vec<String>,
    /// How many unused enrollment tokens are deleted (a replace) or kept (an activate).
    pub unused_tokens: u32,
    /// The identities those tokens belong to (at most 200 are listed).
    pub token_identities: Vec<String>,
    /// How many certificate records are deleted (a replace).
    pub certificates: u32,
    /// The access generation now.
    pub generation: u64,
    /// The retired CA that a rotate deletes, if any (0 for none).
    pub retired_to_delete: u32,
    /// The CA an activation makes active (0 for none).
    pub activate_ca_id: u32,
    /// The CA an activation retires, and whose key it destroys (0 for none).
    pub retire_ca_id: u32,
    /// When the rotate committed, Unix seconds (an activate; 0 otherwise).
    pub rotated_at: i64,
    /// Whether an activation would be accepted now (an activate).
    pub ready: bool,
    /// The latest time the blocking identities stop blocking (an activate).
    pub ready_by: Option<i64>,
    /// How many identities block an activation.
    pub blocking_count: u32,
    /// The blocking identities (at most 200 are listed).
    pub blocking: Vec<BlockerEntry>,
}

/// The smallest blocker: an empty name and the time.
const MIN_BLOCKER: usize = 1 + 8;

fn put_blockers(out: &mut Vec<u8>, blockers: &[BlockerEntry]) -> Result<(), ProtocolError> {
    let blockers = &blockers[..blockers.len().min(MAX_LISTED)];
    put_count(out, blockers.len())?;
    for b in blockers {
        put_lp8(out, b.identity.as_bytes())?;
        put_i64(out, b.not_after);
    }
    Ok(())
}

fn get_blockers(cursor: &mut Cursor<'_>) -> Result<Vec<BlockerEntry>, ProtocolError> {
    let count = usize::try_from(get_u32(cursor)?).map_err(|_| ProtocolError::BadBody)?;
    if count > MAX_LISTED || count > cursor.rest.len() / MIN_BLOCKER {
        return Err(ProtocolError::BadBody);
    }
    (0..count)
        .map(|_| {
            Ok(BlockerEntry {
                identity: get_text(cursor)?,
                not_after: get_i64(cursor)?,
            })
        })
        .collect()
}

impl CaPlanRecord {
    /// A plan record that lists `cas` and changes nothing: the rest is filled in by the
    /// constructor of each action.
    #[must_use]
    pub fn new(cas: Vec<CaListEntry>, generation: u64) -> Self {
        Self {
            cas,
            next_ca_id: 0,
            identities_count: 0,
            identities: Vec::new(),
            unused_tokens: 0,
            token_identities: Vec::new(),
            certificates: 0,
            generation,
            retired_to_delete: 0,
            activate_ca_id: 0,
            retire_ca_id: 0,
            rotated_at: 0,
            ready: false,
            ready_by: None,
            blocking_count: 0,
            blocking: Vec::new(),
        }
    }

    /// The record for the store's replace plan.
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
            ..Self::new(
                plan.cas.iter().map(CaListEntry::from_record).collect(),
                plan.generation,
            )
        }
    }

    /// The record for the store's rotate plan.
    #[must_use]
    pub fn from_rotate_plan(plan: &CaRotatePlan) -> Self {
        Self {
            next_ca_id: plan.next_ca_id,
            retired_to_delete: plan.retired_to_delete.unwrap_or(0),
            ..Self::new(
                plan.cas.iter().map(CaListEntry::from_record).collect(),
                plan.generation,
            )
        }
    }

    /// The record for the store's activate plan.
    #[must_use]
    pub fn from_activate_plan(plan: &CaActivatePlan) -> Self {
        let mut token_identities: Vec<String> = plan
            .unused_tokens
            .iter()
            .map(|(name, _)| name.to_string())
            .collect();
        token_identities.sort();
        token_identities.dedup();
        Self {
            unused_tokens: count(plan.unused_tokens.len()),
            token_identities,
            activate_ca_id: plan.activate_ca_id,
            retire_ca_id: plan.retire_ca_id,
            rotated_at: plan.rotated_at,
            ready: plan.ready,
            ready_by: plan.ready_by,
            blocking_count: count(plan.blocking.len()),
            blocking: plan
                .blocking
                .iter()
                .map(|b| BlockerEntry {
                    identity: b.identity.to_string(),
                    not_after: b.not_after,
                })
                .collect(),
            ..Self::new(
                plan.cas.iter().map(CaListEntry::from_record).collect(),
                plan.generation,
            )
        }
    }

    /// The same record with what the rollover view says about each CA.
    #[must_use]
    pub fn with_view(mut self, view: &CaRolloverView) -> Self {
        self.cas = self.cas.into_iter().map(|c| c.with_view(view)).collect();
        self
    }

    /// The numbers of the CAs the plan lists: what the request must carry back.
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
        let mut out = Vec::with_capacity(224);
        put_cas(&mut out, &self.cas)?;
        out.extend_from_slice(&self.next_ca_id.to_be_bytes());
        out.extend_from_slice(&self.identities_count.to_be_bytes());
        put_texts(&mut out, &self.identities, MAX_LISTED)?;
        out.extend_from_slice(&self.unused_tokens.to_be_bytes());
        put_texts(&mut out, &self.token_identities, MAX_LISTED)?;
        out.extend_from_slice(&self.certificates.to_be_bytes());
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.retired_to_delete.to_be_bytes());
        out.extend_from_slice(&self.activate_ca_id.to_be_bytes());
        out.extend_from_slice(&self.retire_ca_id.to_be_bytes());
        put_i64(&mut out, self.rotated_at);
        out.push(u8::from(self.ready));
        put_i64(&mut out, opt_secs(self.ready_by));
        out.extend_from_slice(&self.blocking_count.to_be_bytes());
        put_blockers(&mut out, &self.blocking)?;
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
        let identities = get_texts(&mut c, MAX_LISTED)?;
        let unused_tokens = get_u32(&mut c)?;
        let token_identities = get_texts(&mut c, MAX_LISTED)?;
        let certificates = get_u32(&mut c)?;
        let generation = get_u64(&mut c)?;
        let retired_to_delete = get_u32(&mut c)?;
        let activate_ca_id = get_u32(&mut c)?;
        let retire_ca_id = get_u32(&mut c)?;
        let rotated_at = get_i64(&mut c)?;
        let ready = get_flag(&mut c)?;
        let ready_by = some_secs(get_i64(&mut c)?);
        let blocking_count = get_u32(&mut c)?;
        let blocking = get_blockers(&mut c)?;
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
            retired_to_delete,
            activate_ca_id,
            retire_ca_id,
            rotated_at,
            ready,
            ready_by,
            blocking_count,
            blocking,
        })
    }
}

/// What a finished `ca rotate` did, as the `CA_ROTATE` answer carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaRotateRecord {
    /// The number of the next CA.
    pub ca_id: u32,
    /// Its pin: what runners will enroll with after the activation.
    pub pin: String,
    /// When its certificate expires, Unix seconds.
    pub not_after: i64,
    /// When the rotate committed, Unix seconds.
    pub rotated_at: i64,
    /// The time by which an activation is possible at the latest, Unix seconds.
    pub activate_by: i64,
    /// The retired CA the rotate deleted (0 for none).
    pub retired_deleted: u32,
    /// The access generation now.
    pub generation: u64,
}

impl CaRotateRecord {
    /// The record for the store's outcome, the new CA's pin and expiry, and the time by
    /// which an activation is possible.
    #[must_use]
    pub fn from_outcome(
        outcome: &CaRotateOutcome,
        pin: String,
        not_after: i64,
        activate_by: i64,
        retired_deleted: Option<u32>,
    ) -> Self {
        Self {
            ca_id: outcome.ca_id,
            pin,
            not_after,
            rotated_at: outcome.rotated_at,
            activate_by,
            retired_deleted: retired_deleted.unwrap_or(0),
            generation: outcome.generation,
        }
    }

    /// Encodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadLength`] for a pin over 255 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&self.ca_id.to_be_bytes());
        put_lp8(&mut out, self.pin.as_bytes())?;
        put_i64(&mut out, self.not_after);
        put_i64(&mut out, self.rotated_at);
        put_i64(&mut out, self.activate_by);
        out.extend_from_slice(&self.retired_deleted.to_be_bytes());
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
        let ca_id = get_u32(&mut c)?;
        let pin = get_text(&mut c)?;
        let not_after = get_i64(&mut c)?;
        let rotated_at = get_i64(&mut c)?;
        let activate_by = get_i64(&mut c)?;
        let retired_deleted = get_u32(&mut c)?;
        let generation = get_u64(&mut c)?;
        finished(&c)?;
        if pin.is_empty() || ca_id == 0 {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self {
            ca_id,
            pin,
            not_after,
            rotated_at,
            activate_by,
            retired_deleted,
            generation,
        })
    }
}

/// What a finished `ca activate` did, as the `CA_ACTIVATE` answer carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaActivateRecord {
    /// The CA that is active now.
    pub activated_ca_id: u32,
    /// The CA that was retired, and whose key was destroyed.
    pub retired_ca_id: u32,
    /// The new enrollment pin.
    pub pin: String,
    /// When the new active CA's certificate expires, Unix seconds.
    pub not_after: i64,
    /// How many unused enrollment tokens were kept: their holders need the new pin.
    pub tokens_kept: u32,
    /// The identities those tokens belong to (at most 200 are listed).
    pub token_identities: Vec<String>,
    /// The access generation now.
    pub generation: u64,
}

impl CaActivateRecord {
    /// The record for the store's outcome, the new pin and expiry, and the kept tokens.
    #[must_use]
    pub fn from_outcome(
        outcome: &CaActivateOutcome,
        pin: String,
        not_after: i64,
        tokens_kept: u32,
        token_identities: Vec<String>,
    ) -> Self {
        Self {
            activated_ca_id: outcome.activated_ca_id,
            retired_ca_id: outcome.retired_ca_id,
            pin,
            not_after,
            tokens_kept,
            token_identities,
            generation: outcome.generation,
        }
    }

    /// Encodes the record.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadLength`] for a pin over 255 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&self.activated_ca_id.to_be_bytes());
        out.extend_from_slice(&self.retired_ca_id.to_be_bytes());
        put_lp8(&mut out, self.pin.as_bytes())?;
        put_i64(&mut out, self.not_after);
        out.extend_from_slice(&self.tokens_kept.to_be_bytes());
        put_texts(&mut out, &self.token_identities, MAX_LISTED)?;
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
        let activated_ca_id = get_u32(&mut c)?;
        let retired_ca_id = get_u32(&mut c)?;
        let pin = get_text(&mut c)?;
        let not_after = get_i64(&mut c)?;
        let tokens_kept = get_u32(&mut c)?;
        let token_identities = get_texts(&mut c, MAX_LISTED)?;
        let generation = get_u64(&mut c)?;
        finished(&c)?;
        if pin.is_empty() || activated_ca_id == 0 || retired_ca_id == 0 {
            return Err(ProtocolError::BadBody);
        }
        Ok(Self {
            activated_ca_id,
            retired_ca_id,
            pin,
            not_after,
            tokens_kept,
            token_identities,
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
            detail: CaDetail::None,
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
            retired_to_delete: 0,
            activate_ca_id: 0,
            retire_ca_id: 0,
            rotated_at: 0,
            ready: false,
            ready_by: None,
            blocking_count: 0,
            blocking: Vec::new(),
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

    fn next_entry(detail: CaDetail) -> CaListEntry {
        CaListEntry {
            detail,
            ..entry(2, CaState::Next)
        }
    }

    fn retired_entry(detail: CaDetail) -> CaListEntry {
        CaListEntry {
            detail,
            ..entry(1, CaState::Retired)
        }
    }

    fn rollover_plan() -> CaPlanRecord {
        CaPlanRecord {
            cas: vec![
                retired_entry(CaDetail::Retired {
                    trusted_until: Some(2_000_000_000),
                    delete_after: Some(2_001_000_000),
                }),
                next_entry(CaDetail::Next {
                    ready: false,
                    ready_by: Some(1_999_000_000),
                    blocking: 2,
                }),
            ],
            retired_to_delete: 1,
            activate_ca_id: 2,
            retire_ca_id: 1,
            rotated_at: 1_990_000_000,
            ready: false,
            ready_by: Some(1_999_000_000),
            blocking_count: 2,
            blocking: vec![
                BlockerEntry {
                    identity: "ci-1".into(),
                    not_after: 1_998_000_000,
                },
                BlockerEntry {
                    identity: "ci-2".into(),
                    not_after: 1_999_000_000,
                },
            ],
            ..plan()
        }
    }

    #[test]
    fn the_rollover_plan_round_trips_and_is_strict() {
        let record = rollover_plan();
        let body = record.encode().unwrap();
        assert_eq!(CaPlanRecord::decode(&body).unwrap(), record);
        for cut in 0..body.len() {
            assert!(CaPlanRecord::decode(&body[..cut]).is_err(), "cut {cut}");
        }
        let mut longer = body.clone();
        longer.push(0);
        assert!(CaPlanRecord::decode(&longer).is_err());
        // The ready flag is 0 or 1, and a blocker count that the bytes cannot hold is refused.
        let mut huge = body.clone();
        let n = huge.len();
        // The listed blockers' count sits before the two entries (each 1 + 4 + 8 bytes).
        let at = n - 2 * (1 + 4 + 8) - 4;
        huge[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(CaPlanRecord::decode(&huge).is_err());
        // An empty rollover part is the replace plan's layout: zeros.
        let plain = plan().encode().unwrap();
        assert_eq!(CaPlanRecord::decode(&plain).unwrap(), plan());
    }

    /// As for the rekey answers: whatever the server writes, the client can read.
    #[test]
    fn an_answer_cut_to_its_limits_can_always_be_read() {
        for text in ["a".repeat(3000), "€".repeat(1000), String::new()] {
            let many = vec![text; MAX_LISTED + 1];
            let plan = CaPlanRecord {
                identities: many.clone(),
                token_identities: many.clone(),
                ..plan()
            };
            let body = plan.encode().unwrap();
            let read = CaPlanRecord::decode(&body).unwrap();
            assert_eq!(read.identities.len(), MAX_LISTED);
            assert_eq!(read.token_identities.len(), MAX_LISTED);
            assert!(read.encode().unwrap() == body);

            let activate = CaActivateRecord {
                activated_ca_id: 2,
                retired_ca_id: 1,
                pin: format!("sha256:{}", "cd".repeat(32)),
                not_after: 2_100_000_000,
                tokens_kept: 201,
                token_identities: many,
                generation: 12,
            };
            let body = activate.encode().unwrap();
            let read = CaActivateRecord::decode(&body).unwrap();
            assert_eq!(read.token_identities.len(), MAX_LISTED);
            assert!(read.encode().unwrap() == body);
        }
    }

    #[test]
    fn the_listed_blockers_are_cut_at_the_limit_and_the_cut_list_is_valid() {
        let many = CaPlanRecord {
            blocking_count: 500,
            blocking: (0..500)
                .map(|i| BlockerEntry {
                    identity: format!("ci-{i}"),
                    not_after: 1,
                })
                .collect(),
            ..plan()
        };
        let decoded = CaPlanRecord::decode(&many.encode().unwrap()).unwrap();
        assert_eq!(decoded.blocking.len(), MAX_LISTED);
        assert_eq!(decoded.blocking_count, 500);
    }

    #[test]
    fn an_entry_detail_must_fit_the_state() {
        let body = CaPlanRecord {
            cas: vec![next_entry(CaDetail::Next {
                ready: true,
                ready_by: None,
                blocking: 0,
            })],
            ..plan()
        }
        .encode()
        .unwrap();
        assert!(CaPlanRecord::decode(&body).is_ok());
        // The detail tag follows the pin and the expiry: count (4), number (4), state (1),
        // pin (1 + 71), expiry (8).
        let tag = 4 + 4 + 1 + 1 + 71 + 8;
        assert_eq!(body[tag], 1);
        // A retired tag on a next CA, an unknown tag and a ready flag of 2 are refused.
        let mut bad = body.clone();
        bad[tag] = 2;
        assert!(CaPlanRecord::decode(&bad).is_err());
        let mut bad = body.clone();
        bad[tag] = 3;
        assert!(CaPlanRecord::decode(&bad).is_err());
        let mut bad = body.clone();
        bad[tag + 1] = 2;
        assert!(CaPlanRecord::decode(&bad).is_err());
        // A next tag on an active CA.
        let mut bad = CaPlanRecord {
            cas: vec![entry(1, CaState::Active)],
            ..plan()
        }
        .encode()
        .unwrap();
        bad[tag] = 1;
        assert!(CaPlanRecord::decode(&bad).is_err());
    }

    #[test]
    fn the_rotate_and_activate_outcomes_round_trip_and_are_strict() {
        let rotate = CaRotateRecord {
            ca_id: 2,
            pin: format!("sha256:{}", "ef".repeat(32)),
            not_after: 2_100_000_000,
            rotated_at: 1_990_000_000,
            activate_by: 1_999_000_000,
            retired_deleted: 1,
            generation: 11,
        };
        let activate = CaActivateRecord {
            activated_ca_id: 2,
            retired_ca_id: 1,
            pin: format!("sha256:{}", "cd".repeat(32)),
            not_after: 2_100_000_000,
            tokens_kept: 2,
            token_identities: vec!["ci-1".into(), "ci-2".into()],
            generation: 12,
        };
        let body = rotate.encode().unwrap();
        assert_eq!(CaRotateRecord::decode(&body).unwrap(), rotate);
        for cut in 0..body.len() {
            assert!(CaRotateRecord::decode(&body[..cut]).is_err(), "cut {cut}");
        }
        let mut longer = body;
        longer.push(0);
        assert!(CaRotateRecord::decode(&longer).is_err());
        let body = activate.encode().unwrap();
        assert_eq!(CaActivateRecord::decode(&body).unwrap(), activate);
        for cut in 0..body.len() {
            assert!(CaActivateRecord::decode(&body[..cut]).is_err(), "cut {cut}");
        }
        let mut longer = body.clone();
        longer.push(0);
        assert!(CaActivateRecord::decode(&longer).is_err());
        // A zero number is refused.
        let mut zero = body;
        zero[..4].copy_from_slice(&0_u32.to_be_bytes());
        assert!(CaActivateRecord::decode(&zero).is_err());
        let mut zero = rotate.encode().unwrap();
        zero[..4].copy_from_slice(&0_u32.to_be_bytes());
        assert!(CaRotateRecord::decode(&zero).is_err());
    }

    #[test]
    fn rollover_lines_say_ready_or_ready_by_and_trusted_until_and_deleted_after() {
        let now = 1_900_000_000;
        let ready = next_entry(CaDetail::Next {
            ready: true,
            ready_by: None,
            blocking: 0,
        })
        .line(now);
        assert!(
            ready.contains("ready to activate (run `serafd ca activate`)"),
            "{ready}"
        );
        let waiting = next_entry(CaDetail::Next {
            ready: false,
            ready_by: Some(1_999_000_000),
            blocking: 3,
        })
        .line(now);
        assert!(
            waiting.contains("ready once every machine has renewed, by "),
            "{waiting}"
        );
        assert!(
            waiting.contains("at the latest (3 identities use older certificates)"),
            "{waiting}"
        );
        // Without a time, the sentence has no "by".
        let none = next_entry(CaDetail::Next {
            ready: false,
            ready_by: None,
            blocking: 2,
        })
        .line(now);
        assert!(
            none.ends_with(
                ", ready once every machine has renewed (2 identities use older certificates)"
            ),
            "{none}"
        );
        let one = next_entry(CaDetail::Next {
            ready: false,
            ready_by: Some(1_999_000_000),
            blocking: 1,
        })
        .line(now);
        assert!(
            one.contains("(1 identity uses an older certificate)"),
            "{one}"
        );
        let retired = retired_entry(CaDetail::Retired {
            trusted_until: Some(2_000_000_000),
            delete_after: Some(2_001_000_000),
        })
        .line(now);
        assert!(
            retired.contains("trusted for its certificates until"),
            "{retired}"
        );
        assert!(retired.contains("deleted after"), "{retired}");
        let unused = retired_entry(CaDetail::Retired {
            trusted_until: None,
            delete_after: None,
        })
        .line(now);
        assert!(
            unused.contains("no certificate it issued is accepted"),
            "{unused}"
        );
        assert!(unused.contains("deleted at the next change"), "{unused}");
        // A year left or less on the active CA says what to run.
        let soon = CaListEntry {
            not_after: now + 100 * 86_400,
            ..entry(1, CaState::Active)
        }
        .line(now);
        assert!(soon.contains("`serafd ca rotate`"), "{soon}");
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
