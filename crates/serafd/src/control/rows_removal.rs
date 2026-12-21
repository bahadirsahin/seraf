//! Removing job-token rows after a failed access check (ADR 0027): the two requests
//! `ACCESS_REMOVE_PLAN` (64) and `ACCESS_REMOVE` (65), the plan record that answers the first,
//! and the handlers.
//!
//! The store does the work (`plan_oidc_removal`, `remove_oidc_rows_as`); this module only carries
//! the review across the socket. The plan the operator sees is a digest-checked copy: the
//! answer holds the lines to show (capped, the rest counted) and a SHA-256 digest of the WHOLE
//! plan. The removal carries that digest; the daemon works the plan out again, refuses if its
//! digest differs, and the store compares the plan once more inside its transaction.
//!
//! | Body | Layout |
//! |---|---|
//! | removal plan | digest (32 bytes), rows in the plan (u32), policies that could then apply (u32), how many of the rows not shown are current (u32), the same for the policies (u32), then two lists: the rows shown, the policies shown. A list is a count (u32) and per line `lp8(safe id)`, flags (u8: 1 goes with the row above, 0 not), the state (u8: 0 current, 1 failed its check, 2 differs from the verified data, 3 may be an old copy), a length (u16) and the row's description (UTF-8, on one line). The lists hold at most [`MAX_SHOWN`] lines and [`MAX_LIST_BYTES`] bytes each; what is not shown is counted in the two totals, and the current ones among them in the two counts before the lists (never more than what is not shown) |
//!
//! The digest is over the plan as the store works it out (`plan_digest`): a fixed label, the kind
//! of removal, the proof that holds for the rows that stay, whether they come from a restore,
//! and every row that goes and every policy that could then apply, each with its id, key,
//! description, state, the row that takes it along and whether it was named. Every field is length-prefixed with a u64, so no two plans share an
//! encoding.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::{Read, Write};

use seraf_store::{
    AccessError, OidcPlannedRow, OidcProof, OidcRemoval, OidcRemovalError, OidcRemovalPlan,
    OidcRowId, OidcRowState, Store,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::access::{Reply, ok, refuse};
use super::protocol::{
    Cursor, MAX_BODY, OP_ACCESS_REMOVE, OP_ACCESS_REMOVE_PLAN, ProtocolError, Request, Response,
    Status, WireState, put_lp8, read_payload, utf8, write_header,
};
use super::records::{finished, get_bool, get_u32};
use crate::logtext::one_line;

/// The most ids one request names. A request that names more is refused by the client; for
/// every row in doubt, `--all-in-doubt` names none.
pub const MAX_REMOVE_IDS: usize = 1000;
/// The longest safe id as text: `oidc_repositories:` and 16 hex characters.
pub const MAX_ROW_ID_TEXT: usize = 34;
/// The shortest: `oidc_trust:` and 16 hex characters.
const MIN_ROW_ID_TEXT: usize = 27;
/// The most lines of one list that a plan answer carries.
pub const MAX_SHOWN: usize = 200;
/// The longest description of one line, in bytes.
pub const MAX_DETAIL: usize = 16 * 1024;
/// The bytes each of the two lists of a plan answer may take, so that both and the rest stay
/// below [`MAX_BODY`].
pub const MAX_LIST_BYTES: usize = MAX_BODY / 4;

const KIND_ROWS: u8 = 1;
const KIND_ALL_IN_DOUBT: u8 = 2;
const DIGEST_LEN: usize = 32;
/// Kind and count.
const HEAD: usize = 1 + 2;
const MIN_PLAN_REQUEST: usize = HEAD;
const MAX_PLAN_REQUEST: usize = HEAD + MAX_REMOVE_IDS * (1 + MAX_ROW_ID_TEXT);
const MIN_REMOVE_REQUEST: usize = MIN_PLAN_REQUEST + DIGEST_LEN;
const MAX_REMOVE_REQUEST: usize = MAX_PLAN_REQUEST + DIGEST_LEN;
// The count is a u16.
const _: () = assert!(MAX_REMOVE_IDS <= u16::MAX as usize);
// Two capped lists, the digest and the counts fit in one answer.
const _: () = assert!(2 * MAX_LIST_BYTES + 1024 <= MAX_BODY);

/// What the operator is told when the check has not failed.
pub const CHECK_NOT_FAILED: &str = "the access check has not failed: remove single policies with `serafd oidc trust rm ID`; `serafd oidc trust ls` shows their ids";

/// What the operator is told when more ids are named than a request carries.
#[must_use]
pub fn too_many_ids() -> String {
    format!("too many ids: pass at most {MAX_REMOVE_IDS} at a time")
}

/// The line of a job-token row, as `access verify` and `access remove-rows` both show it: two
/// spaces, the id, the state in words, a colon and the description, then a line break. A row
/// that goes with the row above says so at its end.
#[must_use]
pub fn row_line(
    id: &impl std::fmt::Display,
    state: OidcRowState,
    detail: &str,
    goes_along: bool,
) -> String {
    let mut line = String::new();
    let _ = write!(line, "  {id} {}: {}", state.text(), one_line(detail));
    if goes_along {
        line.push_str(" (goes with the row above)");
    }
    line.push('\n');
    line
}

/// The line that counts what a list does not show, in both commands.
#[must_use]
pub fn more_line(hidden: usize) -> String {
    format!("  and {hidden} more\n")
}

/// [`more_line`] for rows that say how many of the hidden ones are current: the operator must
/// know when the rows that are not shown include rows that are proven current.
#[must_use]
pub fn more_line_with_current(hidden: usize, current: usize) -> String {
    if current == 0 {
        more_line(hidden)
    } else {
        format!("  and {hidden} more, {current} of them current\n")
    }
}

const fn state_code(state: OidcRowState) -> u8 {
    match state {
        OidcRowState::Current => 0,
        OidcRowState::Failed => 1,
        OidcRowState::Changed => 2,
        OidcRowState::InDoubt => 3,
    }
}

const fn state_from_code(code: u8) -> Option<OidcRowState> {
    match code {
        0 => Some(OidcRowState::Current),
        1 => Some(OidcRowState::Failed),
        2 => Some(OidcRowState::Changed),
        3 => Some(OidcRowState::InDoubt),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// The requests
// ---------------------------------------------------------------------------

/// Writes `ACCESS_REMOVE_PLAN` or `ACCESS_REMOVE`.
pub(super) fn write_request(w: &mut impl Write, req: &Request) -> Result<(), ProtocolError> {
    let (op, what, digest) = match req {
        Request::AccessRemovePlan(what) => (OP_ACCESS_REMOVE_PLAN, what, None),
        Request::AccessRemove { what, digest } => (OP_ACCESS_REMOVE, what, Some(digest)),
        _ => return Err(ProtocolError::BadFields),
    };
    let mut payload = Vec::with_capacity(HEAD + DIGEST_LEN);
    match what {
        OidcRemoval::Rows(ids) => {
            if !(1..=MAX_REMOVE_IDS).contains(&ids.len()) {
                return Err(ProtocolError::BadLength(ids.len()));
            }
            payload.push(KIND_ROWS);
            payload.extend_from_slice(
                &u16::try_from(ids.len())
                    .map_err(|_| ProtocolError::BadLength(ids.len()))?
                    .to_be_bytes(),
            );
            for id in ids {
                put_lp8(&mut payload, id.to_string().as_bytes())?;
            }
        }
        OidcRemoval::AllInDoubt => {
            payload.push(KIND_ALL_IN_DOUBT);
            payload.extend_from_slice(&0_u16.to_be_bytes());
        }
    }
    if let Some(digest) = digest {
        payload.extend_from_slice(digest);
    }
    write_header(w, op, payload.len())?;
    w.write_all(&payload)?;
    w.flush()?;
    Ok(())
}

/// Reads the payload of `ACCESS_REMOVE_PLAN` or `ACCESS_REMOVE`. The limit of each opcode is
/// checked before the buffer is allocated.
pub(super) fn read_request(
    r: &mut impl Read,
    op: u8,
    len: usize,
) -> Result<Request, ProtocolError> {
    let limits = match op {
        OP_ACCESS_REMOVE_PLAN => MIN_PLAN_REQUEST..=MAX_PLAN_REQUEST,
        OP_ACCESS_REMOVE => MIN_REMOVE_REQUEST..=MAX_REMOVE_REQUEST,
        other => return Err(ProtocolError::BadOpcode(other)),
    };
    let payload = read_payload(r, len, limits)?;
    let mut cursor = Cursor { rest: &payload };
    let kind = cursor.u8()?;
    let count = usize::from(u16::from_be_bytes(
        cursor.array().map_err(|_| ProtocolError::BadFields)?,
    ));
    // Every id takes at least its length byte and its text.
    if count > cursor.rest.len() / (1 + MIN_ROW_ID_TEXT) {
        return Err(ProtocolError::BadFields);
    }
    let what = match (kind, count) {
        (KIND_ROWS, 1..=MAX_REMOVE_IDS) => {
            let mut ids = Vec::with_capacity(count);
            for _ in 0..count {
                let text = utf8(cursor.lp8()?)?;
                ids.push(
                    text.parse::<OidcRowId>()
                        .map_err(|_| ProtocolError::BadFields)?,
                );
            }
            OidcRemoval::Rows(ids)
        }
        (KIND_ALL_IN_DOUBT, 0) => OidcRemoval::AllInDoubt,
        _ => return Err(ProtocolError::BadFields),
    };
    if op == OP_ACCESS_REMOVE_PLAN {
        cursor.finish()?;
        return Ok(Request::AccessRemovePlan(what));
    }
    let digest = cursor.array().map_err(|_| ProtocolError::BadFields)?;
    cursor.finish()?;
    Ok(Request::AccessRemove { what, digest })
}

// ---------------------------------------------------------------------------
// The plan record
// ---------------------------------------------------------------------------

/// One line of a plan: a row that goes, or a policy that could then apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanLine {
    /// The row's safe id.
    pub id: OidcRowId,
    /// Whether the row goes with the row above it, which a named row takes along. Never set for
    /// a policy that could then apply.
    pub goes_along: bool,
    /// How far the row can be trusted now.
    pub state: OidcRowState,
    /// The row decoded, on one line.
    pub detail: String,
}

impl PlanLine {
    /// The bytes the line takes in a body.
    fn wire_len(&self) -> usize {
        1 + self.id.to_string().len() + 1 + 1 + 2 + self.detail.len()
    }
}

/// What a removal would do, as the `ACCESS_REMOVE_PLAN` answer carries it: the digest of the
/// whole plan, the lines to show and how many there are in all. Holds nothing but what
/// `access verify` shows already.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovalPlanRecord {
    /// The SHA-256 digest of the whole plan; the removal carries it back.
    pub digest: [u8; DIGEST_LEN],
    /// How many rows the plan removes, the ones taken along included.
    pub rows_total: u32,
    /// How many policies could then apply.
    pub would_apply_total: u32,
    /// How many of the rows that are not shown are `current`.
    pub rows_hidden_current: u32,
    /// How many of the policies that are not shown are `current`.
    pub would_apply_hidden_current: u32,
    /// The first rows, each below the row that takes it along.
    pub rows: Vec<PlanLine>,
    /// The first policies that could then apply.
    pub would_apply: Vec<PlanLine>,
}

fn put_lines(out: &mut Vec<u8>, lines: &[PlanLine], total: u32) -> Result<(), ProtocolError> {
    let bytes: usize = lines.iter().map(PlanLine::wire_len).sum();
    if lines.len() > MAX_SHOWN
        || bytes > MAX_LIST_BYTES
        || u32::try_from(lines.len()).map_err(|_| ProtocolError::BadBody)? > total
    {
        return Err(ProtocolError::BadBody);
    }
    super::records::put_count(out, lines.len())?;
    for line in lines {
        if line.detail.len() > MAX_DETAIL {
            return Err(ProtocolError::BadBody);
        }
        put_lp8(out, line.id.to_string().as_bytes()).map_err(|_| ProtocolError::BadBody)?;
        out.push(u8::from(line.goes_along));
        out.push(state_code(line.state));
        out.extend_from_slice(
            &u16::try_from(line.detail.len())
                .map_err(|_| ProtocolError::BadBody)?
                .to_be_bytes(),
        );
        out.extend_from_slice(line.detail.as_bytes());
    }
    Ok(())
}

fn get_lines(
    cursor: &mut Cursor<'_>,
    total: u32,
    may_go_along: bool,
) -> Result<Vec<PlanLine>, ProtocolError> {
    let count = usize::try_from(get_u32(cursor)?).map_err(|_| ProtocolError::BadBody)?;
    // A line takes at least its id, its flag, its state and its two length bytes.
    if count > MAX_SHOWN
        || count > usize::try_from(total).unwrap_or(usize::MAX)
        || count > cursor.rest.len() / (1 + MIN_ROW_ID_TEXT + 1 + 1 + 2)
    {
        return Err(ProtocolError::BadBody);
    }
    let mut lines = Vec::with_capacity(count);
    let mut bytes = 0_usize;
    for _ in 0..count {
        let id = String::from_utf8(super::records::bad(cursor.lp8())?.to_vec())
            .map_err(|_| ProtocolError::BadBody)?
            .parse::<OidcRowId>()
            .map_err(|_| ProtocolError::BadBody)?;
        let goes_along = get_bool(cursor)?;
        if goes_along && !may_go_along {
            return Err(ProtocolError::BadBody);
        }
        let state =
            state_from_code(super::records::bad(cursor.u8())?).ok_or(ProtocolError::BadBody)?;
        let len = usize::from(u16::from_be_bytes(super::records::bad(cursor.array())?));
        if len > MAX_DETAIL || len > cursor.rest.len() {
            return Err(ProtocolError::BadBody);
        }
        let (text, rest) = cursor.rest.split_at(len);
        cursor.rest = rest;
        let detail = String::from_utf8(text.to_vec()).map_err(|_| ProtocolError::BadBody)?;
        // Every line is one line of text: the daemon wrote it through `one_line`.
        if detail != one_line(&detail) {
            return Err(ProtocolError::BadBody);
        }
        let line = PlanLine {
            id,
            goes_along,
            state,
            detail,
        };
        bytes += line.wire_len();
        if bytes > MAX_LIST_BYTES {
            return Err(ProtocolError::BadBody);
        }
        lines.push(line);
    }
    Ok(lines)
}

impl RemovalPlanRecord {
    /// The body of the answer.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] if a list is over its limits, or a line holds more than it may.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = Vec::with_capacity(DIGEST_LEN + 8 + 64);
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.rows_total.to_be_bytes());
        out.extend_from_slice(&self.would_apply_total.to_be_bytes());
        for (lines, total, current) in [
            (&self.rows, self.rows_total, self.rows_hidden_current),
            (
                &self.would_apply,
                self.would_apply_total,
                self.would_apply_hidden_current,
            ),
        ] {
            let hidden = usize::try_from(total).map_err(|_| ProtocolError::BadBody)?;
            if usize::try_from(current).map_err(|_| ProtocolError::BadBody)?
                > hidden.saturating_sub(lines.len())
            {
                return Err(ProtocolError::BadBody);
            }
        }
        out.extend_from_slice(&self.rows_hidden_current.to_be_bytes());
        out.extend_from_slice(&self.would_apply_hidden_current.to_be_bytes());
        put_lines(&mut out, &self.rows, self.rows_total)?;
        if self.would_apply.iter().any(|l| l.goes_along) {
            return Err(ProtocolError::BadBody);
        }
        put_lines(&mut out, &self.would_apply, self.would_apply_total)?;
        Ok(out)
    }

    /// Reads a body.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] for anything else than what [`RemovalPlanRecord::encode`]
    /// writes.
    pub fn decode(body: &[u8]) -> Result<Self, ProtocolError> {
        let mut cursor = Cursor { rest: body };
        let digest = super::records::bad(cursor.array())?;
        let rows_total = get_u32(&mut cursor)?;
        let would_apply_total = get_u32(&mut cursor)?;
        let rows_hidden_current = get_u32(&mut cursor)?;
        let would_apply_hidden_current = get_u32(&mut cursor)?;
        let rows = get_lines(&mut cursor, rows_total, true)?;
        let would_apply = get_lines(&mut cursor, would_apply_total, false)?;
        finished(&cursor)?;
        // The current rows that are not shown are some of the rows that are not shown.
        for (lines, total, current) in [
            (rows.len(), rows_total, rows_hidden_current),
            (
                would_apply.len(),
                would_apply_total,
                would_apply_hidden_current,
            ),
        ] {
            if u64::from(current) > u64::from(total) - lines as u64 {
                return Err(ProtocolError::BadBody);
            }
        }
        Ok(Self {
            digest,
            rows_total,
            would_apply_total,
            rows_hidden_current,
            would_apply_hidden_current,
            rows,
            would_apply,
        })
    }
}

// ---------------------------------------------------------------------------
// The digest
// ---------------------------------------------------------------------------

/// A label so that the digest of a plan is not the digest of anything else.
const DIGEST_LABEL: &[u8] = b"seraf access remove-rows plan, version 1";

fn put_field(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

const fn proof_code(proof: OidcProof) -> u8 {
    match proof {
        OidcProof::NoRows => 0,
        OidcProof::Reference => 1,
        OidcProof::VerifiedCopy => 2,
        OidcProof::StoredSet => 3,
        OidcProof::Restored => 4,
        OidcProof::Unproven => 5,
    }
}

/// The SHA-256 digest of the whole plan for `what`: what is removed, the proof that holds for
/// the rest and where the rows come from, and every row and policy with all that the store
/// knows of it. A field is a u64 length and its bytes, a list is a u64 count and its entries.
#[must_use]
pub fn plan_digest(what: &OidcRemoval, plan: &OidcRemovalPlan) -> [u8; DIGEST_LEN] {
    let mut hasher = Sha256::new();
    put_field(&mut hasher, DIGEST_LABEL);
    put_field(
        &mut hasher,
        &[
            match what {
                OidcRemoval::Rows(_) => KIND_ROWS,
                OidcRemoval::AllInDoubt => KIND_ALL_IN_DOUBT,
            },
            proof_code(plan.proof),
            u8::from(plan.from_restore),
        ],
    );
    for list in [&plan.rows, &plan.would_apply] {
        hasher.update((list.len() as u64).to_be_bytes());
        for row in list {
            put_field(&mut hasher, row.id.to_string().as_bytes());
            put_field(&mut hasher, row.key.as_bytes());
            put_field(&mut hasher, row.detail.as_bytes());
            put_field(&mut hasher, &[u8::from(row.named), state_code(row.state)]);
            // The row that takes it along; an id is never empty, so none differs from any.
            put_field(
                &mut hasher,
                row.parent
                    .map(|p| p.to_string())
                    .unwrap_or_default()
                    .as_bytes(),
            );
        }
    }
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// The order the rows are shown in
// ---------------------------------------------------------------------------

/// The rows of a plan in the order they are shown: a named row, then each row it takes along
/// below it (a mapping, with its policies below it, then the issuer's other policies), by the
/// parent that the store gave each row. Returns each row with whether it goes with the row
/// above. A row whose parent is not in the plan, which the store never gives, is shown as a
/// row of its own and never as one that goes along.
fn display_order(rows: &[OidcPlannedRow]) -> Vec<(&OidcPlannedRow, bool)> {
    let index: HashMap<OidcRowId, usize> =
        rows.iter().enumerate().map(|(i, r)| (r.id, i)).collect();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); rows.len()];
    let mut roots = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        match row.parent.and_then(|p| index.get(&p).copied()) {
            Some(p) if p != i => children[p].push(i),
            _ => roots.push(i),
        }
    }
    // The rows that are current come first, among the roots and under each parent, so that what
    // the cap hides is what is not current, and a count tells how many current rows it hides.
    // The order inside each group is the order of the plan.
    let current_first = |list: &mut Vec<usize>| {
        list.sort_by_key(|i| rows[*i].state != OidcRowState::Current);
    };
    current_first(&mut roots);
    children.iter_mut().for_each(current_first);
    let mut out = Vec::with_capacity(rows.len());
    let mut stack: Vec<(usize, bool)> = Vec::new();
    for root in roots {
        stack.push((root, false));
        while let Some((i, along)) = stack.pop() {
            out.push((&rows[i], along));
            // Pushed in reverse, so that they come out in the order of the plan.
            stack.extend(children[i].iter().rev().map(|c| (*c, true)));
        }
    }
    out
}

/// A line as shown: on one line, and no longer than [`MAX_DETAIL`].
fn shown_detail(detail: &str) -> String {
    let mut text = one_line(detail);
    if text.len() > MAX_DETAIL {
        let mut end = MAX_DETAIL - 3;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("...");
    }
    text
}

/// The first lines of `rows`: at most [`MAX_SHOWN`] and [`MAX_LIST_BYTES`] bytes, and how many
/// of the rows left out are current. Only the lines that are shown are written out.
fn capped<'a>(
    rows: impl IntoIterator<Item = (&'a OidcPlannedRow, bool)>,
) -> Result<(Vec<PlanLine>, u32), ProtocolError> {
    let mut lines = Vec::new();
    let mut bytes = 0_usize;
    let mut open = true;
    let mut hidden_current = 0_usize;
    for (row, along) in rows {
        if open && lines.len() < MAX_SHOWN {
            let line = PlanLine {
                id: row.id,
                goes_along: along,
                state: row.state,
                detail: shown_detail(&row.detail),
            };
            bytes += line.wire_len();
            if bytes <= MAX_LIST_BYTES {
                lines.push(line);
                continue;
            }
            // The first line that does not fit ends the list.
            open = false;
        }
        if row.state == OidcRowState::Current {
            hidden_current += 1;
        }
    }
    Ok((
        lines,
        u32::try_from(hidden_current).map_err(|_| ProtocolError::BadBody)?,
    ))
}

impl RemovalPlanRecord {
    /// The record for a plan of `what`: the digest over the whole plan, and the lines that fit.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadBody`] if a count does not fit in a u32.
    pub fn from_plan(what: &OidcRemoval, plan: &OidcRemovalPlan) -> Result<Self, ProtocolError> {
        let (rows, rows_hidden_current) = capped(display_order(&plan.rows))?;
        // The policies that are current come first here too, so that what the cap hides is what
        // is not current, and a count tells how many current ones it hides.
        let mut applies: Vec<&OidcPlannedRow> = plan.would_apply.iter().collect();
        applies.sort_by_key(|row| row.state != OidcRowState::Current);
        let (would_apply, would_apply_hidden_current) =
            capped(applies.into_iter().map(|row| (row, false)))?;
        Ok(Self {
            digest: plan_digest(what, plan),
            rows_total: u32::try_from(plan.rows.len()).map_err(|_| ProtocolError::BadBody)?,
            would_apply_total: u32::try_from(plan.would_apply.len())
                .map_err(|_| ProtocolError::BadBody)?,
            rows_hidden_current,
            would_apply_hidden_current,
            rows,
            would_apply,
        })
    }
}

// ---------------------------------------------------------------------------
// The handlers
// ---------------------------------------------------------------------------

/// The refusal for a store error: the check that has not failed has its own words, every other
/// one is the store's own text.
fn refusal(store: &Store, err: &AccessError) -> Response {
    if matches!(
        err,
        AccessError::OidcRemoval(OidcRemovalError::CheckNotFailed)
    ) {
        return Response::new(
            Status::Conflict,
            WireState::from(store.state()),
            CHECK_NOT_FAILED,
        );
    }
    refuse(store, err, None)
}

/// What the operator is told after a removal. `removed` counts the rows taken along too.
#[must_use]
pub fn done_message(removed: usize) -> String {
    let count = if removed == 1 {
        "1 row".to_owned()
    } else {
        format!("{removed} rows")
    };
    format!(
        "{count} removed. Now run `serafd access verify` and follow what it says. Don't seal or restart the server before the access check passes again: the rows that are left would then be in doubt too, and someone who can write to the volume could bring the removed ones back"
    )
}

/// `ACCESS_REMOVE_PLAN`: works out the plan and writes nothing.
pub(crate) fn plan(store: &Store, what: &OidcRemoval) -> Reply {
    let plan = store
        .plan_oidc_removal(what)
        .map_err(|e| refusal(store, &e))?;
    let record = RemovalPlanRecord::from_plan(what, &plan).map_err(|_| {
        Response::new(
            Status::Error,
            WireState::from(store.state()),
            "cannot encode the answer: see the serafd log",
        )
    })?;
    let body = record.encode().map_err(|_| {
        Response::new(
            Status::Error,
            WireState::from(store.state()),
            "cannot encode the answer: see the serafd log",
        )
    })?;
    Ok(ok(
        store,
        format!("{} job-token row(s) in the plan", plan.rows.len()),
    )
    .with_body(body))
}

/// `ACCESS_REMOVE`: works the plan out again, refuses it unless its digest is `digest`, and
/// removes. The store compares the plan once more inside its transaction.
pub(crate) fn remove(store: &Store, what: &OidcRemoval, digest: &[u8; DIGEST_LEN]) -> Reply {
    let plan = store
        .plan_oidc_removal(what)
        .map_err(|e| refusal(store, &e))?;
    let now = plan_digest(what, &plan);
    if !bool::from(now.ct_eq(digest)) {
        return Err(refusal(
            store,
            &AccessError::OidcRemoval(OidcRemovalError::PlanChanged),
        ));
    }
    let outcome = store
        .remove_oidc_rows(what, &plan)
        .map_err(|e| refusal(store, &e))?;
    Ok(ok(store, done_message(outcome.removed)))
}

/// What the tests of this module and of the client share: a store with job-token rows whose
/// check has failed.
#[cfg(test)]
pub(crate) mod fixtures {
    use std::path::PathBuf;
    use std::sync::Arc;

    use seraf_store::{KdfParams, OidcRowId, RecoveryKey, Store};
    use zeroize::Zeroizing;

    use crate::control::protocol::{Request, Response, Status};
    use crate::control::server::dispatch;

    pub(crate) const PW: &[u8] = b"a long enough test passphrase";

    pub(crate) fn send(store: &Store, req: Request) -> Response {
        dispatch(store, KdfParams::insecure_for_tests(), req)
    }

    /// A database file with an issuer, a mapping, the policy for `refs/heads/main` and
    /// `policies` more (for `refs/heads/p0`, `p1`, ...). The first of the more is changed on
    /// disk behind the store's back, and the store is opened and unsealed again: it is failed,
    /// and only that policy fails its own check.
    pub(crate) struct Scene {
        #[allow(dead_code, reason = "keeps the directory alive")]
        pub(crate) dir: tempfile::TempDir,
        pub(crate) path: PathBuf,
        pub(crate) store: Arc<Store>,
    }

    pub(crate) fn scene(policies: usize) -> Scene {
        build(policies, false)
    }

    /// [`scene`] with a second mapping and two more policies, one of which has a ref that is
    /// written like the description of a policy of the second mapping.
    pub(crate) fn scene_with_lookalikes(policies: usize) -> Scene {
        build(policies, true)
    }

    fn build(policies: usize, lookalikes: bool) -> Scene {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seraf.db");
        {
            let store = Store::open(&path).unwrap();
            let key = RecoveryKey::generate().unwrap();
            let init = send(
                &store,
                Request::Init {
                    passphrase: Zeroizing::new(PW.to_vec()),
                    recovery_key: Zeroizing::new(key.to_text().expose_secret().as_bytes().to_vec()),
                },
            );
            assert!(init.status == Status::Ok, "init failed");
            let job = store.store_job_for_tests("ci-job");
            store.store_job_token_rows_for_tests(job);
            store.store_more_policies_for_tests(job, policies);
            if lookalikes {
                store.store_job_token_lookalikes_for_tests(job);
            }
        }
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            let changed = conn
                .execute(
                    "UPDATE oidc_trust SET created_at = created_at + 5 WHERE ref_value = 'refs/heads/p0'",
                    [],
                )
                .unwrap();
            assert_eq!(changed, 1);
        }
        let store = Arc::new(Store::open(&path).unwrap());
        let unsealed = send(&store, Request::Unseal(Zeroizing::new(PW.to_vec())));
        assert!(unsealed.status == Status::Ok, "unseal failed");
        Scene { dir, path, store }
    }

    /// What `access verify` printed, and its status.
    pub(crate) fn verify(store: &Store) -> (Status, String) {
        let resp = send(store, Request::AccessVerify { start: None });
        (resp.status, String::from_utf8(resp.body.to_vec()).unwrap())
    }

    /// The rows `access verify` lists, as the id and the line it is on.
    pub(crate) fn listed(text: &str) -> Vec<(OidcRowId, String)> {
        text.lines()
            .filter_map(|line| {
                let first = line.trim().split(' ').next()?;
                Some((first.parse().ok()?, line.to_owned()))
            })
            .collect()
    }

    /// The id of the row of `table` whose line holds `needle`.
    pub(crate) fn id_of(text: &str, table: &str, needle: &str) -> OidcRowId {
        let rows: Vec<_> = listed(text)
            .into_iter()
            .filter(|(id, line)| id.to_string().starts_with(table) && line.contains(needle))
            .collect();
        assert_eq!(rows.len(), 1, "{needle} in {table}:\n{text}");
        rows[0].0
    }
}

#[cfg(test)]
#[allow(clippy::too_many_lines, clippy::unwrap_used, clippy::similar_names)]
mod tests {
    use std::sync::Arc;

    use seraf_store::{AccessStatus, Table};

    use super::fixtures::{id_of, listed, scene, scene_with_lookalikes, send, verify};
    use super::*;
    use crate::control::protocol::{
        MAX_BODY, read_request as read_frame, write_request as write_frame,
    };

    const TRUST: &str = "oidc_trust:0123456789abcdef";
    const MAPPING: &str = "oidc_repositories:fedcba9876543210";
    const ISSUER: &str = "oidc_issuers:00112233445566ff";

    fn row(id: &str) -> OidcRowId {
        id.parse().unwrap()
    }

    fn wire(req: &Request) -> Vec<u8> {
        let mut out = Vec::new();
        write_frame(&mut out, req).unwrap();
        out
    }

    fn read(bytes: &[u8]) -> Result<Request, ProtocolError> {
        read_frame(&mut &bytes[..])
    }

    fn frame(op: u8, len: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = b"SRFC\x0b".to_vec();
        out.push(op);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn whole_frame(op: u8, payload: &[u8]) -> Vec<u8> {
        frame(op, u32::try_from(payload.len()).unwrap(), payload)
    }

    fn rows_request(ids: &[&str]) -> Request {
        Request::AccessRemovePlan(OidcRemoval::Rows(ids.iter().map(|i| row(i)).collect()))
    }

    // ---- the requests ----

    #[test]
    fn the_requests_are_byte_exact() {
        assert_eq!(
            wire(&rows_request(&[TRUST])),
            b"SRFC\x0b\x40\0\0\0\x1f\x01\x00\x01\x1boidc_trust:0123456789abcdef"
        );
        assert_eq!(
            wire(&Request::AccessRemovePlan(OidcRemoval::AllInDoubt)),
            b"SRFC\x0b\x40\0\0\0\x03\x02\x00\x00"
        );
        let mut want = b"SRFC\x0b\x41\0\0\0\x23\x02\x00\x00".to_vec();
        want.extend_from_slice(&[0xa5; 32]);
        assert_eq!(
            wire(&Request::AccessRemove {
                what: OidcRemoval::AllInDoubt,
                digest: [0xa5; 32],
            }),
            want
        );
    }

    #[test]
    fn the_requests_round_trip() {
        for req in [
            rows_request(&[TRUST]),
            rows_request(&[TRUST, MAPPING, ISSUER, TRUST]),
            Request::AccessRemovePlan(OidcRemoval::AllInDoubt),
            Request::AccessRemove {
                what: OidcRemoval::Rows(vec![row(MAPPING)]),
                digest: [7; 32],
            },
            Request::AccessRemove {
                what: OidcRemoval::AllInDoubt,
                digest: [0; 32],
            },
        ] {
            assert_eq!(read(&wire(&req)).unwrap(), req);
        }
    }

    #[test]
    fn the_most_ids_fit_and_one_more_does_not() {
        let ids = vec![row(MAPPING); MAX_REMOVE_IDS];
        let req = Request::AccessRemove {
            what: OidcRemoval::Rows(ids),
            digest: [1; 32],
        };
        let bytes = wire(&req);
        // The longest ids: 1000 of 35 bytes, the head and the digest.
        assert_eq!(bytes.len(), 10 + MAX_REMOVE_REQUEST);
        assert_eq!(read(&bytes).unwrap(), req);
        let too_many =
            Request::AccessRemovePlan(OidcRemoval::Rows(vec![row(TRUST); MAX_REMOVE_IDS + 1]));
        assert!(matches!(
            write_frame(&mut Vec::new(), &too_many),
            Err(ProtocolError::BadLength(n)) if n == MAX_REMOVE_IDS + 1
        ));
        assert!(matches!(
            write_frame(
                &mut Vec::new(),
                &Request::AccessRemovePlan(OidcRemoval::Rows(Vec::new()))
            ),
            Err(ProtocolError::BadLength(0))
        ));
        // A hand-made payload that names one too many is refused by its count.
        let mut payload = vec![KIND_ROWS];
        payload.extend_from_slice(&u16::try_from(MAX_REMOVE_IDS + 1).unwrap().to_be_bytes());
        for _ in 0..=MAX_REMOVE_IDS {
            payload.push(27);
            payload.extend_from_slice(TRUST.as_bytes());
        }
        assert!(read(&whole_frame(OP_ACCESS_REMOVE_PLAN, &payload)).is_err());
    }

    #[test]
    fn a_length_over_the_limit_is_refused_before_anything_is_read() {
        for (op, max, min) in [
            (OP_ACCESS_REMOVE_PLAN, MAX_PLAN_REQUEST, MIN_PLAN_REQUEST),
            (OP_ACCESS_REMOVE, MAX_REMOVE_REQUEST, MIN_REMOVE_REQUEST),
        ] {
            for len in [0, min - 1, max + 1, 1 << 20, u32::MAX as usize] {
                // The frame has no payload at all: a reader that tried would see it end.
                assert!(
                    matches!(
                        read(&frame(op, u32::try_from(len).unwrap(), b"")),
                        Err(ProtocolError::BadLength(n)) if n == len
                    ),
                    "op {op} len {len}"
                );
            }
        }
    }

    #[test]
    fn every_cut_of_a_request_is_refused() {
        for req in [
            rows_request(&[TRUST, ISSUER]),
            Request::AccessRemovePlan(OidcRemoval::AllInDoubt),
            Request::AccessRemove {
                what: OidcRemoval::Rows(vec![row(MAPPING), row(TRUST)]),
                digest: [3; 32],
            },
            Request::AccessRemove {
                what: OidcRemoval::AllInDoubt,
                digest: [3; 32],
            },
        ] {
            let bytes = wire(&req);
            let (op, payload) = (bytes[5], &bytes[10..]);
            for cut in 0..payload.len() {
                // The length says what is there: the payload is complete but wrong.
                assert!(
                    read(&whole_frame(op, &payload[..cut])).is_err(),
                    "{req:?} cut at {cut}"
                );
                // The length says more than comes: the connection broke.
                let mut short = frame(op, u32::try_from(payload.len()).unwrap(), &payload[..cut]);
                assert!(read(&short).is_err());
                short.clear();
            }
            // A byte more is refused too.
            let mut longer = payload.to_vec();
            longer.push(0);
            assert!(read(&whole_frame(op, &longer)).is_err());
        }
    }

    #[test]
    fn a_malformed_payload_is_refused() {
        let ok = |mut payload: Vec<u8>, id: &str| {
            payload.push(u8::try_from(id.len()).unwrap());
            payload.extend_from_slice(id.as_bytes());
            payload
        };
        let one = vec![KIND_ROWS, 0, 1];
        assert!(read(&whole_frame(OP_ACCESS_REMOVE_PLAN, &ok(one.clone(), TRUST))).is_ok());
        for (payload, why) in [
            (ok(vec![0, 0, 1], TRUST), "kind 0"),
            (ok(vec![3, 0, 1], TRUST), "kind 3"),
            (ok(vec![KIND_ALL_IN_DOUBT, 0, 1], TRUST), "ids with kind 2"),
            (vec![KIND_ROWS, 0, 0], "no ids with kind 1"),
            (vec![KIND_ALL_IN_DOUBT, 0, 1], "a count without ids"),
            (
                vec![KIND_ALL_IN_DOUBT, 1, 0],
                "a count over 255 without ids",
            ),
            (ok(one.clone(), "oidc_trust:0123456789ABCDEF"), "upper case"),
            (ok(one.clone(), "oidc_trust:0123456789abcde"), "short"),
            (ok(one.clone(), "oidc_trust:0123456789abcdef0"), "long"),
            (ok(one.clone(), "oidc_trusts:0123456789abcdef"), "table"),
            (ok(one.clone(), "oidc_trust 0123456789abcdef"), "separator"),
            (ok(one.clone(), "ca:0123456789abcdef"), "another table"),
            (ok(vec![KIND_ROWS, 0, 2], TRUST), "count over ids"),
            (
                ok(vec![KIND_ROWS, 0, 1], &TRUST.replace('c', "é")),
                "not ascii",
            ),
        ] {
            assert!(
                read(&whole_frame(OP_ACCESS_REMOVE_PLAN, &payload)).is_err(),
                "{why}"
            );
        }
        // The same id cut in the middle of a character.
        let mut bad = one;
        bad.push(2);
        bad.extend_from_slice(&[0xc3, 0x28]);
        assert!(read(&whole_frame(OP_ACCESS_REMOVE_PLAN, &bad)).is_err());
        // `ACCESS_REMOVE` without its digest, and the plan request with one.
        let named = ok(vec![KIND_ROWS, 0, 1], TRUST);
        assert!(read(&whole_frame(OP_ACCESS_REMOVE, &named)).is_err());
        let mut with_digest = named.clone();
        with_digest.extend_from_slice(&[0; 32]);
        assert!(read(&whole_frame(OP_ACCESS_REMOVE, &with_digest)).is_ok());
        assert!(read(&whole_frame(OP_ACCESS_REMOVE_PLAN, &with_digest)).is_err());
    }

    /// A small deterministic generator, so that a failure can be repeated.
    fn bytes_from(seed: &mut u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 7;
                *seed ^= *seed << 17;
                u8::try_from((*seed >> 24) & 0xff).unwrap()
            })
            .collect()
    }

    #[test]
    fn random_bytes_never_panic_and_what_reads_writes_back() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let valid = wire(&rows_request(&[TRUST, MAPPING]));
        for round in 0..4000_usize {
            let op = if round % 2 == 0 {
                OP_ACCESS_REMOVE_PLAN
            } else {
                OP_ACCESS_REMOVE
            };
            let mut payload = match round % 4 {
                // Wholly random, of a length the opcode allows.
                0 | 1 => bytes_from(&mut seed, 3 + round % 120),
                // A valid payload with a few bytes changed.
                _ => valid[10..].to_vec(),
            };
            if round % 4 >= 2 {
                let at = round % payload.len();
                payload[at] = payload[at].wrapping_add(1 + u8::try_from(round % 200).unwrap());
                if op == OP_ACCESS_REMOVE {
                    payload.extend_from_slice(&[u8::try_from(round % 256).unwrap(); 32]);
                }
            }
            let input = whole_frame(op, &payload);
            if let Ok(req) = read(&input) {
                assert_eq!(wire(&req), input, "a request that reads must write back");
            }
        }
    }

    // ---- the plan record ----

    fn line(id: &str, goes_along: bool, detail: &str) -> PlanLine {
        PlanLine {
            id: row(id),
            goes_along,
            state: OidcRowState::Failed,
            detail: detail.to_owned(),
        }
    }

    fn record() -> RemovalPlanRecord {
        RemovalPlanRecord {
            digest: [9; 32],
            rows_total: 9,
            would_apply_total: 4,
            rows_hidden_current: 4,
            would_apply_hidden_current: 2,
            rows: vec![
                line(ISSUER, false, "issuer one, url \"https://ci.example.com\""),
                line(MAPPING, true, "issuer x, external id \"74\""),
                line(TRUST, true, "issuer x, ref \"refs/heads/main\""),
            ],
            would_apply: vec![line(TRUST, false, "any ref")],
        }
    }

    #[test]
    fn the_plan_record_round_trips_and_every_cut_is_refused() {
        let record = record();
        let bytes = record.encode().unwrap();
        assert_eq!(RemovalPlanRecord::decode(&bytes).unwrap(), record);
        for cut in 0..bytes.len() {
            assert!(
                RemovalPlanRecord::decode(&bytes[..cut]).is_err(),
                "cut {cut}"
            );
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(RemovalPlanRecord::decode(&longer).is_err());
        let empty = RemovalPlanRecord {
            digest: [0; 32],
            rows_total: 0,
            would_apply_total: 0,
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            rows: Vec::new(),
            would_apply: Vec::new(),
        };
        let bytes = empty.encode().unwrap();
        assert_eq!(bytes.len(), 32 + 4 + 4 + 4 + 4 + 4 + 4);
        assert_eq!(RemovalPlanRecord::decode(&bytes).unwrap(), empty);
    }

    #[test]
    fn the_plan_record_holds_its_limits_on_both_sides() {
        let lines =
            |n: usize| -> Vec<PlanLine> { (0..n).map(|_| line(TRUST, false, "policy")).collect() };
        // The most lines.
        let full = RemovalPlanRecord {
            rows_total: 5000,
            rows: lines(MAX_SHOWN),
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            ..record()
        };
        assert_eq!(
            RemovalPlanRecord::decode(&full.encode().unwrap()).unwrap(),
            full
        );
        // One more is not written, and not read.
        let over = RemovalPlanRecord {
            rows_total: 5000,
            rows: lines(MAX_SHOWN + 1),
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            ..record()
        };
        assert!(over.encode().is_err());
        let mut bytes = full.encode().unwrap();
        bytes[48..52].copy_from_slice(&u32::try_from(MAX_SHOWN + 1).unwrap().to_be_bytes());
        assert!(RemovalPlanRecord::decode(&bytes).is_err());
        // More lines than the total says.
        let few = RemovalPlanRecord {
            rows_total: 2,
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            ..record()
        };
        assert!(few.encode().is_err());
        let mut bytes = record().encode().unwrap();
        bytes[32..36].copy_from_slice(&2_u32.to_be_bytes());
        assert!(RemovalPlanRecord::decode(&bytes).is_err());
        // A description over its limit, a list over its bytes.
        let long = RemovalPlanRecord {
            rows: vec![line(TRUST, false, &"a".repeat(MAX_DETAIL + 1))],
            rows_total: 1,
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            ..record()
        };
        assert!(long.encode().is_err());
        let widest = RemovalPlanRecord {
            rows: vec![line(TRUST, false, &"a".repeat(MAX_DETAIL)); 17],
            rows_total: 17,
            would_apply: Vec::new(),
            would_apply_total: 0,
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            ..record()
        };
        assert!(
            widest.encode().is_err(),
            "17 lines of the longest size are over the list limit"
        );
        let widest = RemovalPlanRecord {
            rows: vec![line(TRUST, false, &"a".repeat(MAX_DETAIL)); 15],
            rows_total: 15,
            would_apply: vec![line(TRUST, false, &"a".repeat(MAX_DETAIL)); 15],
            would_apply_total: 15,
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            ..record()
        };
        let bytes = widest.encode().unwrap();
        assert!(bytes.len() < MAX_BODY, "{}", bytes.len());
        assert_eq!(RemovalPlanRecord::decode(&bytes).unwrap(), widest);
        // A policy that could then apply never goes with another row.
        let along = RemovalPlanRecord {
            would_apply: vec![line(TRUST, true, "x")],
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            ..record()
        };
        assert!(along.encode().is_err());
        let mut bytes = record().encode().unwrap();
        let at = bytes.len() - "any ref".len() - 2 - 1 - 1;
        assert_eq!(bytes[at], 0, "the flag of the policy");
        bytes[at] = 1;
        assert!(RemovalPlanRecord::decode(&bytes).is_err());
        bytes[at] = 2;
        assert!(RemovalPlanRecord::decode(&bytes).is_err());
    }

    #[test]
    fn the_plan_record_refuses_what_is_not_one_line_or_not_an_id() {
        for detail in [
            "two\nlines",
            "tab\there",
            "bell\u{7}",
            "mark\u{202e}x",
            "nul\0",
        ] {
            let bad = RemovalPlanRecord {
                rows: vec![line(TRUST, false, detail)],
                rows_total: 1,
                rows_hidden_current: 0,
                would_apply_hidden_current: 0,
                ..record()
            };
            // The encoder does not check the text; the reader refuses it.
            let bytes = bad.encode().unwrap();
            assert!(RemovalPlanRecord::decode(&bytes).is_err(), "{detail:?}");
        }
        let mut bytes = record().encode().unwrap();
        let at = bytes.windows(10).position(|w| w == b"oidc_issue").unwrap();
        bytes[at] = b'x';
        assert!(RemovalPlanRecord::decode(&bytes).is_err());
        let mut bytes = record().encode().unwrap();
        // Not UTF-8 in a description.
        let at = bytes.windows(6).position(|w| w == b"issuer").unwrap();
        bytes[at] = 0xff;
        assert!(RemovalPlanRecord::decode(&bytes).is_err());
    }

    #[test]
    fn random_bytes_never_panic_in_the_plan_record() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let good = record().encode().unwrap();
        for round in 0..4000_usize {
            let body = if round % 2 == 0 {
                bytes_from(&mut seed, round % 300)
            } else {
                let mut body = good.clone();
                let at = round % body.len();
                body[at] ^= 1 + u8::try_from(round % 250).unwrap();
                body
            };
            if let Ok(record) = RemovalPlanRecord::decode(&body) {
                assert_eq!(record.encode().unwrap(), body);
            }
        }
        // A count that no body could hold is refused without a large allocation.
        let mut body = vec![0; 32 + 8];
        body.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(RemovalPlanRecord::decode(&body).is_err());
    }

    // ---- the digest ----

    fn planned(id: &str, key: &str, detail: &str, named: bool) -> OidcPlannedRow {
        OidcPlannedRow {
            id: row(id),
            key: key.into(),
            detail: detail.into(),
            named,
            parent: None,
            state: OidcRowState::Current,
        }
    }

    fn plan_of() -> OidcRemovalPlan {
        OidcRemovalPlan {
            rows: vec![
                planned(TRUST, "k1", "d1", true),
                planned(MAPPING, "k2", "d2", false),
            ],
            would_apply: vec![planned(ISSUER, "k3", "d3", false)],
            proof: OidcProof::StoredSet,
            from_restore: false,
        }
    }

    #[test]
    fn the_digest_covers_every_part_of_the_plan() {
        let what = OidcRemoval::Rows(vec![row(TRUST)]);
        let base = plan_digest(&what, &plan_of());
        assert_eq!(base, plan_digest(&what, &plan_of()));
        let mut seen = vec![base];
        let mut check = |why: &str, what: &OidcRemoval, plan: &OidcRemovalPlan| {
            let digest = plan_digest(what, plan);
            assert!(!seen.contains(&digest), "{why} is not in the digest");
            seen.push(digest);
        };
        let edit = |f: &dyn Fn(&mut OidcRemovalPlan)| {
            let mut plan = plan_of();
            f(&mut plan);
            plan
        };
        check("the kind", &OidcRemoval::AllInDoubt, &plan_of());
        check("a row id", &what, &edit(&|p| p.rows[1].id = row(ISSUER)));
        check(
            "a row key",
            &what,
            &edit(&|p| p.rows[1].key = format!("{}x", p.rows[1].key).into()),
        );
        check(
            "a row description",
            &what,
            &edit(&|p| p.rows[1].detail = format!("{}x", p.rows[1].detail).into()),
        );
        check(
            "a row's named flag",
            &what,
            &edit(&|p| p.rows[1].named = true),
        );
        check(
            "the last row",
            &what,
            &edit(&|p| {
                p.rows.pop();
            }),
        );
        check(
            "a row more",
            &what,
            &edit(&|p| p.rows.push(planned(ISSUER, "k", "d", false))),
        );
        check("the order", &what, &edit(&|p| p.rows.swap(0, 1)));
        check(
            "a policy id",
            &what,
            &edit(&|p| p.would_apply[0].id = row(TRUST)),
        );
        check(
            "a policy key",
            &what,
            &edit(&|p| p.would_apply[0].key = format!("{}x", p.would_apply[0].key).into()),
        );
        check(
            "a policy description",
            &what,
            &edit(&|p| p.would_apply[0].detail = format!("{}x", p.would_apply[0].detail).into()),
        );
        check("no policy", &what, &edit(&|p| p.would_apply.clear()));
        check(
            "the proof",
            &what,
            &edit(&|p| p.proof = OidcProof::Unproven),
        );
        check("the restore", &what, &edit(&|p| p.from_restore = true));
        // A row moved into the other list is another plan.
        check(
            "the list",
            &what,
            &edit(&|p| {
                let moved = p.rows.pop().unwrap();
                p.would_apply.push(moved);
            }),
        );
        // Fields that run into each other are told apart by their lengths.
        let a = OidcRemovalPlan {
            rows: vec![planned(TRUST, "ab", "c", true)],
            would_apply: Vec::new(),
            ..plan_of()
        };
        let b = OidcRemovalPlan {
            rows: vec![planned(TRUST, "a", "bc", true)],
            ..a.clone()
        };
        assert_ne!(plan_digest(&what, &a), plan_digest(&what, &b));
    }

    #[test]
    fn every_proof_has_its_own_code() {
        let all = [
            OidcProof::NoRows,
            OidcProof::Reference,
            OidcProof::VerifiedCopy,
            OidcProof::StoredSet,
            OidcProof::Restored,
            OidcProof::Unproven,
        ];
        let codes: std::collections::BTreeSet<u8> = all.into_iter().map(proof_code).collect();
        assert_eq!(codes.len(), all.len());
    }

    // ---- the words ----

    #[test]
    fn the_done_message_counts_rows_as_approved() {
        assert_eq!(
            done_message(1),
            "1 row removed. Now run `serafd access verify` and follow what it says. Don't seal or restart the server before the access check passes again: the rows that are left would then be in doubt too, and someone who can write to the volume could bring the removed ones back"
        );
        assert!(done_message(0).starts_with("0 rows removed. Now run"));
        assert!(done_message(12).starts_with("12 rows removed. Now run"));
        assert_eq!(
            CHECK_NOT_FAILED,
            "the access check has not failed: remove single policies with `serafd oidc trust rm ID`; `serafd oidc trust ls` shows their ids"
        );
        assert_eq!(too_many_ids(), "too many ids: pass at most 1000 at a time");
        assert_eq!(MAX_REMOVE_IDS, 1000);
        assert!(done_message(1).len() < super::super::protocol::MAX_MESSAGE);
    }

    // ---- the handlers, with a real store ----

    fn plan_of_ids(store: &Store, ids: Vec<OidcRowId>) -> Response {
        send(store, Request::AccessRemovePlan(OidcRemoval::Rows(ids)))
    }

    fn record_of(resp: &Response) -> RemovalPlanRecord {
        assert!(resp.status == Status::Ok, "{}", resp.message);
        RemovalPlanRecord::decode(&resp.body).unwrap()
    }

    fn remove_with(store: &Store, ids: Vec<OidcRowId>, digest: [u8; 32]) -> Response {
        send(
            store,
            Request::AccessRemove {
                what: OidcRemoval::Rows(ids),
                digest,
            },
        )
    }

    fn row_count(store: &Store) -> usize {
        let (_, text) = verify(store);
        listed(&text).len()
    }

    #[test]
    fn a_plan_names_the_row_and_removing_it_leaves_the_check_failed() {
        let w = scene(2);
        let (status, text) = verify(&w.store);
        assert_eq!(status, Status::AccessFailed);
        let damaged = id_of(&text, "oidc_trust", "refs/heads/p0");
        let before = row_count(&w.store);
        assert_eq!(before, 5, "{text}");

        let resp = plan_of_ids(&w.store, vec![damaged]);
        let plan = record_of(&resp);
        assert_eq!(plan.rows_total, 1);
        assert_eq!(plan.would_apply_total, 0);
        assert_eq!(plan.rows.len(), 1);
        assert_eq!(plan.rows[0].id, damaged);
        assert!(!plan.rows[0].goes_along);
        assert!(plan.rows[0].detail.contains("refs/heads/p0"));
        // Planning wrote nothing.
        assert_eq!(row_count(&w.store), before);

        let done = remove_with(&w.store, vec![damaged], plan.digest);
        assert_eq!(done.status, Status::Ok, "{}", done.message);
        assert_eq!(done.message, done_message(1));
        assert!(done.body.is_empty());
        // The row is gone, the others stay, and the check has not passed.
        let (status, text) = verify(&w.store);
        assert_eq!(status, Status::AccessFailed);
        assert_eq!(listed(&text).len(), before - 1, "{text}");
        assert!(!text.contains("refs/heads/p0"));
        assert!(matches!(w.store.access_status(), AccessStatus::Failed(_)));
        // The same removal again names a row that is not there.
        let again = plan_of_ids(&w.store, vec![damaged]);
        assert_eq!(again.status, Status::Conflict);
        assert!(
            again
                .message
                .contains("no job-token row has one of these ids")
        );
    }

    #[test]
    fn what_a_named_row_takes_along_is_shown_below_it() {
        let w = scene(2);
        let (_, text) = verify(&w.store);
        let issuer = id_of(&text, "oidc_issuers", "issuer issuer-");
        let mapping = id_of(&text, "oidc_repositories", "external id");
        let p0 = id_of(&text, "oidc_trust", "refs/heads/p0");
        let main = id_of(&text, "oidc_trust", "refs/heads/main");
        let p1 = id_of(&text, "oidc_trust", "refs/heads/p1");

        // The issuer takes the mapping and the three policies along; the mapping takes its
        // policies, below itself.
        let plan = record_of(&plan_of_ids(&w.store, vec![issuer]));
        assert_eq!(plan.rows_total, 5);
        assert_eq!(plan.rows[0].id, issuer);
        assert!(!plan.rows[0].goes_along);
        assert_eq!(plan.rows[1].id, mapping);
        assert!(plan.rows.iter().skip(1).all(|l| l.goes_along));
        let policies: Vec<OidcRowId> = plan.rows[2..].iter().map(|l| l.id).collect();
        for p in [main, p0, p1] {
            assert!(policies.contains(&p), "{p}");
        }
        // Naming a policy and its issuer: the policy is a root of its own.
        let plan = record_of(&plan_of_ids(&w.store, vec![p1, mapping]));
        assert_eq!(plan.rows_total, 4);
        assert_eq!(plan.rows[0].id, p1);
        assert!(!plan.rows[0].goes_along);
        assert_eq!(plan.rows[1].id, mapping);
        assert!(!plan.rows[1].goes_along);
        assert!(plan.rows[2..].iter().all(|l| l.goes_along));
        // Naming a policy and its issuer: the policy is shown as named, not as taken along.
        let plan = record_of(&plan_of_ids(&w.store, vec![issuer, main]));
        assert_eq!(plan.rows_total, 5);
        let named: Vec<OidcRowId> = plan
            .rows
            .iter()
            .filter(|l| !l.goes_along)
            .map(|l| l.id)
            .collect();
        assert_eq!(named.len(), 2);
        assert!(named.contains(&issuer) && named.contains(&main));
        // Removing it takes them all.
        let done = remove_with(&w.store, vec![issuer], plan_digest_of(&w.store, &[issuer]));
        assert_eq!(done.status, Status::Ok, "{}", done.message);
        assert_eq!(done.message, done_message(5));
        assert_eq!(row_count(&w.store), 0);
    }

    fn plan_digest_of(store: &Store, ids: &[OidcRowId]) -> [u8; 32] {
        record_of(&plan_of_ids(store, ids.to_vec())).digest
    }

    #[test]
    fn a_digest_of_another_plan_removes_nothing() {
        let w = scene(2);
        let (_, text) = verify(&w.store);
        let p0 = id_of(&text, "oidc_trust", "refs/heads/p0");
        let p1 = id_of(&text, "oidc_trust", "refs/heads/p1");
        let before = row_count(&w.store);
        let digest_of_p0 = plan_digest_of(&w.store, &[p0]);
        for (ids, digest, why) in [
            (vec![p1], digest_of_p0, "the digest of another row"),
            (vec![p0], [0; 32], "zeros"),
            (vec![p0], [0xff; 32], "ones"),
            (vec![p0, p1], digest_of_p0, "a row more than was shown"),
        ] {
            let resp = remove_with(&w.store, ids, digest);
            assert_eq!(resp.status, Status::Conflict, "{why}");
            assert!(
                resp.message.contains("changed since the list was shown"),
                "{why}: {}",
                resp.message
            );
            assert_eq!(row_count(&w.store), before, "{why}");
        }
        // One bit of the digest.
        let mut flipped = digest_of_p0;
        flipped[31] ^= 1;
        assert_eq!(
            remove_with(&w.store, vec![p0], flipped).status,
            Status::Conflict
        );
        // The digest of a plan for named rows is not one for every row in doubt.
        let all = send(
            &w.store,
            Request::AccessRemove {
                what: OidcRemoval::AllInDoubt,
                digest: digest_of_p0,
            },
        );
        assert_eq!(all.status, Status::Conflict);
        assert_eq!(row_count(&w.store), before);
        // The right one works.
        assert_eq!(
            remove_with(&w.store, vec![p0], digest_of_p0).status,
            Status::Ok
        );
    }

    #[test]
    fn a_plan_that_changed_between_the_plan_and_the_removal_is_refused() {
        let w = scene(2);
        let (_, text) = verify(&w.store);
        let p0 = id_of(&text, "oidc_trust", "refs/heads/p0");
        let digest = plan_digest_of(&w.store, &[p0]);
        let before = row_count(&w.store);
        // The row is changed once more behind the store's back: it is another row now.
        w.store
            .execute_batch_for_tests(
                "UPDATE oidc_trust SET created_at = created_at + 1 WHERE ref_value = 'refs/heads/p0'",
            )
            .unwrap();
        let resp = remove_with(&w.store, vec![p0], digest);
        assert_eq!(resp.status, Status::Conflict);
        // The row is not the one that was named any more, so the id matches nothing, or the
        // plan differs; either way nothing was removed.
        assert!(
            resp.message
                .contains("no job-token row has one of these ids")
                || resp.message.contains("changed since the list was shown"),
            "{}",
            resp.message
        );
        assert_eq!(row_count(&w.store), before);
    }

    #[test]
    fn a_hidden_difference_changes_the_digest() {
        // A plan with more rows than are shown: a change in a row that is not shown still
        // changes the digest, so a removal after it is refused.
        let w = scene(2);
        let (_, text) = verify(&w.store);
        let issuer = id_of(&text, "oidc_issuers", "issuer issuer-");
        let first = plan_digest_of(&w.store, &[issuer]);
        assert_eq!(first, plan_digest_of(&w.store, &[issuer]), "stable");
        w.store
            .execute_batch_for_tests(
                "UPDATE oidc_trust SET created_at = created_at + 9 WHERE ref_value = 'refs/heads/p1'",
            )
            .unwrap();
        assert_ne!(first, plan_digest_of(&w.store, &[issuer]));
        let resp = remove_with(&w.store, vec![issuer], first);
        assert_eq!(resp.status, Status::Conflict);
        assert_eq!(row_count(&w.store), 5);
    }

    #[test]
    fn the_refusals_say_what_they_are() {
        let w = scene(1);
        let (_, text) = verify(&w.store);
        let p0 = id_of(&text, "oidc_trust", "refs/heads/p0");
        // Every row is proven current except the damaged one: none is in doubt.
        let all = send(&w.store, Request::AccessRemovePlan(OidcRemoval::AllInDoubt));
        assert_eq!(all.status, Status::Conflict);
        assert!(
            all.message.contains("no job-token row is in doubt"),
            "{}",
            all.message
        );
        // An id that is no row, of each table.
        for unknown in [TRUST, MAPPING, ISSUER] {
            let resp = plan_of_ids(&w.store, vec![row(unknown)]);
            assert_eq!(resp.status, Status::Conflict, "{unknown}");
            assert!(
                resp.message
                    .contains("no job-token row has one of these ids")
            );
        }
        // One good id and one unknown one: nothing is planned.
        assert_eq!(
            plan_of_ids(&w.store, vec![p0, row(TRUST)]).status,
            Status::Conflict
        );
        // A message that tells data to the operator carries none of it.
        for resp in [all, plan_of_ids(&w.store, vec![row(TRUST)])] {
            assert!(!resp.message.contains('\n'));
            assert!(resp.body.is_empty());
        }
        // Sealed: the store says so.
        w.store.seal();
        for req in [
            Request::AccessRemovePlan(OidcRemoval::AllInDoubt),
            Request::AccessRemove {
                what: OidcRemoval::AllInDoubt,
                digest: [0; 32],
            },
        ] {
            let resp = send(&w.store, req);
            assert_eq!(resp.status, Status::InvalidState);
            assert_eq!(resp.state, WireState::Sealed);
        }
    }

    #[test]
    fn a_check_that_has_not_failed_is_told_so_in_the_approved_words() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("seraf.db")).unwrap();
        let key = seraf_store::RecoveryKey::generate().unwrap();
        send(
            &store,
            Request::Init {
                passphrase: zeroize::Zeroizing::new(super::fixtures::PW.to_vec()),
                recovery_key: zeroize::Zeroizing::new(
                    key.to_text().expose_secret().as_bytes().to_vec(),
                ),
            },
        );
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        let (status, text) = verify(&store);
        assert_eq!(status, Status::Ok);
        let policy = id_of(&text, "oidc_trust", "refs/heads/main");
        let before = row_count(&store);
        for req in [
            Request::AccessRemovePlan(OidcRemoval::Rows(vec![policy])),
            Request::AccessRemovePlan(OidcRemoval::AllInDoubt),
            Request::AccessRemove {
                what: OidcRemoval::Rows(vec![policy]),
                digest: [0; 32],
            },
        ] {
            let resp = send(&store, req);
            assert_eq!(resp.status, Status::Conflict);
            assert_eq!(
                resp.message,
                "the access check has not failed: remove single policies with `serafd oidc trust rm ID`; `serafd oidc trust ls` shows their ids"
            );
        }
        assert_eq!(row_count(&store), before);
        assert!(matches!(
            store.access_status(),
            AccessStatus::Verified { .. }
        ));
    }

    #[test]
    fn the_audit_entry_names_the_container_and_no_row_content() {
        let w = scene(2);
        let (_, text) = verify(&w.store);
        let p0 = id_of(&text, "oidc_trust", "refs/heads/p0");
        let digest = plan_digest_of(&w.store, &[p0]);
        assert_eq!(remove_with(&w.store, vec![p0], digest).status, Status::Ok);
        let events = w.store.audit_events(50).unwrap();
        let entry = events
            .iter()
            .find(|e| e.action == "access.oidc_remove")
            .expect("an audit entry");
        assert_eq!(entry.actor, "container");
        assert!(entry.detail.contains(&p0.to_string()), "{}", entry.detail);
        for secret in ["refs/heads/p0", "refs/heads/main", "https://", "ci-job"] {
            assert!(!entry.detail.contains(secret), "{}", entry.detail);
        }
        // Planning writes none.
        let count = |store: &Store| {
            store
                .audit_events(500)
                .unwrap()
                .iter()
                .filter(|e| e.action == "access.oidc_remove")
                .count()
        };
        let before = count(&w.store);
        let (_, text) = verify(&w.store);
        let p1 = id_of(&text, "oidc_trust", "refs/heads/p1");
        let _ = plan_digest_of(&w.store, &[p1]);
        assert_eq!(count(&w.store), before);
    }

    #[test]
    fn messages_and_lines_carry_no_line_break_from_data() {
        let w = scene(2);
        // A policy whose ref holds a line break and a right-to-left mark: the store escapes
        // what it shows, and the plan goes through `one_line` as well.
        let (_, text) = verify(&w.store);
        let issuer = id_of(&text, "oidc_issuers", "issuer issuer-");
        let plan = record_of(&plan_of_ids(&w.store, vec![issuer]));
        for l in &plan.rows {
            assert_eq!(l.detail, one_line(&l.detail));
            assert!(!l.detail.contains('\n') && !l.detail.contains('\r'));
        }
        let long = format!("a\nb{}\u{202e}", "x".repeat(MAX_DETAIL + 10));
        let shown = shown_detail(&long);
        assert!(shown.len() <= MAX_DETAIL, "{}", shown.len());
        assert!(!shown.contains('\n') && !shown.contains('\u{202e}'));
        assert!(shown.ends_with("..."));
        // Cut in the middle of a character.
        let multibyte = "é".repeat(MAX_DETAIL);
        assert!(shown_detail(&multibyte).len() <= MAX_DETAIL);
    }

    // ---- thousands of rows ----

    /// `count` policies more, copied from the policy for `refs/heads/main` with other ids.
    fn many_policies(path: &std::path::Path, count: u32) {
        let conn = rusqlite::Connection::open(path).unwrap();
        let mut copy = conn
            .prepare(
                "INSERT INTO oidc_trust SELECT ?1, issuer_id, external_id, identity_id, ref_kind, \
                 ?2, environment_kind, environment_claim, environment, step_kind, step_value, \
                 triggers, created_at, mac FROM oidc_trust WHERE ref_value = 'refs/heads/main'",
            )
            .unwrap();
        for n in 0..count {
            let mut id = [0xab_u8; 16];
            id[..4].copy_from_slice(&n.to_be_bytes());
            id[6] = 0x4a;
            id[8] = 0xaa;
            copy.execute(rusqlite::params![&id[..], format!("refs/heads/many{n}")])
                .unwrap();
        }
    }

    #[test]
    fn thousands_of_rows_are_capped_in_the_answer_and_all_are_in_the_digest() {
        let w = scene(2);
        let issuer = id_of(&verify(&w.store).1, "oidc_issuers", "issuer issuer-");
        let path = w.path.clone();
        drop(w.store);
        many_policies(&path, 2000);
        let store = Store::open(&path).unwrap();
        send(
            &store,
            Request::Unseal(zeroize::Zeroizing::new(super::fixtures::PW.to_vec())),
        );
        let resp = plan_of_ids(&store, vec![issuer]);
        let plan = record_of(&resp);
        // 2000 and the 3 of the scene, the mapping and the issuer.
        assert_eq!(plan.rows_total, 2005);
        assert_eq!(plan.rows.len(), MAX_SHOWN);
        assert!(resp.body.len() < MAX_BODY / 2, "{}", resp.body.len());
        assert_eq!(plan.rows[0].id, issuer);
        assert!(plan.rows[1..].iter().all(|l| l.goes_along));
        let shown: std::collections::BTreeSet<_> = plan.rows.iter().map(|l| l.id).collect();
        assert_eq!(shown.len(), MAX_SHOWN, "no row twice");

        // A row that is not shown changes the digest: the removal that carries the old one is
        // refused, and nothing is removed.
        store
            .execute_batch_for_tests(
                "UPDATE oidc_trust SET created_at = created_at + 77 WHERE ref_value = 'refs/heads/many1999'",
            )
            .unwrap();
        let refused = remove_with(&store, vec![issuer], plan.digest);
        assert_eq!(refused.status, Status::Conflict, "{}", refused.message);
        // The plan is still there to review, with every row.
        assert_eq!(
            record_of(&plan_of_ids(&store, vec![issuer])).rows_total,
            2005
        );
        // With the plan as it is now, the removal works and takes every row.
        let digest = plan_digest_of(&store, &[issuer]);
        let done = remove_with(&store, vec![issuer], digest);
        assert_eq!(done.status, Status::Ok, "{}", done.message);
        assert_eq!(done.message, done_message(2005));
        assert_eq!(row_count(&store), 0);
    }

    #[test]
    fn a_plan_of_thousands_of_rows_in_doubt_is_capped_for_all_in_doubt_too() {
        let w = scene(2);
        let path = w.path.clone();
        drop(w.store);
        many_policies(&path, 2000);
        // The stored set no longer proves anything: every row is in doubt.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("UPDATE access_integrity SET set_mac = zeroblob(32)", [])
            .unwrap();
        let store = Store::open(&path).unwrap();
        send(
            &store,
            Request::Unseal(zeroize::Zeroizing::new(super::fixtures::PW.to_vec())),
        );
        let resp = send(&store, Request::AccessRemovePlan(OidcRemoval::AllInDoubt));
        let plan = record_of(&resp);
        assert_eq!(plan.rows_total, 2005);
        assert_eq!(plan.rows.len(), MAX_SHOWN);
        assert!(plan.rows.iter().all(|l| !l.goes_along), "all are named");
        assert!(resp.body.len() < MAX_BODY / 2);
        let done = send(
            &store,
            Request::AccessRemove {
                what: OidcRemoval::AllInDoubt,
                digest: plan.digest,
            },
        );
        assert_eq!(done.status, Status::Ok, "{}", done.message);
        assert_eq!(done.message, done_message(2005));
        assert_eq!(row_count(&store), 0);
        // Nothing was signed: the check is still failed.
        assert!(matches!(store.access_status(), AccessStatus::Failed(_)));
    }

    #[test]
    fn the_capped_record_of_synthetic_rows_fits_and_counts_what_it_leaves_out() {
        let rows: Vec<OidcPlannedRow> = (0..5000)
            .map(|n| OidcPlannedRow {
                id: row(&format!("oidc_trust:{n:016x}")),
                key: format!("key{n}").into(),
                detail: "d".repeat(MAX_DETAIL).into(),
                named: true,
                parent: None,
                state: OidcRowState::InDoubt,
            })
            .collect();
        let plan = OidcRemovalPlan {
            would_apply: rows.clone(),
            rows,
            proof: OidcProof::Unproven,
            from_restore: false,
        };
        let record = RemovalPlanRecord::from_plan(&OidcRemoval::AllInDoubt, &plan).unwrap();
        assert_eq!(record.rows_total, 5000);
        assert_eq!(record.would_apply_total, 5000);
        // Descriptions of the longest size: the byte limit comes before the line limit.
        assert_eq!(
            record.rows.len(),
            MAX_LIST_BYTES / (MAX_DETAIL + 1 + 27 + 1 + 2)
        );
        let body = record.encode().unwrap();
        assert!(body.len() < MAX_BODY, "{}", body.len());
        assert_eq!(RemovalPlanRecord::decode(&body).unwrap(), record);
    }

    // ---- parents and states ----

    /// The mapping of a policy in a plan, and the external id that mapping stands for.
    fn external_of(plan: &OidcRemovalPlan, id: OidcRowId) -> String {
        let row = plan.rows.iter().find(|r| r.id == id).unwrap();
        row.key.rsplit('/').next().unwrap().to_owned()
    }

    #[test]
    fn a_chain_shows_every_row_under_its_real_parent_whatever_a_ref_says() {
        let w = scene_with_lookalikes(2);
        let (_, text) = verify(&w.store);
        let issuer = id_of(&text, "oidc_issuers", "issuer issuer-");
        let what = OidcRemoval::Rows(vec![issuer]);
        let plan = w.store.plan_oidc_removal(&what).unwrap();
        // The issuer, two mappings, and six policies (main, p0, p1, b, and the look-alike).
        assert_eq!(plan.rows.len(), 1 + 2 + 5);
        let mut lookalike = None;
        for r in &plan.rows {
            match r.id.table() {
                Table::OidcIssuers => {
                    assert!(r.named && r.parent.is_none());
                }
                Table::OidcRepositories => {
                    assert!(!r.named);
                    assert_eq!(r.parent, Some(issuer));
                }
                _ => {
                    assert!(!r.named);
                    let parent = r.parent.expect("a policy that goes along has a parent");
                    assert_eq!(parent.table(), Table::OidcRepositories, "the closest row");
                    // The real external id is the one before `, identity`; the ref is later.
                    let ext = external_of(&plan, parent);
                    assert!(
                        r.detail
                            .contains(&format!("external id \"{ext}\", identity")),
                        "{}",
                        r.detail
                    );
                    if r.detail.contains("9,") && ext == "74" {
                        lookalike = Some(r.id);
                    }
                }
            }
        }
        // The policy whose ref names the other mapping belongs to the mapping `74`.
        assert!(lookalike.is_some(), "the look-alike policy is in the plan");

        // As shown: the issuer, then each mapping with its policies directly below it.
        let record = RemovalPlanRecord::from_plan(&what, &plan).unwrap();
        assert_eq!(record.rows.len(), 8);
        assert_eq!(record.rows[0].id, issuer);
        assert!(!record.rows[0].goes_along);
        assert!(record.rows[1..].iter().all(|l| l.goes_along));
        let mut mapping = None;
        let mut under = std::collections::BTreeMap::new();
        for line in &record.rows[1..] {
            if line.id.table() == Table::OidcRepositories {
                mapping = Some(line.id);
            } else {
                let parent = plan.rows.iter().find(|r| r.id == line.id).unwrap().parent;
                assert_eq!(parent, mapping, "{} is below another mapping", line.id);
                *under.entry(parent.unwrap()).or_insert(0) += 1;
            }
        }
        // Four policies under `74` (main, p0, p1, the look-alike) and one under `99`.
        let mut counts: Vec<_> = under.values().copied().collect();
        counts.sort_unstable();
        assert_eq!(counts, [1, 4]);
    }

    #[test]
    fn a_mapping_named_alone_takes_only_its_own_policies() {
        let w = scene_with_lookalikes(1);
        let (_, text) = verify(&w.store);
        let issuer = id_of(&text, "oidc_issuers", "issuer issuer-");
        let all = w
            .store
            .plan_oidc_removal(&OidcRemoval::Rows(vec![issuer]))
            .unwrap();
        let second = all
            .rows
            .iter()
            .find(|r| r.id.table() == Table::OidcRepositories && !r.key.ends_with("/74"))
            .unwrap()
            .id;
        let plan = w
            .store
            .plan_oidc_removal(&OidcRemoval::Rows(vec![second]))
            .unwrap();
        assert_eq!(plan.rows.len(), 2, "the mapping and its one policy");
        let policy = plan
            .rows
            .iter()
            .find(|r| r.id.table() == Table::OidcTrust)
            .unwrap();
        assert_eq!(policy.parent, Some(second));
        assert!(!policy.named);
        let mapping = plan.rows.iter().find(|r| r.id == second).unwrap();
        assert!(mapping.named && mapping.parent.is_none());
    }

    #[test]
    fn a_policy_named_with_its_mapping_is_a_row_of_its_own() {
        let w = scene_with_lookalikes(1);
        let (_, text) = verify(&w.store);
        let issuer = id_of(&text, "oidc_issuers", "issuer issuer-");
        let all = w
            .store
            .plan_oidc_removal(&OidcRemoval::Rows(vec![issuer]))
            .unwrap();
        let first = all
            .rows
            .iter()
            .find(|r| r.id.table() == Table::OidcRepositories && r.key.ends_with("/74"))
            .unwrap()
            .id;
        let main = id_of(&text, "oidc_trust", "refs/heads/main\"");
        let what = OidcRemoval::Rows(vec![main, first]);
        let plan = w.store.plan_oidc_removal(&what).unwrap();
        // The mapping, main, p0 and the look-alike.
        assert_eq!(plan.rows.len(), 4);
        for r in &plan.rows {
            if r.id == main || r.id == first {
                assert!(r.named && r.parent.is_none(), "{}", r.id);
            } else {
                assert!(!r.named);
                assert_eq!(r.parent, Some(first));
            }
        }
        // Shown: main and the mapping at the top level, the others below the mapping.
        let record = RemovalPlanRecord::from_plan(&what, &plan).unwrap();
        let along: Vec<bool> = record.rows.iter().map(|l| l.goes_along).collect();
        assert_eq!(along.iter().filter(|a| **a).count(), 2);
        let at = record.rows.iter().position(|l| l.id == first).unwrap();
        assert!(!record.rows[at].goes_along);
        assert!(record.rows[at + 1..at + 3].iter().all(|l| l.goes_along));
        let main_at = record.rows.iter().position(|l| l.id == main).unwrap();
        assert!(!record.rows[main_at].goes_along);
        assert!(
            main_at < at || main_at >= at + 3,
            "main is not between them"
        );
    }

    #[test]
    fn the_row_line_is_the_one_access_verify_shows_and_carries_the_state() {
        let w = scene(2);
        let (_, text) = verify(&w.store);
        let issuer = id_of(&text, "oidc_issuers", "issuer issuer-");
        let what = OidcRemoval::Rows(vec![issuer]);
        let plan = w.store.plan_oidc_removal(&what).unwrap();
        let record = RemovalPlanRecord::from_plan(&what, &plan).unwrap();
        let shown = listed(&text);
        assert_eq!(shown.len(), record.rows.len());
        let mut failed = 0;
        for line in &record.rows {
            let verify_line = &shown.iter().find(|(id, _)| *id == line.id).unwrap().1;
            assert_eq!(
                format!("{verify_line}\n"),
                row_line(&line.id, line.state, &line.detail, false)
            );
            failed += usize::from(line.state == OidcRowState::Failed);
        }
        assert_eq!(failed, 1, "the damaged policy fails its check");
        assert!(
            record.rows.iter().any(|l| l.state == OidcRowState::Current),
            "the others are current"
        );
        assert_eq!(
            row_line(&issuer, OidcRowState::InDoubt, "d\ne", true),
            format!("  {issuer} may be an old copy: d\\ne (goes with the row above)\n")
        );
        assert_eq!(more_line(7), "  and 7 more\n");
    }

    #[test]
    fn a_row_whose_state_changes_between_the_plan_and_the_removal_is_refused() {
        let w = scene(2);
        let (_, text) = verify(&w.store);
        let p1 = id_of(&text, "oidc_trust", "refs/heads/p1");
        let what = OidcRemoval::Rows(vec![p1]);
        let reviewed = w.store.plan_oidc_removal(&what).unwrap();
        assert_eq!(reviewed.rows[0].state, OidcRowState::Current);
        let record = RemovalPlanRecord::from_plan(&what, &reviewed).unwrap();
        // The stored set stops proving the row: same id, key and description, another state.
        w.store
            .execute_batch_for_tests("UPDATE access_integrity SET set_mac = zeroblob(32)")
            .unwrap();
        let now = w.store.plan_oidc_removal(&what).unwrap();
        assert_eq!(now.rows[0].id, reviewed.rows[0].id);
        assert_eq!(now.rows[0].detail, reviewed.rows[0].detail);
        assert_eq!(now.rows[0].state, OidcRowState::InDoubt);
        // The server's digest differs, and the store's own comparison refuses too.
        assert_ne!(plan_digest(&what, &now), record.digest);
        let resp = remove_with(&w.store, vec![p1], record.digest);
        assert_eq!(resp.status, Status::Conflict);
        assert!(
            resp.message.contains("changed since the list was shown"),
            "{}",
            resp.message
        );
        let err = w.store.remove_oidc_rows(&what, &reviewed).unwrap_err();
        assert!(matches!(
            err,
            AccessError::OidcRemoval(OidcRemovalError::PlanChanged)
        ));
        assert_eq!(row_count(&w.store), 5);
    }

    #[test]
    fn the_parent_and_the_state_are_in_the_digest() {
        let what = OidcRemoval::Rows(vec![row(TRUST)]);
        let base = plan_digest(&what, &plan_of());
        let mut other_state = plan_of();
        other_state.rows[1].state = OidcRowState::Changed;
        assert_ne!(base, plan_digest(&what, &other_state));
        let mut other_parent = plan_of();
        other_parent.rows[1].parent = Some(row(ISSUER));
        assert_ne!(base, plan_digest(&what, &other_parent));
        let mut applies = plan_of();
        applies.would_apply[0].state = OidcRowState::Failed;
        assert_ne!(base, plan_digest(&what, &applies));
        // Every state has its own code on the wire, and no other code is read.
        let codes: std::collections::BTreeSet<u8> = [
            OidcRowState::Current,
            OidcRowState::Failed,
            OidcRowState::Changed,
            OidcRowState::InDoubt,
        ]
        .into_iter()
        .map(state_code)
        .collect();
        assert_eq!(codes.len(), 4);
        assert!(state_from_code(4).is_none() && state_from_code(255).is_none());
        let mut bytes = record().encode().unwrap();
        let at = bytes.len() - "any ref".len() - 2 - 1;
        bytes[at] = 4;
        assert!(RemovalPlanRecord::decode(&bytes).is_err());
    }

    // ---- time ----

    /// The limit of [`the_plan_and_the_removal_at_the_store_limit_are_fast`], in seconds.
    const TIME_LIMIT_SECS: f64 = 3.0;

    /// A random id that carries the version and variant bits of an id, as SQL.
    const ID: &str =
        "unhex(hex(randomblob(6)) || '40' || hex(randomblob(1)) || '80' || hex(randomblob(7)))";

    /// A store with `policies` policies under one issuer, spread over `mappings` mappings, each
    /// for a job identity of its own, whose check has failed. The rows are copied in by SQL with
    /// ids that carry the version and variant bits, so that they can be read; their MACs are
    /// wrong, so they fail their own check, which does not matter here. Returns the issuer's id
    /// too.
    fn big_store(policies: usize, mappings: usize) -> (super::fixtures::Scene, OidcRowId) {
        let w = scene(1);
        let issuer = id_of(&verify(&w.store).1, "oidc_issuers", "issuer issuer-");
        let path = w.path.clone();
        drop(w.store);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(&format!(
            "WITH RECURSIVE c(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM c WHERE n < {m}) \
             INSERT INTO oidc_repositories (issuer_id, external_id, owner_id, repository, created_at, mac) \
             SELECT r.issuer_id, 'm' || c.n, r.owner_id, r.repository, r.created_at, r.mac \
             FROM oidc_repositories r, c WHERE r.external_id = '74' AND c.n > 0;
             CREATE TEMP TABLE planted AS \
             WITH RECURSIVE c(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM c WHERE n < {p}) \
             SELECT n, {ID} AS policy_id, {ID} AS identity_id FROM c;
             INSERT INTO identities (id, kind, name, status, expires_at, created_at, enrolled_at, mac) \
             SELECT planted.identity_id, i.kind, 'planted-' || planted.n, i.status, i.expires_at, \
                    i.created_at, i.enrolled_at, i.mac \
             FROM planted, identities i \
             WHERE i.id = (SELECT identity_id FROM oidc_trust WHERE ref_value = 'refs/heads/main');
             INSERT INTO oidc_trust \
             SELECT planted.policy_id, t.issuer_id, \
                    CASE WHEN planted.n % {m} = 0 THEN '74' ELSE 'm' || (planted.n % {m}) END, \
                    planted.identity_id, t.ref_kind, 'refs/heads/b' || planted.n, t.environment_kind, \
                    t.environment_claim, t.environment, t.step_kind, t.step_value, t.triggers, \
                    t.created_at, t.mac \
             FROM oidc_trust t, planted WHERE t.ref_value = 'refs/heads/main';",
            m = mappings,
            p = policies - 1,
        ))
        .unwrap();
        drop(conn);
        let store = Arc::new(Store::open(&path).unwrap());
        send(
            &store,
            Request::Unseal(zeroize::Zeroizing::new(super::fixtures::PW.to_vec())),
        );
        (
            super::fixtures::Scene {
                dir: w.dir,
                path,
                store,
            },
            issuer,
        )
    }

    /// How long the plan and the removal of everything under the issuer take.
    fn time_plan_and_removal(w: &super::fixtures::Scene, issuer: OidcRowId) -> (usize, [f64; 3]) {
        use std::time::Instant;
        let what = OidcRemoval::Rows(vec![issuer]);
        let start = Instant::now();
        let plan = w.store.plan_oidc_removal(&what).unwrap();
        let planned = start.elapsed().as_secs_f64();
        // The planted rows are read as what they are, each for an identity of its own.
        let identities: std::collections::BTreeSet<&str> = plan
            .rows
            .iter()
            .filter_map(|r| r.detail.split(", identity ").nth(1))
            .filter_map(|rest| rest.split(',').next())
            .collect();
        assert!(identities.len() >= 4000, "{}", identities.len());
        assert!(
            plan.rows
                .iter()
                .all(|r| !r.detail.contains("cannot be read")),
            "a planted row cannot be read"
        );
        let start = Instant::now();
        let record = RemovalPlanRecord::from_plan(&what, &plan).unwrap();
        let recorded = start.elapsed().as_secs_f64();
        assert_eq!(record.rows_total as usize, plan.rows.len());
        let start = Instant::now();
        let done = w.store.remove_oidc_rows(&what, &plan).unwrap();
        let removed = start.elapsed().as_secs_f64();
        assert_eq!(done.removed, plan.rows.len());
        (plan.rows.len(), [planned, recorded, removed])
    }

    /// The plan and the removal of 4000 policies (the store's limit), spread over mappings and
    /// all under one, each within a limit that a plan that compares every row with every other
    /// misses by a wide margin even in a debug build, and that a slow machine still meets.
    #[test]
    fn the_plan_and_the_removal_at_the_store_limit_are_fast() {
        for mappings in [400, 1] {
            let (w, issuer) = big_store(4000, mappings);
            let (rows, [planned, _, removed]) = time_plan_and_removal(&w, issuer);
            eprintln!(
                "4000 policies, {mappings} mappings: {rows} rows, plan {planned:.2}s, removal {removed:.2}s"
            );
            assert!(rows >= 4000);
            assert!(planned < TIME_LIMIT_SECS, "the plan took {planned:.2}s");
            assert!(removed < TIME_LIMIT_SECS, "the removal took {removed:.2}s");
        }
    }

    /// `cargo test --release -p serafd -- --ignored --nocapture timing_report`
    #[test]
    #[ignore = "a measurement, not a test"]
    fn timing_report() {
        for policies in [4000_usize, 20_000] {
            for (what, mappings) in [("many mappings", policies / 10), ("one mapping", 1)] {
                let (w, issuer) = big_store(policies, mappings.max(1));
                let (rows, [planned, recorded, removed]) = time_plan_and_removal(&w, issuer);
                println!(
                    "{policies} policies, {what}: {rows} rows; plan {planned:.2}s, record {recorded:.2}s, removal {removed:.2}s"
                );
            }
        }
    }

    // ---- the rows that are current and not shown ----

    fn planned_row(n: usize, state: OidcRowState, parent: Option<OidcRowId>) -> OidcPlannedRow {
        OidcPlannedRow {
            id: row(&format!("oidc_trust:{n:016x}")),
            key: format!("k{n}").into(),
            detail: format!("policy {n}").into(),
            named: parent.is_none(),
            parent,
            state,
        }
    }

    #[test]
    fn the_rows_that_are_current_come_first_and_the_hidden_ones_are_counted() {
        // 300 named rows: the first 100 fail, the next 250... in all 50 fail and 250 are current.
        let rows: Vec<OidcPlannedRow> = (0..300)
            .map(|n| {
                let state = if n % 6 == 0 {
                    OidcRowState::Failed
                } else {
                    OidcRowState::Current
                };
                planned_row(n, state, None)
            })
            .collect();
        let plan = OidcRemovalPlan {
            rows,
            would_apply: Vec::new(),
            proof: OidcProof::StoredSet,
            from_restore: false,
        };
        let record = RemovalPlanRecord::from_plan(&OidcRemoval::AllInDoubt, &plan).unwrap();
        assert_eq!(record.rows.len(), MAX_SHOWN);
        // 250 are current: 200 are shown, so 50 current rows and all 50 failed ones are hidden.
        assert!(record.rows.iter().all(|l| l.state == OidcRowState::Current));
        assert_eq!(record.rows_total, 300);
        assert_eq!(record.rows_hidden_current, 50);
        assert_eq!(record.would_apply_hidden_current, 0);
        assert_eq!(
            RemovalPlanRecord::decode(&record.encode().unwrap()).unwrap(),
            record
        );
    }

    #[test]
    fn the_policies_that_could_then_apply_show_the_current_ones_first_and_count_the_rest() {
        // 300 policies in the order of the store: the first 250 fail and the last 50 are
        // current. Only 200 are shown; the 50 that are current come first.
        let would_apply: Vec<OidcPlannedRow> = (0..300)
            .map(|n| {
                let state = if n < 250 {
                    OidcRowState::Failed
                } else {
                    OidcRowState::Current
                };
                planned_row(1000 + n, state, None)
            })
            .collect();
        let plan = OidcRemovalPlan {
            rows: vec![planned_row(1, OidcRowState::Failed, None)],
            would_apply,
            proof: OidcProof::StoredSet,
            from_restore: false,
        };
        let record = RemovalPlanRecord::from_plan(&OidcRemoval::AllInDoubt, &plan).unwrap();
        assert_eq!(record.would_apply.len(), MAX_SHOWN);
        assert_eq!(record.would_apply_total, 300);
        assert!(
            record.would_apply[..50]
                .iter()
                .all(|l| l.state == OidcRowState::Current)
        );
        assert!(
            record.would_apply[50..]
                .iter()
                .all(|l| l.state == OidcRowState::Failed)
        );
        // All current ones are shown: none is hidden.
        assert_eq!(record.would_apply_hidden_current, 0);
        // With more current policies than fit, the others are counted.
        let mut many = plan.clone();
        many.would_apply = (0..300)
            .map(|n| planned_row(2000 + n, OidcRowState::Current, None))
            .collect();
        let record = RemovalPlanRecord::from_plan(&OidcRemoval::AllInDoubt, &many).unwrap();
        assert_eq!(record.would_apply_hidden_current, 100);
    }

    #[test]
    fn under_a_parent_the_current_rows_come_first() {
        let issuer = row(ISSUER);
        let mut rows = vec![OidcPlannedRow {
            id: issuer,
            key: "i".into(),
            detail: "issuer".into(),
            named: true,
            parent: None,
            state: OidcRowState::Failed,
        }];
        for (n, state) in [
            (1, OidcRowState::Failed),
            (2, OidcRowState::Current),
            (3, OidcRowState::InDoubt),
            (4, OidcRowState::Current),
        ] {
            rows.push(planned_row(n, state, Some(issuer)));
        }
        let plan = OidcRemovalPlan {
            rows,
            would_apply: Vec::new(),
            proof: OidcProof::StoredSet,
            from_restore: false,
        };
        let record = RemovalPlanRecord::from_plan(&OidcRemoval::Rows(vec![issuer]), &plan).unwrap();
        let order: Vec<(u64, bool)> = record
            .rows
            .iter()
            .map(|l| {
                (
                    u64::from_str_radix(l.id.to_string().rsplit(':').next().unwrap(), 16).unwrap(),
                    l.goes_along,
                )
            })
            .collect();
        // The issuer, then the current policies in the order of the plan, then the others.
        assert_eq!(record.rows[0].id, issuer);
        assert_eq!(&order[1..], [(2, true), (4, true), (1, true), (3, true)]);
        assert_eq!(record.rows_hidden_current, 0);
    }

    #[test]
    fn the_count_of_hidden_current_rows_is_never_more_than_the_hidden_rows() {
        let good = record();
        assert!(good.rows_hidden_current <= good.rows_total - 3);
        for (rows_current, applies_current) in [(7, 0), (0, 4), (u32::MAX, 0)] {
            let bad = RemovalPlanRecord {
                rows_hidden_current: rows_current,
                would_apply_hidden_current: applies_current,
                ..record()
            };
            assert!(bad.encode().is_err());
        }
        // The same on the reading side: 9 rows, 3 shown, 6 hidden.
        let mut bytes = good.encode().unwrap();
        bytes[40..44].copy_from_slice(&6_u32.to_be_bytes());
        assert!(RemovalPlanRecord::decode(&bytes).is_ok());
        bytes[40..44].copy_from_slice(&7_u32.to_be_bytes());
        assert!(RemovalPlanRecord::decode(&bytes).is_err());
        let mut bytes = good.encode().unwrap();
        bytes[44..48].copy_from_slice(&4_u32.to_be_bytes());
        assert!(
            RemovalPlanRecord::decode(&bytes).is_err(),
            "4 policies, 1 shown, 3 hidden"
        );
        // The words.
        assert_eq!(
            more_line_with_current(41, 40),
            "  and 41 more, 40 of them current\n"
        );
        assert_eq!(more_line_with_current(41, 0), "  and 41 more\n");
    }
}
