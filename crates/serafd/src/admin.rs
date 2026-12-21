//! `serafd identity`, `rule`, `token`, `env` and `access`: the client side of the
//! access requests (ADR 0019, "Administration in M2").
//!
//! Nothing here takes a secret as an argument. The one secret these commands handle is
//! the enrollment token that `token create` prints: it arrives in a zeroizing body, is
//! copied once into a zeroizing output buffer and goes to file descriptor 1 directly,
//! not through the buffered standard output.
//!
//! Exit codes: 0 done; 1 refused (not found, already exists, bad generation, failed
//! integrity check), a bad answer, no terminal or cancelled; 2 usage; 3 the peer was
//! refused; 4 the daemon is down, or the store is sealed or uninitialized.

use std::io::{self, Write};
use std::path::Path;

use nix::errno::Errno;
use seraf_core::{IdentityKind, format_utc};
use seraf_store::{IdentityStatus, OidcRemoval};
use zeroize::Zeroizing;

use crate::backup::EXIT_USAGE;
use crate::cli::{
    AccessAcceptArgs, AccessRemoveRowsArgs, AccessResetArgs, AccessVerifyArgs, EnvArgs,
    IdentityAddArgs, IdentityNameArgs, RuleArgs, RuleLsArgs, SocketArgs, TokenCreateArgs,
};
use crate::commands::{
    EXIT_DOWN, EXIT_ERROR, EXIT_OK, Kind, exit_code_for_error, exit_code_for_response,
};
use crate::control::records::{
    AccessWire, EnvEntry, IdentityEntry, PAGE_NEXT, PAGE_TOKEN, RuleEntry, RuleReply, StatusInfo,
    TokenReply, decode_envs, decode_identities, decode_reset_body, decode_rules,
};
use crate::control::rows_removal::{
    MAX_REMOVE_IDS, PlanLine, RemovalPlanRecord, more_line_with_current, row_line, too_many_ids,
};
use crate::control::{ClientError, Request, Response, Status, Timeouts, WireState, call_with};
use crate::interactive::tty_exit;
use crate::tty::{TtyError, prompt_line};
use crate::var::is_yes;

pub(crate) fn say(text: &str) {
    // A closed stdout must not turn into a panic or a different exit code.
    let _ = writeln!(io::stdout(), "{text}");
}

pub(crate) fn fail(message: &str) -> u8 {
    eprintln!("serafd: {message}");
    EXIT_ERROR
}

/// Sends a request; a transport failure is printed and becomes the exit code.
pub(crate) fn send(socket: &Path, req: &Request) -> Result<Response, u8> {
    call_with(socket, req, Timeouts::INTERACTIVE).map_err(|e: ClientError| {
        eprintln!("serafd: {e}");
        exit_code_for_error(Kind::Access, &e)
    })
}

/// Prints a refusal and returns the exit code for it. The daemon's messages already say
/// what to do next.
pub(crate) fn refused(resp: &Response) -> u8 {
    eprintln!("serafd: {}", resp.message);
    exit_code_for_response(Kind::Access, resp)
}

/// Sends a request and, on success, hands the answer to `done`.
pub(crate) fn run(socket: &Path, req: &Request, done: impl FnOnce(&Response) -> u8) -> u8 {
    match send(socket, req) {
        Ok(resp) if resp.status == Status::Ok => done(&resp),
        Ok(resp) => refused(&resp),
        Err(code) => code,
    }
}

/// Prints the message and exits 0.
fn print_message(resp: &Response) -> u8 {
    say(&resp.message);
    EXIT_OK
}

/// Prints the message of `access reset`, then every name it lists: the first page comes with the
/// answer, the others are asked for.
fn print_reset_answer(socket: &Path, resp: &Response) -> u8 {
    say(&resp.message);
    let Ok((_, mut next, names)) = decode_reset_body(&resp.body) else {
        return EXIT_OK;
    };
    print_names(names);
    let mut last = 0;
    while let Some(start) = next {
        // A page that does not move on would never end.
        if start <= last && last != 0 {
            break;
        }
        last = start;
        let Ok(page) = send(socket, &Request::AccessResetNames { start }) else {
            eprintln!(
                "serafd: the other names could not be read: run `serafd var ls` to see which variables are disabled"
            );
            return EXIT_OK;
        };
        let Ok((_, more, names)) = decode_reset_body(&page.body) else {
            break;
        };
        print_names(names);
        next = more;
    }
    EXIT_OK
}

/// The lines of a page of names, each on one line of the terminal whatever they hold.
fn print_names(names: &str) {
    let _ = write_names(&mut io::stdout(), names);
}

/// [`print_names`] to any writer.
pub(crate) fn write_names(out: &mut impl Write, names: &str) -> io::Result<()> {
    for line in names.lines() {
        writeln!(out, "{}", crate::logtext::one_line(line))?;
    }
    Ok(())
}

/// A bad answer from the daemon.
pub(crate) fn bad_answer(e: &impl std::fmt::Display) -> u8 {
    // `e` is a `ProtocolError`, whose text already names the next step.
    fail(&format!("bad answer from serafd: {e}"))
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

/// Left-aligned columns separated by two spaces; the first row is the header.
pub(crate) fn render_rows(rows: &[Vec<String>]) -> String {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0_usize; columns];
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in rows {
        let line: Vec<String> = row
            .iter()
            .zip(&widths)
            .map(|(cell, w)| format!("{cell:<w$}"))
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    out
}

fn time_or_dash(time: Option<i64>) -> String {
    time.map_or_else(|| "-".to_owned(), format_utc)
}

/// The identity list: NAME, KIND, STATUS, ENROLLED, EXPIRES, CERTIFICATE, LAST SEEN (UTC).
/// A row that failed its integrity check is marked in STATUS.
pub(crate) fn render_identities(entries: &[IdentityEntry]) -> String {
    let mut rows = vec![
        [
            "NAME",
            "KIND",
            "STATUS",
            "ENROLLED",
            "EXPIRES",
            "CERTIFICATE",
            "LAST SEEN",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for e in entries {
        let mut status = match e.status {
            IdentityStatus::Pending => "pending",
            IdentityStatus::Active => "active",
            IdentityStatus::Revoked => "revoked",
        }
        .to_owned();
        if !e.verified {
            status.push_str(" (unverified)");
        }
        rows.push(vec![
            e.name.to_string(),
            e.kind.as_str().to_owned(),
            status,
            time_or_dash(e.enrolled_at),
            time_or_dash(e.expires_at),
            time_or_dash(e.certificate_not_after),
            time_or_dash(e.last_seen_at),
        ]);
    }
    render_rows(&rows)
}

/// The rule list: IDENTITY and RULE; a row that failed its check is marked.
pub(crate) fn render_rules(entries: &[RuleEntry]) -> String {
    let mut rows = vec![vec!["IDENTITY".to_owned(), "RULE".to_owned()]];
    for e in entries {
        let mut rule = e.rule.to_string();
        if !e.verified {
            rule.push_str(" (unverified)");
        }
        rows.push(vec![e.identity.to_string(), rule]);
    }
    render_rows(&rows)
}

/// The protected environments: REPOSITORY and ENVIRONMENT.
pub(crate) fn render_envs(entries: &[EnvEntry]) -> String {
    let mut rows = vec![vec!["REPOSITORY".to_owned(), "ENVIRONMENT".to_owned()]];
    for e in entries {
        let mut env = e.environment.to_string();
        if !e.verified {
            env.push_str(" (unverified)");
        }
        rows.push(vec![e.repository.to_string(), env]);
    }
    render_rows(&rows)
}

// ---------------------------------------------------------------------------
// identity
// ---------------------------------------------------------------------------

/// `serafd identity add`.
#[must_use]
pub fn identity_add(args: &IdentityAddArgs) -> u8 {
    let kind = if args.personal {
        IdentityKind::Personal
    } else {
        IdentityKind::Runner
    };
    let req = Request::IdentityAdd {
        name: args.name.clone(),
        kind,
    };
    run(&args.socket, &req, print_message)
}

/// `serafd identity ls`.
#[must_use]
pub fn identity_ls(args: &SocketArgs) -> u8 {
    run(
        &args.socket,
        &Request::IdentityList,
        |resp| match decode_identities(&resp.body) {
            Ok(entries) if entries.is_empty() => {
                eprintln!("no identities: create one with `serafd identity add NAME`");
                EXIT_OK
            }
            Ok(entries) => {
                let _ = write!(io::stdout(), "{}", render_identities(&entries));
                EXIT_OK
            }
            Err(e) => bad_answer(&e),
        },
    )
}

/// `serafd identity revoke`.
#[must_use]
pub fn identity_revoke(args: &IdentityNameArgs) -> u8 {
    run(
        &args.socket,
        &Request::IdentityRevoke(args.name.clone()),
        print_message,
    )
}

/// `serafd identity rm`.
#[must_use]
pub fn identity_rm(args: &IdentityNameArgs) -> u8 {
    run(
        &args.socket,
        &Request::IdentityDelete(args.name.clone()),
        print_message,
    )
}

// ---------------------------------------------------------------------------
// rule
// ---------------------------------------------------------------------------

/// `serafd rule add`. A warning goes to standard error; the exit code stays 0.
#[must_use]
pub fn rule_add(args: &RuleArgs) -> u8 {
    let req = Request::RuleAdd {
        identity: args.name.clone(),
        rule: args.scope.rule(),
    };
    run(&args.socket, &req, |resp| {
        match RuleReply::decode(&resp.body) {
            Ok(reply) if reply.warned => {
                eprintln!("serafd: warning: {}", resp.message);
                EXIT_OK
            }
            Ok(_) => print_message(resp),
            Err(e) => bad_answer(&e),
        }
    })
}

/// `serafd rule rm`.
#[must_use]
pub fn rule_rm(args: &RuleArgs) -> u8 {
    let req = Request::RuleDelete {
        identity: args.name.clone(),
        rule: args.scope.rule(),
    };
    run(&args.socket, &req, print_message)
}

/// `serafd rule ls`.
#[must_use]
pub fn rule_ls(args: &RuleLsArgs) -> u8 {
    let req = Request::RuleList(args.name.clone());
    run(&args.socket, &req, |resp| match decode_rules(&resp.body) {
        Ok(entries) if entries.is_empty() => {
            eprintln!("no rules: add one with `serafd rule add NAME ...`");
            EXIT_OK
        }
        Ok(entries) => {
            let _ = write!(io::stdout(), "{}", render_rules(&entries));
            EXIT_OK
        }
        Err(e) => bad_answer(&e),
    })
}

// ---------------------------------------------------------------------------
// env
// ---------------------------------------------------------------------------

/// `serafd env protect` and `unprotect`.
#[must_use]
pub fn env_protect(args: &EnvArgs, protect: bool) -> u8 {
    let req = Request::EnvProtect {
        protect,
        repository: args.repo.clone(),
        environment: args.env.clone(),
    };
    run(&args.socket, &req, print_message)
}

/// `serafd env ls`.
#[must_use]
pub fn env_ls(args: &SocketArgs) -> u8 {
    run(&args.socket, &Request::EnvList, |resp| {
        match decode_envs(&resp.body) {
            Ok(entries) if entries.is_empty() => {
                eprintln!("no protected environments: see `serafd env protect --help`");
                EXIT_OK
            }
            Ok(entries) => {
                let _ = write!(io::stdout(), "{}", render_envs(&entries));
                EXIT_OK
            }
            Err(e) => bad_answer(&e),
        }
    })
}

// ---------------------------------------------------------------------------
// token
// ---------------------------------------------------------------------------

/// What `token create` prints, in a zeroizing buffer: the token alone with `quiet`;
/// otherwise the token, its expiry, the pin and the `seraf enroll` example.
pub(crate) fn token_output(reply: &TokenReply, quiet: bool) -> Zeroizing<Vec<u8>> {
    // The text around the token is not secret and is built first, so that the buffer that
    // holds the token is allocated once, at its final size, and never reallocates (a
    // reallocation would leave a copy of the token behind).
    let token = reply.token.as_bytes();
    if quiet {
        let mut out = Zeroizing::new(Vec::with_capacity(token.len() + 1));
        out.extend_from_slice(token);
        out.push(b'\n');
        return out;
    }
    let server = if reply.server_name.is_empty() {
        "<server>".to_owned()
    } else {
        reply.server_name.clone()
    };
    let tail = format!(
        "\nexpires: {} UTC\npin: {}\nenroll with: seraf enroll --server {server}:8443 --ca-pin {}\n",
        format_utc(reply.expires_at),
        reply.pin,
        reply.pin
    );
    let head = b"token: ";
    let mut out = Zeroizing::new(Vec::with_capacity(head.len() + token.len() + tail.len()));
    out.extend_from_slice(head);
    out.extend_from_slice(token);
    out.extend_from_slice(tail.as_bytes());
    out
}

/// Writes to file descriptor 1 directly, so no buffer of the standard library keeps a copy.
pub(crate) fn write_stdout(mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match nix::unistd::write(io::stdout(), bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(Errno::EINTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// `serafd token create`: the token is printed once and cannot be shown again.
#[must_use]
pub fn token_create(args: &TokenCreateArgs) -> u8 {
    let req = Request::TokenCreate {
        identity: args.name.clone(),
        ttl_secs: args.ttl,
    };
    run(&args.socket, &req, |resp| {
        let reply = match TokenReply::decode(&resp.body) {
            Ok(reply) => reply,
            Err(e) => return bad_answer(&e),
        };
        if !args.quiet {
            eprintln!("{}", resp.message);
            if reply.server_name.is_empty() {
                eprintln!(
                    "replace <server> in the enroll line with the address that the machine \
                     uses to reach this server"
                );
            }
            eprintln!("The token is shown once and is not stored; create another if it is lost.");
        }
        match write_stdout(&token_output(&reply, args.quiet)) {
            Ok(()) => EXIT_OK,
            // The token is gone with the process: the unused one is replaced by the next.
            Err(e) => fail(&format!(
                "cannot write the token: {e}: run `serafd token create {}` again",
                args.name
            )),
        }
    })
}

// ---------------------------------------------------------------------------
// access
// ---------------------------------------------------------------------------

/// `serafd access verify`: the report on standard output; exits 1 if the check failed. With
/// `--all` every row is listed, page by page; if the data changes between two pages, the
/// listing stops.
#[must_use]
pub fn access_verify(args: &AccessVerifyArgs) -> u8 {
    if args.all {
        return access_verify_all(&args.socket);
    }
    match send(&args.socket, &Request::AccessVerify { start: None }) {
        Ok(resp) if matches!(resp.status, Status::Ok | Status::AccessFailed) => {
            let _ = io::stdout().write_all(&resp.body);
            if resp.status == Status::Ok {
                say(&resp.message);
                EXIT_OK
            } else {
                refused(&resp)
            }
        }
        Ok(resp) => refused(&resp),
        Err(code) => code,
    }
}

/// What `access verify --all` says when the data changed while it was listed.
const CHANGED_WHILE_LISTED: &str =
    "the access data changed while it was listed: run `serafd access verify --all` again";

/// The page of an `access verify --all` answer without its last line, and the token on that line.
fn split_page(body: &[u8]) -> (&[u8], Option<&str>) {
    let text = body.strip_suffix(b"\n").unwrap_or(body);
    let start = text.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    match std::str::from_utf8(&text[start..])
        .ok()
        .and_then(|line| line.strip_prefix(PAGE_TOKEN))
    {
        Some(token) => (&body[..start], Some(token)),
        None => (body, None),
    }
}

/// Why the listing of `access verify --all` stopped.
#[derive(Debug)]
pub(crate) enum Stop {
    /// The request failed; the exit code is known and the text printed.
    Code(u8),
    /// The daemon refused the request.
    Refused(Response),
    /// The answer cannot be used, or the data changed between two pages.
    Fail(&'static str),
}

/// `access verify --all`, with the pages fetched by `fetch` (the start of a page in, the answer
/// out) and written to `out`: page after page until the last one, which is returned.
pub(crate) fn verify_all_with(
    mut fetch: impl FnMut(u32) -> Result<Response, u8>,
    out: &mut impl Write,
) -> Result<Response, Stop> {
    const BAD_ANSWER: &str =
        "bad answer from serafd: use the `serafd` command of the same version as the daemon";
    let mut start: u32 = 0;
    let mut first_token: Option<String> = None;
    loop {
        let resp = match fetch(start) {
            Ok(resp) if matches!(resp.status, Status::Ok | Status::AccessFailed) => resp,
            Ok(resp) => return Err(Stop::Refused(resp)),
            Err(code) => return Err(Stop::Code(code)),
        };
        let (page, token) = split_page(&resp.body);
        let Some(token) = token else {
            return Err(Stop::Fail(BAD_ANSWER));
        };
        match &first_token {
            None => first_token = Some(token.to_owned()),
            Some(first) if first != token => return Err(Stop::Fail(CHANGED_WHILE_LISTED)),
            Some(_) => {}
        }
        let _ = out.write_all(page);
        if let Some(next) = resp.message.strip_prefix(PAGE_NEXT) {
            // A page that does not move on would never end.
            match next.parse::<u32>() {
                Ok(next) if next > start => start = next,
                _ => return Err(Stop::Fail(BAD_ANSWER)),
            }
            continue;
        }
        return Ok(resp);
    }
}

/// `access verify --all`: asks for page after page until the last one.
fn access_verify_all(socket: &Path) -> u8 {
    let fetch = |start| send(socket, &Request::AccessVerify { start: Some(start) });
    match verify_all_with(fetch, &mut io::stdout()) {
        Ok(resp) if resp.status == Status::Ok => {
            say(&resp.message);
            EXIT_OK
        }
        Ok(resp) | Err(Stop::Refused(resp)) => refused(&resp),
        Err(Stop::Code(code)) => code,
        Err(Stop::Fail(text)) => fail(text),
    }
}

/// `serafd access accept --generation N --fingerprint F`: the generation and fingerprint
/// from `access verify` are the confirmation.
#[must_use]
pub fn access_accept(args: &AccessAcceptArgs) -> u8 {
    let req = Request::AccessAccept {
        generation: args.generation,
        fingerprint: args.fingerprint.clone(),
    };
    run(&args.socket, &req, print_message)
}

/// How the question before `access reset` was answered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Confirmation {
    /// Go on.
    Confirmed,
    /// The answer was not a yes.
    Declined,
    /// There is nobody to ask.
    NoTerminal,
}

/// Decides whether to reset. `--yes` skips `ask`; anything but yes is a no.
pub(crate) fn confirmation(
    yes: bool,
    ask: impl FnOnce() -> Result<String, TtyError>,
) -> Result<Confirmation, TtyError> {
    if yes {
        return Ok(Confirmation::Confirmed);
    }
    match ask() {
        Ok(answer) if is_yes(&answer) => Ok(Confirmation::Confirmed),
        Ok(_) | Err(TtyError::TooLong) => Ok(Confirmation::Declined),
        Err(TtyError::NoTerminal) => Ok(Confirmation::NoTerminal),
        Err(e) => Err(e),
    }
}

/// `serafd access reset`: asks first unless `--yes`.
#[must_use]
pub fn access_reset(args: &AccessResetArgs) -> u8 {
    reset_with(args, |question| prompt_line(question, 16))
}

/// The generation of the access data as `status` reports it; 0 when there is none yet.
fn generation_of(resp: &Response) -> u64 {
    match StatusInfo::decode(&resp.body).map(|i| i.access) {
        Ok(AccessWire::Verified { generation: g, .. } | AccessWire::Failed(g)) => g,
        _ => 0,
    }
}

/// `access reset` with the way of asking given: the status first, then the question, then
/// the reset for the generation that the status showed.
fn reset_with(args: &AccessResetArgs, ask: impl FnOnce(&str) -> Result<String, TtyError>) -> u8 {
    // Ask the daemon first, so a stopped daemon or a sealed store is reported before
    // anything is typed.
    let generation = match send(&args.socket, &Request::Status) {
        Ok(resp) if resp.status == Status::Ok && resp.state == WireState::Unsealed => {
            generation_of(&resp)
        }
        Ok(resp) if resp.status == Status::Ok => {
            let message = if resp.state == WireState::Uninitialized {
                "the store is not initialized: run `serafd init` first"
            } else {
                "the store is sealed: run `serafd unseal` first"
            };
            eprintln!("serafd: {message}");
            return EXIT_DOWN;
        }
        Ok(resp) => return refused(&resp),
        Err(code) => return code,
    };
    let question = "Reset the access data? This deletes all identities, rules, protected \
                    environments, certificates and enrollment tokens; variables are kept and \
                    every runner must enroll again. [y/N] ";
    match confirmation(args.yes, || ask(question)) {
        Ok(Confirmation::Confirmed) => {}
        Ok(Confirmation::Declined) => {
            return fail(
                "cancelled; nothing was changed: run the command again and answer y, or pass --yes",
            );
        }
        Ok(Confirmation::NoTerminal) => {
            return fail("no terminal to ask on; pass --yes to reset without asking");
        }
        Err(e) => return tty_exit(&e),
    }
    run(&args.socket, &Request::AccessReset { generation }, |resp| {
        print_reset_answer(&args.socket, resp)
    })
}

/// `serafd access remove-rows`: shows what would be removed, asks unless `--yes`, removes.
#[must_use]
pub fn access_remove_rows(args: &AccessRemoveRowsArgs) -> u8 {
    remove_rows_with(
        args,
        |question| prompt_line(question, 16),
        &mut io::stdout(),
    )
}

/// The lines of a list, each as `access verify` shows a row: the id, the state, then the
/// description. A row that goes with the row above says so at its end. Lines that were not
/// sent are counted.
fn push_plan_lines(out: &mut String, lines: &[PlanLine], total: u32, hidden_current: u32) {
    for line in lines {
        out.push_str(&row_line(
            &line.id,
            line.state,
            &line.detail,
            line.goes_along,
        ));
    }
    let hidden = usize::try_from(total)
        .unwrap_or(usize::MAX)
        .saturating_sub(lines.len());
    if hidden > 0 {
        out.push_str(&more_line_with_current(
            hidden,
            usize::try_from(hidden_current).unwrap_or(usize::MAX),
        ));
    }
}

/// What `access remove-rows` shows before it asks: the rows that go, and the policies that
/// could then apply where a removed one applied before.
pub(crate) fn plan_text(plan: &RemovalPlanRecord) -> String {
    let mut out = String::from("These job-token rows will be removed:\n");
    push_plan_lines(
        &mut out,
        &plan.rows,
        plan.rows_total,
        plan.rows_hidden_current,
    );
    if plan.would_apply_total > 0 {
        out.push_str("These policies can then apply where a removed one applied before:\n");
        push_plan_lines(
            &mut out,
            &plan.would_apply,
            plan.would_apply_total,
            plan.would_apply_hidden_current,
        );
    }
    out
}

/// The question before the removal.
pub(crate) fn remove_question(what: &OidcRemoval, rows: u32) -> String {
    match (what, rows) {
        (OidcRemoval::Rows(_), 1) => {
            "Remove 1 row? Jobs that need it lose access until you add it again. [y/N] ".to_owned()
        }
        (OidcRemoval::Rows(_), n) => format!(
            "Remove {n} rows? Jobs that need them lose access until you add them again. [y/N] "
        ),
        (OidcRemoval::AllInDoubt, n) => format!(
            "Remove {} job-token row{}? Nothing proves that any of them is current. No job gets in with a token until you add them again; machines with certificates are not affected. [y/N] ",
            if n == 1 {
                "the 1".to_owned()
            } else {
                format!("all {n}")
            },
            if n == 1 { "" } else { "s" },
        ),
    }
}

/// What is said when the rows to remove cannot be written out.
const LIST_NOT_SHOWN: &str = "the rows to remove could not be shown, so nothing was removed: check where standard output goes, then run the command again";

/// `access remove-rows` with the way of asking given: the plan from the daemon, shown; the
/// question; then the removal with the digest of the plan that was shown.
fn remove_rows_with(
    args: &AccessRemoveRowsArgs,
    ask: impl FnOnce(&str) -> Result<String, TtyError>,
    out: &mut impl Write,
) -> u8 {
    let what = if args.all_in_doubt {
        OidcRemoval::AllInDoubt
    } else {
        OidcRemoval::Rows(args.ids.clone())
    };
    if matches!(&what, OidcRemoval::Rows(ids) if ids.len() > MAX_REMOVE_IDS) {
        eprintln!("serafd: {}", too_many_ids());
        return EXIT_USAGE;
    }
    // The daemon works the plan out, so a stopped daemon, a sealed store and a check that has
    // not failed are reported before anything is asked.
    let plan = match send(&args.socket, &Request::AccessRemovePlan(what.clone())) {
        Ok(resp) if resp.status == Status::Ok => match RemovalPlanRecord::decode(&resp.body) {
            Ok(plan) => plan,
            Err(e) => return bad_answer(&e),
        },
        Ok(resp) => return refused(&resp),
        Err(code) => return code,
    };
    // The list is shown with `--yes` too. If it cannot be shown, nothing is asked and nothing is
    // removed: no one has seen what would go.
    if out
        .write_all(plan_text(&plan).as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        return fail(LIST_NOT_SHOWN);
    }
    let question = remove_question(&what, plan.rows_total);
    match confirmation(args.yes, || ask(&question)) {
        Ok(Confirmation::Confirmed) => {}
        Ok(Confirmation::Declined) => {
            return fail(
                "cancelled; nothing was changed: run the command again and answer y, or pass --yes",
            );
        }
        Ok(Confirmation::NoTerminal) => {
            return fail("no terminal to ask on; pass --yes to remove without asking");
        }
        Err(e) => return tty_exit(&e),
    }
    let req = Request::AccessRemove {
        what,
        digest: plan.digest,
    };
    run(&args.socket, &req, print_message)
}

#[cfg(test)]
mod tests {
    use seraf_core::{EnvironmentName, IdentityName, RepositorySlug};

    #[test]
    fn names_of_a_reset_answer_are_written_without_raw_marks_or_control_characters() {
        let mut out = Vec::new();
        write_names(
            &mut out,
            "  A\u{202e}B\u{1b}[2J\u{7}C\u{ad}D\u{e0041}\n  plain\n",
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            !text.contains('\u{202e}')
                && !text.contains('\u{1b}')
                && !text.contains('\u{7}')
                && !text.contains('\u{ad}')
                && !text.contains('\u{e0041}')
        );
        assert_eq!(
            text,
            "  A\\u{202e}B\\u{1b}[2J\\u{7}C\\u{ad}D\\u{e0041}\n  plain\n"
        );
    }

    use seraf_store::{Pattern, Rule};

    use super::*;

    fn reply(server: &str) -> TokenReply {
        TokenReply {
            token: Zeroizing::new("seraf_enr_ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_owned()),
            expires_at: 1_800_000_000,
            pin: "sha256:00ff".to_owned(),
            server_name: server.to_owned(),
        }
    }

    #[test]
    fn quiet_output_is_the_token_and_a_newline() {
        let out = token_output(&reply("ci.example.org"), true);
        assert!(out.as_slice() == b"seraf_enr_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n");
    }

    #[test]
    fn the_full_output_has_the_token_expiry_pin_and_the_enroll_command() {
        let out = token_output(&reply("ci.example.org"), false);
        let text = String::from_utf8(out.to_vec()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "token: seraf_enr_ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        assert!(lines[1].starts_with("expires: 2027-"), "{text}");
        assert_eq!(lines[2], "pin: sha256:00ff");
        assert_eq!(
            lines[3],
            "enroll with: seraf enroll --server ci.example.org:8443 --ca-pin sha256:00ff"
        );
        // Without a server name the placeholder is the one thing to replace.
        let text = String::from_utf8(token_output(&reply(""), false).to_vec()).unwrap();
        assert!(text.contains("--server <server>:8443"), "{text}");
    }

    #[test]
    fn the_reset_question_is_asked_unless_yes_is_given() {
        let never = || -> Result<String, TtyError> { panic!("asked") };
        assert_eq!(confirmation(true, never).unwrap(), Confirmation::Confirmed);
        for answer in ["y", "Y", "yes", "YES", " yes "] {
            assert_eq!(
                confirmation(false, || Ok(answer.to_owned())).unwrap(),
                Confirmation::Confirmed,
                "{answer:?}"
            );
        }
        for answer in ["", "n", "no", "maybe", "ye", "yess"] {
            assert_eq!(
                confirmation(false, || Ok(answer.to_owned())).unwrap(),
                Confirmation::Declined,
                "{answer:?}"
            );
        }
        assert_eq!(
            confirmation(false, || Err(TtyError::TooLong)).unwrap(),
            Confirmation::Declined
        );
        assert_eq!(
            confirmation(false, || Err(TtyError::NoTerminal)).unwrap(),
            Confirmation::NoTerminal
        );
        assert!(confirmation(false, || Err(TtyError::Cancelled)).is_err());
    }

    #[test]
    fn tables_line_up_and_mark_unverified_rows() {
        let ayse = IdentityName::new("ayse").unwrap();
        let rows = render_rules(&[
            RuleEntry {
                identity: ayse.clone(),
                rule: Rule::Environment {
                    repository: Pattern::Exact(RepositorySlug::new("web").unwrap()),
                    environment: Pattern::Any,
                    allow_protected: true,
                },
                verified: true,
            },
            RuleEntry {
                identity: IdentityName::new("ci-1").unwrap(),
                rule: Rule::Global,
                verified: false,
            },
        ]);
        let lines: Vec<&str> = rows.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("IDENTITY  RULE"), "{rows}");
        assert!(lines[1].starts_with("ayse      "), "{rows}");
        assert!(lines[2].ends_with("(unverified)"), "{rows}");
        let envs = render_envs(&[EnvEntry {
            repository: RepositorySlug::new("web").unwrap(),
            environment: EnvironmentName::new("prod").unwrap(),
            verified: false,
        }]);
        assert!(envs.contains("web         prod (unverified)"), "{envs}");
        assert!(
            !rows.lines().any(|l| l.ends_with(' ')),
            "no trailing spaces"
        );
        assert_eq!(render_identities(&[]).lines().count(), 1);
    }

    // ---- access reset against an in-process daemon ----

    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::thread;

    use seraf_core::IdentityKind;
    use seraf_store::{IdentityStatus, KdfParams, RecoveryKey, Store};

    use crate::control::ControlServer;
    use crate::control::records::IdentityEntry;

    const PW: &[u8] = b"a long enough test passphrase";

    /// A daemon on a socket in a short private directory, serving `n` requests.
    fn daemon(
        store: &Arc<Store>,
        n: usize,
    ) -> (
        tempfile::TempDir,
        std::path::PathBuf,
        thread::JoinHandle<()>,
    ) {
        let dir = tempfile::Builder::new()
            .prefix("s")
            .tempdir_in("/tmp")
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("c.sock");
        let server =
            ControlServer::bind(&socket, Arc::clone(store), KdfParams::insecure_for_tests())
                .unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..n {
                server.serve_one().unwrap();
            }
        });
        (dir, socket, handle)
    }

    fn unsealed_store() -> Arc<Store> {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let key = RecoveryKey::generate().unwrap();
        let reply = crate::control::server::dispatch(
            &store,
            KdfParams::insecure_for_tests(),
            Request::Init {
                passphrase: Zeroizing::new(PW.to_vec()),
                recovery_key: Zeroizing::new(key.to_text().expose_secret().as_bytes().to_vec()),
            },
        );
        assert!(reply.status == Status::Ok, "expected an ok response");
        store
    }

    fn reset_args(socket: &std::path::Path, yes: bool) -> AccessResetArgs {
        AccessResetArgs {
            yes,
            socket: socket.to_path_buf(),
        }
    }

    fn identity_count(store: &Store) -> usize {
        store.list_identities().unwrap().len()
    }

    #[test]
    fn reset_on_a_sealed_or_uninitialized_daemon_exits_4_before_asking() {
        let uninitialized = Arc::new(Store::open_in_memory().unwrap());
        let sealed = unsealed_store();
        sealed.seal();
        for store in [&uninitialized, &sealed] {
            let (_dir, socket, handle) = daemon(store, 1);
            let code = reset_with(&reset_args(&socket, false), |_| panic!("asked"));
            assert_eq!(code, EXIT_DOWN);
            handle.join().unwrap();
        }
    }

    #[test]
    fn reset_answered_no_or_without_a_terminal_changes_nothing_and_exits_1() {
        let store = unsealed_store();
        store
            .create_identity(&IdentityName::new("ci-1").unwrap(), IdentityKind::Runner)
            .unwrap();
        for answer in [
            Ok("n".to_owned()),
            Ok(String::new()),
            Err(TtyError::NoTerminal),
        ] {
            let (_dir, socket, handle) = daemon(&store, 1);
            let code = reset_with(&reset_args(&socket, false), |_| answer);
            assert_eq!(code, EXIT_ERROR);
            handle.join().unwrap();
            assert_eq!(identity_count(&store), 1);
        }
    }

    #[test]
    fn reset_answered_yes_or_with_yes_deletes_the_access_data() {
        let store = unsealed_store();
        for (yes, answer) in [(false, "y"), (true, "n")] {
            store
                .create_identity(&IdentityName::new("ci-1").unwrap(), IdentityKind::Runner)
                .unwrap();
            let (_dir, socket, handle) = daemon(&store, 2);
            let code = reset_with(&reset_args(&socket, yes), |_| Ok(answer.to_owned()));
            assert_eq!(code, EXIT_OK);
            handle.join().unwrap();
            assert_eq!(identity_count(&store), 0);
        }
    }

    #[test]
    fn unverified_identities_are_marked() {
        let entry = |verified| IdentityEntry {
            name: IdentityName::new("ci-1").unwrap(),
            kind: IdentityKind::Runner,
            status: IdentityStatus::Active,
            verified,
            expires_at: None,
            enrolled_at: Some(0),
            last_seen_at: None,
            certificate_not_after: None,
        };
        let text = render_identities(&[entry(true), entry(false)]);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[1].contains("active") && !lines[1].contains("unverified"),
            "{text}"
        );
        assert!(lines[2].contains("active (unverified)"), "{text}");
    }

    // ---- access remove-rows ----

    use std::cell::RefCell;
    use std::rc::Rc;

    use seraf_store::{OidcRowId, OidcRowState};

    use crate::control::rows_removal::fixtures::{id_of, listed, scene, send as dispatch, verify};

    /// What the command printed, readable while it runs.
    #[derive(Clone, Default)]
    struct Shown(Rc<RefCell<Vec<u8>>>);

    impl Write for Shown {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Shown {
        fn text(&self) -> String {
            String::from_utf8(self.0.borrow().clone()).unwrap()
        }
    }

    fn remove_args(
        socket: &std::path::Path,
        ids: &[OidcRowId],
        all_in_doubt: bool,
        yes: bool,
    ) -> AccessRemoveRowsArgs {
        AccessRemoveRowsArgs {
            ids: ids.to_vec(),
            all_in_doubt,
            yes,
            socket: socket.to_path_buf(),
        }
    }

    fn rows_listed(store: &Store) -> usize {
        listed(&verify(store).1).len()
    }

    #[test]
    fn the_plan_is_shown_in_the_approved_words() {
        use crate::control::rows_removal::{PlanLine, RemovalPlanRecord};
        let line = |id: &str, along: bool, detail: &str| PlanLine {
            id: id.parse().unwrap(),
            goes_along: along,
            state: OidcRowState::InDoubt,
            detail: detail.to_owned(),
        };
        let mut plan = RemovalPlanRecord {
            digest: [0; 32],
            rows_total: 3,
            would_apply_total: 0,
            rows_hidden_current: 0,
            would_apply_hidden_current: 0,
            rows: vec![
                line("oidc_issuers:00112233445566ff", false, "issuer one"),
                line(
                    "oidc_repositories:fedcba9876543210",
                    true,
                    "issuer x, id 74",
                ),
            ],
            would_apply: Vec::new(),
        };
        assert_eq!(
            plan_text(&plan),
            "These job-token rows will be removed:\n\
             \x20 oidc_issuers:00112233445566ff may be an old copy: issuer one\n\
             \x20 oidc_repositories:fedcba9876543210 may be an old copy: issuer x, id 74 (goes with the row above)\n\
             \x20 and 1 more\n"
        );
        plan.would_apply_total = 2;
        plan.would_apply = vec![line("oidc_trust:0123456789abcdef", false, "any ref")];
        let text = plan_text(&plan);
        assert!(
            text.ends_with(
                "These policies can then apply where a removed one applied before:\n\
                 \x20 oidc_trust:0123456789abcdef may be an old copy: any ref\n\
                 \x20 and 1 more\n"
            ),
            "{text}"
        );
        // Nothing a row holds can start another line.
        plan.rows = vec![line("oidc_trust:0123456789abcdef", false, "a\nb\u{202e}c")];
        plan.rows_total = 1;
        plan.would_apply_total = 0;
        let text = plan_text(&plan);
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(!text.contains('\u{202e}'));
    }

    #[test]
    fn the_rows_not_shown_are_counted_with_the_current_ones() {
        let mut plan = RemovalPlanRecord {
            digest: [0; 32],
            rows_total: 42,
            would_apply_total: 0,
            rows_hidden_current: 40,
            would_apply_hidden_current: 0,
            rows: vec![PlanLine {
                id: "oidc_trust:0123456789abcdef".parse().unwrap(),
                goes_along: false,
                state: OidcRowState::Current,
                detail: "policy".to_owned(),
            }],
            would_apply: Vec::new(),
        };
        let text = plan_text(&plan);
        assert!(
            text.ends_with("  and 41 more, 40 of them current\n"),
            "{text}"
        );
        plan.rows_hidden_current = 0;
        let text = plan_text(&plan);
        assert!(text.ends_with("  and 41 more\n"), "{text}");
        assert!(!text.contains("of them"));
    }

    #[test]
    fn the_questions_are_the_approved_ones() {
        let rows = OidcRemoval::Rows(Vec::new());
        assert_eq!(
            remove_question(&rows, 1),
            "Remove 1 row? Jobs that need it lose access until you add it again. [y/N] "
        );
        assert_eq!(
            remove_question(&rows, 4),
            "Remove 4 rows? Jobs that need them lose access until you add them again. [y/N] "
        );
        assert_eq!(
            remove_question(&OidcRemoval::AllInDoubt, 1),
            "Remove the 1 job-token row? Nothing proves that any of them is current. No job gets in with a token until you add them again; machines with certificates are not affected. [y/N] "
        );
        assert_eq!(
            remove_question(&OidcRemoval::AllInDoubt, 12),
            "Remove all 12 job-token rows? Nothing proves that any of them is current. No job gets in with a token until you add them again; machines with certificates are not affected. [y/N] "
        );
    }

    #[test]
    fn remove_rows_shows_the_rows_asks_and_removes_on_yes() {
        for answer in ["y", "yes", " YES "] {
            let w = scene(2);
            let p0 = id_of(&verify(&w.store).1, "oidc_trust", "refs/heads/p0");
            let before = rows_listed(&w.store);
            let (_dir, socket, handle) = daemon(&w.store, 2);
            let shown = Shown::default();
            let asked = RefCell::new(None);
            let seen_by_ask = shown.clone();
            let code = remove_rows_with(
                &remove_args(&socket, &[p0], false, false),
                |question| {
                    // The list is on the screen before the question.
                    *asked.borrow_mut() = Some((question.to_owned(), seen_by_ask.text()));
                    Ok(answer.to_owned())
                },
                &mut shown.clone(),
            );
            assert_eq!(code, EXIT_OK, "{answer:?}");
            handle.join().unwrap();
            let (question, before_question) = asked.into_inner().unwrap();
            assert_eq!(
                question,
                "Remove 1 row? Jobs that need it lose access until you add it again. [y/N] "
            );
            assert!(
                before_question.starts_with("These job-token rows will be removed:\n  "),
                "{before_question}"
            );
            assert!(before_question.contains(&p0.to_string()));
            assert_eq!(rows_listed(&w.store), before - 1);
        }
    }

    #[test]
    fn remove_rows_without_a_yes_changes_nothing() {
        for answer in [
            Ok("n".to_owned()),
            Ok("no".to_owned()),
            Ok(String::new()),
            Ok("maybe".to_owned()),
            Ok("ye".to_owned()),
            Err(TtyError::TooLong),
            Err(TtyError::NoTerminal),
            Err(TtyError::Cancelled),
        ] {
            let w = scene(2);
            let p0 = id_of(&verify(&w.store).1, "oidc_trust", "refs/heads/p0");
            let before = rows_listed(&w.store);
            // One request: the plan. The removal is never sent.
            let (_dir, socket, handle) = daemon(&w.store, 1);
            let shown = Shown::default();
            let code = remove_rows_with(
                &remove_args(&socket, &[p0], false, false),
                |_| answer,
                &mut shown.clone(),
            );
            assert_eq!(code, EXIT_ERROR);
            handle.join().unwrap();
            assert_eq!(rows_listed(&w.store), before);
            // The list was shown all the same.
            assert!(shown.text().contains("will be removed"), "{}", shown.text());
        }
    }

    /// A writer that fails when it writes, or only when it is flushed.
    struct Broken {
        at_flush: bool,
    }

    impl Write for Broken {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.at_flush {
                Ok(buf.len())
            } else {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.at_flush {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn a_list_that_cannot_be_shown_stops_the_command_before_the_question_and_the_removal() {
        for at_flush in [false, true] {
            for yes in [false, true] {
                let w = scene(2);
                let p0 = id_of(&verify(&w.store).1, "oidc_trust", "refs/heads/p0");
                let before = rows_listed(&w.store);
                // One request: the plan. The removal is never sent.
                let (_dir, socket, handle) = daemon(&w.store, 1);
                let code = remove_rows_with(
                    &remove_args(&socket, &[p0], false, yes),
                    |_| panic!("asked"),
                    &mut Broken { at_flush },
                );
                assert_eq!(code, EXIT_ERROR, "flush {at_flush}, yes {yes}");
                handle.join().unwrap();
                assert_eq!(rows_listed(&w.store), before);
            }
        }
        assert_eq!(
            LIST_NOT_SHOWN,
            "the rows to remove could not be shown, so nothing was removed: check where standard output goes, then run the command again"
        );
    }

    #[test]
    fn remove_rows_with_yes_does_not_ask_but_still_shows_the_list() {
        let w = scene(2);
        let p0 = id_of(&verify(&w.store).1, "oidc_trust", "refs/heads/p0");
        let before = rows_listed(&w.store);
        let (_dir, socket, handle) = daemon(&w.store, 2);
        let shown = Shown::default();
        let code = remove_rows_with(
            &remove_args(&socket, &[p0], false, true),
            |_| panic!("asked"),
            &mut shown.clone(),
        );
        assert_eq!(code, EXIT_OK);
        handle.join().unwrap();
        assert_eq!(rows_listed(&w.store), before - 1);
        let text = shown.text();
        assert!(text.starts_with("These job-token rows will be removed:\n"));
        assert!(text.contains(&p0.to_string()), "{text}");
    }

    #[test]
    fn a_plan_that_changes_while_the_question_is_open_removes_nothing() {
        let w = scene(2);
        let (_, text) = verify(&w.store);
        let issuer = id_of(&text, "oidc_issuers", "issuer issuer-");
        let before = rows_listed(&w.store);
        let (_dir, socket, handle) = daemon(&w.store, 2);
        let store = Arc::clone(&w.store);
        let code = remove_rows_with(
            &remove_args(&socket, &[issuer], false, false),
            move |_| {
                // Another row changes after the list was shown.
                store
                    .execute_batch_for_tests(
                        "UPDATE oidc_trust SET created_at = created_at + 9 WHERE ref_value = 'refs/heads/main'",
                    )
                    .unwrap();
                Ok("y".to_owned())
            },
            &mut Shown::default(),
        );
        assert_eq!(code, EXIT_ERROR);
        handle.join().unwrap();
        assert_eq!(rows_listed(&w.store), before);
    }

    #[test]
    fn remove_rows_exit_codes_follow_the_other_access_commands() {
        // The daemon is not running: 4, before anything is asked.
        let dir = tempfile::Builder::new()
            .prefix("s")
            .tempdir_in("/tmp")
            .unwrap();
        let socket = dir.path().join("none.sock");
        let id: OidcRowId = "oidc_trust:0123456789abcdef".parse().unwrap();
        let code = remove_rows_with(
            &remove_args(&socket, &[id], false, false),
            |_| panic!("asked"),
            &mut Shown::default(),
        );
        assert_eq!(code, EXIT_DOWN);
        // Sealed: 4.
        let w = scene(1);
        w.store.seal();
        let (_dir, socket, handle) = daemon(&w.store, 1);
        let code = remove_rows_with(
            &remove_args(&socket, &[id], false, false),
            |_| panic!("asked"),
            &mut Shown::default(),
        );
        assert_eq!(code, EXIT_DOWN);
        handle.join().unwrap();
        // No row has the id: refused, 1.
        let w = scene(1);
        let (_dir, socket, handle) = daemon(&w.store, 1);
        let code = remove_rows_with(
            &remove_args(&socket, &[id], false, true),
            |_| panic!("asked"),
            &mut Shown::default(),
        );
        assert_eq!(code, EXIT_ERROR);
        handle.join().unwrap();
        // Every row in doubt, but they are proven: refused, 1.
        let (_dir, socket, handle) = daemon(&w.store, 1);
        let code = remove_rows_with(
            &remove_args(&socket, &[], true, true),
            |_| panic!("asked"),
            &mut Shown::default(),
        );
        assert_eq!(code, EXIT_ERROR);
        handle.join().unwrap();
        // The check has not failed: refused, 1.
        let store = unsealed_store();
        let (_dir, socket, handle) = daemon(&store, 1);
        let code = remove_rows_with(
            &remove_args(&socket, &[id], false, true),
            |_| panic!("asked"),
            &mut Shown::default(),
        );
        assert_eq!(code, EXIT_ERROR);
        handle.join().unwrap();
    }

    #[test]
    fn too_many_ids_are_refused_with_the_usage_code_before_the_daemon_is_asked() {
        let dir = tempfile::Builder::new()
            .prefix("s")
            .tempdir_in("/tmp")
            .unwrap();
        // No daemon listens: a request that was sent would give 4.
        let socket = dir.path().join("none.sock");
        let id: OidcRowId = "oidc_trust:0123456789abcdef".parse().unwrap();
        let ids = vec![id; MAX_REMOVE_IDS + 1];
        let code = remove_rows_with(
            &remove_args(&socket, &ids, false, true),
            |_| panic!("asked"),
            &mut Shown::default(),
        );
        assert_eq!(code, EXIT_USAGE);
    }

    #[test]
    fn remove_rows_all_in_doubt_after_a_restart_removes_every_row() {
        let w = scene(2);
        let path = w.path.clone();
        // A restart: the server forgot what it proved, and the stored set proves nothing.
        drop(w.store);
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("UPDATE access_integrity SET set_mac = zeroblob(32)", [])
            .unwrap();
        let store = Arc::new(Store::open(&path).unwrap());
        dispatch(&store, Request::Unseal(Zeroizing::new(PW.to_vec())));
        let (_dir, socket, handle) = daemon(&store, 2);
        let shown = Shown::default();
        let asked = RefCell::new(String::new());
        let code = remove_rows_with(
            &remove_args(&socket, &[], true, false),
            |question| {
                question.clone_into(&mut asked.borrow_mut());
                Ok("y".to_owned())
            },
            &mut shown.clone(),
        );
        assert_eq!(code, EXIT_OK);
        handle.join().unwrap();
        assert!(
            asked
                .borrow()
                .starts_with("Remove all 5 job-token rows? Nothing proves"),
            "{}",
            asked.borrow()
        );
        assert_eq!(rows_listed(&store), 0);
        assert_eq!(shown.text().lines().count(), 6, "{}", shown.text());
    }
}
