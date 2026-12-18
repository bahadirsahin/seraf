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
use seraf_store::IdentityStatus;
use zeroize::Zeroizing;

use crate::cli::{
    AccessAcceptArgs, AccessResetArgs, EnvArgs, IdentityAddArgs, IdentityNameArgs, RuleArgs,
    RuleLsArgs, SocketArgs, TokenCreateArgs,
};
use crate::commands::{
    EXIT_DOWN, EXIT_ERROR, EXIT_OK, Kind, exit_code_for_error, exit_code_for_response,
};
use crate::control::records::{
    AccessWire, EnvEntry, IdentityEntry, RuleEntry, RuleReply, StatusInfo, TokenReply, decode_envs,
    decode_identities, decode_rules,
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
            match e.kind {
                IdentityKind::Runner => "runner",
                IdentityKind::Personal => "personal",
            }
            .to_owned(),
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

/// `serafd access verify`: the report on standard output; exits 1 if the check failed.
#[must_use]
pub fn access_verify(args: &SocketArgs) -> u8 {
    match send(&args.socket, &Request::AccessVerify) {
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
    run(
        &args.socket,
        &Request::AccessReset { generation },
        print_message,
    )
}

#[cfg(test)]
mod tests {
    use seraf_core::{EnvironmentName, IdentityName, RepositorySlug};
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
}
