//! `seraf run [--only A,B] [--prefix P] [--files-dir DIR] -- CMD ...`: the values go into the
//! environment of CMD (ADR 0019), and File values become files (ADR 0026).
//!
//! **Without a File value** nothing changes: `seraf` fetches only the names it needs, sets
//! exactly those (with the prefix) on top of the environment it was started with, and replaces
//! itself with CMD through `exec`: the process id stays, there is no second process, and
//! nothing of the values is kept here. The exit code is CMD's. If CMD cannot be started, the
//! exit code is 127 (not found) or 126 (anything else). Names that change how the loader,
//! shells and common language runtimes start are refused (C19); that list cannot be complete,
//! so whoever can write a variable that a job reads can influence that job. In particular
//! `PATH` is refused, so the command is looked up in the environment `seraf` was started with.
//! The command gets the umask `seraf` was started with.
//!
//! **With a File value** `seraf` has to be there when CMD ends, to remove the files, so it
//! starts CMD as its child instead (see [`launch`]):
//!
//! 1. The files go into a private directory (see [`crate::runfiles`]): `NAME<.ext>` with mode
//!    0600. `PREFIX + NAME + "_FILE"` holds the path, and `NAME` itself is not set. The derived
//!    name must pass the refused-name check and must not collide with another variable being
//!    set; a File that does not decode, or a format this build does not know, stops the run.
//!    All of that happens before anything is written.
//! 2. Signal handlers are installed after the values are fetched and before the directory is
//!    made (see [`crate::interrupt`], which also says what happens to a signal that was ignored
//!    when `seraf` started). A signal that arrives before CMD starts removes the directory and
//!    ends the run with 128 plus its number, without starting CMD. While CMD runs, SIGTERM,
//!    SIGHUP, SIGINT, SIGQUIT, SIGUSR1 and SIGUSR2 are forwarded to it, SIGINT and SIGQUIT not
//!    when this process group is the foreground group of its terminal (the terminal has sent
//!    them to CMD already). Waiting and forwarding are one task, so a signal is never sent to a
//!    process that was already waited for. A stopped command (Ctrl-Z) has not ended. A signal
//!    that arrives after the last look and before CMD exists is forwarded right after the
//!    start, SIGINT and SIGQUIT included, since the terminal could not have sent it to CMD.
//!
//!    Known limits of forwarding:
//!    * SIGINT or SIGQUIT sent only to `seraf` (`kill -INT <pid>`), while it is in the
//!      foreground of a terminal, is not forwarded: it looks like the terminal's own.
//!    * A signal sent to the whole process group (Ctrl-C, `kill -- -<pgid>`) reaches CMD
//!      twice when it is not skipped (outside a terminal's foreground, or in the moment just
//!      after the start): once from the sender and once from `seraf`. Some tools treat a second
//!      signal as "quit at once".
//! 3. CMD is a child in the same process group, with the standard streams `seraf` has, the
//!    umask `seraf` was started with (set just around the start, then 077 again) and no core
//!    dumps. The values are dropped once it has started; the copy of its environment that the
//!    standard library made is freed, not wiped.
//! 4. When CMD ends, the directory and everything in it is removed, files that CMD added
//!    included, and `seraf` exits with CMD's code, or 128 plus the number of the signal that
//!    ended it. The files that `seraf` wrote go first, through the directory's descriptor, then
//!    the rest. If CMD cannot be started, the directory is removed and the exit code is 126 or
//!    127 as above. If the removal fails, one line on standard error names the directory. It
//!    says that the directory may contain the values (C78), never that they are gone, since CMD
//!    may have moved a file into a place that cannot be removed; or, if the name now leads to
//!    another directory, that it was not removed (C78c); or, if the name is gone but the
//!    directory still exists and a file of `seraf`'s was not in it, that CMD may have moved
//!    them (C78d). The exit code stays CMD's.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use zeroize::Zeroizing;

use super::select::{Fetched, Selection, fetch};
use super::{Ctx, prepare};
use crate::cli::RunArgs;
use crate::env::Env;
use crate::exit::Failure;
use crate::interrupt::{self, Event, FORWARDED_BY_RUN, Signals};
use crate::messages;
use crate::runfiles::{self, Created, Item};
use crate::value::{ValueKind, decode_file};

/// A File value: where its path goes, how its file is called and what is in it.
struct FileVar {
    /// `PREFIX + NAME + "_FILE"`.
    env_name: String,
    /// The name inside the directory: the variable's name and the checked extension.
    disk_name: String,
    /// The decoded content, zeroized when dropped.
    content: Zeroizing<Vec<u8>>,
}

/// What to execute: the program, its arguments and the variables to add to its
/// environment.
///
/// There is no `Debug`: the values must never reach a log or an assertion message.
pub struct Plan {
    program: OsString,
    args: Vec<OsString>,
    vars: Vec<(String, Zeroizing<String>)>,
    files: Vec<FileVar>,
}

impl Plan {
    /// Checks the variables and the command.
    ///
    /// # Errors
    ///
    /// C19 for a name that is refused (for a File, the name that holds its path), C50 for a
    /// value that holds a NUL byte (it cannot be put in an environment), C21 for an empty
    /// command, C59 for a format this build does not know, C58 for a File that does not decode,
    /// C76 for a name that would be set twice and C77 for two files whose names differ only in
    /// case.
    pub fn build(fetched: Vec<Fetched>, command: &[OsString]) -> Result<Self, Failure> {
        let Some((program, args)) = command.split_first() else {
            return Err(messages::cannot_run(
                "",
                &std::io::Error::from(std::io::ErrorKind::NotFound),
            ));
        };
        let mut vars = Vec::with_capacity(fetched.len());
        let mut files = Vec::new();
        // The variable behind each file name, compared in lower case.
        let mut disk_names: BTreeMap<String, String> = BTreeMap::new();
        for variable in fetched {
            match variable.format {
                ValueKind::Unknown(number) => {
                    return Err(messages::unknown_format(&variable.source, number));
                }
                ValueKind::File => {
                    // `NAME` itself is not set: only the name that holds the path is checked.
                    let derived = format!("{}_FILE", variable.name);
                    if super::select::is_refused(&derived) {
                        return Err(messages::refused_name(&derived));
                    }
                    let content = decode_file(&variable.value)
                        .ok_or_else(|| messages::file_not_decodable(&variable.source))?;
                    let disk_name = disk_name(&variable.source, variable.file_name.as_deref());
                    if let Some(other) =
                        disk_names.insert(disk_name.to_lowercase(), variable.source.clone())
                    {
                        return Err(messages::file_names_clash(&other, &variable.source));
                    }
                    files.push(FileVar {
                        env_name: derived,
                        disk_name,
                        content,
                    });
                }
                ValueKind::Text | ValueKind::Multiline => {
                    if super::select::is_refused(&variable.name) {
                        return Err(messages::refused_name(&variable.name));
                    }
                    if variable.value.contains('\0') {
                        return Err(messages::value_has_nul(&variable.name));
                    }
                    vars.push((variable.name, variable.value));
                }
            }
        }
        let mut taken = std::collections::BTreeSet::new();
        let all = vars
            .iter()
            .map(|(name, _)| name.as_str())
            .chain(files.iter().map(|f| f.env_name.as_str()));
        for name in all {
            if !taken.insert(name) {
                return Err(messages::file_variable_collision(name));
            }
        }
        Ok(Self {
            program: program.clone(),
            args: args.to_vec(),
            vars,
            files,
        })
    }

    /// The names that will be set, in order: the values first, then the paths of files.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.vars
            .iter()
            .map(|(n, _)| n.as_str())
            .chain(self.files.iter().map(|f| f.env_name.as_str()))
            .collect()
    }

    /// Whether any value is a file, so that `seraf` has to stay.
    #[must_use]
    pub fn has_files(&self) -> bool {
        !self.files.is_empty()
    }
}

/// The name of a File's file: the variable's name, and the extension of the stored file name if
/// that name is valid and the extension has 1 to 16 ASCII letters or digits. Nothing else of the
/// stored name is used.
fn disk_name(source: &str, stored: Option<&str>) -> String {
    let extension = stored
        .and_then(|n| seraf_core::FileName::from_stored(n).ok())
        .and_then(|n| n.extension().map(str::to_owned));
    match extension {
        Some(ext) => format!("{source}.{ext}"),
        None => source.to_owned(),
    }
}

/// Fetches the variables and executes the command.
///
/// Does not return when the command starts and there are no files: the process is then the
/// command. With files, returns after the command ended.
///
/// # Errors
///
/// Usage errors, every error of connecting and asking, C19, C20, C50, C58, C59, C74 to C77 and
/// C79, and C21 (exit 126 or 127) when the command cannot be started. After the command ran,
/// an error with an empty message carries its exit code.
pub async fn run(ctx: &mut Ctx<'_>, args: &RunArgs) -> Result<(), Failure> {
    let selection = Selection::parse(&args.only, args.prefix.as_deref())?;
    let prepared = prepare(ctx, args.auth.auth)?;
    let context = prepared.context()?;
    let (session, _) = prepared.connect(ctx.options).await?;
    // `run` hands values to a program, never to a terminal: secured ones are included.
    let fetched = fetch(&session, &context, &selection, true).await?;
    // The connection is closed before the exec.
    drop(session);
    let plan = Plan::build(fetched, &args.command)?;
    if !plan.has_files() {
        return Err(exec(&plan, crate::harden::caller_umask()));
    }
    let code = launch(
        plan,
        args.files_dir.as_deref(),
        ctx.env,
        &|_| {},
        &interrupt::in_terminal_foreground,
        &mut *ctx.err,
    )
    .await?;
    if code == 0 {
        Ok(())
    } else {
        // Nothing to print: the command has spoken for itself.
        Err(Failure::new(code, ""))
    }
}

/// A point of [`launch`] where a test can act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The handlers are installed, and the directory is not made yet.
    BeforeDirectory,
    /// The directory and the files exist, and the last look at the signals is still to come.
    AfterDirectory,
    /// The last look before the start is done, and the command is about to be started: a
    /// signal sent now is first seen after the start.
    BeforeSpawn,
}

/// Writes the files, starts the command as a child, forwards signals to it, waits for it and
/// removes the files. Returns the exit code of the command, or 128 plus the number of the
/// signal that ended it.
///
/// `at` is called at each [`Stage`]: for tests, which send a signal there. `foreground` says
/// whether this process group is the foreground group of its terminal (see
/// [`wait_and_forward`]).
///
/// # Errors
///
/// C74, C75, C79, C21 (the command cannot be started) and C80. A signal that arrives before the
/// command starts is an error with an empty message and the code 128 plus its number.
pub async fn launch(
    plan: Plan,
    files_dir: Option<&Path>,
    env: &Env,
    at: &dyn Fn(Stage),
    foreground: &dyn Fn() -> bool,
    err: &mut dyn Write,
) -> Result<u8, Failure> {
    let Plan {
        program,
        args,
        vars,
        files,
    } = plan;

    // First the handlers, then the directory: a signal while the files are being written must
    // not be fatal, and must not leave them behind.
    let mut signals =
        Signals::install(&FORWARDED_BY_RUN, true).map_err(|e| interrupt::install_failed(&e))?;

    at(Stage::BeforeDirectory);
    let items: Vec<Item<'_>> = files
        .iter()
        .map(|f| Item {
            name: &f.disk_name,
            bytes: &f.content,
        })
        .collect();
    let created = runfiles::prepare(&items, files_dir, env);
    drop(items);
    let Created { mut dir, paths } = created?;
    // The content is on disk now.
    let file_vars: Vec<(String, PathBuf)> =
        files.into_iter().map(|f| f.env_name).zip(paths).collect();

    at(Stage::AfterDirectory);
    // Writing was synchronous: let the runtime see what arrived meanwhile.
    if let Some(sig) = signals.pending().await {
        remove_directory(&mut dir, err);
        return Err(Failure::new(interrupt::exit_code(sig), ""));
    }

    at(Stage::BeforeSpawn);
    let mut command = child_command(&program, &args);
    for (name, value) in &vars {
        // std keeps its own copy of each value, which is not wiped: freed with `command`.
        command.env(name, value.as_str());
    }
    for (name, path) in &file_vars {
        command.env(name, path);
    }
    // The command gets the umask `seraf` was started with, not the 077 it used for itself.
    if let Some(mask) = crate::harden::caller_umask() {
        nix::sys::stat::umask(mask);
    }
    let spawned = command.spawn();
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
    drop(command);
    drop(vars);
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            remove_directory(&mut dir, err);
            return Err(messages::cannot_run(&program.to_string_lossy(), &e));
        }
    };

    // A signal that came after the last look and before the command existed was not sent to
    // it by the terminal either (the terminal sends to the processes that exist): forward what
    // there is now, without the foreground rule.
    forward_pending(&child, &mut signals).await;
    let waited = wait_and_forward(&mut child, &mut signals, foreground).await;
    remove_directory(&mut dir, err);
    waited.map(code_of).map_err(|e| messages::wait_failed(&e))
}

/// Removes the directory. If that fails, one line says where it is and that the values may
/// still be there (C78, C78c or C78d); it never says that they are gone.
fn remove_directory(dir: &mut runfiles::RunDir, err: &mut dyn Write) {
    if let Err(left) = dir.remove() {
        let line = match left {
            runfiles::NotRemoved::Failed(error) => messages::files_not_removed(dir.path(), &error),
            runfiles::NotRemoved::Replaced => messages::directory_replaced(dir.path()),
            runfiles::NotRemoved::Moved => messages::directory_moved(dir.path()),
        };
        // A line that cannot be printed is not worth failing for.
        let _ = writeln!(err, "seraf: {line}");
    }
}

/// Sends the command every signal that is waiting, as it is: SIGINT and SIGQUIT too, even in
/// the foreground of a terminal. Called once, right after the start.
async fn forward_pending<C: Running>(child: &C, signals: &mut Signals) {
    while let Some(sig) = signals.pending().await {
        child.deliver(sig);
    }
}

/// What `wait_and_forward` needs of the command: look whether it has ended, and send it a
/// signal. A trait so that tests can count the signals sent.
trait Running {
    /// Reaps the command if it has ended; `None` while it runs. A stop is not an end.
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>>;
    /// Sends `sig`. Only called while the command has not been waited for.
    fn deliver(&self, sig: Signal);
}

impl Running for Child {
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        Self::try_wait(self)
    }

    fn deliver(&self, sig: Signal) {
        if let Ok(pid) = i32::try_from(self.id()) {
            // The command may have ended a moment ago: it is a zombie until it is waited for,
            // and the signal goes nowhere. Nothing to report.
            let _ = kill(Pid::from_raw(pid), sig);
        }
    }
}

/// Waits for the command, forwarding signals to it, and returns how it ended.
///
/// One task does both, and the command is only ever reaped here, by `try_wait`, right before
/// a signal is waited for: a signal is therefore never sent to a process id that was already
/// waited for (and might be someone else's by now). A command that stopped has not ended:
/// `try_wait` does not report stops. A signal that this process receives is sent on once;
/// signals of one kind that arrive together count as one (a signal is a flag, not a queue).
///
/// SIGINT and SIGQUIT are not sent when `foreground()` says that this process group is the
/// foreground group of its terminal: the terminal sent them to the whole group, the command
/// included. It is asked when the signal arrives.
async fn wait_and_forward<C: Running>(
    child: &mut C,
    signals: &mut Signals,
    foreground: &dyn Fn() -> bool,
) -> std::io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        match signals.next().await {
            // Something about the command changed: look again.
            Event::Child => {}
            Event::Signal(sig) => {
                if matches!(sig, Signal::SIGINT | Signal::SIGQUIT) && foreground() {
                    continue;
                }
                child.deliver(sig);
            }
        }
    }
}

/// The exit code of a child: its own, or 128 plus the number of the signal that ended it.
fn code_of(status: ExitStatus) -> u8 {
    match (status.code(), status.signal()) {
        (Some(code), _) => u8::try_from(code).unwrap_or(255),
        (None, Some(sig)) => u8::try_from(128 + sig).unwrap_or(255),
        (None, None) => 255,
    }
}

/// The command to start, for both ways of starting it (`exec` and `launch`): the program and
/// its arguments, and without `SERAF_ID_TOKEN`. A job's token is for `seraf` alone, and the
/// command may print or log its environment. It is removed on every path, also when `seraf`
/// signed in with a certificate: a step that has set it must not hand it on.
///
/// `env_remove` is called only if the variable is set. Changing a command's environment
/// makes std copy the whole environment, and a failed `exec` then leaves that copy behind
/// (freed memory the tests for 126 and 127 do not expect).
fn child_command(program: &OsStr, args: &[OsString]) -> Command {
    let mut command = Command::new(program);
    command.args(args);
    if std::env::var_os(crate::token::ID_TOKEN).is_some() {
        command.env_remove(crate::token::ID_TOKEN);
    }
    command
}

/// Replaces this process with the command. Returns only if that failed.
///
/// `umask`, if given, is set just before the exec: the command gets the umask `seraf` was
/// started with, not the 077 it used for itself. The core dump limit of 0 stays.
#[cfg(unix)]
#[must_use]
pub fn exec(plan: &Plan, umask: Option<nix::sys::stat::Mode>) -> Failure {
    use std::os::unix::process::CommandExt;

    let mut command = child_command(&plan.program, &plan.args);
    for (name, value) in &plan.vars {
        // std keeps its own copy of each value, which is not wiped. Accepted: a successful
        // exec replaces the whole memory image, and a failed one ends this process.
        command.env(name, value.as_str());
    }
    if let Some(mask) = umask {
        nix::sys::stat::umask(mask);
    }
    // Only returns on failure. ENOENT is 127 and any other error 126.
    let error = command.exec();
    messages::cannot_run(&plan.program.to_string_lossy(), &error)
}

/// Replaces this process with the command. Returns only if that failed.
#[cfg(not(unix))]
#[must_use]
pub fn exec(_plan: &Plan, _umask: Option<nix::sys::stat::Mode>) -> Failure {
    Failure::new(
        crate::exit::ERROR,
        "`seraf run` needs a Unix system: run it from Linux or macOS, or use `seraf get` and pipe the value",
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::exit;

    fn fetched(name: &str, value: &str) -> Fetched {
        Fetched {
            name: name.to_owned(),
            value: Zeroizing::new(value.to_owned()),
            secured: false,
            format: crate::value::ValueKind::Text,
            source: name.to_owned(),
            file_name: None,
        }
    }

    fn command(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_plan_keeps_the_names_and_the_command() {
        let plan = Plan::build(
            vec![fetched("CI_A", "1"), fetched("CI_B", "two words")],
            &command(&["make", "-j", "4"]),
        )
        .unwrap_or_else(|_| panic!("the plan should build"));
        assert!(plan.names() == ["CI_A", "CI_B"]);
        assert!(plan.program == "make" && plan.args == command(&["-j", "4"]));
    }

    #[test]
    fn a_refused_name_stops_the_plan() {
        for name in [
            "PATH",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "SERAF_X",
            "BASH_ENV",
        ] {
            let Err(err) = Plan::build(vec![fetched(name, "x")], &command(&["true"])) else {
                panic!("a refused name must stop the plan");
            };
            assert!(err.code == exit::ERROR);
            assert!(err.message.contains("cannot be set by seraf"));
        }
    }

    #[test]
    fn a_value_with_a_nul_byte_stops_the_plan() {
        let Err(err) = Plan::build(vec![fetched("A", "x\0y")], &command(&["true"])) else {
            panic!("a NUL byte must stop the plan");
        };
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("holds a NUL byte"));
        assert!(!err.message.contains('\0'));
    }

    #[test]
    fn an_empty_command_is_not_found() {
        let Err(err) = Plan::build(Vec::new(), &[]) else {
            panic!("an empty command must stop the plan");
        };
        assert!(err.code == exit::COMMAND_NOT_FOUND);
    }

    // Test 76: 127 and 126. The plans have no variables: a failed `exec` with a changed
    // environment leaves the process pointing at freed memory, which a test process that
    // goes on must not do. (`seraf` itself exits right after.)
    #[test]
    fn a_command_that_is_not_found_is_127() {
        let plan = Plan::build(Vec::new(), &command(&["/nonexistent/seraf-test-command"]))
            .unwrap_or_else(|_| panic!("the plan should build"));
        let failure = exec(&plan, None);
        assert!(failure.code == exit::COMMAND_NOT_FOUND);
        assert!(failure.message.contains("not found"));
        assert!(failure.message.contains("check the command name and PATH"));
    }

    #[test]
    fn a_command_that_cannot_be_executed_is_126() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("script.sh");
        std::fs::write(&file, "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = file.to_str().unwrap();
        for target in [path, dir.path().to_str().unwrap()] {
            let plan = Plan::build(Vec::new(), &command(&[target]))
                .unwrap_or_else(|_| panic!("the plan should build"));
            let failure = exec(&plan, None);
            assert!(failure.code == exit::NOT_EXECUTABLE);
            assert!(failure.message.contains("check that it is executable"));
        }
    }

    // ---- File values ----------------------------------------------------------------------

    fn file_value(name: &str, bytes: &[u8], file_name: Option<&str>) -> Fetched {
        use base64ct::{Base64, Encoding};
        Fetched {
            format: ValueKind::File,
            file_name: file_name.map(str::to_owned),
            ..fetched(name, &Base64::encode_string(bytes))
        }
    }

    fn failure_of(result: Result<Plan, Failure>) -> Failure {
        match result {
            Ok(_) => panic!("the plan should be refused"),
            Err(f) => f,
        }
    }

    #[test]
    fn a_file_is_named_after_the_variable_and_its_checked_extension() {
        assert!(disk_name("KS", Some("release.jks")) == "KS.jks");
        assert!(disk_name("KS", Some("a.tar.gz")) == "KS.gz");
        assert!(disk_name("KS", Some("KEY.P12")) == "KS.P12");
        assert!(disk_name("KS", None) == "KS");
        // No extension, or one that does not qualify.
        for stored in [
            "noext",
            ".bashrc",
            "trailing.",
            "a.p-12",
            "a.ключ",
            &format!("a.{}", "x".repeat(17)),
        ] {
            assert!(disk_name("KS", Some(stored)) == "KS", "{stored:?}");
        }
        assert!(
            disk_name("KS", Some(&format!("a.{}", "x".repeat(16))))
                == format!("KS.{}", "x".repeat(16))
        );
        // A stored name that is not valid, or holds a path, gives nothing: it is never a path.
        for stored in [
            "../../etc/x.jks",
            "a/b.jks",
            "a\\b.jks",
            "x\u{1b}.jks",
            "x\u{202e}.jks",
            "",
        ] {
            assert!(disk_name("KS", Some(stored)) == "KS", "{stored:?}");
        }
        // Whatever it is, the result is one path component.
        for stored in ["a.jks", "../x.p12", "/etc/passwd", "..", "."] {
            let name = disk_name("KS", Some(stored));
            assert!(!name.contains('/') && name.starts_with("KS"));
        }
    }

    #[test]
    fn a_file_sets_name_file_and_not_name() {
        let plan = Plan::build(
            vec![
                fetched("CI_A", "1"),
                file_value("CI_KS", &[0, 1, 255], Some("release.jks")),
            ],
            &command(&["true"]),
        )
        .unwrap_or_else(|_| panic!("the plan should build"));
        assert!(plan.names() == ["CI_A", "CI_KS_FILE"]);
        assert!(plan.has_files());
        assert!(plan.files[0].disk_name == "CI_KS.jks");
        assert!(*plan.files[0].content == [0, 1, 255]);
        // Without a File the plan has none, and `run` execs.
        let plan = Plan::build(vec![fetched("A", "1")], &command(&["true"]))
            .unwrap_or_else(|_| panic!("the plan should build"));
        assert!(!plan.has_files());
    }

    #[test]
    fn the_derived_name_is_checked_and_nothing_else_is_set_twice() {
        // Refused: the derived name, not the variable's own.
        for name in ["GIT_CONFIG", "LD_PRELOAD", "SERAF_X"] {
            let f = failure_of(Plan::build(
                vec![file_value(name, b"x", None)],
                &command(&["true"]),
            ));
            assert!(f.code == exit::ERROR);
            assert!(
                f.message
                    .contains(&format!("`{name}_FILE` cannot be set by seraf"))
            );
        }
        // `PATH` as a File is fine: `PATH` itself is not set, only `PATH_FILE`.
        assert!(Plan::build(vec![file_value("PATH", b"x", None)], &command(&["true"])).is_ok());
        // A collision with another variable that is set.
        let f = failure_of(Plan::build(
            vec![fetched("KS_FILE", "text"), file_value("KS", b"x", None)],
            &command(&["true"]),
        ));
        assert!(f.code == exit::ERROR);
        assert!(f.message.contains("`KS_FILE` would be set twice"));
        assert!(f.message.contains("nothing was run"));
        // The same name as a File's own is no collision: it is not set.
        assert!(
            Plan::build(
                vec![fetched("OTHER", "1"), file_value("KS", b"x", None)],
                &command(&["true"])
            )
            .is_ok()
        );
        // Two files whose names differ only in case, which a case-insensitive file system
        // treats as one.
        let f = failure_of(Plan::build(
            vec![file_value("Key", b"x", None), file_value("KEY", b"y", None)],
            &command(&["true"]),
        ));
        assert!(f.message.contains("differ only in case"));
    }

    #[test]
    fn a_file_that_does_not_decode_or_an_unknown_format_stops_the_plan() {
        let broken = Fetched {
            format: ValueKind::File,
            ..fetched("KS", "not base64!")
        };
        let f = failure_of(Plan::build(vec![broken], &command(&["true"])));
        assert!(f.message.contains("not valid base64"));
        assert!(!f.message.contains("not base64!"));
        let unknown = Fetched {
            format: ValueKind::Unknown(9),
            ..fetched("KS", "x")
        };
        let f = failure_of(Plan::build(vec![unknown], &command(&["true"])));
        assert!(f.code == exit::INCOMPATIBLE);
        assert!(f.message.contains("format 9"));
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut all: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        all.sort();
        all
    }

    /// Runs `script` with `sh -c`, with a File variable `KS` of `bytes`, `files_dir` as the
    /// place, and `hook` after the directory exists. Returns what `launch` returned and what
    /// went to standard error.
    fn launch_script(
        script: &str,
        bytes: &[u8],
        files_dir: &Path,
        hook: &dyn Fn(Stage),
    ) -> (Result<u8, Failure>, String) {
        launch_script_in(script, bytes, files_dir, hook, &|| false)
    }

    /// [`launch_script`] with the answer to "is this the foreground of a terminal?" given.
    fn launch_script_in(
        script: &str,
        bytes: &[u8],
        files_dir: &Path,
        hook: &dyn Fn(Stage),
        foreground: &dyn Fn() -> bool,
    ) -> (Result<u8, Failure>, String) {
        let plan = Plan::build(
            vec![
                file_value("KS", bytes, Some("release.jks")),
                fetched("T", "text"),
            ],
            &command(&["/bin/sh", "-c", script]),
        )
        .unwrap_or_else(|_| panic!("the plan should build"));
        let mut err = Vec::new();
        let result = runtime().block_on(launch(
            plan,
            Some(files_dir),
            &Env::default(),
            hook,
            foreground,
            &mut err,
        ));
        (result, String::from_utf8(err).unwrap())
    }

    #[test]
    fn the_command_gets_the_path_and_the_exact_bytes_and_the_directory_is_gone_after() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let out = private_dir();
        let bytes: Vec<u8> = (0..=255_u8).cycle().take(5000).collect();
        // The command copies the file, records the path and the mode, and checks that NAME
        // itself is not set.
        let script = format!(
            "cp \"$KS_FILE\" {out}/copy; printf '%s' \"$KS_FILE\" > {out}/path; \
             ls -l \"$KS_FILE\" | cut -c1-10 > {out}/mode; \
             [ -z \"${{KS+x}}\" ] && echo unset > {out}/ks; [ \"$T\" = text ] && echo text > {out}/t",
            out = out.path().display()
        );
        let (result, err) = launch_script(&script, &bytes, base.path(), &|_| {});
        assert!(result.unwrap_or(99) == 0, "{err}");
        assert!(err.is_empty());
        assert!(std::fs::read(out.path().join("copy")).unwrap() == bytes);
        let path = std::fs::read_to_string(out.path().join("path")).unwrap();
        assert!(Path::new(&path).is_absolute());
        assert!(path.starts_with(&base.path().canonicalize().unwrap().display().to_string()));
        assert!(path.ends_with("/KS.jks"));
        let dir_name = Path::new(&path)
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(dir_name.starts_with(&format!("seraf-run-{}-", std::process::id())));
        assert!(
            std::fs::read_to_string(out.path().join("mode"))
                .unwrap()
                .trim()
                == "-rw-------"
        );
        assert!(
            std::fs::read_to_string(out.path().join("ks"))
                .unwrap()
                .trim()
                == "unset"
        );
        assert!(
            std::fs::read_to_string(out.path().join("t"))
                .unwrap()
                .trim()
                == "text"
        );
        assert!(entries(base.path()).is_empty(), "the directory is removed");
    }

    #[test]
    fn the_exit_code_of_the_command_and_of_a_signal_that_ended_it_pass_through() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        for code in [0_u8, 1, 7, 42, 255] {
            let (result, _) = launch_script(&format!("exit {code}"), b"x", base.path(), &|_| {});
            assert!(result.unwrap_or(99) == code);
        }
        let (result, _) = launch_script("kill -TERM $$", b"x", base.path(), &|_| {});
        assert!(result.unwrap_or(99) == 128 + 15);
        let (result, _) = launch_script("kill -KILL $$", b"x", base.path(), &|_| {});
        assert!(result.unwrap_or(99) == 128 + 9);
        assert!(entries(base.path()).is_empty());
    }

    #[test]
    fn files_the_command_added_are_removed_too() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let script = "d=$(dirname \"$KS_FILE\"); echo x > \"$d/extra\"; mkdir \"$d/sub\"; echo y > \"$d/sub/deep\"; ln -s / \"$d/rootlink\"";
        let (result, err) = launch_script(script, b"x", base.path(), &|_| {});
        assert!(result.unwrap_or(99) == 0 && err.is_empty());
        assert!(entries(base.path()).is_empty());
    }

    // A signal that arrives before the command starts: the directory goes, the command never
    // runs, and the exit code is 128 plus the number. The hook sends it once the files are
    // written (`AfterDirectory`) or, in the next test, before the directory is made.
    #[test]
    fn a_signal_before_the_start_cleans_up_and_never_starts_the_command() {
        use nix::sys::signal::Signal;
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let out = private_dir();
        let marker = out.path().join("started");
        let script = format!("echo started > {}", marker.display());
        let (result, err) = launch_script(&script, b"x", base.path(), &|stage| {
            if stage == Stage::AfterDirectory {
                crate::interrupt::raise(Signal::SIGUSR1);
            }
        });
        let failure = result.unwrap_err();
        assert!(failure.code == crate::interrupt::exit_code(Signal::SIGUSR1));
        assert!(failure.message.is_empty() && err.is_empty());
        assert!(!marker.exists(), "the command must not start");
        assert!(entries(base.path()).is_empty(), "the directory must go");
    }

    // The handlers are there before the directory is made: a signal at that moment is held, not
    // fatal (without handlers it would end this very test), and the run ends for it without a
    // directory or a command.
    #[test]
    fn the_handlers_are_installed_before_the_directory_is_made() {
        use nix::sys::signal::Signal;
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let out = private_dir();
        let marker = out.path().join("started");
        let script = format!("echo started > {}", marker.display());
        let (result, _) = launch_script(&script, b"x", base.path(), &|stage| {
            if stage == Stage::BeforeDirectory {
                crate::interrupt::raise(Signal::SIGUSR2);
            }
        });
        let failure = result.unwrap_err();
        assert!(failure.code == crate::interrupt::exit_code(Signal::SIGUSR2));
        assert!(!marker.exists());
        assert!(entries(base.path()).is_empty());
    }

    #[test]
    fn a_command_that_cannot_start_leaves_nothing_and_has_the_126_or_127_text() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        for (program, code) in [("/nonexistent/seraf-test-command", 127), ("/etc", 126)] {
            let plan = Plan::build(vec![file_value("KS", b"x", None)], &command(&[program]))
                .unwrap_or_else(|_| panic!("the plan should build"));
            let mut err = Vec::new();
            let result = runtime().block_on(launch(
                plan,
                Some(base.path()),
                &Env::default(),
                &|_| {},
                &|| false,
                &mut err,
            ));
            let failure = result.unwrap_err();
            assert!(failure.code == code);
            assert!(failure.message.contains("cannot run `"));
            assert!(err.is_empty());
            assert!(entries(base.path()).is_empty());
        }
    }

    // The command renamed the directory and made another under its name: seraf does not remove
    // what it did not make, and says so (C78c); the code stays the command's.
    #[test]
    fn a_swapped_directory_is_not_removed_and_says_so_in_one_line() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let script = "d=$(dirname \"$KS_FILE\"); mv \"$d\" \"$d.moved\"; mkdir \"$d\"; echo mine > \"$d/theirs\"; exit 3";
        let (result, err) = launch_script(script, b"x", base.path(), &|_| {});
        assert!(
            result.unwrap_or(99) == 3,
            "the exit code stays the command's"
        );
        assert!(err.lines().count() == 1);
        assert!(err.starts_with("seraf: something else is now at "));
        assert!(err.contains(&base.path().canonicalize().unwrap().display().to_string()));
        assert!(err.contains(
            "so it was not removed; the files of the file variables may have been moved elsewhere: check it before you delete it"
        ));
        assert!(!err.contains("gone"));
        // The other directory was not touched, and the renamed one holds no file of seraf's.
        let names = entries(base.path());
        assert!(names.len() == 2);
        for name in &names {
            let dir = base.path().join(name);
            if std::path::Path::new(&name)
                .extension()
                .is_some_and(|x| x == "moved")
            {
                assert!(!dir.join("KS.jks").exists());
            } else {
                assert!(std::fs::read(dir.join("theirs")).unwrap() == b"mine\n");
            }
        }
    }

    // The command renamed the directory: whatever `seraf` could unlink, a copy may be in it, so
    // the line says to find it (C78d).
    #[test]
    fn a_renamed_directory_says_to_find_it_and_delete_it() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        for script in [
            "d=$(dirname \"$KS_FILE\"); mv \"$d\" \"$d.moved\"",
            "d=$(dirname \"$KS_FILE\"); mkdir \"$d.elsewhere\"; mv \"$KS_FILE\" \"$d.elsewhere/\"; mv \"$d\" \"$d.moved\"",
        ] {
            let (result, err) = launch_script(script, b"x", base.path(), &|_| {});
            assert!(result.unwrap_or(99) == 0);
            assert!(err.lines().count() == 1, "{err}");
            assert!(err.contains(" was moved by the command, so it was not removed, and it may contain the values of file variables: find it and delete it"));
            assert!(!err.contains("gone"));
        }
    }

    // The command removed the directory itself, with the file in it: nothing is left to find, so
    // nothing is printed. The same on Linux and macOS.
    #[test]
    fn a_directory_that_the_command_removed_prints_nothing() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let script = "d=$(dirname \"$KS_FILE\"); rm -rf \"$d\"; exit 4";
        let (result, err) = launch_script(script, b"x", base.path(), &|_| {});
        assert!(result.unwrap_or(99) == 4);
        assert!(err.is_empty(), "{err}");
        assert!(entries(base.path()).is_empty());
    }

    // The command moved its file into a subdirectory and made that read-only: the recursive
    // removal stops, and the file of `seraf` is not where `seraf` wrote it, so the line must
    // not say that the values are gone (C78).
    #[test]
    fn a_file_moved_into_a_read_only_subdirectory_is_reported_as_possibly_still_there() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let script = "d=$(dirname \"$KS_FILE\"); mkdir \"$d/sub\"; mv \"$KS_FILE\" \"$d/sub/\"; chmod 500 \"$d/sub\"";
        let (result, err) = launch_script(script, b"x", base.path(), &|_| {});
        assert!(result.unwrap_or(99) == 0);
        let names = entries(base.path());
        // Root is not stopped by the mode.
        if nix::unistd::geteuid().is_root() {
            assert!(names.is_empty());
            return;
        }
        assert!(names.len() == 1 && err.lines().count() == 1, "{err}");
        assert!(err.starts_with("seraf: could not remove "));
        assert!(err.contains("which may contain the values of file variables: delete it"));
        assert!(!err.contains("gone"));
        let dir = base.path().join(&names[0]);
        assert!(dir.join("sub/KS.jks").exists(), "the value is still there");
        std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // SIGINT arrives after the last look and before the command exists. In the foreground of a
    // terminal it would be dropped as the terminal's own, but the terminal never sent it to a
    // command that did not exist: it is forwarded after the start, and ends the command.
    #[test]
    fn a_signal_just_before_the_start_is_forwarded_even_in_the_foreground() {
        use nix::sys::signal::Signal;
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let started = std::time::Instant::now();
        let (result, err) = launch_script_in(
            "exec sleep 20",
            b"x",
            base.path(),
            &|stage| {
                if stage == Stage::BeforeSpawn {
                    crate::interrupt::raise(Signal::SIGINT);
                }
            },
            &|| true,
        );
        assert!(
            result.unwrap_or(99) == crate::interrupt::exit_code(Signal::SIGINT),
            "the command was ended by the signal: {err}"
        );
        assert!(started.elapsed().as_secs() < 15);
        assert!(entries(base.path()).is_empty());
    }

    #[test]
    fn an_unusable_files_dir_stops_the_run_before_the_command() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        let base = private_dir();
        let out = private_dir();
        let marker = out.path().join("started");
        let script = format!("echo started > {}", marker.display());
        let (result, _) = launch_script(&script, b"x", &base.path().join("missing"), &|_| {});
        let failure = result.unwrap_err();
        assert!(failure.code == exit::ERROR);
        assert!(
            failure
                .message
                .contains("give --files-dir a private directory")
        );
        assert!(!marker.exists());
    }

    // ---- Forwarding -----------------------------------------------------------------------

    /// A command that counts the signals sent to it and ends after `until` of them.
    struct Fake {
        sent: std::cell::RefCell<Vec<Signal>>,
        until: usize,
    }

    impl Running for Fake {
        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            Ok((self.sent.borrow().len() >= self.until).then(|| ExitStatus::from_raw(0)))
        }

        fn deliver(&self, sig: Signal) {
            self.sent.borrow_mut().push(sig);
        }
    }

    fn fake(until: usize) -> Fake {
        Fake {
            sent: std::cell::RefCell::new(Vec::new()),
            until,
        }
    }

    // Each signal that is forwarded is sent exactly once, and as itself.
    #[test]
    fn each_forwarded_signal_is_sent_once() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        runtime().block_on(async {
            let mut signals = Signals::install(&FORWARDED_BY_RUN, true).unwrap();
            for sig in FORWARDED_BY_RUN {
                let mut child = fake(1);
                crate::interrupt::raise(sig);
                let status = wait_and_forward(&mut child, &mut signals, &|| false).await;
                assert!(status.is_ok());
                assert!(
                    *child.sent.borrow() == [sig],
                    "{sig:?} must be sent exactly once"
                );
            }
        });
    }

    // In the foreground of a terminal, the terminal has sent SIGINT and SIGQUIT to the whole
    // group: they are not sent again. The others are, and the question is asked per signal.
    #[test]
    fn interrupt_and_quit_are_not_forwarded_in_the_foreground_of_a_terminal() {
        use std::cell::Cell;
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        runtime().block_on(async {
            let mut signals = Signals::install(&FORWARDED_BY_RUN, true).unwrap();
            let asked = Cell::new(0_u32);
            let foreground = || {
                asked.set(asked.get() + 1);
                true
            };
            // The child ends after the first signal that is sent to it: SIGUSR1, which comes
            // after SIGINT and SIGQUIT in the order they are looked at.
            let mut child = fake(1);
            crate::interrupt::raise(Signal::SIGINT);
            crate::interrupt::raise(Signal::SIGQUIT);
            crate::interrupt::raise(Signal::SIGUSR1);
            assert!(
                wait_and_forward(&mut child, &mut signals, &foreground)
                    .await
                    .is_ok()
            );
            assert!(*child.sent.borrow() == [Signal::SIGUSR1]);
            assert!(asked.get() == 2, "asked {} times", asked.get());
            // Not in the foreground: both are sent.
            let mut child = fake(2);
            crate::interrupt::raise(Signal::SIGINT);
            crate::interrupt::raise(Signal::SIGQUIT);
            assert!(
                wait_and_forward(&mut child, &mut signals, &|| false)
                    .await
                    .is_ok()
            );
            assert!(*child.sent.borrow() == [Signal::SIGINT, Signal::SIGQUIT]);
            // The terminal's group does not matter to the signals it does not send.
            let mut child = fake(1);
            crate::interrupt::raise(Signal::SIGTERM);
            assert!(
                wait_and_forward(&mut child, &mut signals, &|| true)
                    .await
                    .is_ok()
            );
            assert!(*child.sent.borrow() == [Signal::SIGTERM]);
        });
    }

    // A command that has been waited for gets nothing: a signal that is waiting is dropped.
    #[test]
    fn nothing_is_sent_once_the_command_is_reaped() {
        let _turn = crate::interrupt::SIGNAL_TESTS.lock().unwrap();
        runtime().block_on(async {
            let mut signals = Signals::install(&FORWARDED_BY_RUN, true).unwrap();
            let mut child = fake(0);
            crate::interrupt::raise(Signal::SIGUSR1);
            // Let the runtime see it, as it would have by the time the command ended.
            assert!(signals.pending().await.is_some());
            crate::interrupt::raise(Signal::SIGUSR2);
            assert!(
                wait_and_forward(&mut child, &mut signals, &|| false)
                    .await
                    .is_ok()
            );
            assert!(child.sent.borrow().is_empty());
            // Tokio keeps a signal that was not looked at for the next runtime of this
            // process, which in a test binary is the next test: take it.
            while signals.pending().await.is_some() {}
        });
    }
}
