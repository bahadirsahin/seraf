//! `seraf run [--only A,B] [--prefix P] -- CMD ...`: the values go into the environment
//! of CMD, and this process becomes CMD.
//!
//! It fetches only the names it needs, sets exactly those (with the prefix) on top of
//! the environment it was started with, and replaces itself with CMD through `exec`: the
//! process id stays, there is no second process, and nothing of the values is kept here.
//! The exit code is CMD's. If CMD cannot be started, the exit code is 127 (not found) or
//! 126 (anything else). Names that change how the loader, shells and common language
//! runtimes start are refused (C19); that list cannot be complete, so whoever can write a
//! variable that a job reads can influence that job. In particular `PATH` is refused, so
//! the command is looked up in the environment `seraf` was started with. The command gets
//! the umask `seraf` was started with.

use std::ffi::OsString;
use std::process::Command;

use zeroize::Zeroizing;

use super::select::{Fetched, Selection, fetch};
use super::{Ctx, prepare};
use crate::cli::RunArgs;
use crate::exit::Failure;
use crate::messages;

/// What to execute: the program, its arguments and the variables to add to its
/// environment.
///
/// There is no `Debug`: the values must never reach a log or an assertion message.
pub struct Plan {
    program: OsString,
    args: Vec<OsString>,
    vars: Vec<(String, Zeroizing<String>)>,
}

impl Plan {
    /// Checks the variables and the command.
    ///
    /// # Errors
    ///
    /// C19 for a name that is refused, C50 for a value that holds a NUL byte (it cannot
    /// be put in an environment), and C21 for an empty command.
    pub fn build(fetched: Vec<Fetched>, command: &[OsString]) -> Result<Self, Failure> {
        let Some((program, args)) = command.split_first() else {
            return Err(messages::cannot_run(
                "",
                &std::io::Error::from(std::io::ErrorKind::NotFound),
            ));
        };
        let mut vars = Vec::with_capacity(fetched.len());
        for variable in fetched {
            if super::select::is_refused(&variable.name) {
                return Err(messages::refused_name(&variable.name));
            }
            if variable.value.contains('\0') {
                return Err(messages::value_has_nul(&variable.name));
            }
            vars.push((variable.name, variable.value));
        }
        Ok(Self {
            program: program.clone(),
            args: args.to_vec(),
            vars,
        })
    }

    /// The names that will be set, in order.
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.vars.iter().map(|(n, _)| n.as_str()).collect()
    }
}

/// Fetches the variables and executes the command.
///
/// Does not return when the command starts: the process is then the command.
///
/// # Errors
///
/// Usage errors, every error of connecting and asking, C19, C20, C50, and C21 (exit 126
/// or 127) when the command cannot be started.
pub async fn run(ctx: &mut Ctx<'_>, args: &RunArgs) -> Result<(), Failure> {
    let selection = Selection::parse(&args.only, args.prefix.as_deref())?;
    let prepared = prepare(ctx)?;
    let context = prepared.context()?;
    let session = prepared.connect(&ctx.options.retry).await?;
    // `run` hands values to a program, never to a terminal: secured ones are included.
    let fetched = fetch(&session, &context, &selection, true).await?;
    // The connection is closed before the exec.
    drop(session);
    let plan = Plan::build(fetched, &args.command)?;
    Err(exec(&plan, crate::harden::caller_umask()))
}

/// Replaces this process with the command. Returns only if that failed.
///
/// `umask`, if given, is set just before the exec: the command gets the umask `seraf` was
/// started with, not the 077 it used for itself. The core dump limit of 0 stays.
#[cfg(unix)]
#[must_use]
pub fn exec(plan: &Plan, umask: Option<nix::sys::stat::Mode>) -> Failure {
    use std::os::unix::process::CommandExt;

    let mut command = Command::new(&plan.program);
    command.args(&plan.args);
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
}
