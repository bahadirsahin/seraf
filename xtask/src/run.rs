//! Running other programs: argument lists only (never a shell), a cleaned environment, the
//! program's own streams.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::fail::Fail;
use crate::scratch::Reporter;

/// Variables that cargo and rustup set for the program they run, and that a program started from it
/// must not inherit.
const CARGO_VARS: [&str; 8] = [
    "CARGO",
    "CARGO_MANIFEST_DIR",
    "CARGO_MANIFEST_PATH",
    "CARGO_BIN_NAME",
    "CARGO_CRATE_NAME",
    "CARGO_PRIMARY_PACKAGE",
    "CARGO_TARGET_TMPDIR",
    "RUST_RECURSION_COUNT",
];
const CARGO_PREFIXES: [&str; 2] = ["CARGO_PKG_", "CARGO_BIN_EXE_"];
const LIBRARY_PATHS: [&str; 2] = ["LD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH"];

/// What to change in an inherited environment so that a child behaves as if started from a plain
/// shell. Each entry is a variable and its new value (`None`: remove it).
///
/// - `cargo xtask` runs inside rustup's proxy, which exports `RUSTUP_TOOLCHAIN` for its children. When
///   it got that from a `rust-toolchain.toml` (`RUSTUP_TOOLCHAIN_SOURCE=toolchain-file`) or from
///   `rustup override` (`path-override`), a child started in a folder with another toolchain file (the fuzz nightly, an old tag's checkout) would
///   silently use ours. Both variables go. A toolchain the user chose is kept.
/// - cargo's own variables (`CARGO`, `CARGO_PKG_*`, ...) describe the xtask build, not the child's.
/// - cargo prepends the toolchain's and the target folder's library folders to the library path; these
///   go, and the variable with them when nothing else is left.
#[must_use]
pub fn env_changes(vars: &[(OsString, OsString)]) -> Vec<(OsString, Option<OsString>)> {
    let get = |name: &str| {
        vars.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_os_str())
    };
    let mut changes = Vec::new();
    let chosen_for_a_folder =
        |source: &OsStr| source == "toolchain-file" || source == "path-override";
    if get("RUSTUP_TOOLCHAIN_SOURCE").is_some_and(chosen_for_a_folder) {
        changes.push((OsString::from("RUSTUP_TOOLCHAIN"), None));
        changes.push((OsString::from("RUSTUP_TOOLCHAIN_SOURCE"), None));
    }
    for (key, value) in vars {
        let name = key.to_string_lossy();
        if CARGO_VARS.contains(&name.as_ref()) || CARGO_PREFIXES.iter().any(|p| name.starts_with(p))
        {
            changes.push((key.clone(), None));
        } else if LIBRARY_PATHS.contains(&name.as_ref()) {
            let home = get("HOME").map(PathBuf::from);
            let fallback = name == "DYLD_FALLBACK_LIBRARY_PATH";
            let mut kept: Vec<PathBuf> = std::env::split_paths(value)
                .filter(|p| !added_by_cargo(p))
                .collect();
            // cargo adds the macOS defaults only when the variable was unset, after its own entries.
            // So they are cargo's only when nothing else is left; next to a folder the user set, they
            // are the user's.
            if fallback && kept.iter().all(|p| macos_default(p, home.as_deref())) {
                kept.clear();
            }
            if kept.len() != std::env::split_paths(value).count() {
                let joined = std::env::join_paths(&kept)
                    .ok()
                    .filter(|_| !kept.is_empty());
                changes.push((key.clone(), joined));
            }
        }
    }
    changes
}

/// The folders dyld searches when `DYLD_FALLBACK_LIBRARY_PATH` is unset, which cargo writes into the
/// variable when it was unset.
fn macos_default(dir: &Path, home: Option<&Path>) -> bool {
    dir == Path::new("/usr/local/lib")
        || dir == Path::new("/usr/lib")
        || home.is_some_and(|h| dir == h.join("lib"))
}

/// A library folder that cargo adds when it runs a program: inside a toolchain, or in a build folder
/// (`target/debug`, `target/xtask/debug`, `target/release/deps`, ...).
fn added_by_cargo(dir: &Path) -> bool {
    let parts: Vec<_> = dir
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect();
    let build_folder = |p: &str| matches!(p, "debug" | "release" | "deps" | "tmp");
    parts.iter().any(|p| p == "toolchains")
        || parts
            .iter()
            .position(|p| p == "target")
            .is_some_and(|i| parts[i + 1..].iter().any(|p| build_folder(p)))
        || parts.windows(2).any(|w| w[0] == "debug" && w[1] == "deps")
}

/// `command -v name`: the first executable file called `name` in a folder of `PATH`.
#[must_use]
pub fn on_path(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// A program and its arguments.
#[derive(Debug, Clone)]
pub struct Cmd {
    program: OsString,
    args: Vec<OsString>,
    dir: Option<PathBuf>,
    env: Vec<(OsString, OsString)>,
    reporter: Option<Reporter>,
    quiet: bool,
    input: Option<Vec<u8>>,
}

impl Cmd {
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            dir: None,
            env: Vec::new(),
            reporter: None,
            quiet: false,
            input: None,
        }
    }

    /// Throw away what the program writes on stdout and stderr, like `>/dev/null 2>&1`.
    #[must_use]
    pub fn quiet(mut self) -> Self {
        self.quiet = true;
        self
    }

    /// Give the program these bytes on stdin, like the left side of a pipe. (Without this it gets this
    /// process's stdin.)
    #[must_use]
    pub fn stdin_bytes(mut self, input: impl Into<Vec<u8>>) -> Self {
        self.input = Some(input.into());
        self
    }

    /// Tell a scratch folder's helper about the program while it runs, so that after a kill of this
    /// process the helper waits for the program before it removes the folder.
    #[must_use]
    pub fn reporter(mut self, reporter: Reporter) -> Self {
        self.reporter = Some(reporter);
        self
    }

    #[must_use]
    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    #[must_use]
    pub fn current_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dir = Some(dir.into());
        self
    }

    /// Set a variable for the child, after the environment was cleaned.
    #[must_use]
    pub fn env(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// The program, started with this process's environment, cleaned by `env_changes`.
    fn build(&self) -> Command {
        let vars: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        self.build_from(&vars)
    }

    /// The same, from an explicit environment (tests).
    #[must_use]
    pub fn build_from(&self, vars: &[(OsString, OsString)]) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(&self.args)
            .env_clear()
            .envs(vars.iter().map(|(k, v)| (k, v)));
        for (key, value) in env_changes(vars) {
            match value {
                Some(value) => command.env(key, value),
                None => command.env_remove(key),
            };
        }
        command.envs(self.env.iter().map(|(k, v)| (k, v)));
        if let Some(dir) = &self.dir {
            command.current_dir(dir);
        }
        command
    }

    /// Run it with this process's stdin, stdout and stderr, like a line in a script.
    ///
    /// # Errors
    /// A program that cannot be started is `127` (not found) or `126`, with the text bash gives. A
    /// missing working folder is `1`. A program that fails passes its own exit code on, with no extra
    /// text; a program ended by a signal gives 128 plus the signal, as bash does.
    pub fn run(&self) -> Result<(), Fail> {
        let (status, _) = self.start_and_wait(&mut self.build(), false)?;
        exit_result(status)
    }

    /// Run it with stdout captured, like `$(...)`: stdin and stderr stay, trailing newlines are cut,
    /// bytes that are not UTF-8 become U+FFFD. The exit code is handled as in `run`.
    ///
    /// # Errors
    /// As `run`.
    pub fn capture(&self) -> Result<String, Fail> {
        let stdout = self.capture_bytes()?;
        let text = String::from_utf8_lossy(&stdout);
        Ok(text.trim_end_matches('\n').to_owned())
    }

    /// As `capture`, but the bytes exactly as the program wrote them (for `-z` lists and archives).
    ///
    /// # Errors
    /// As `run`.
    pub fn capture_bytes(&self) -> Result<Vec<u8>, Fail> {
        let (status, stdout) = self.start_and_wait(&mut self.build(), true)?;
        exit_result(status)?;
        Ok(stdout)
    }

    /// What the program wrote on stdout, even if it failed afterwards, like the left side of a pipe or
    /// `< <(...)`: a list that breaks off must still be looked at, not count as empty.
    ///
    /// # Errors
    /// Only if the program cannot be started.
    pub fn capture_partial(&self) -> Result<String, Fail> {
        let (_, stdout) = self.start_and_wait(&mut self.build(), true)?;
        Ok(String::from_utf8_lossy(&stdout)
            .trim_end_matches('\n')
            .to_owned())
    }

    /// Run it like `out=$(program 2>/dev/null) || status=$?`: stdout as `capture` gives it, even if the
    /// program failed afterwards, and the exit code instead of an error. Stderr goes to the null
    /// device. A program that cannot be started gives 127 or 126 and no output, as a shell does.
    #[must_use]
    pub fn capture_hidden(&self) -> (u8, String) {
        let mut quiet = self.clone();
        quiet.quiet = true;
        match quiet.start_and_wait(&mut quiet.build(), true) {
            Ok((status, stdout)) => (
                code_of(status),
                String::from_utf8_lossy(&stdout)
                    .trim_end_matches('\n')
                    .to_owned(),
            ),
            Err(fail) => (fail.code(), String::new()),
        }
    }

    fn start_and_wait(
        &self,
        command: &mut Command,
        capture: bool,
    ) -> Result<(std::process::ExitStatus, Vec<u8>), Fail> {
        if let Some(dir) = &self.dir
            && !dir.is_dir()
        {
            return Err(Fail::new(
                1,
                format!(
                    "xtask: '{}' is not a folder",
                    crate::fail::clean(&dir.to_string_lossy())
                ),
            ));
        }
        let _ = io::stdout().flush();
        command.stdin(if self.input.is_some() {
            Stdio::piped()
        } else {
            Stdio::inherit()
        });
        command.stderr(if self.quiet {
            Stdio::null()
        } else {
            Stdio::inherit()
        });
        command.stdout(if capture {
            Stdio::piped()
        } else if self.quiet {
            Stdio::null()
        } else {
            Stdio::inherit()
        });
        let mut child = command.spawn().map_err(|e| self.start_error(&e))?;
        // A thread, so that a program that writes a lot before it has read everything cannot block
        // both sides. A program that stops reading early closes the pipe: that is not an error here.
        let writer = child
            .stdin
            .take()
            .zip(self.input.clone())
            .map(|(mut stdin, data)| {
                std::thread::spawn(move || {
                    let _ = stdin.write_all(&data);
                })
            });
        let pid = child.id();
        if let Some(reporter) = &self.reporter {
            reporter.started(pid);
        }
        let output = child.wait_with_output();
        if let Some(writer) = writer {
            let _ = writer.join();
        }
        if let Some(reporter) = &self.reporter {
            reporter.done(pid);
        }
        let output = output.map_err(Fail::from)?;
        Ok((output.status, output.stdout))
    }

    fn start_error(&self, error: &io::Error) -> Fail {
        let name = crate::fail::clean(&self.program.to_string_lossy());
        if error.kind() == io::ErrorKind::NotFound {
            Fail::new(127, format!("{name}: command not found"))
        } else {
            Fail::new(126, format!("{name}: {error}"))
        }
    }
}

/// The exit code as bash reports it: 128 plus the signal for a program ended by one.
fn code_of(status: std::process::ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    let code = status
        .code()
        .map_or_else(|| status.signal().map_or(1, |s| 128 + s), |c| c & 0xff);
    u8::try_from(code).unwrap_or(1)
}

fn exit_result(status: std::process::ExitStatus) -> Result<(), Fail> {
    if status.success() {
        Ok(())
    } else {
        Err(Fail::silent(code_of(status)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    fn removed(changes: &[(OsString, Option<OsString>)]) -> Vec<String> {
        let mut names: Vec<String> = changes
            .iter()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn toolchain_from_a_file_is_not_passed_on() {
        for source in ["toolchain-file", "path-override"] {
            let env = vars(&[
                ("RUSTUP_TOOLCHAIN", "1.100.1-aarch64-apple-darwin"),
                ("RUSTUP_TOOLCHAIN_SOURCE", source),
                ("RUSTUP_HOME", "/h/.rustup"),
                ("CARGO_HOME", "/h/.cargo"),
            ]);
            assert_eq!(
                removed(&env_changes(&env)),
                ["RUSTUP_TOOLCHAIN", "RUSTUP_TOOLCHAIN_SOURCE"],
                "source {source}"
            );
        }
    }

    #[test]
    fn toolchain_the_user_chose_is_kept() {
        for source in ["environment", "commandline", "default"] {
            let env = vars(&[
                ("RUSTUP_TOOLCHAIN", "1.89"),
                ("RUSTUP_TOOLCHAIN_SOURCE", source),
            ]);
            assert_eq!(env_changes(&env), [], "source {source}");
        }
        assert_eq!(env_changes(&vars(&[("RUSTUP_TOOLCHAIN", "1.89")])), []);
    }

    #[test]
    fn cargo_build_variables_are_not_passed_on() {
        let env = vars(&[
            ("CARGO", "/x/bin/cargo"),
            ("CARGO_MANIFEST_DIR", "/x"),
            ("CARGO_PKG_NAME", "xtask"),
            ("CARGO_BIN_EXE_xtask", "/x/xtask"),
            ("RUST_RECURSION_COUNT", "1"),
            ("CARGO_HOME", "/h/.cargo"),
            ("CARGO_TERM_COLOR", "always"),
            ("PATH", "/usr/bin"),
        ]);
        assert_eq!(
            removed(&env_changes(&env)),
            [
                "CARGO",
                "CARGO_BIN_EXE_xtask",
                "CARGO_MANIFEST_DIR",
                "CARGO_PKG_NAME",
                "RUST_RECURSION_COUNT"
            ]
        );
    }

    #[test]
    fn library_paths_added_by_cargo_go_and_the_rest_stays() {
        let added = "/r/target/debug:/h/.rustup/toolchains/1.100.1-x/lib/rustlib/x/lib:/h/.rustup/toolchains/1.100.1-x/lib";
        let only = vars(&[("DYLD_FALLBACK_LIBRARY_PATH", added)]);
        assert_eq!(removed(&env_changes(&only)), ["DYLD_FALLBACK_LIBRARY_PATH"]);

        let mixed = format!("{added}:/opt/mine/lib");
        let env = vars(&[("LD_LIBRARY_PATH", &mixed)]);
        assert_eq!(
            env_changes(&env),
            [(
                OsString::from("LD_LIBRARY_PATH"),
                Some(OsString::from("/opt/mine/lib"))
            )]
        );
        let untouched = vars(&[("LD_LIBRARY_PATH", "/opt/mine/lib:/usr/lib")]);
        assert_eq!(env_changes(&untouched), []);
    }

    #[test]
    fn the_child_gets_the_cleaned_environment_and_nothing_inherited_by_accident() {
        let env = vars(&[
            ("PATH", "/usr/bin:/bin"),
            ("RUSTUP_TOOLCHAIN", "1.100.1"),
            ("RUSTUP_TOOLCHAIN_SOURCE", "toolchain-file"),
            ("CARGO_PKG_NAME", "xtask"),
            ("KEEP", "yes"),
        ]);
        let out = Cmd::new("/usr/bin/env")
            .env("EXTRA", "1")
            .build_from(&env)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let mut lines: Vec<&str> = text.lines().filter(|l| !l.starts_with("_=")).collect();
        lines.sort_unstable();
        assert_eq!(lines, ["EXTRA=1", "KEEP=yes", "PATH=/usr/bin:/bin"]);
    }

    #[test]
    fn capture_works_like_command_substitution() {
        assert_eq!(
            Cmd::new("/bin/sh")
                .args(["-c", "printf 'a\\nb\\n\\n\\n'"])
                .capture()
                .unwrap(),
            "a\nb"
        );
        assert_eq!(
            Cmd::new("/bin/sh")
                .args(["-c", "printf ''"])
                .capture()
                .unwrap(),
            ""
        );
        assert_eq!(
            Cmd::new("/bin/sh")
                .args(["-c", "printf ' x '"])
                .capture()
                .unwrap(),
            " x "
        );
    }

    #[test]
    fn a_failing_program_passes_its_exit_code_on_without_text() {
        let fail = Cmd::new("/bin/sh")
            .args(["-c", "exit 7"])
            .run()
            .unwrap_err();
        assert_eq!(fail, Fail::silent(7));
        let fail = Cmd::new("/bin/sh")
            .args(["-c", "echo out; exit 3"])
            .capture()
            .unwrap_err();
        assert_eq!(fail, Fail::silent(3));
    }

    #[test]
    fn capture_hidden_keeps_stdout_and_the_code_and_drops_stderr() {
        let sh = |script: &str| Cmd::new("/bin/sh").args(["-c", script]).capture_hidden();
        assert_eq!(sh("echo out; echo err >&2; exit 3"), (3, "out".to_owned()));
        assert_eq!(sh("printf 'a\\nb\\n\\n'"), (0, "a\nb".to_owned()));
        assert_eq!(sh("kill -TERM $$"), (143, String::new()));
        // Nothing on stderr is passed on: it goes to the null device, not to a pipe or this process.
        assert_eq!(sh("echo SECRET >&2"), (0, String::new()));
    }

    #[test]
    fn capture_hidden_gives_the_shells_codes_for_a_program_that_cannot_start() {
        assert_eq!(
            Cmd::new("/nonexistent/tool").capture_hidden(),
            (127, String::new())
        );
        assert_eq!(
            Cmd::new("/etc/hosts").capture_hidden(),
            (126, String::new())
        );
    }

    #[test]
    fn a_program_ended_by_a_signal_gives_128_plus_the_signal() {
        let fail = Cmd::new("/bin/sh")
            .args(["-c", "kill -TERM $$"])
            .run()
            .unwrap_err();
        assert_eq!(fail, Fail::silent(143));
    }

    #[test]
    fn stdin_bytes_and_raw_capture_work_like_a_pipe() {
        // More than a pipe buffer holds, both ways, so a program that answers while it reads works.
        let data: Vec<u8> = (0..300_000u32)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let echoed = Cmd::new("/bin/cat")
            .stdin_bytes(data.clone())
            .capture_bytes()
            .unwrap();
        assert_eq!(echoed, data);
        // Exact bytes: no trimming, no lossy conversion.
        let raw = Cmd::new("/bin/sh")
            .args(["-c", "printf 'a\\0b\\377\\n\\n'"])
            .capture_bytes()
            .unwrap();
        assert_eq!(raw, b"a\0b\xff\n\n");
        // A program that does not read its input is not an error.
        Cmd::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin_bytes(data)
            .run()
            .unwrap();
    }

    #[test]
    fn on_path_finds_executable_files_only() {
        // `sh` is a program in every PATH; a name that does not exist is not found.
        assert!(on_path("sh").is_some());
        assert_eq!(on_path("no-such-program-xtask"), None);
    }

    #[test]
    fn quiet_throws_the_output_away_and_keeps_the_exit_code() {
        let cmd = Cmd::new("/bin/sh").args(["-c", "echo out; echo err >&2; exit 3"]);
        assert_eq!(cmd.clone().quiet().run().unwrap_err(), Fail::silent(3));
        assert_eq!(cmd.clone().quiet().capture().unwrap_err(), Fail::silent(3));
        let ok = Cmd::new("/bin/sh").args(["-c", "echo out; echo err >&2"]);
        assert_eq!(ok.quiet().capture().unwrap(), "out");
    }

    #[test]
    fn arguments_are_never_interpreted_by_a_shell() {
        let hostile = "a b; echo pwned $(id) `id` 'q' \"q\" *";
        assert_eq!(
            Cmd::new("/bin/echo").arg(hostile).capture().unwrap(),
            hostile
        );
    }

    #[test]
    fn a_missing_program_is_127_with_the_text_bash_gives() {
        let fail = Cmd::new("/nonexistent/tool").run().unwrap_err();
        assert_eq!(fail.code(), 127);
        assert_eq!(fail.message(), Some("/nonexistent/tool: command not found"));
    }

    #[test]
    fn a_program_that_cannot_be_executed_is_126() {
        let fail = Cmd::new("/etc/hosts").run().unwrap_err();
        assert_eq!(fail.code(), 126);
    }

    // The value `cargo run` sets on macOS through the alias (`--target-dir target/xtask`), as seen.
    const MACOS_VALUE: &str = "/r/target/xtask/debug:/Users/dev/.rustup/toolchains/1.100.1-aarch64-apple-darwin/lib/rustlib/aarch64-apple-darwin/lib:/Users/dev/.rustup/toolchains/1.100.1-aarch64-apple-darwin/lib:/Users/dev/lib:/usr/local/lib:/usr/lib";

    #[test]
    fn the_library_path_cargo_sets_through_the_alias_is_removed_entirely() {
        let env = vars(&[
            ("HOME", "/Users/dev"),
            ("DYLD_FALLBACK_LIBRARY_PATH", MACOS_VALUE),
        ]);
        assert_eq!(removed(&env_changes(&env)), ["DYLD_FALLBACK_LIBRARY_PATH"]);
        for folder in [
            "target/xtask/debug",
            "target/xtask/release",
            "target/xtask/debug/deps",
        ] {
            let env = vars(&[("LD_LIBRARY_PATH", &format!("/r/{folder}"))]);
            assert_eq!(removed(&env_changes(&env)), ["LD_LIBRARY_PATH"], "{folder}");
        }
    }

    #[test]
    fn only_the_users_own_library_folders_are_kept() {
        // What cargo makes of a user's value: its own entries in front, nothing added behind (the
        // macOS defaults are added only when the variable was unset).
        let cargo_entries = "/r/target/xtask/debug:/Users/dev/.rustup/toolchains/1.100.1-aarch64-apple-darwin/lib/rustlib/aarch64-apple-darwin/lib:/Users/dev/.rustup/toolchains/1.100.1-aarch64-apple-darwin/lib";
        for (users, kept) in [
            ("/opt/mine/lib", "/opt/mine/lib"),
            // A user may name a default folder on purpose: it stays, next to the other one.
            (
                "/opt/mine/lib:/usr/local/lib",
                "/opt/mine/lib:/usr/local/lib",
            ),
        ] {
            let value = format!("{cargo_entries}:{users}");
            let env = vars(&[
                ("HOME", "/Users/dev"),
                ("DYLD_FALLBACK_LIBRARY_PATH", &value),
            ]);
            assert_eq!(
                env_changes(&env),
                [(
                    OsString::from("DYLD_FALLBACK_LIBRARY_PATH"),
                    Some(OsString::from(kept))
                )],
                "{users}"
            );
        }
        // The macOS defaults are only cargo's when the variable is the fallback one.
        let env = vars(&[
            ("HOME", "/Users/dev"),
            ("LD_LIBRARY_PATH", "/usr/local/lib:/Users/dev/lib"),
        ]);
        assert_eq!(env_changes(&env), []);
    }

    #[test]
    fn a_missing_working_folder_is_not_reported_as_a_missing_program() {
        for result in [
            Cmd::new("/bin/echo")
                .current_dir("/nonexistent/folder")
                .run()
                .unwrap_err(),
            Cmd::new("/bin/echo")
                .current_dir("/etc/hosts")
                .capture()
                .unwrap_err(),
        ] {
            assert_eq!(result.code(), 1);
            let message = result.message().unwrap();
            assert!(
                message.starts_with("xtask: '/") && message.ends_with("' is not a folder"),
                "{message}"
            );
            assert!(!message.contains("command not found"));
        }
        assert_eq!(
            Cmd::new("/nonexistent/tool")
                .current_dir("/")
                .run()
                .unwrap_err()
                .code(),
            127
        );
    }

    /// `$(...)` leaves stdin alone: the program reads what this process was given. Run the test
    /// binary again as the child, with stdin fed from here.
    #[test]
    fn capture_passes_stdin_through() {
        if std::env::var_os("XTASK_STDIN_CHILD").is_some() {
            let text = Cmd::new("/bin/cat").capture().unwrap();
            println!("captured[{text}]");
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "run::tests::capture_passes_stdin_through",
                "--nocapture",
            ])
            .env("XTASK_STDIN_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"from stdin\n")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("captured[from stdin]"), "{text}");
    }

    #[test]
    fn a_reporter_hears_about_the_program_while_it_runs() {
        use std::sync::{Arc, Mutex};
        let log = Arc::new(Mutex::new(Vec::<u8>::new()));
        let reporter = Reporter::new(log.clone());
        let pid = Cmd::new("/bin/sh")
            .args(["-c", "echo $$"])
            .reporter(reporter.clone())
            .capture()
            .unwrap();
        assert_eq!(
            String::from_utf8(log.lock().unwrap().clone()).unwrap(),
            format!("child {pid}\ndone {pid}\n")
        );
        // A program that fails is reported done as well.
        log.lock().unwrap().clear();
        let _ = Cmd::new("/bin/sh")
            .args(["-c", "exit 4"])
            .reporter(reporter)
            .run();
        let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        assert!(
            text.starts_with("child ") && text.contains("\ndone "),
            "{text}"
        );
    }
}
