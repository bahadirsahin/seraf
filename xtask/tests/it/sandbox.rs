//! The test sandbox (design 1.4): a throwaway world for running scripts and commands.
//!
//! - The environment is cleared and rebuilt: `HOME` inside the sandbox, no global or system git
//!   configuration, only the `file` transport allowed, fixed git dates and identity, no ssh agent.
//! - `PATH` is one folder of the sandbox. It holds links to the tools a test asks for by name, but
//!   only tools on the `ALLOWED` list (no network tool, no `ssh`, no keychain access), and small
//!   `/bin/sh` fakes. A tool outside the list cannot be linked; a test that needs `gh` gets a fake.
//! - Scripts under test are copies inside the sandbox (`copy_from_repo`), and `{repo}` means that
//!   copy: a script finds its repository from its own path, so it can only reach the sandbox.
//! - Git cannot look above the sandbox: `GIT_CEILING_DIRECTORIES` is the root, and git never climbs
//!   into a ceiling folder, so from `work/` it finds `work/.git` or nothing. Before every run the harness
//!   checks that the repository's top level is inside the sandbox, and that every URL of every
//!   remote (fetch and push) is a folder inside the sandbox, and that git's own folders (`--git-dir`,
//!   `--git-common-dir`) are inside it too.
//! - What is logged: the calls to fakes (`calls.log`) and every committed ref update in `work` and
//!   `origin.git` (`ref-updates.log`, written by a `reference-transaction` hook, so a tag that is
//!   pushed and deleted again still shows). Real git calls are NOT logged, only their effects. So a
//!   check inside a script (a refusal, a comparison) is not proven by two sides ending alike: each
//!   check needs a case of its own that makes that check fail.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use xtask::scratch::Scratch;

/// The tools a sandbox may link. Anything that talks to the network, a login or the keychain is
/// missing on purpose (`gh`, `cosign`, `docker`, `curl`, `ssh`, `ssh-add`, `scp`, `security`,
/// `osascript`, `nc`, `wget`, ...). `ssh-keygen` only makes and checks keys and signatures.
pub const ALLOWED: &[&str] = &[
    "sh",
    "env",
    "bash",
    "git",
    "head",
    "tail",
    "cat",
    "sed",
    "awk",
    "grep",
    "tr",
    "cut",
    "mkdir",
    "rm",
    "ls",
    "dirname",
    "basename",
    "sleep",
    "tar",
    "gzip",
    "jq",
    "mktemp",
    "touch",
    "cp",
    "mv",
    "chmod",
    "date",
    "sort",
    "uniq",
    "wc",
    "diff",
    "readlink",
    "ssh-keygen",
    "find",
    "shasum",
    "comm",
    "sha256sum",
    "openssl",
    "printf",
    "true",
    "false",
    "test",
];

/// Linked into every sandbox: scripts start with `#!/usr/bin/env bash` or `#!/bin/sh`.
const ALWAYS: [&str; 2] = ["sh", "env"];

pub struct Sandbox {
    // Held for its Drop: removes the folder, even after a kill.
    _scratch: Scratch,
    root: PathBuf,
}

#[derive(Debug)]
pub struct Output {
    /// The exit code, or 128 plus the signal, as bash reports it.
    pub code: i32,
    /// What the program wrote, byte for byte.
    pub stdout_raw: Vec<u8>,
    pub stderr_raw: Vec<u8>,
    /// The same, for messages.
    pub stdout: String,
    pub stderr: String,
}

/// How a fake writes a call to `calls.log`: the name, the number of arguments and every argument,
/// with `\`, space, tab and newline escaped, so that no two different calls look alike.
#[must_use]
pub fn call_line(name: &str, args: &[&str]) -> String {
    let mut line = format!("{name} {}", args.len());
    for arg in args {
        line.push(' ');
        line.push_str(&escape_arg(arg));
    }
    line
}

/// How a fake that takes stdin writes it.
#[must_use]
pub fn stdin_line(name: &str, text: &str) -> String {
    format!("{name} stdin {}", escape_arg(text))
}

fn escape_arg(arg: &str) -> String {
    let mut out = String::new();
    for c in arg.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' ' => out.push_str("\\s"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

impl Sandbox {
    /// A sandbox whose `PATH` has `tools` (found on the host's `PATH`) and nothing else beyond `sh`
    /// and `env`.
    ///
    /// # Errors
    /// A tool is not on the `ALLOWED` list, or is missing. A missing tool is an error on purpose: a
    /// test that cannot run must not pass by skipping.
    pub fn try_new(tools: &[&str]) -> Result<Self, String> {
        let path = std::env::var_os("PATH").unwrap_or_default();
        Self::try_new_with_path(tools, &path)
    }

    /// As `try_new`, looking the tools up in `host_path` (a test can give it an empty one).
    ///
    /// # Errors
    /// As `try_new`.
    pub fn try_new_with_path(tools: &[&str], host_path: &std::ffi::OsStr) -> Result<Self, String> {
        for tool in tools {
            if !ALLOWED.contains(tool) {
                return Err(format!(
                    "'{tool}' is not on the list of tools a sandbox may link: use a fake"
                ));
            }
        }
        let scratch = Scratch::create(Path::new(crate::XTASK)).map_err(|e| e.to_string())?;
        let root = fs::canonicalize(scratch.path()).map_err(|e| e.to_string())?;
        for dir in ["home", "bin", "fakes", "tmp", "work"] {
            fs::create_dir(root.join(dir)).map_err(|e| e.to_string())?;
        }
        for tool in ALWAYS.iter().chain(tools) {
            let real = find_on_path(tool, host_path)
                .ok_or_else(|| format!("tool '{tool}' not found on PATH"))?;
            let link = root.join("bin").join(tool);
            if !link.exists() {
                symlink(&real, &link).map_err(|e| e.to_string())?;
            }
        }
        Ok(Self {
            _scratch: scratch,
            root,
        })
    }

    /// # Panics
    /// As `try_new` fails.
    #[must_use]
    pub fn new(tools: &[&str]) -> Self {
        Self::try_new(tools).unwrap_or_else(|e| panic!("sandbox: {e}"))
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The working repository (after `init_repo`) and the folder commands run in.
    #[must_use]
    pub fn work(&self) -> PathBuf {
        self.root.join("work")
    }

    /// `{root}`, `{work}` and `{repo}` in `text`. `{repo}` is the checkout inside the sandbox, which is
    /// `{work}`: scripts are copied there.
    #[must_use]
    pub fn expand(&self, text: &str) -> String {
        text.replace("{root}", &self.root.to_string_lossy())
            .replace("{work}", &self.work().to_string_lossy())
            .replace("{repo}", &self.work().to_string_lossy())
    }

    /// Copy a file of the real checkout (`rel`, a path relative to the repository root) to the same
    /// place in the sandbox's checkout, keeping its mode. The real file is only read.
    ///
    /// # Panics
    /// `rel` is absolute or has a `..`, or the file cannot be copied.
    pub fn copy_from_repo(&self, rel: &str) {
        let path = Path::new(rel);
        assert!(
            path.is_relative()
                && !path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir)),
            "bad path {rel:?}"
        );
        let target = self.work().join(path);
        fs::create_dir_all(target.parent().expect("a parent folder")).expect("make folders");
        fs::copy(crate::repo_root().join(path), &target)
            .unwrap_or_else(|e| panic!("copy {rel}: {e}"));
    }

    /// The whole environment of every command in the sandbox.
    #[must_use]
    pub fn env(&self) -> Vec<(String, String)> {
        let root = self.root.to_string_lossy();
        let pairs = [
            ("PATH", format!("{root}/bin")),
            ("HOME", format!("{root}/home")),
            ("TMPDIR", format!("{root}/tmp")),
            ("LC_ALL", "C".to_owned()),
            ("GIT_CONFIG_GLOBAL", "/dev/null".to_owned()),
            ("GIT_CONFIG_NOSYSTEM", "1".to_owned()),
            ("GIT_ALLOW_PROTOCOL", "file".to_owned()),
            (
                "GIT_CEILING_DIRECTORIES",
                match self.root.parent() {
                    Some(parent) => format!("{root}:{}", parent.display()),
                    None => root.to_string(),
                },
            ),
            ("SANDBOX_REFLOG", format!("{root}/ref-updates.log")),
            ("GIT_TERMINAL_PROMPT", "0".to_owned()),
            ("GIT_AUTHOR_NAME", "Test".to_owned()),
            ("GIT_AUTHOR_EMAIL", "test@example.invalid".to_owned()),
            ("GIT_COMMITTER_NAME", "Test".to_owned()),
            ("GIT_COMMITTER_EMAIL", "test@example.invalid".to_owned()),
            ("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z".to_owned()),
            ("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z".to_owned()),
            ("SANDBOX_CALLS", format!("{root}/calls.log")),
            ("SANDBOX_FAKES", format!("{root}/fakes")),
        ];
        pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
    }

    /// Run `argv` in `work()` with no stdin.
    ///
    /// # Panics
    /// See `exec_stdin`.
    #[must_use]
    pub fn exec(&self, argv: &[&str]) -> Output {
        self.exec_stdin(argv, "")
    }

    /// Run `argv` in `work()`, giving it `input` on stdin (nothing, when empty). A name without `/` is
    /// looked up in the sandbox's `bin`.
    ///
    /// # Panics
    /// The repository leaves the sandbox (see `check`), or the program cannot be started.
    #[must_use]
    pub fn exec_stdin(&self, argv: &[&str], input: &str) -> Output {
        if let Err(message) = self.check() {
            panic!("sandbox: refusing to run: {message}");
        }
        self.exec_unchecked(argv, input)
    }

    pub fn exec_unchecked(&self, argv: &[&str], input: &str) -> Output {
        let program = if argv[0].contains('/') {
            PathBuf::from(argv[0])
        } else {
            self.root.join("bin").join(argv[0])
        };
        let mut child = Command::new(&program)
            .args(&argv[1..])
            .env_clear()
            .envs(self.env())
            .current_dir(self.work())
            .stdin(if input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("sandbox: cannot start {}: {e}", program.display()));
        if let Some(mut stdin) = child.stdin.take() {
            // A program that does not read its input closes the pipe: not an error here.
            let _ = stdin.write_all(input.as_bytes());
        }
        let output = child.wait_with_output().expect("wait for the program");
        Output {
            code: exit_code(output.status),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            stdout_raw: output.stdout,
            stderr_raw: output.stderr,
        }
    }

    /// `git ARGS` in `work()`, which must succeed.
    ///
    /// # Panics
    /// git fails.
    pub fn git(&self, args: &[&str]) -> String {
        let mut command = vec!["git"];
        command.extend(args);
        let out = self.exec(&command);
        assert_eq!(out.code, 0, "git {args:?} failed: {}", out.stderr);
        out.stdout
    }

    /// Is `git` among the linked tools?
    #[must_use]
    pub fn has_git(&self) -> bool {
        self.root.join("bin/git").exists()
    }

    /// A bare `origin.git` inside the sandbox, and `work/` as a clone of it with one commit on `main`.
    /// Needs `git` among the tools.
    pub fn init_repo(&self) {
        let origin = self.root.join("origin.git");
        let origin = origin.to_string_lossy().into_owned();
        self.git(&["init", "--quiet", "--bare", "-b", "main", &origin]);
        self.git(&["init", "--quiet", "-b", "main", "."]);
        Self::install_ref_hook(&self.root.join("origin.git"), "origin");
        Self::install_ref_hook(&self.work().join(".git"), "work");
        self.git(&["remote", "add", "origin", &origin]);
        self.git(&["commit", "--quiet", "--allow-empty", "-m", "chore: start"]);
        self.git(&["push", "--quiet", "origin", "main"]);
    }

    /// A `reference-transaction` hook that logs every committed ref update of the repository at `git_dir`
    /// to `ref-updates.log`, whoever makes it (a push, `update-ref`, a tag, a delete).
    fn install_ref_hook(git_dir: &Path, label: &str) {
        let hooks = git_dir.join("hooks");
        fs::create_dir_all(&hooks).expect("hooks folder");
        let script = format!(
            "#!/bin/sh\n[ \"$1\" = committed ] || exit 0\nwhile read -r old new ref; do\n  printf '%s %s %s %s\\n' '{label}' \"$ref\" \"$old\" \"$new\" >> \"$SANDBOX_REFLOG\"\ndone\n"
        );
        let path = hooks.join("reference-transaction");
        write_program(&path, script.as_ref());
    }

    /// Everything the harness insists on before a run: see `check_toplevel` and `check_remotes`.
    ///
    /// # Errors
    /// The first problem found.
    pub fn check(&self) -> Result<(), String> {
        self.check_toplevel()?;
        self.check_git_dirs()?;
        self.check_remotes()
    }

    /// The repository git finds from `work()` has its top level inside the sandbox (or there is none).
    /// A script that found the real checkout, or a `core.worktree` that points out, is refused.
    ///
    /// # Errors
    /// The top level is somewhere else.
    pub fn check_toplevel(&self) -> Result<(), String> {
        if !self.has_git() {
            return Ok(());
        }
        let out = self.exec_unchecked(&["git", "rev-parse", "--show-toplevel"], "");
        if out.code != 0 {
            return Ok(()); // not in a repository: nothing to change
        }
        let top = out.stdout.trim_end_matches('\n');
        match fs::canonicalize(top) {
            Ok(top) if top.starts_with(&self.root) => Ok(()),
            _ => Err(format!(
                "the repository's top level '{top}' is outside the sandbox"
            )),
        }
    }

    /// Git's own folders, `--git-dir` and `--git-common-dir`, are inside the sandbox. A linked worktree
    /// of a repository elsewhere has its top level here but its objects, refs and configuration there.
    ///
    /// # Errors
    /// One of them is somewhere else.
    pub fn check_git_dirs(&self) -> Result<(), String> {
        if !self.has_git() {
            return Ok(());
        }
        let out = self.exec_unchecked(&["git", "rev-parse", "--git-dir", "--git-common-dir"], "");
        if out.code != 0 {
            return Ok(()); // not in a repository
        }
        for dir in out.stdout.lines() {
            match fs::canonicalize(self.work().join(dir)) {
                Ok(path) if path.starts_with(&self.root) => {}
                _ => return Err(format!("git folder '{dir}' is outside the sandbox")),
            }
        }
        Ok(())
    }

    /// Every URL of every remote, to fetch from and to push to, is a folder inside the sandbox.
    ///
    /// # Errors
    /// A URL is a network address, a folder elsewhere, or does not exist.
    pub fn check_remotes(&self) -> Result<(), String> {
        if !self.has_git() || !self.work().join(".git").exists() {
            return Ok(());
        }
        let remotes = self.exec_unchecked(&["git", "remote"], "");
        for remote in remotes.stdout.lines() {
            for flags in [&["--all"][..], &["--push", "--all"][..]] {
                let mut argv = vec!["git", "remote", "get-url"];
                argv.extend(flags);
                argv.push(remote);
                let out = self.exec_unchecked(&argv, "");
                if out.code != 0 {
                    return Err(format!("the URLs of remote '{remote}' cannot be read"));
                }
                for url in out.stdout.lines() {
                    let target = fs::canonicalize(self.work().join(url))
                        .map_err(|_| format!("origin '{url}' is not a folder in the sandbox"))?;
                    if !target.starts_with(&self.root) {
                        return Err(format!("origin '{url}' is outside the sandbox"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Install a fake `name` in `bin`. Each call is logged to `calls.log` as `call_line` shows and
    /// answered from `table`: the first row whose arguments are the same gives its stdout (with
    /// `\n`-style escapes) and exit code. Any other call exits 99.
    ///
    /// A call that is given input (`--input -`, `--password-stdin`, a pipe) needs `fake_with_stdin`:
    /// this fake exits 98 when its stdin has data, so the input cannot be missed.
    pub fn fake(&self, name: &str, table: &[(&[&str], i32, &str)]) {
        self.write_fake(name, table, false);
    }

    /// As `fake`, and the fake also reads stdin to the end and logs it as `stdin_line` shows.
    pub fn fake_with_stdin(&self, name: &str, table: &[(&[&str], i32, &str)]) {
        self.write_fake(name, table, true);
    }

    fn write_fake(&self, name: &str, table: &[(&[&str], i32, &str)], stdin: bool) {
        assert!(
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "bad fake name {name:?}"
        );
        let mut rows = String::new();
        for (args, code, stdout) in table {
            assert!(!stdout.contains(['\t', '\n']), "write a newline as \\n");
            let key = call_line("", args);
            writeln!(rows, "{}\t{code}\t{stdout}", key.trim_start()).expect("write to a string");
        }
        fs::write(self.root.join("fakes").join(format!("{name}.tsv")), rows).expect("write table");
        self.install(name, &format!("{FAKE_HEAD}{FAKE_TABLE}"), stdin);
    }

    /// A fake that logs its call as `fake` does and then runs `body` (`/bin/sh` code), for a tool that
    /// has to change files, like `release-plz`. `$SANDBOX_FAKES` is the folder for its settings.
    pub fn fake_script(&self, name: &str, body: &str) {
        self.install(name, &format!("{FAKE_HEAD}{body}\n"), false);
    }

    /// Install `script` (with `@NAME@` and `@STDIN@` filled in) as `name` in `bin`.
    fn install(&self, name: &str, script: &str, stdin: bool) {
        assert!(
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "bad fake name {name:?}"
        );
        let (shebang, rest) = script
            .split_once('\n')
            .expect("a fake is a script of several lines");
        assert_eq!(shebang, "#!/bin/sh", "a fake is a /bin/sh script");
        // The same guard in every fake, whoever wrote it.
        let script = format!("{shebang}\n{FAKE_GUARD}{rest}")
            .replace("@NAME@", name)
            .replace("@STDIN@", if stdin { "1" } else { "0" });
        let path = self.root.join("bin").join(name);
        let _ = fs::remove_file(&path);
        write_program(&path, script.as_ref());
    }

    /// Install `script` as `name` in `bin`, as it is (a fake that logs in its own way).
    pub fn install_script(&self, name: &str, script: &str) {
        self.install(name, script, false);
    }

    /// The calls to fakes so far, in order, one `call_line` (or `stdin_line`) each.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        match fs::read(self.root.join("calls.log")) {
            Ok(bytes) => bytes
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .map(lossless)
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("sandbox: cannot read calls.log: {error}"),
        }
    }
}

/// Text for bytes that need not be UTF-8, without losing any: a byte that is not part of a valid
/// character becomes `\xNN`. Backslashes in what a fake logs are always doubled, so this cannot be
/// confused with logged text.
fn lossless(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                out.push_str(text);
                break;
            }
            Err(error) => {
                let (good, bad) = rest.split_at(error.valid_up_to());
                out.push_str(std::str::from_utf8(good).expect("valid up to here"));
                let invalid = error.error_len().unwrap_or(bad.len());
                for byte in &bad[..invalid] {
                    write!(out, "\\x{byte:02x}").expect("write to a string");
                }
                rest = &bad[invalid..];
            }
        }
    }
    out
}

/// The start of every fake: a fake that ends up calling itself (a fake `sed` that runs `sed`, found
/// again on the sandbox's `PATH`) would start processes until the machine is full. The depth is
/// counted in the environment; above 20 the call ends.
const FAKE_GUARD: &str = r#"SANDBOX_FAKE_DEPTH=$(( ${SANDBOX_FAKE_DEPTH:-0} + 1 )); export SANDBOX_FAKE_DEPTH
if [ "$SANDBOX_FAKE_DEPTH" -gt 20 ]; then echo "fake @NAME@: calls itself" >&2; exit 97; fi
"#;

/// Write an executable file, through a process of its own. On Linux a program cannot be started while
/// any process has it open for writing, and a test that runs at the same time passes every open file on
/// to the programs it starts, for a moment. So this process never opens a program for writing.
///
/// # Panics
/// The file cannot be written.
pub fn write_program(path: &Path, content: &[u8]) {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .spawn()
        .expect("start sh");
    child
        .stdin
        .take()
        .expect("stdin of sh")
        .write_all(content)
        .expect("write a program");
    assert!(
        child.wait().expect("wait for sh").success(),
        "cannot write {}",
        path.display()
    );
}

/// The fake. Pure `/bin/sh`: it needs no tool from the sandbox's `bin`. The first part logs the call;
/// what follows answers it.
const FAKE_HEAD: &str = r#"#!/bin/sh
# Fake @NAME@: log the call, answer from the table.
nl='
'
tab="$(printf '\t')"
esc() {
  s="$1"; o=""
  while [ -n "$s" ]; do
    rest="${s#?}"; c="${s%"$rest"}"
    case "$c" in
      '\') o="$o\\\\" ;;
      ' ') o="$o\\s" ;;
      "$tab") o="$o\\t" ;;
      "$nl") o="$o\\n" ;;
      *) o="$o$c" ;;
    esac
    s="$rest"
  done
  ESC="$o"
}
key="$#"
for a in "$@"; do esc "$a"; key="$key $ESC"; done
printf '%s %s\n' '@NAME@' "$key" >> "$SANDBOX_CALLS"
if [ @STDIN@ = 0 ] && [ ! -t 0 ]; then
  IFS= read -r line; rc=$?
  if [ "$rc" -eq 0 ] || [ -n "$line" ]; then
    echo "fake @NAME@: input on stdin: use fake_with_stdin" >&2
    exit 98
  fi
fi
if [ @STDIN@ = 1 ]; then
  data=""; line=""
  while IFS= read -r line; do data="$data$line$nl"; line=""; done
  data="$data$line"
  esc "$data"
  printf '%s stdin %s\n' '@NAME@' "$ESC" >> "$SANDBOX_CALLS"
fi
"#;

/// The answer of a fake that has a table.
const FAKE_TABLE: &str = r#"while IFS="$tab" read -r want code out; do
  if [ "$want" = "$key" ]; then printf '%b' "$out"; exit "$code"; fi
done < "$SANDBOX_FAKES/@NAME@.tsv"
echo "fake @NAME@: unexpected call: $key" >&2
exit 99
"#;

fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(-1)
}

fn find_on_host_path(tool: &str) -> Option<PathBuf> {
    find_on_path(tool, &std::env::var_os("PATH")?)
}

fn find_on_path(tool: &str, path: &std::ffi::OsStr) -> Option<PathBuf> {
    std::env::split_paths(path)
        .map(|dir| dir.join(tool))
        .find(|p| p.is_file() && fs::metadata(p).is_ok_and(|m| m.permissions().mode() & 0o111 != 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_environment_is_exactly_the_sandbox_one() {
        let sandbox = Sandbox::new(&[]);
        let out = sandbox.exec(&["env"]);
        assert_eq!(out.code, 0, "{}", out.stderr);
        let mut seen: Vec<&str> = out
            .stdout
            .lines()
            .filter_map(|l| l.split('=').next())
            .collect();
        seen.sort_unstable();
        let mut want: Vec<String> = sandbox.env().into_iter().map(|(k, _)| k).collect();
        want.sort();
        seen.retain(|k| !matches!(*k, "_" | "PWD" | "OLDPWD" | "SHLVL"));
        assert_eq!(seen, want);
        assert!(
            out.stdout
                .contains(&format!("HOME={}/home\n", sandbox.root().display()))
        );
        assert!(!out.stdout.contains("GH_TOKEN") && !out.stdout.contains("SSH_AUTH_SOCK"));
    }

    #[test]
    fn the_real_network_tools_cannot_be_reached_by_name() {
        let sandbox = Sandbox::new(&[]);
        let out = sandbox.exec(&[
            "sh",
            "-c",
            "for t in gh cosign docker curl wget ssh ssh-add scp security osascript nc; do command -v \"$t\" && echo \"FOUND $t\"; done; true",
        ]);
        assert_eq!(out.code, 0);
        assert_eq!(out.stdout, "", "found a real tool: {}", out.stdout);
    }

    #[test]
    fn only_listed_tools_can_be_linked() {
        for tool in [
            "gh",
            "cosign",
            "docker",
            "curl",
            "wget",
            "ssh",
            "ssh-add",
            "ssh-agent",
            "scp",
            "sftp",
            "security",
            "osascript",
            "nc",
            "ftp",
            "python3",
            "perl",
            "open",
            "sudo",
            "a/b",
            "",
        ] {
            let err = Sandbox::try_new(&[tool])
                .err()
                .unwrap_or_else(|| panic!("{tool:?} was linked"));
            assert!(err.contains("not on the list"), "{err}");
        }
        for &tool in ALLOWED {
            assert!(!tool.contains("ssh") || tool == "ssh-keygen");
        }
    }

    #[test]
    fn a_missing_tool_fails_instead_of_skipping() {
        let err = Sandbox::try_new_with_path(&["git"], std::ffi::OsStr::new(""))
            .err()
            .expect("must fail");
        assert!(err.contains("not found"), "{err}");
    }

    #[test]
    fn the_sandbox_folder_is_private() {
        let sandbox = Sandbox::new(&[]);
        let mode = fs::metadata(sandbox.root()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn the_folder_is_removed_when_the_sandbox_is_dropped() {
        let sandbox = Sandbox::new(&[]);
        let root = sandbox.root().to_path_buf();
        assert!(root.exists());
        drop(sandbox);
        assert!(!root.exists());
    }

    #[test]
    fn a_fake_logs_every_call_and_answers_from_its_table() {
        let sandbox = Sandbox::new(&[]);
        sandbox.fake(
            "gh",
            &[
                (&["api", "repos/x/y"], 0, "{\"ok\":true}\\n"),
                (&["auth", "status"], 1, ""),
            ],
        );
        let found = sandbox.exec(&["sh", "-c", "command -v gh"]);
        assert_eq!(
            found.stdout.trim_end(),
            format!("{}/bin/gh", sandbox.root().display())
        );

        let ok = sandbox.exec(&["gh", "api", "repos/x/y"]);
        assert_eq!((ok.code, ok.stdout.as_str()), (0, "{\"ok\":true}\n"));
        assert_eq!(sandbox.exec(&["gh", "auth", "status"]).code, 1);
        let unknown = sandbox.exec(&["gh", "pr", "merge", "1"]);
        assert_eq!(unknown.code, 99);
        assert_eq!(unknown.stderr, "fake gh: unexpected call: 3 pr merge 1\n");
        assert_eq!(
            sandbox.calls(),
            ["gh 2 api repos/x/y", "gh 2 auth status", "gh 3 pr merge 1"]
        );
    }

    #[test]
    fn a_fake_that_calls_itself_is_stopped() {
        let sandbox = Sandbox::new(&[]);
        // Every kind of fake: one that calls the fake of the same name again.
        sandbox.fake("one", &[(&["x"], 0, "")]);
        sandbox.fake_with_stdin("two", &[(&["x"], 0, "")]);
        sandbox.fake_script("three", "three \"$@\"");
        sandbox.install_script("four", "#!/bin/sh\nfour \"$@\"\n");
        for name in ["three", "four"] {
            let out = sandbox.exec(&[name, "x"]);
            assert_eq!(out.code, 97, "{name}: {}", out.stderr);
            assert!(
                out.stderr
                    .ends_with(&format!("fake {name}: calls itself\n")),
                "{}",
                out.stderr
            );
        }
        // A table fake that is called by a chain of 21 fakes of its own kind.
        let depth = sandbox.exec(&["env", "SANDBOX_FAKE_DEPTH=20", "one", "x"]);
        assert_eq!(depth.code, 97, "{}", depth.stderr);
        assert_eq!(depth.stderr, "fake one: calls itself\n");
        let depth = sandbox.exec(&["env", "SANDBOX_FAKE_DEPTH=20", "two", "x"]);
        assert_eq!(depth.code, 97, "{}", depth.stderr);
        // At 19 it still answers.
        assert_eq!(
            sandbox
                .exec(&["env", "SANDBOX_FAKE_DEPTH=19", "one", "x"])
                .code,
            0
        );
    }

    #[test]
    fn a_fake_keeps_argument_boundaries() {
        let sandbox = Sandbox::new(&[]);
        let tricky: [&[&str]; 8] = [
            &["a b"],
            &["a", "b"],
            &["a\nb"],
            &["a", "\nb"],
            &["a\tb"],
            &["a\\sb"],
            &["", "x"],
            &["x", ""],
        ];
        sandbox.fake("t", &tricky.map(|args| (args, 0, "")));
        for args in tricky {
            let mut argv = vec!["t"];
            argv.extend(args);
            assert_eq!(sandbox.exec(&argv).code, 0, "{args:?}");
        }
        let calls = sandbox.calls();
        assert_eq!(
            calls.len(),
            tricky.len(),
            "a newline in an argument must not make two calls"
        );
        for (call, args) in calls.iter().zip(tricky) {
            assert_eq!(call, &call_line("t", args));
        }
        let distinct: std::collections::BTreeSet<_> = calls.iter().collect();
        assert_eq!(
            distinct.len(),
            tricky.len(),
            "two different calls were logged alike: {calls:?}"
        );
        // A call is answered only for exactly its arguments.
        assert_eq!(sandbox.exec(&["t", "a", "b", "c"]).code, 99);
        assert_eq!(sandbox.exec(&["t"]).code, 99);
    }

    #[test]
    fn a_fake_records_stdin() {
        let sandbox = Sandbox::new(&[]);
        sandbox.fake_with_stdin("cosign", &[(&["verify"], 0, "")]);
        sandbox.fake("plain", &[(&[], 0, "")]);
        let input = "line one\n  two\twith tab\\and slash\nno newline at the end";
        assert_eq!(sandbox.exec_stdin(&["cosign", "verify"], input).code, 0);
        assert_eq!(sandbox.exec_stdin(&["cosign", "verify"], "x\n").code, 0);
        assert_eq!(sandbox.exec_stdin(&["cosign", "verify"], "x").code, 0);
        assert_eq!(sandbox.exec(&["plain"]).code, 0);
        assert_eq!(
            sandbox.calls(),
            [
                call_line("cosign", &["verify"]),
                stdin_line("cosign", input),
                call_line("cosign", &["verify"]),
                stdin_line("cosign", "x\n"),
                call_line("cosign", &["verify"]),
                stdin_line("cosign", "x"),
                call_line("plain", &[]),
            ]
        );
        assert_ne!(stdin_line("cosign", "x\n"), stdin_line("cosign", "x"));
    }

    #[test]
    fn origin_is_a_bare_repository_inside_the_sandbox() {
        let sandbox = Sandbox::new(&["git"]);
        sandbox.init_repo();
        assert_eq!(sandbox.check(), Ok(()));
        let url = sandbox.git(&["remote", "get-url", "origin"]);
        assert_eq!(
            url.trim_end(),
            format!("{}/origin.git", sandbox.root().display())
        );
        let line = sandbox.git(&["ls-remote", "origin", "refs/heads/main"]);
        assert_eq!(line.split('\t').next().unwrap().len(), 40);
    }

    #[test]
    fn an_origin_outside_the_sandbox_is_refused() {
        let sandbox = Sandbox::new(&["git"]);
        sandbox.init_repo();
        for url in [
            "https://github.com/example/repo.git",
            "git@github.com:example/repo.git",
            "/usr",
            "../..",
            "/nonexistent/place.git",
        ] {
            sandbox.exec_unchecked(&["git", "remote", "set-url", "origin", url], "");
            let err = sandbox.check().expect_err(url);
            assert!(err.contains("origin"), "{err}");
        }
    }

    #[test]
    fn every_url_of_every_remote_is_checked_for_fetch_and_push() {
        let sandbox = Sandbox::new(&["git"]);
        sandbox.init_repo();
        let inside = format!("{}/origin.git", sandbox.root().display());
        let set = |args: &[&str]| {
            let mut argv = vec!["git", "remote"];
            argv.extend(args);
            let out = sandbox.exec_unchecked(&argv, "");
            assert_eq!(out.code, 0, "{args:?}: {}", out.stderr);
        };
        // A second URL on origin.
        set(&[
            "set-url",
            "--add",
            "origin",
            "https://github.com/example/second.git",
        ]);
        assert!(sandbox.check().is_err(), "second fetch URL");
        set(&["set-url", "--delete", "origin", "github"]);
        assert_eq!(sandbox.check(), Ok(()));
        // A push URL elsewhere.
        set(&[
            "set-url",
            "--push",
            "origin",
            "https://github.com/example/push.git",
        ]);
        assert!(sandbox.check().is_err(), "push URL");
        set(&["set-url", "--push", "origin", &inside]);
        assert_eq!(sandbox.check(), Ok(()));
        // Another remote.
        set(&["add", "upstream", "https://github.com/example/up.git"]);
        let err = sandbox.check().unwrap_err();
        assert!(err.contains("github.com/example/up.git"), "{err}");
        set(&["remove", "upstream"]);
        assert_eq!(sandbox.check(), Ok(()));
    }

    #[test]
    #[should_panic(expected = "refusing to run: origin 'https://github.com/example/repo.git'")]
    fn nothing_runs_while_origin_is_outside() {
        let sandbox = Sandbox::new(&["git"]);
        sandbox.init_repo();
        sandbox.git(&[
            "remote",
            "set-url",
            "origin",
            "https://github.com/example/repo.git",
        ]);
        let _ = sandbox.exec(&["env"]);
    }

    #[test]
    fn git_cannot_use_the_network_transports() {
        let sandbox = Sandbox::new(&["git"]);
        sandbox.init_repo();
        let out = sandbox.exec(&["git", "ls-remote", "https://example.invalid/x.git"]);
        assert_ne!(out.code, 0);
        assert!(out.stderr.contains("not allowed"), "{}", out.stderr);
    }

    // ---- the sandbox cannot reach the real checkout --------------------------------------------

    #[test]
    fn scripts_are_copies_and_repo_means_the_copy() {
        let sandbox = Sandbox::new(&["bash", "head"]);
        sandbox.copy_from_repo("scripts/check-commit-msg.sh");
        let copy = sandbox.work().join("scripts/check-commit-msg.sh");
        assert!(copy.is_file());
        assert_eq!(
            fs::metadata(&copy).unwrap().permissions().mode() & 0o111,
            0o111
        );
        assert_eq!(sandbox.expand("{repo}/x"), sandbox.expand("{work}/x"));
        assert!(
            !sandbox
                .expand("{repo}")
                .contains(crate::repo_root().to_str().unwrap())
        );
    }

    /// A stand-in for a release script: it finds its repository from its own path (the way the old
    /// `release-tag.sh` did) and tags it. The sandbox runs the copy, so only the sandbox's
    /// repository gets the tag; the real checkout is only read, to show it stays unchanged.
    #[test]
    fn a_script_that_finds_its_repo_from_its_path_tags_only_the_sandbox() {
        let sandbox = Sandbox::new(&["bash", "git", "dirname"]);
        sandbox.init_repo();
        let script = sandbox.work().join("scripts/tag-here.sh");
        fs::create_dir_all(script.parent().unwrap()).unwrap();
        write_program(&script, "#!/usr/bin/env bash\nset -euo pipefail\ncd \"$(dirname \"$0\")/..\"\ngit tag -a sandbox-only-tag -m x\n".as_ref());

        let real_tags = real_repo_tags();
        let out = sandbox.exec(&[&sandbox.expand("{repo}/scripts/tag-here.sh")]);
        assert_eq!(out.code, 0, "{}", out.stderr);
        assert_eq!(sandbox.git(&["tag", "-l"]).trim_end(), "sandbox-only-tag");
        assert_eq!(real_repo_tags(), real_tags, "the real repository changed");
        assert!(!real_tags.contains("sandbox-only-tag"));
    }

    fn real_repo_tags() -> String {
        let out = Command::new("git")
            .args(["tag", "-l"])
            .current_dir(crate::repo_root())
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    }

    #[test]
    fn git_cannot_find_a_repository_above_the_sandbox() {
        // The sandbox sits in a temp folder; put a repository around it to see the ceiling work: the
        // real checkout is the natural one, but a scratch repository is enough and is never the real one.
        let outer = Scratch::create(Path::new(crate::XTASK)).unwrap();
        let git = find_on_host_path("git").unwrap();
        let run = |dir: &Path, args: &[&str]| {
            Command::new(&git)
                .args(args)
                .current_dir(dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .unwrap()
        };
        assert!(
            run(outer.path(), &["init", "--quiet", "."])
                .status
                .success()
        );
        // A sandbox-like folder inside it, with the ceiling set as the sandbox sets it.
        let inner = outer.path().join("inner");
        fs::create_dir(&inner).unwrap();
        let without = Command::new(&git)
            .args(["rev-parse", "--show-toplevel"])
            .current_dir(&inner)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(
            without.status.success(),
            "the outer repository must be visible without a ceiling"
        );
        let with = Command::new(&git)
            .args(["rev-parse", "--show-toplevel"])
            .current_dir(&inner)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env(
                "GIT_CEILING_DIRECTORIES",
                fs::canonicalize(outer.path()).unwrap(),
            )
            .output()
            .unwrap();
        assert!(!with.status.success(), "git looked above the ceiling");
        // And the sandbox itself sets that ceiling to its own root.
        let sandbox = Sandbox::new(&["git"]);
        let root = sandbox.root().to_string_lossy().into_owned();
        let parent = sandbox
            .root()
            .parent()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(sandbox.env().contains(&(
            "GIT_CEILING_DIRECTORIES".to_owned(),
            format!("{root}:{parent}")
        )));
        let out = sandbox.exec(&["git", "rev-parse", "--show-toplevel"]);
        assert_ne!(out.code, 0, "no repository exists yet: {}", out.stdout);
    }

    #[test]
    fn a_repository_that_points_out_of_the_sandbox_is_refused() {
        let sandbox = Sandbox::new(&["git"]);
        sandbox.init_repo();
        assert_eq!(sandbox.check_toplevel(), Ok(()));
        let outside = Scratch::create(Path::new(crate::XTASK)).unwrap();
        let outside_path = fs::canonicalize(outside.path()).unwrap();
        sandbox.exec_unchecked(
            &[
                "git",
                "config",
                "core.worktree",
                &outside_path.to_string_lossy(),
            ],
            "",
        );
        let err = sandbox.check_toplevel().unwrap_err();
        assert!(err.contains("outside the sandbox"), "{err}");
        assert!(sandbox.check().is_err());
    }

    #[test]
    fn no_configuration_or_signing_key_from_outside_is_picked_up() {
        let sandbox = Sandbox::new(&["git"]);
        sandbox.init_repo();
        let listing = sandbox.git(&["config", "--list", "--show-origin"]);
        let root = sandbox.root().to_string_lossy().into_owned();
        for line in listing.lines() {
            let origin = line.split('\t').next().unwrap();
            let file = origin.strip_prefix("file:").unwrap_or(origin);
            assert!(
                file.starts_with(&root)
                    || file.starts_with(".git/") // relative to work/, where the command ran
                    || file == "/dev/null"
                    || origin.starts_with("command line"),
                "a setting comes from outside the sandbox: {line}"
            );
        }
        for key in [
            "user.signingkey",
            "gpg.format",
            "gpg.ssh.program",
            "commit.gpgsign",
            "tag.gpgsign",
        ] {
            let out = sandbox.exec(&["git", "config", "--get", key]);
            assert_eq!(out.code, 1, "{key} is set: {}", out.stdout);
        }
        // No agent to sign with, and no ssh program to ask one.
        let out = sandbox.exec(&["env"]);
        assert!(!out.stdout.contains("SSH_AUTH_SOCK") && !out.stdout.contains("GIT_SSH"));
        let out = sandbox.exec(&["sh", "-c", "command -v ssh ssh-add ssh-agent"]);
        assert_eq!(out.stdout, "");
    }

    #[test]
    fn a_fake_log_with_bytes_that_are_not_utf8_is_still_read() {
        let sandbox = Sandbox::new(&[]);
        sandbox.fake("t", &[]);
        // Two arguments that differ only in invalid bytes would both read as U+FFFD.
        let out = sandbox.exec(&[
            "sh",
            "-c",
            "t \"$(printf 'a\\377')\"; t \"$(printf 'a\\376')\"; t ok",
        ]);
        assert_eq!(out.code, 99);
        let calls = sandbox.calls();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(calls[0], "t 1 a\\xff");
        assert_eq!(calls[1], "t 1 a\\xfe");
        assert_eq!(calls[2], "t 1 ok");
    }

    #[test]
    #[should_panic(expected = "cannot read calls.log")]
    fn a_log_that_cannot_be_read_is_an_error_not_no_calls() {
        let sandbox = Sandbox::new(&[]);
        fs::create_dir(sandbox.root().join("calls.log")).unwrap();
        let _ = sandbox.calls();
    }

    #[test]
    fn every_ref_update_is_logged_even_when_it_is_undone() {
        let sandbox = Sandbox::new(&["git"]);
        sandbox.init_repo();
        let before = fs::read_to_string(sandbox.root().join("ref-updates.log")).unwrap();
        assert!(before.contains("origin refs/heads/main "), "{before}");
        assert!(before.contains("work refs/heads/main "), "{before}");
        sandbox.git(&["tag", "-a", "v1", "-m", "x"]);
        sandbox.git(&["push", "-q", "origin", "v1"]);
        sandbox.git(&["push", "-q", "origin", ":refs/tags/v1"]);
        sandbox.git(&["tag", "-d", "v1"]);
        sandbox.git(&[
            "--git-dir=../origin.git",
            "update-ref",
            "refs/tags/direct",
            "HEAD",
        ]);
        sandbox.git(&[
            "--git-dir=../origin.git",
            "update-ref",
            "-d",
            "refs/tags/direct",
        ]);
        let after = fs::read_to_string(sandbox.root().join("ref-updates.log")).unwrap();
        let new: Vec<&str> = after[before.len()..].lines().collect();
        let zero = "0".repeat(40);
        assert!(
            new.iter()
                .any(|l| l.starts_with("work refs/tags/v1 ") && l.contains(&zero)),
            "{new:?}"
        );
        assert!(
            new.iter()
                .any(|l| l.starts_with("origin refs/tags/v1 ") && l.ends_with(&zero)),
            "{new:?}"
        );
        assert!(
            new.iter()
                .any(|l| l.starts_with("origin refs/tags/direct ") && !l.ends_with(&zero)),
            "{new:?}"
        );
        assert!(
            new.iter()
                .any(|l| l.starts_with("origin refs/tags/direct ") && l.ends_with(&zero)),
            "{new:?}"
        );
        // Nothing is left at the end.
        assert_eq!(sandbox.git(&["--git-dir=../origin.git", "tag", "-l"]), "");
    }

    #[test]
    fn a_git_folder_outside_the_sandbox_is_refused() {
        // A linked worktree: its top level is in the sandbox, its git folders are in another repository.
        let outer = Scratch::create(Path::new(crate::XTASK)).unwrap();
        let outer_path = fs::canonicalize(outer.path()).unwrap();
        let git = find_on_host_path("git").unwrap();
        let sandbox = Sandbox::new(&["git"]);
        let env: Vec<(String, String)> = sandbox
            .env()
            .into_iter()
            .filter(|(k, _)| k != "GIT_CEILING_DIRECTORIES")
            .collect();
        let run = |dir: &Path, args: &[&str]| {
            let out = Command::new(&git)
                .args(args)
                .current_dir(dir)
                .env_clear()
                .envs(env.clone())
                .env("PATH", std::env::var_os("PATH").unwrap())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&outer_path, &["init", "--quiet", "-b", "main", "."]);
        run(
            &outer_path,
            &["commit", "--quiet", "--allow-empty", "-m", "outer"],
        );
        run(
            &outer_path,
            &[
                "worktree",
                "add",
                "--quiet",
                "--detach",
                &sandbox.work().to_string_lossy(),
            ],
        );
        assert_eq!(sandbox.check_toplevel(), Ok(()), "the top level is inside");
        let err = sandbox.check_git_dirs().unwrap_err();
        assert!(err.contains("outside the sandbox"), "{err}");
        assert!(sandbox.check().is_err());
    }

    #[test]
    fn a_plain_fake_refuses_input_it_would_not_log() {
        let sandbox = Sandbox::new(&[]);
        sandbox.fake("plain", &[(&["--input", "-"], 0, "")]);
        sandbox.fake_with_stdin("logging", &[(&["--input", "-"], 0, "")]);
        assert_eq!(
            sandbox.exec(&["plain", "--input", "-"]).code,
            0,
            "no input is fine"
        );
        let out = sandbox.exec_stdin(&["plain", "--input", "-"], "secret");
        assert_eq!(out.code, 98);
        assert!(out.stderr.contains("use fake_with_stdin"), "{}", out.stderr);
        assert_eq!(
            sandbox
                .exec_stdin(&["plain", "--input", "-"], "no newline")
                .code,
            98
        );
        assert_eq!(
            sandbox
                .exec_stdin(&["logging", "--input", "-"], "secret")
                .code,
            0
        );
    }
}
