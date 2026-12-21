//! `seraf`: the Seraf CLI used on CI runners (ADRs 0010, 0017 and 0019).
//!
//! It reads variables from `serafd` over mutual TLS. This build has `enroll`, `renew`,
//! `unenroll`, the read commands `get`, `ls` and `status`, `run` and `export` (values into
//! a command's environment, or to standard output), and `ui` (the tunnel to the admin UI).
//!
//! * [`cli`] and [`commands`]: the command line and what each command does. A new command
//!   is one variant of [`cli::Command`] and one arm of [`commands::dispatch`].
//! * [`config`], [`credentials`] and [`context`]: `client.toml`, the key and certificate
//!   of this machine, and finding the repository and environment.
//! * [`input`], [`answer`] and [`files`]: reading the token, checking the server's answer
//!   to `Enroll` and `Renew`, and writing the files atomically under a lock.
//! * [`tls`], [`client`] and [`session`]: the connection to the server.
//! * [`messages`] and [`exit`]: what is printed on failure and the exit code that goes
//!   with it. [`output`]: where values go.
//! * [`ui`]: `seraf ui`, the ssh tunnel to the admin UI (ADR 0020). It needs no credentials.
//! * [`harden`]: no core dumps and no ptrace, before anything else happens.
//! * [`runfiles`] and [`interrupt`]: the private directory for the files of `seraf run` with
//!   File values, and the signal handling of `run` and `get --to-file` (ADR 0026).
//!
//! Values never go in an argument. They are written to standard output, from zeroizing
//! buffers, or, with `get --to-file`, to one file that [`tofile`] creates with mode 0600
//! (ADR 0026); [`value`] knows the formats of values and decodes File values.

// `assert_eq!` prints both sides when it fails. These tests handle values and messages, so
// they compare with `assert!(a == b)` and fixed texts.
#![cfg_attr(test, allow(clippy::manual_assert_eq, clippy::assert_is_empty))]

pub mod answer;
pub mod cli;
pub mod client;
pub mod commands;
pub mod config;
pub mod context;
pub mod credentials;
pub mod env;
pub mod exit;
pub mod files;
pub mod github;
pub mod harden;
pub mod input;
pub mod interrupt;
pub mod messages;
pub mod output;
pub mod runfiles;
pub mod session;
pub mod signin;
#[cfg(test)]
mod testing;
pub mod tls;
pub mod tofile;
pub mod token;
pub mod trust;
#[cfg(unix)]
pub mod ui;
pub mod value;

use std::ffi::OsString;
use std::io::Write;

use clap::Parser;
use clap::error::ErrorKind;
use rustls_pki_types::UnixTime;

pub use client::RetryPolicy;
pub use env::Env;
pub use harden::harden_process;
pub use input::Input;
pub use output::{Memory, Output, Stdout};

use cli::Cli;
use commands::Ctx;

/// How a run is set up. The defaults are the real thing; tests change them.
#[derive(Clone, Debug)]
pub struct Options {
    /// How failures to connect are retried.
    pub retry: RetryPolicy,
    /// The time to check certificates against; the system clock if `None`.
    pub now: Option<UnixTime>,
    /// Whether CI platform presets are used to find the context.
    pub detect: bool,
    /// Where `seraf enroll` reads the token from.
    pub input: Input,
    /// Makes the step with this number fail while files are written, as if the machine
    /// had crashed there. For tests of crash safety.
    pub fail_write_at: Option<usize>,
    /// Tests only: where the request to GitHub goes and what it trusts. The finished
    /// program has no such switch.
    #[cfg(test)]
    pub(crate) github: Option<GithubTest>,
    /// Tests only: other timings for the retry after `issuer-unavailable`.
    #[cfg(test)]
    pub(crate) issuer_retry: Option<client::IssuerRetry>,
}

/// The mock GitHub of a test: where TCP goes, the one root added, and the time limits.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct GithubTest {
    pub addr: std::net::SocketAddr,
    pub root: rustls_pki_types::CertificateDer<'static>,
    pub limits: github::Limits,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            retry: RetryPolicy::default(),
            now: None,
            detect: true,
            input: Input::Process,
            fail_write_at: None,
            #[cfg(test)]
            github: None,
            #[cfg(test)]
            issuer_retry: None,
        }
    }
}

impl Options {
    /// The time to use.
    #[must_use]
    pub fn now(&self) -> UnixTime {
        self.now.unwrap_or_else(UnixTime::now)
    }
}

/// Hides job tokens only. Failures keep their own words about enrollment tokens (they name
/// the prefix `seraf_enr_`), but a job token must never reach a log.
fn redact_job_tokens(text: &str) -> String {
    messages::cut_tokens(text, false)
}

/// The text of a usage error. A usage error repeats the argument it did not understand,
/// and a token must never be repeated: it would reach a terminal scrollback or a CI log.
/// So an argument that `enroll` does not know is not shown at all, and a token anywhere
/// else is cut out.
fn usage_text(error: &clap::Error, enrolling: bool) -> String {
    if enrolling
        && matches!(
            error.kind(),
            ErrorKind::UnknownArgument | ErrorKind::TooManyValues | ErrorKind::InvalidSubcommand
        )
    {
        return "error: an argument of `seraf enroll` was not understood, and it is not shown in case it is a token: a token on the command line is visible to other users and stays in shell history, so type it when asked, or pipe it in with --token-stdin\n\nFor more information, try '--help'.\n".to_owned();
    }
    messages::cut_tokens_in_quotes(&error.render().to_string())
}

/// Runs `seraf` with `args` (the first is the program name) and returns the exit code.
///
/// Results go to `out`, messages to `err`. Usage errors exit 64.
pub fn run<I, T>(
    args: I,
    env: &Env,
    out: &mut dyn Output,
    err: &mut dyn Write,
    options: &Options,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(e) => {
            let text = usage_text(&e, args.iter().any(|a| a == "enroll"));
            return if matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                match out.write_all(text.as_bytes()) {
                    Ok(()) => exit::OK,
                    Err(_) => exit::ERROR,
                }
            } else {
                let _ = write!(err, "{text}");
                exit::USAGE
            };
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = writeln!(
                err,
                "seraf: cannot start the async runtime: {e}: check the limits on threads and file descriptors, then try again"
            );
            return exit::ERROR;
        }
    };
    let mut ctx = Ctx {
        cli: &cli,
        env,
        options,
        out,
        err,
    };
    let code = match runtime.block_on(commands::dispatch(&mut ctx)) {
        Ok(()) => exit::OK,
        Err(failure) => {
            // Nothing to do if standard error is gone. An empty message is an exit code that
            // has said everything already (a command's, or a signal's).
            // Whatever the message was made of, a pasted token is not repeated.
            if !failure.message.is_empty() {
                let _ = writeln!(ctx.err, "seraf: {}", redact_job_tokens(&failure.message));
            }
            failure.code
        }
    };
    leave(runtime);
    code
}

/// Ends the runtime without waiting for its blocking threads. Dropping a runtime waits for
/// them, and the name lookup runs on one, so a lookup that outlasts its time limit would hold
/// the process for as long as the system's resolver takes. Called when the result is final
/// and everything is written: what the command held (the connection, the temporary files) was
/// released when its future ended, and tasks still on the runtime are dropped as before.
fn leave(runtime: tokio::runtime::Runtime) {
    runtime.shutdown_background();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn run_args(args: &[&str]) -> (u8, Vec<u8>, String) {
        let mut out = Memory::new(false);
        let mut err = Vec::new();
        let code = run(
            std::iter::once("seraf").chain(args.iter().copied()),
            &Env::default(),
            &mut out,
            &mut err,
            &Options::default(),
        );
        (code, out.bytes, String::from_utf8(err).unwrap())
    }

    #[test]
    fn leaving_does_not_wait_for_a_blocking_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Stands for a name lookup that is slow to answer.
        runtime.spawn_blocking(|| std::thread::sleep(std::time::Duration::from_secs(5)));
        // Let the thread start: a task that has not started is dropped either way.
        std::thread::sleep(std::time::Duration::from_millis(100));
        let start = std::time::Instant::now();
        leave(runtime);
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    fn cut(text: &str) -> String {
        messages::cut_tokens(text, true)
    }

    // Made of pieces, so that no whole token is in the source.
    fn token() -> String {
        format!("e{}.e{}.sig-9_x", "yJhead", "yJbody")
    }

    #[test]
    fn a_job_token_is_cut_out_up_to_the_end_of_its_word() {
        let t = token();
        assert!(cut(&format!("got {t} here")) == "got [token removed] here");
        assert!(cut(&format!("{t},{t}")) == "[token removed],[token removed]");
        assert!(cut("nothing to see") == "nothing to see");
        // An enrollment token and a job token in one text.
        let both = format!("{}abc and {t}!", crate::messages::TOKEN_PREFIX);
        let c = cut(&both);
        assert!(c == "[token removed] and [token removed]!", "{c}");
    }

    #[test]
    fn a_job_token_is_cut_whatever_comes_before_it() {
        let t = token();
        for (before, after) in [
            ("--token=", ""),
            ("Bearer ", ""),
            ("'", "'"),
            ("\"", "\""),
            ("(", ")"),
            ("[", "]"),
            ("<", ">"),
            ("/tmp/", "/x"),
            ("", ""),
            ("a.", ""),
        ] {
            let c = redact_job_tokens(&format!("x {before}{t}{after} y"));
            assert!(!c.contains("yJ") && !c.contains("sig"), "{c}");
            assert!(c.contains("[token removed]"), "{c}");
        }
    }

    #[test]
    fn a_token_whose_header_is_not_eyj_is_cut_by_its_shape() {
        let t = format!("{}.{}.{}", "a".repeat(16), "b-_".repeat(22), "C".repeat(32));
        assert!(redact_job_tokens(&format!("see {t}!")) == "see [token removed]!");
        // Too short in any part, or a part with other characters: not a token.
        for t in [
            format!("{}.{}.{}", "a".repeat(15), "b".repeat(64), "c".repeat(32)),
            format!("{}.{}.{}", "a".repeat(16), "b".repeat(63), "c".repeat(32)),
            format!("{}.{}.{}", "a".repeat(16), "b".repeat(64), "c".repeat(31)),
            format!("{}.{}.{}.d", "a".repeat(16), "b".repeat(64), "c".repeat(32)),
            format!("{}.{}.{}", "a".repeat(16), "b+".repeat(32), "c".repeat(32)),
            // A host name: no label is as long as the second part.
            format!("{}.{}.example", "a".repeat(63), "b".repeat(63)),
        ] {
            assert!(redact_job_tokens(&t) == t, "{t}");
        }
    }

    #[test]
    fn ordinary_words_with_eyj_inside_stay() {
        for text in [
            "apiKeyJson",
            "keyJson",
            "/home/monkeyJar/key",
            "set apiKeyJson first",
            "--x=monkeyJar",
            "seraf-eyJ",
            "very.long.host.name.example.com",
        ] {
            assert!(redact_job_tokens(text) == text, "{text}");
            assert!(cut(text) == text, "{text}");
            assert!(
                crate::messages::cut_tokens_in_quotes(text) == text,
                "{text}"
            );
        }
    }

    #[test]
    fn a_failure_cuts_a_token_in_a_path_but_not_a_word_in_it() {
        let t = token();
        let file = format!("/tmp/monkeyJar/{t}/.seraf-0123.tmp");
        let left = messages::Leftover {
            file: Path::new(&file),
            why: &std::io::Error::from_raw_os_error(13),
        };
        let failure = messages::with_leftover(
            messages::to_file_exists(Path::new("/tmp/monkeyJar/key")),
            Some(&left),
        );
        let text = redact_job_tokens(&failure.message);
        assert!(
            text.contains("/tmp/monkeyJar/[token removed]/.seraf-0123.tmp"),
            "{text}"
        );
        assert!(text.contains("/tmp/monkeyJar/key"), "{text}");
    }

    #[test]
    fn a_usage_error_cuts_the_whole_quoted_value_with_a_token() {
        let t = token();
        let text = format!("error: unexpected argument '{t}\nmore-of-it' found\n\ntip: 'x'");
        let c = crate::messages::cut_tokens_in_quotes(&text);
        assert!(
            c == "error: unexpected argument '[token removed]' found\n\ntip: 'x'",
            "{c}"
        );
        let (_, _, err) = run_args(&["get", &format!("{t}\nmore-of-it")]);
        assert!(!err.contains("yJ") && !err.contains("more-of-it"), "{err}");
    }

    #[test]
    fn a_pasted_job_token_is_not_repeated_by_a_usage_error() {
        let t = format!("e{}.e{}.sig", "yJhead", "yJbody");
        for args in [["get", t.as_str()], ["ls", t.as_str()], [t.as_str(), "x"]] {
            let (_, _, err) = run_args(&args);
            assert!(!err.contains("eyJ") && !err.contains("body"), "{err}");
        }
    }

    // Test 62: usage errors exit 64.
    #[test]
    fn usage_errors_exit_64() {
        for args in [
            [].as_slice(),
            ["nope"].as_slice(),
            ["get"].as_slice(),
            ["get", "A", "--version", "x"].as_slice(),
            ["--bogus", "ls"].as_slice(),
            ["--env", "x", "--no-env", "ls"].as_slice(),
        ] {
            let (code, out, err) = run_args(args);
            assert!(code == exit::USAGE, "a usage error exits 64");
            assert!(out.is_empty());
            assert!(!err.is_empty());
        }
    }

    #[test]
    fn help_and_version_exit_0() {
        let (code, out, _) = run_args(&["--help"]);
        assert!(code == 0 && String::from_utf8_lossy(&out).contains("Usage"));
        let (code, out, _) = run_args(&["--version"]);
        assert!(code == 0 && String::from_utf8_lossy(&out).starts_with("seraf "));
        let (code, _, _) = run_args(&["get", "--help"]);
        assert!(code == 0);
    }

    #[cfg(unix)]
    #[test]
    fn ui_help_exits_0_and_bad_ui_arguments_exit_64_before_ssh_runs() {
        let (code, out, _) = run_args(&["ui", "--help"]);
        assert!(code == 0 && String::from_utf8_lossy(&out).contains("--host"));
        for args in [
            ["ui", "--host", "-oProxyCommand=x"].as_slice(),
            ["ui", "--host", "h", "--socket", "relative.sock"].as_slice(),
            ["ui", "--host", "h", "--socket", "/run/%h.sock"].as_slice(),
            ["ui", "--host", "h", "--port", "80"].as_slice(),
        ] {
            let (code, out, err) = run_args(args);
            assert!(code == exit::USAGE, "{args:?}");
            assert!(out.is_empty() && !err.is_empty());
        }
    }

    #[test]
    fn a_bad_variable_name_is_a_usage_error_before_anything_else() {
        let (code, out, err) = run_args(&["get", "1-bad"]);
        assert!(code == exit::USAGE && out.is_empty());
        assert!(err.starts_with("seraf: variable name `1-bad` is not valid: "));
    }

    #[test]
    fn a_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let dir = tmp.path().to_str().unwrap();
        let (code, _, err) = run_args(&["--config-dir", dir, "--repo", "web", "ls"]);
        assert!(code == exit::ERROR);
        assert!(err.contains("can be changed by other users"));
        assert!(err.contains("chmod go-w"));
    }

    #[test]
    fn without_a_directory_it_is_not_enrolled() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_str().unwrap();
        let (code, out, err) = run_args(&["--config-dir", dir, "ls"]);
        assert!(code == exit::DENIED && out.is_empty());
        assert!(err.starts_with("seraf: not enrolled: no credentials in "));
    }
}
