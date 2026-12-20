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
use messages::{JWT_PREFIX, TOKEN_PREFIX};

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

/// Hides every token in `text`: enrollment tokens and job tokens, up to the end of the word.
fn redact_tokens(text: &str) -> String {
    redact(text, &[(TOKEN_PREFIX, false), (JWT_PREFIX, true)])
}

/// Hides job tokens only. Failures keep their own words about enrollment tokens (they name
/// the prefix `seraf_enr_`), but a job token must never reach a log.
fn redact_job_tokens(text: &str) -> String {
    redact(text, &[(JWT_PREFIX, true)])
}

/// Cuts every word that starts with one of the prefixes. The flag says that the word is a job
/// token, which has dots and dashes in it as well.
fn redact(text: &str, prefixes: &[(&str, bool)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    // The earliest of the prefixes.
    while let Some((at, jwt)) = prefixes
        .iter()
        .filter_map(|(prefix, jwt)| rest.find(prefix).map(|at| (at, *jwt)))
        .min_by_key(|(at, _)| *at)
    {
        out.push_str(&rest[..at]);
        out.push_str("[token removed]");
        let tail = &rest[at..];
        let end = tail
            .find(|c: char| {
                !(c.is_ascii_alphanumeric() || c == '_' || (jwt && matches!(c, '.' | '-')))
            })
            .unwrap_or(tail.len());
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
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
    redact_tokens(&error.render().to_string())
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
    match runtime.block_on(commands::dispatch(&mut ctx)) {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_job_token_is_cut_out_up_to_the_end_of_its_word() {
        let t = format!("e{}.e{}.sig-9_x", "yJhead", "yJbody");
        assert!(redact_tokens(&format!("got {t} here")) == "got [token removed] here");
        assert!(redact_tokens(&format!("{t},{t}")) == "[token removed],[token removed]");
        assert!(redact_tokens("nothing to see") == "nothing to see");
        // An enrollment token and a job token in one text.
        let both = format!("{}abc and {t}!", crate::messages::TOKEN_PREFIX);
        let cut = redact_tokens(&both);
        assert!(cut == "[token removed] and [token removed]!", "{cut}");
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
