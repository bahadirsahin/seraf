//! `seraf`: the Seraf CLI used on CI runners (ADRs 0010, 0017 and 0019).
//!
//! It reads variables from `serafd` over mutual TLS. This build has the read commands:
//! `get`, `ls` and `status`, and `ui` (the tunnel to the admin UI).
//!
//! * [`cli`] and [`commands`]: the command line and what each command does. A new command
//!   is one variant of [`cli::Command`] and one arm of [`commands::dispatch`].
//! * [`config`], [`credentials`] and [`context`]: `client.toml`, the key and certificate
//!   of this machine, and finding the repository and environment.
//! * [`tls`], [`client`] and [`session`]: the connection to the server.
//! * [`messages`] and [`exit`]: what is printed on failure and the exit code that goes
//!   with it. [`output`]: where values go.
//! * [`ui`]: `seraf ui`, the ssh tunnel to the admin UI (ADR 0020). It needs no credentials.
//! * [`harden`]: no core dumps and no ptrace, before anything else happens.
//!
//! Values never go in an argument or a file: they are written to standard output only,
//! from zeroizing buffers.

// `assert_eq!` prints both sides when it fails. These tests handle values and messages, so
// they compare with `assert!(a == b)` and fixed texts.
#![cfg_attr(test, allow(clippy::manual_assert_eq, clippy::assert_is_empty))]

pub mod cli;
pub mod client;
pub mod commands;
pub mod config;
pub mod context;
pub mod credentials;
pub mod env;
pub mod exit;
pub mod harden;
pub mod messages;
pub mod output;
pub mod session;
pub mod tls;
pub mod trust;
#[cfg(unix)]
pub mod ui;

use std::ffi::OsString;
use std::io::Write;

use clap::Parser;
use clap::error::ErrorKind;
use rustls_pki_types::UnixTime;

pub use client::RetryPolicy;
pub use env::Env;
pub use harden::harden_process;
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
}

impl Default for Options {
    fn default() -> Self {
        Self {
            retry: RetryPolicy::default(),
            now: None,
            detect: true,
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
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) => {
            let text = e.render().to_string();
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
            // Nothing to do if standard error is gone.
            let _ = writeln!(ctx.err, "seraf: {}", failure.message);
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
