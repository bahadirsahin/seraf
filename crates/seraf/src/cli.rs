//! The command line.
//!
//! Adding a command is one variant of [`Command`] and one arm in
//! [`crate::commands::dispatch`]. Nothing here takes a value on the command line: values
//! come from the server and go to standard output, and tokens are never accepted as
//! arguments (ADR 0010).

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::context::Flags;
use crate::signin::Method;

/// `seraf`: reads secrets and configs from `serafd`.
#[derive(Debug, Parser)]
#[command(name = "seraf", version, about)]
pub struct Cli {
    /// The directory with `client.toml`, `ca.pem` and `credentials.pem`.
    ///
    /// Without it: `SERAF_CONFIG_DIR`, then `~/.config/seraf` if it has a
    /// `client.toml`, then `/etc/seraf`.
    #[arg(long, global = true, value_name = "DIR")]
    pub config_dir: Option<PathBuf>,

    /// The repository (overrides `SERAF_REPO`, the CI platform and `client.toml`).
    #[arg(long, global = true, value_name = "REPOSITORY")]
    pub repo: Option<String>,

    /// The environment (overrides `SERAF_ENV`, the CI platform and `client.toml`).
    #[arg(
        long = "env",
        global = true,
        value_name = "ENVIRONMENT",
        conflicts_with = "no_env"
    )]
    pub env: Option<String>,

    /// Use no environment, whatever the CI platform or `client.toml` say.
    #[arg(long, global = true)]
    pub no_env: bool,

    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// The context flags, for [`crate::context::resolve`].
    #[must_use]
    pub fn context_flags(&self) -> Flags {
        Flags {
            repo: self.repo.clone(),
            env: self.env.clone(),
            no_env: self.no_env,
        }
    }
}

/// The commands (ADR 0019).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Enroll this machine: generate a key, send the token and a certificate request, and
    /// write the credentials.
    ///
    /// The token is read from the terminal, or from standard input with --token-stdin. It
    /// is never accepted as an argument or from the environment.
    Enroll(EnrollArgs),
    /// Replace this machine's certificate when its renewal is due.
    Renew(RenewArgs),
    /// Revoke this machine's certificates on the server and delete the local files.
    Unenroll(UnenrollArgs),
    /// Write one value to standard output, exactly as stored, or to a file with --to-file.
    ///
    /// A file value is written decoded to a pipe or a file, and is refused on a terminal.
    Get(GetArgs),
    /// Run a command with variables in its environment.
    ///
    /// Fetches the variables, puts them in the environment of CMD and replaces this
    /// process with CMD (`exec`: same process id, no copy of the values is kept here).
    /// The exit code is CMD's; 126 means CMD could not be executed and 127 that it was
    /// not found. Names that change how programs start (`PATH`, `LD_*`, ...) are refused.
    ///
    /// A file variable is written to a private file (mode 0600, in a private directory) and
    /// `NAME_FILE` holds its path; `NAME` itself is not set. Then this process stays as CMD's
    /// parent, forwards signals to it, removes the files when CMD ends and exits with its code
    /// (128 plus the number if a signal ended it).
    ///
    /// `SERAF_ID_TOKEN` is removed from the environment of CMD.
    Run(RunArgs),
    /// Write variables to standard output as shell `export` lines or as JSON.
    ///
    /// Only to standard output: there is no option to write a file. Secured variables are
    /// left out unless --include-secured is given, and are never written to a terminal.
    /// File variables are left out too, with a note on standard error; use `seraf get NAME
    /// --to-file PATH` for them.
    Export(ExportArgs),
    /// List the names, formats, scopes and versions of the variables this machine can read.
    Ls(LsArgs),
    /// Show the server, this machine's identity and certificate, and the context.
    Status(StatusArgs),
    /// Show the claims of this job's token, to write a policy for it. The token itself is never shown.
    Claims,
    /// Open the admin UI of a server in the browser, through an ssh tunnel.
    ///
    /// Needs no credentials and does not contact `serafd`: it runs the system `ssh` to the
    /// UI socket on the host and opens `http://seraf.localhost:<port>/` once the UI answers.
    /// The local port is reachable by other users of this machine, like any `ssh -L`; the
    /// UI's own sign-in and session checks still apply (ADR 0020).
    Ui(UiArgs),
}

/// `--auth`, for every command that signs in to the server.
///
/// It is an option of each command and not a global one, so that `enroll` and `ui`, which
/// never use a job token, do not take it.
#[derive(Clone, Copy, Debug, Default, Args)]
pub struct AuthOpt {
    /// How to sign in: `auto` (the certificate if this machine is enrolled, otherwise the job token), `certificate` or `job-token` (overrides `SERAF_AUTH`)
    #[arg(long, value_enum, hide_possible_values = true, value_name = "METHOD")]
    pub auth: Option<Method>,
}

/// Arguments of `seraf status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// How to sign in.
    #[command(flatten)]
    pub auth: AuthOpt,
}

/// Arguments of `seraf unenroll`.
#[derive(Debug, Args)]
pub struct UnenrollArgs {
    /// How to sign in.
    #[command(flatten)]
    pub auth: AuthOpt,
}

/// The key types `seraf enroll` can generate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KeyType {
    /// ECDSA P-384 (the default).
    P384,
    /// ECDSA P-256, for keys that live in hardware that cannot do P-384.
    P256,
}

/// Arguments of `seraf enroll`.
#[derive(Debug, Args)]
pub struct EnrollArgs {
    /// The server: `HOST` or `HOST:PORT` (port 8443 if left out).
    #[arg(long, value_name = "HOST[:PORT]")]
    pub server: String,

    /// The pin of the server's CA, `sha256:` and 64 hex digits, as `serafd token create`
    /// prints it. Nothing is sent to a server that does not match.
    #[arg(long, alias = "pin", value_name = "sha256:HEX")]
    pub ca_pin: String,

    /// Read the token from standard input instead of the terminal.
    #[arg(long)]
    pub token_stdin: bool,

    /// The account that jobs run as; it owns the files. Required as root.
    #[arg(long, value_name = "USER")]
    pub owner: Option<String>,

    /// The repository to write to `client.toml` as the default.
    #[arg(long, value_name = "REPOSITORY")]
    pub default_repo: Option<String>,

    /// The environment to write to `client.toml` as the default.
    #[arg(long, value_name = "ENVIRONMENT")]
    pub default_env: Option<String>,

    /// The key type to generate.
    #[arg(long, value_enum, default_value = "p384", value_name = "TYPE")]
    pub key_type: KeyType,
}

/// Arguments of `seraf renew`.
#[derive(Debug, Args)]
pub struct RenewArgs {
    /// Renew even though renewal is not due yet.
    #[arg(long)]
    pub force: bool,

    /// How to sign in.
    #[command(flatten)]
    pub auth: AuthOpt,
}

/// Arguments of `seraf get`.
#[derive(Debug, Args)]
pub struct GetArgs {
    /// The name of the variable.
    #[arg(value_name = "NAME")]
    pub name: String,

    /// A version other than the current one.
    #[arg(long, value_name = "N")]
    pub version: Option<u32>,

    /// Write a secured value even though standard output is a terminal.
    ///
    /// The decoded bytes of a file are never written to a terminal, not even with --reveal.
    /// With --base64 a file's stored text may go to a terminal, and a secured one needs
    /// --reveal. --to-file needs no --reveal.
    #[arg(long)]
    pub reveal: bool,

    /// For a file value: write its stored base64 text instead of the decoded bytes.
    ///
    /// The text is decoded first, and if it is not valid base64 nothing is written. The text
    /// may go to a terminal; a secured value then needs --reveal. Not with --to-file, which
    /// writes the decoded bytes.
    #[arg(long)]
    pub base64: bool,

    /// Write the value to PATH, and nothing to standard output.
    ///
    /// The file gets mode 0600 whatever the umask, is written under a temporary name and
    /// then moved into place, so a failure leaves the old file or none. A file value is
    /// decoded. PATH must not exist unless --force is given. Every directory on the way to
    /// it, and every symlink, must belong to you or root, and a directory that others can
    /// write must be sticky (like /tmp); a private directory from `mktemp -d` works.
    /// A line on standard error names the variable, format, size, path and the file's real
    /// mode, never the content. On a Mac shared with other users, these checks cannot prove
    /// that the directory is private: access control lists and who mounted a disk image are
    /// not checked.
    #[arg(long, value_name = "PATH")]
    pub to_file: Option<PathBuf>,

    /// With --to-file: replace PATH if it exists (a symlink is replaced, not followed).
    #[arg(long)]
    pub force: bool,

    /// How to sign in.
    #[command(flatten)]
    pub auth: AuthOpt,
}

/// Arguments of `seraf run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Set only these variables (comma separated, at most 256). Without it, every
    /// variable the context shows. A name that is not found is an error (exit 2).
    #[arg(long, value_name = "A,B", value_delimiter = ',')]
    pub only: Vec<String>,

    /// Put PREFIX before every name: letters, digits and `_`, not starting with a digit.
    #[arg(long, value_name = "PREFIX")]
    pub prefix: Option<String>,

    /// Where to put the files of file variables: a private directory of yours, such as one
    /// from `mktemp -d`. Without it: `$XDG_RUNTIME_DIR` if it is yours with mode 0700, then
    /// `/dev/shm` on Linux, `$TMPDIR` and `/tmp`, the first that is private enough. On a
    /// network or shared file system, a directory that a crash left behind
    /// (`seraf-run-shared-*`) must be deleted by hand.
    #[arg(long, value_name = "DIR")]
    pub files_dir: Option<PathBuf>,

    /// How to sign in.
    #[command(flatten)]
    pub auth: AuthOpt,

    /// The command and its arguments, after `--`.
    #[arg(
        last = true,
        required = true,
        num_args = 1..,
        value_name = "CMD"
    )]
    pub command: Vec<OsString>,
}

/// The formats of `seraf export`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// `export NAME='value'` lines, safe for `eval` in a POSIX shell (the default).
    Shell,
    /// One JSON object, name to value.
    Json,
}

/// Arguments of `seraf export`.
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// The output format.
    #[arg(long, value_enum, default_value = "shell", value_name = "FORMAT")]
    pub format: ExportFormat,

    /// Include secured variables (never to a terminal).
    #[arg(long)]
    pub include_secured: bool,

    /// Export only these variables (comma separated, at most 256). A name that is not
    /// found is an error (exit 2).
    #[arg(long, value_name = "A,B", value_delimiter = ',')]
    pub only: Vec<String>,

    /// Put PREFIX before every name: letters, digits and `_`, not starting with a digit.
    #[arg(long, value_name = "PREFIX")]
    pub prefix: Option<String>,

    /// How to sign in.
    #[command(flatten)]
    pub auth: AuthOpt,
}

/// Arguments of `seraf ls`.
#[derive(Debug, Args)]
pub struct LsArgs {
    /// Print JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    /// List only the variables that expire within `--within` days, soonest first.
    #[arg(long)]
    pub expiring: bool,
    /// With `--expiring`: the window in days, 1 to 365 (default 30).
    #[arg(
        long,
        value_name = "DAYS",
        requires = "expiring",
        value_parser = clap::value_parser!(u32).range(1..=365)
    )]
    pub within: Option<u32>,
    /// How to sign in.
    #[command(flatten)]
    pub auth: AuthOpt,
}

/// Arguments of `seraf ui`.
#[derive(Debug, Args)]
pub struct UiArgs {
    /// ssh target: `host`, `user@host`, `[::1]` or an ssh config alias.
    #[arg(long, value_name = "SSH_TARGET")]
    pub host: String,

    /// Absolute path of the UI socket on the host.
    #[arg(long, value_name = "PATH", default_value = "/run/serafd-ui/ui.sock")]
    pub socket: String,

    /// Local port (1024-65535). Default: a free port.
    #[arg(
        long,
        value_name = "PORT",
        value_parser = clap::value_parser!(u16).range(1024..)
    )]
    pub port: Option<u16>,

    /// Only print the address; do not open the browser.
    #[arg(long)]
    pub no_browser: bool,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn ls_expiring_takes_a_window_of_one_to_365_days() {
        let Command::Ls(ls) = parse(&["ls", "--expiring"]).unwrap().command else {
            panic!("ls");
        };
        assert!(ls.expiring && ls.within.is_none());
        let Command::Ls(ls) = parse(&["ls", "--expiring", "--within", "365"])
            .unwrap()
            .command
        else {
            panic!("ls");
        };
        assert!(ls.within == Some(365));
        assert!(parse(&["ls", "--within", "7"]).is_err());
        assert!(parse(&["ls", "--expiring", "--within", "0"]).is_err());
        assert!(parse(&["ls", "--expiring", "--within", "366"]).is_err());
        assert!(parse(&["ls", "--expiring", "--within", "x"]).is_err());
    }

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("seraf").chain(args.iter().copied()))
    }

    #[test]
    fn global_options_work_before_and_after_the_command() {
        for args in [
            ["--repo", "web", "ls"].as_slice(),
            ["ls", "--repo", "web"].as_slice(),
        ] {
            assert!(parse(args).unwrap().repo.as_deref() == Some("web"));
        }
        let cli = parse(&["get", "CRED_1", "--version", "3", "--reveal", "--no-env"]).unwrap();
        assert!(cli.no_env);
        let Command::Get(get) = cli.command else {
            panic!("expected get");
        };
        assert!(get.name == "CRED_1" && get.version == Some(3) && get.reveal);
    }

    #[test]
    fn env_and_no_env_conflict() {
        assert!(parse(&["--env", "x", "--no-env", "ls"]).is_err());
    }

    #[test]
    fn ui_takes_its_options() {
        let cli = parse(&["ui", "--host", "me@h", "--port", "4242", "--no-browser"]).unwrap();
        let Command::Ui(ui) = cli.command else {
            panic!("expected ui");
        };
        assert!(ui.host == "me@h" && ui.port == Some(4242) && ui.no_browser);
        assert!(ui.socket == "/run/serafd-ui/ui.sock");
        let Command::Ui(ui) = parse(&["ui", "--host", "h"]).unwrap().command else {
            panic!("expected ui");
        };
        assert!(ui.port.is_none() && !ui.no_browser);
    }

    #[test]
    fn ui_needs_a_host_and_a_port_from_1024() {
        assert!(parse(&["ui"]).is_err());
        assert!(parse(&["ui", "--host", "h", "--port", "1023"]).is_err());
        assert!(parse(&["ui", "--host", "h", "--port", "0"]).is_err());
        assert!(parse(&["ui", "--host", "h", "--port", "70000"]).is_err());
        assert!(parse(&["ui", "--host", "h", "--port", "1024"]).is_ok());
    }

    #[test]
    fn ui_help_describes_the_command() {
        let err = parse(&["ui", "--help"]).unwrap_err();
        assert!(err.kind() == clap::error::ErrorKind::DisplayHelp);
        let text = err.render().to_string();
        for needle in [
            "--host",
            "--socket",
            "--port",
            "--no-browser",
            "ssh",
            "other users",
        ] {
            assert!(text.contains(needle), "help lacks {needle}");
        }
    }

    #[test]
    fn run_takes_options_and_a_command_after_the_dashes() {
        let cli = parse(&[
            "run", "--only", "A,B", "--prefix", "CI_", "--", "make", "-j", "4",
        ])
        .unwrap();
        let Command::Run(run) = cli.command else {
            panic!("expected run");
        };
        assert!(run.only == ["A", "B"] && run.prefix.as_deref() == Some("CI_"));
        assert!(run.command == ["make", "-j", "4"]);
        // Options after the dashes belong to the command.
        let Command::Run(run) = parse(&["run", "--", "env", "--only"]).unwrap().command else {
            panic!("expected run");
        };
        assert!(run.only.is_empty() && run.command == ["env", "--only"]);
    }

    #[test]
    fn run_takes_a_directory_for_its_files() {
        let Command::Run(run) = parse(&["run", "--files-dir", "/srv/x", "--", "make"])
            .unwrap()
            .command
        else {
            panic!("expected run");
        };
        assert!(run.files_dir.as_deref() == Some(std::path::Path::new("/srv/x")));
        let Command::Run(run) = parse(&["run", "--", "make"]).unwrap().command else {
            panic!("expected run");
        };
        assert!(run.files_dir.is_none());
        // Belongs to the command after the dashes.
        let Command::Run(run) = parse(&["run", "--", "make", "--files-dir", "x"])
            .unwrap()
            .command
        else {
            panic!("expected run");
        };
        assert!(run.files_dir.is_none() && run.command == ["make", "--files-dir", "x"]);
    }

    #[test]
    fn run_needs_a_command() {
        assert!(parse(&["run"]).is_err());
        assert!(parse(&["run", "--only", "A"]).is_err());
        assert!(parse(&["run", "--"]).is_err());
        // The command must come after `--`.
        assert!(parse(&["run", "make"]).is_err());
    }

    #[test]
    fn export_has_no_option_to_write_a_file() {
        let cli = parse(&["export", "--format", "json", "--include-secured"]).unwrap();
        let Command::Export(export) = cli.command else {
            panic!("expected export");
        };
        assert!(export.format == ExportFormat::Json && export.include_secured);
        let Command::Export(export) = parse(&["export"]).unwrap().command else {
            panic!("expected export");
        };
        assert!(export.format == ExportFormat::Shell && !export.include_secured);
        assert!(parse(&["export", "--format", "dotenv"]).is_err());
        for flag in ["--output", "--file", "-o"] {
            assert!(parse(&["export", flag, "x"]).is_err());
        }
    }

    #[test]
    fn a_command_is_required() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["nope"]).is_err());
        assert!(parse(&["get"]).is_err());
        assert!(parse(&["get", "A", "--version", "x"]).is_err());
    }
}
