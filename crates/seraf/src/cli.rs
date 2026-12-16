//! The command line.
//!
//! Adding a command is one variant of [`Command`] and one arm in
//! [`crate::commands::dispatch`]. Nothing here takes a value on the command line: values
//! come from the server and go to standard output, and tokens are never accepted as
//! arguments (ADR 0010).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::context::Flags;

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

/// The commands. More arrive with later pull requests (ADR 0019): `enroll`, `renew`,
/// `unenroll`, `run` and `export`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Write one value to standard output, exactly as stored.
    Get(GetArgs),
    /// List the names, scopes and versions of the variables this machine can read.
    Ls(LsArgs),
    /// Show the server, this machine's identity and certificate, and the context.
    Status,
    /// Open the admin UI of a server in the browser, through an ssh tunnel.
    ///
    /// Needs no credentials and does not contact `serafd`: it runs the system `ssh` to the
    /// UI socket on the host and opens `http://seraf.localhost:<port>/` once the UI answers.
    /// The local port is reachable by other users of this machine, like any `ssh -L`; the
    /// UI's own sign-in and session checks still apply (ADR 0020).
    Ui(UiArgs),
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
    #[arg(long)]
    pub reveal: bool,
}

/// Arguments of `seraf ls`.
#[derive(Debug, Args)]
pub struct LsArgs {
    /// Print JSON instead of a table.
    #[arg(long)]
    pub json: bool,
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
    fn a_command_is_required() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["nope"]).is_err());
        assert!(parse(&["get"]).is_err());
        assert!(parse(&["get", "A", "--version", "x"]).is_err());
    }
}
