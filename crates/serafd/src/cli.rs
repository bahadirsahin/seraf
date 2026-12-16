//! The command line.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use seraf_core::{EnvironmentName, RepositorySlug};

use crate::control::Selector;

/// Default database path (the image's `/data` volume).
pub const DEFAULT_DB_PATH: &str = "/data/seraf.db";
/// Default control socket path (a tmpfs in the image).
pub const DEFAULT_SOCKET_PATH: &str = "/run/serafd/control.sock";

/// Seraf server daemon.
///
/// `init`, `unseal`, `seal`, `status`, `health`, `passphrase`, `recovery`, `ca` and `var`
/// talk to a running `serafd serve` over its control socket. Run them with
/// `docker exec -it` as the image's own user (`docker exec -i` for `var set --stdin`).
/// No option ever takes a secret.
#[derive(Debug, Parser)]
#[command(name = "serafd", version, about)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// The command line definition, with the short `-h` removed from `var` and its
/// subcommands, so that a mistyped value such as `-hunter2` is an unrecognised
/// argument (reported without being shown) and not a request for help.
#[must_use]
pub fn command() -> clap::Command {
    fn long_help_only(cmd: clap::Command) -> clap::Command {
        let names: Vec<String> = cmd
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .collect();
        let mut cmd = cmd.disable_help_flag(true).arg(
            clap::Arg::new("help")
                .long("help")
                .action(clap::ArgAction::Help)
                .help("Print help"),
        );
        for name in names {
            cmd = cmd.mut_subcommand(name, long_help_only);
        }
        cmd
    }
    <Cli as clap::CommandFactory>::command().mut_subcommand("var", long_help_only)
}

/// Parses the arguments with [`command`].
///
/// # Errors
/// What clap reports for arguments that do not parse.
pub fn try_parse_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut matches = command().try_get_matches_from(args)?;
    <Cli as clap::FromArgMatches>::from_arg_matches_mut(&mut matches)
}

/// The subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the server (the image's default command).
    Serve(ServeArgs),
    /// Create the keystore and the recovery key, and unseal; asks for a new passphrase twice.
    Init(SocketArgs),
    /// Unseal the store; asks for the passphrase (or, with --recovery, the recovery key).
    Unseal(UnsealArgs),
    /// Seal the store: forget the master key.
    Seal(SocketArgs),
    /// Print the seal state; exits 0 only when unsealed, 4 otherwise.
    Status(SocketArgs),
    /// Exit 0 if the daemon answers, whatever its seal state (container health check).
    Health(SocketArgs),
    /// Change or reset the unseal passphrase.
    Passphrase {
        /// What to do.
        #[command(subcommand)]
        command: PassphraseCommand,
    },
    /// Replace the recovery key or show its id.
    Recovery {
        /// What to do.
        #[command(subcommand)]
        command: RecoveryCommand,
    },
    /// Create or show the internal CA; needs an unsealed store.
    Ca {
        /// What to do.
        #[command(subcommand)]
        command: CaCommand,
    },
    /// Set, list or delete variables; needs an unsealed store.
    Var {
        /// What to do.
        #[command(subcommand)]
        command: VarCommand,
    },
}

/// The `ca` subcommands.
#[derive(Debug, Subcommand)]
pub enum CaCommand {
    /// Create the CA of a store from before M2; does nothing if there already is one.
    Init(SocketArgs),
    /// Print the CA's pin (SHA-256 of its public key) and expiry.
    Show(SocketArgs),
}

/// The `var` subcommands.
#[derive(Debug, Subcommand)]
pub enum VarCommand {
    /// Set a variable. The value is asked for twice on the terminal, or read from stdin with --stdin.
    Set(VarSetArgs),
    /// List variables (names and metadata, never values).
    #[command(visible_alias = "list")]
    Ls(VarLsArgs),
    /// Delete a variable with all its versions.
    #[command(visible_alias = "delete")]
    Rm(VarRmArgs),
}

/// Where a variable lives: exactly one of `--global` and `--repo`, and `--env` with `--repo`.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("scope").args(["global", "repo"]).required(true))]
pub struct ScopeArgs {
    /// A global variable, visible to every repository and environment.
    #[arg(long)]
    pub global: bool,
    /// A variable of this repository (case-sensitive).
    #[arg(long, value_name = "SLUG")]
    pub repo: Option<RepositorySlug>,
    /// A variable of this environment of the repository (case-sensitive).
    #[arg(
        long,
        value_name = "NAME",
        requires = "repo",
        conflicts_with = "global"
    )]
    pub env: Option<EnvironmentName>,
}

/// The same flags with all of them optional (for `ls`).
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("scope").args(["global", "repo"]))]
pub struct OptionalScopeArgs {
    /// Only global variables.
    #[arg(long)]
    pub global: bool,
    /// Only this repository's variables, and those of all its environments.
    #[arg(long, value_name = "SLUG")]
    pub repo: Option<RepositorySlug>,
    /// Only the variables of this environment of the repository.
    #[arg(
        long,
        value_name = "NAME",
        requires = "repo",
        conflicts_with = "global"
    )]
    pub env: Option<EnvironmentName>,
}

fn selector(
    global: bool,
    repo: Option<&RepositorySlug>,
    env: Option<&EnvironmentName>,
) -> Option<Selector> {
    match (global, repo, env) {
        (true, ..) => Some(Selector::Global),
        (false, Some(r), Some(e)) => Some(Selector::Environment(r.clone(), e.clone())),
        (false, Some(r), None) => Some(Selector::Repository(r.clone())),
        (false, None, _) => None,
    }
}

impl ScopeArgs {
    /// The target these flags name. The clap group guarantees there is one.
    #[must_use]
    pub fn selector(&self) -> Selector {
        selector(self.global, self.repo.as_ref(), self.env.as_ref()).unwrap_or(Selector::Global)
    }
}

impl OptionalScopeArgs {
    /// The selection these flags name; everything if there are none.
    #[must_use]
    pub fn selector(&self) -> Selector {
        selector(self.global, self.repo.as_ref(), self.env.as_ref()).unwrap_or(Selector::All)
    }
}

/// Options of `var set`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)] // independent command-line flags
pub struct VarSetArgs {
    /// Where the variable lives.
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Make the variable secured (a plain one is upgraded for good). New variables are secured by default.
    #[arg(long, conflicts_with = "plain")]
    pub secured: bool,
    /// Make a new variable plain; an existing variable keeps its flag, and a secured one cannot be made plain.
    #[arg(long)]
    pub plain: bool,
    /// Read the value from standard input instead of the terminal; stored byte for byte.
    #[arg(long)]
    pub stdin: bool,
    /// Create the repository and environment if they do not exist.
    #[arg(long, requires = "repo", conflicts_with = "global")]
    pub create: bool,
    /// Accept an empty value.
    #[arg(long)]
    pub allow_empty: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The variable's name.
    #[arg(value_name = "NAME")]
    pub name: OsString,
    /// Never a value: anything here is refused without being shown.
    #[arg(hide = true, num_args = 0..)]
    pub extra: Vec<OsString>,
}

/// Options of `var ls`.
#[derive(Debug, Args)]
pub struct VarLsArgs {
    /// What to list; everything by default.
    #[command(flatten)]
    pub scope: OptionalScopeArgs,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// Options of `var rm`.
#[derive(Debug, Args)]
pub struct VarRmArgs {
    /// Where the variable lives.
    #[command(flatten)]
    pub scope: ScopeArgs,
    /// Do not ask for confirmation.
    #[arg(long)]
    pub yes: bool,
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// The variable's name.
    #[arg(value_name = "NAME")]
    pub name: OsString,
}

/// The `passphrase` subcommands.
#[derive(Debug, Subcommand)]
pub enum PassphraseCommand {
    /// Set a new passphrase; asks for the current one first.
    Change(SocketArgs),
    /// Set a new passphrase with the recovery key (for a forgotten passphrase); works sealed or unsealed.
    Reset(SocketArgs),
}

/// The `recovery` subcommands.
#[derive(Debug, Subcommand)]
pub enum RecoveryCommand {
    /// Create or replace the recovery key; needs an unsealed store and the passphrase.
    Rotate(SocketArgs),
    /// Print the recovery key's id, `none`, `uninitialized` or `damaged`; exits 0 only if a key is present.
    Status(SocketArgs),
}

/// Options of `serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// The `SQLite` database file.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB_PATH)]
    pub db: PathBuf,
    /// The control socket.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// How much to log (to stderr).
    #[arg(long, value_enum, default_value_t = LogLevel::Info)]
    pub log_level: LogLevel,
}

/// Options shared by the client commands.
#[derive(Debug, Args)]
pub struct SocketArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
}

/// Options of `unseal`.
#[derive(Debug, Args)]
pub struct UnsealArgs {
    /// The control socket of the running daemon.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    pub socket: PathBuf,
    /// Unseal with the recovery key and set a new passphrase (the key is asked for, never passed here).
    #[arg(long)]
    pub recovery: bool,
}

/// Log verbosity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Normal operation.
    Info,
    /// Debugging detail (never secrets).
    Debug,
}

impl From<LogLevel> for tracing::Level {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::ERROR,
            LogLevel::Warn => Self::WARN,
            LogLevel::Info => Self::INFO,
            LogLevel::Debug => Self::DEBUG,
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    clippy::too_many_lines,
    clippy::items_after_statements
)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn version_first_line_is_exactly_name_and_version() {
        let text = Cli::command().render_version();
        assert_eq!(
            text.lines().next(),
            Some(concat!("serafd ", env!("CARGO_PKG_VERSION")))
        );
    }

    #[test]
    fn defaults_match_the_image_layout() {
        let cli = Cli::try_parse_from(["serafd", "serve"]).unwrap();
        let Command::Serve(args) = cli.command else {
            panic!("not serve")
        };
        assert_eq!(args.db, PathBuf::from("/data/seraf.db"));
        assert_eq!(args.socket, PathBuf::from("/run/serafd/control.sock"));
        assert_eq!(args.log_level, LogLevel::Info);
    }

    #[test]
    fn a_subcommand_is_required_and_junk_is_a_usage_error() {
        assert!(Cli::try_parse_from(["serafd"]).is_err());
        assert!(Cli::try_parse_from(["serafd", "bogus"]).is_err());
        assert!(Cli::try_parse_from(["serafd", "unseal", "--passphrase", "x"]).is_err());
    }

    #[test]
    fn the_new_subcommands_parse() {
        let parse = |args: &[&str]| {
            let mut full = vec!["serafd"];
            full.extend_from_slice(args);
            Cli::try_parse_from(full).unwrap().command
        };
        assert!(matches!(
            parse(&["unseal"]),
            Command::Unseal(UnsealArgs {
                recovery: false,
                ..
            })
        ));
        assert!(matches!(
            parse(&["unseal", "--recovery"]),
            Command::Unseal(UnsealArgs { recovery: true, .. })
        ));
        assert!(matches!(
            parse(&["passphrase", "change"]),
            Command::Passphrase {
                command: PassphraseCommand::Change(_)
            }
        ));
        assert!(matches!(
            parse(&["passphrase", "reset", "--socket", "/x"]),
            Command::Passphrase { command: PassphraseCommand::Reset(a) } if a.socket.as_os_str() == "/x"
        ));
        assert!(matches!(
            parse(&["recovery", "rotate"]),
            Command::Recovery {
                command: RecoveryCommand::Rotate(_)
            }
        ));
        assert!(matches!(
            parse(&["recovery", "status"]),
            Command::Recovery {
                command: RecoveryCommand::Status(_)
            }
        ));
    }

    fn var_args(args: &[&str]) -> Result<Cli, clap::Error> {
        let mut full = vec!["serafd", "var"];
        full.extend_from_slice(args);
        try_parse_from(full)
    }

    #[test]
    fn var_commands_parse() {
        let Command::Var { command } = var_args(&[
            "set",
            "--repo",
            "myapp",
            "--env",
            "production",
            "--plain",
            "--stdin",
            "--create",
            "--allow-empty",
            "DB_PASSWORD",
        ])
        .unwrap()
        .command
        else {
            panic!("not var")
        };
        let VarCommand::Set(a) = command else {
            panic!("not set")
        };
        assert_eq!(
            a.scope.selector(),
            Selector::Environment("myapp".parse().unwrap(), "production".parse().unwrap())
        );
        assert!(a.plain && a.stdin && a.create && a.allow_empty && !a.secured);
        assert_eq!(a.name, OsString::from("DB_PASSWORD"));
        assert!(a.extra.is_empty());

        let global = |args: &[&str]| match var_args(args).unwrap().command {
            Command::Var { command } => command,
            _ => panic!("not var"),
        };
        assert!(matches!(
            global(&["set", "--global", "--secured", "X"]),
            VarCommand::Set(a) if a.scope.selector() == Selector::Global && a.secured
        ));
        assert!(matches!(
            global(&["ls"]),
            VarCommand::Ls(a) if a.scope.selector() == Selector::All
        ));
        assert!(matches!(
            global(&["list", "--repo", "r"]),
            VarCommand::Ls(a) if matches!(a.scope.selector(), Selector::Repository(_))
        ));
        assert!(matches!(
            global(&["ls", "--global"]),
            VarCommand::Ls(a) if a.scope.selector() == Selector::Global
        ));
        assert!(matches!(
            global(&["delete", "--global", "--yes", "X"]),
            VarCommand::Rm(a) if a.yes
        ));
        assert!(matches!(
            global(&["rm", "--repo", "r", "--env", "e", "X"]),
            VarCommand::Rm(a) if matches!(a.scope.selector(), Selector::Environment(..))
        ));
    }

    #[test]
    fn var_usage_errors_exit_2() {
        for args in [
            &["set", "NAME"][..],
            &["set", "--env", "e", "NAME"],
            &["set", "--repo", "r", "--global", "NAME"],
            &["set", "--global", "--secured", "--plain", "NAME"],
            &["set", "--global", "--create", "NAME"],
            &["set", "--global"],
            &["set", "--global", "--value", "X", "NAME"],
            &["set", "--repo", "bad slug", "NAME"],
            &["set", "--repo", "r", "--env", "-x", "NAME"],
            &["rm", "NAME"],
            &["rm", "--env", "e", "NAME"],
            &["rm", "--global"],
            &["ls", "--env", "e"],
            &["ls", "--global", "--repo", "r"],
            &["bogus"],
            &[],
        ] {
            let err = var_args(args).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn stray_arguments_of_set_are_collected_and_never_shown() {
        let Command::Var {
            command: VarCommand::Set(a),
        } = var_args(&["set", "--global", "NAME", "hunter2", "more"])
            .unwrap()
            .command
        else {
            panic!("not set")
        };
        assert_eq!(a.extra.len(), 2);
        let help = Cli::command()
            .find_subcommand_mut("var")
            .unwrap()
            .find_subcommand_mut("set")
            .unwrap()
            .render_help()
            .to_string();
        assert!(!help.contains("hunter2"));
    }

    #[test]
    fn short_h_is_not_help_inside_var() {
        for args in [
            &["set", "--global", "NAME", "-hunter2"][..],
            &["set", "-hunter2"],
            &["rm", "--global", "-hunter2", "NAME"],
            &["ls", "-hunter2"],
            &["-hunter2"],
        ] {
            let err = var_args(args).unwrap_err();
            assert_eq!(err.exit_code(), 2);
            assert_ne!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        }
        // The long form still works, for var and its subcommands.
        for args in [&["--help"][..], &["set", "--help"], &["rm", "--help"]] {
            let err = var_args(args).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        }
        // Other commands keep `-h`.
        let err = try_parse_from(["serafd", "seal", "-h"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
    }

    #[test]
    fn no_option_takes_a_secret() {
        for args in [
            &["unseal", "--recovery", "KEY"][..],
            &["unseal", "--recovery-key", "KEY"],
            &["recovery", "rotate", "--key", "X"],
            &["recovery", "rotate", "--passphrase", "X"],
            &["passphrase", "change", "--new", "X"],
            &["passphrase", "reset", "--recovery-key", "X"],
            &["init", "--passphrase", "X"],
            &["recovery"],
            &["passphrase"],
            &["recovery", "bogus"],
        ] {
            let mut full = vec!["serafd"];
            full.extend_from_slice(args);
            let err = Cli::try_parse_from(full).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }
}
