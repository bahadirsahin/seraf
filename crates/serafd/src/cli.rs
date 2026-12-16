//! The command line.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Default database path (the image's `/data` volume).
pub const DEFAULT_DB_PATH: &str = "/data/seraf.db";
/// Default control socket path (a tmpfs in the image).
pub const DEFAULT_SOCKET_PATH: &str = "/run/serafd/control.sock";

/// Seraf server daemon.
///
/// `init`, `unseal`, `seal`, `status`, `health`, `passphrase` and `recovery`
/// talk to a running `serafd serve` over its control socket. Run them with
/// `docker exec -it` as the image's own user. No option ever takes a secret.
#[derive(Debug, Parser)]
#[command(name = "serafd", version, about)]
pub struct Cli {
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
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
