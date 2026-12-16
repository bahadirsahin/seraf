//! The command line.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Default database path (the image's `/data` volume).
pub const DEFAULT_DB_PATH: &str = "/data/seraf.db";
/// Default control socket path (a tmpfs in the image).
pub const DEFAULT_SOCKET_PATH: &str = "/run/serafd/control.sock";

/// Seraf server daemon.
///
/// `init`, `unseal`, `seal`, `status` and `health` talk to a running
/// `serafd serve` over its control socket. Run them with `docker exec -it`
/// as the image's own user.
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
    /// Create the keystore and unseal; asks for a new passphrase twice.
    Init(SocketArgs),
    /// Unseal the store; asks for the passphrase.
    Unseal(SocketArgs),
    /// Seal the store: forget the master key.
    Seal(SocketArgs),
    /// Print the seal state; exits 0 only when unsealed, 4 otherwise.
    Status(SocketArgs),
    /// Exit 0 if the daemon answers, whatever its seal state (container health check).
    Health(SocketArgs),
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
}
