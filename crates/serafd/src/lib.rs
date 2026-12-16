//! The `serafd` daemon and its control commands.
//!
//! `serafd serve` runs the daemon. `init`, `unseal`, `seal`, `status`,
//! `health`, `passphrase`, `recovery`, `ca` and `var` are clients of its control socket
//! (see ADRs 0015 and 0016).

pub mod ca;
pub mod cli;
pub mod commands;
pub mod control;
pub mod harden;
pub mod interactive;
pub mod serve;
pub mod tty;
pub mod var;

use std::ffi::OsString;
use std::process::ExitCode;

pub use cli::{CaCommand, Cli, Command, PassphraseCommand, RecoveryCommand, VarCommand};
pub use harden::harden_process;

/// What is printed when the arguments of a `var` command do not parse. Clap
/// would quote the offending argument, and a mistyped value could be one.
const VAR_USAGE_ERROR: &str = "serafd: an argument was not recognised (not shown, as it may be \
a secret); see `serafd var <command> --help`. Values are never taken from the command line; \
if that was a real secret, it is now in your shell history and the process list: rotate it.";

/// Parses the command line. On failure or for `--help` and `--version` the
/// output is printed and the exit code to use is returned.
///
/// A failure in a `var` command never prints clap's message, which can quote a
/// secret that was typed as an argument.
///
/// # Errors
/// The exit code, after printing, when the process should exit instead of running.
pub fn parse_args<I, T>(args: I) -> Result<Cli, ExitCode>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let is_var = args.get(1).is_some_and(|a| a == "var");
    cli::try_parse_from(args).map_err(|e| {
        use clap::error::ErrorKind;
        if is_var && !matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
            eprintln!("{VAR_USAGE_ERROR}");
            ExitCode::from(var::EXIT_USAGE)
        } else {
            let _ = e.print();
            ExitCode::from(u8::try_from(e.exit_code()).unwrap_or(2))
        }
    })
}

/// Runs the command line and returns the process exit code.
pub fn run(cli: &Cli) -> ExitCode {
    if let Err(e) = harden_process() {
        eprintln!("serafd: cannot harden the process: {e}");
        return ExitCode::from(commands::EXIT_ERROR);
    }
    let code = match &cli.command {
        Command::Serve(args) => match serve::serve(args) {
            Ok(()) => commands::EXIT_OK,
            Err(e) => {
                eprintln!("serafd: {e}");
                tracing::error!("{e}");
                commands::EXIT_ERROR
            }
        },
        Command::Init(a) => commands::run_client(commands::Kind::Init, &a.socket),
        Command::Unseal(a) => {
            let kind = if a.recovery {
                commands::Kind::UnsealRecovery
            } else {
                commands::Kind::Unseal
            };
            commands::run_client(kind, &a.socket)
        }
        Command::Seal(a) => commands::run_client(commands::Kind::Seal, &a.socket),
        Command::Status(a) => commands::run_client(commands::Kind::Status, &a.socket),
        Command::Health(a) => commands::run_client(commands::Kind::Health, &a.socket),
        Command::Passphrase { command } => match command {
            PassphraseCommand::Change(a) => {
                commands::run_client(commands::Kind::PassphraseChange, &a.socket)
            }
            PassphraseCommand::Reset(a) => {
                commands::run_client(commands::Kind::PassphraseReset, &a.socket)
            }
        },
        Command::Recovery { command } => match command {
            RecoveryCommand::Rotate(a) => {
                commands::run_client(commands::Kind::RecoveryRotate, &a.socket)
            }
            RecoveryCommand::Status(a) => {
                commands::run_client(commands::Kind::RecoveryStatus, &a.socket)
            }
        },
        Command::Ca { command } => match command {
            CaCommand::Init(a) => commands::run_client(commands::Kind::CaInit, &a.socket),
            CaCommand::Show(a) => commands::run_client(commands::Kind::CaShow, &a.socket),
        },
        Command::Var { command } => match command {
            VarCommand::Set(a) => var::run_set(a),
            VarCommand::Ls(a) => var::run_ls(a),
            VarCommand::Rm(a) => var::run_rm(a),
        },
    };
    ExitCode::from(code)
}
