//! The `serafd` daemon and its control commands.
//!
//! `serafd serve` runs the daemon. `init`, `unseal`, `seal`, `status`,
//! `health`, `passphrase` and `recovery` are clients of its control socket
//! (see ADRs 0015 and 0016).

pub mod cli;
pub mod commands;
pub mod control;
pub mod harden;
pub mod interactive;
pub mod serve;
pub mod tty;

use std::process::ExitCode;

pub use cli::{Cli, Command, PassphraseCommand, RecoveryCommand};
pub use harden::harden_process;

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
    };
    ExitCode::from(code)
}
