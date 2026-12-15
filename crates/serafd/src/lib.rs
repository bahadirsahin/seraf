//! The `serafd` daemon and its control commands.
//!
//! `serafd serve` runs the daemon. `init`, `unseal`, `seal`, `status` and
//! `health` are clients of its control socket (see ADR 0015).

pub mod cli;
pub mod commands;
pub mod control;
pub mod harden;
pub mod serve;
pub mod tty;

use std::process::ExitCode;

pub use cli::{Cli, Command};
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
        Command::Unseal(a) => commands::run_client(commands::Kind::Unseal, &a.socket),
        Command::Seal(a) => commands::run_client(commands::Kind::Seal, &a.socket),
        Command::Status(a) => commands::run_client(commands::Kind::Status, &a.socket),
        Command::Health(a) => commands::run_client(commands::Kind::Health, &a.socket),
    };
    ExitCode::from(code)
}
