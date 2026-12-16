//! `serafd`: the Seraf server daemon. All logic lives in the library.

use std::process::ExitCode;

use clap::Parser;

fn main() -> ExitCode {
    serafd::run(&serafd::Cli::parse())
}
