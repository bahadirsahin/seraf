//! `serafd`: the Seraf server daemon. All logic lives in the library.

use std::process::ExitCode;

fn main() -> ExitCode {
    match serafd::parse_args(std::env::args_os()) {
        Ok(cli) => serafd::run(&cli),
        Err(code) => code,
    }
}
