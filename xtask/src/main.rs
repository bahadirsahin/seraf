//! `cargo xtask`: maintainer tools for the seraf repository.

use std::process::ExitCode;

fn main() -> ExitCode {
    match xtask::run(&std::env::args_os().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(fail) => {
            fail.report();
            ExitCode::from(fail.code())
        }
    }
}
