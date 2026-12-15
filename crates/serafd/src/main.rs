//! `serafd`: the Seraf server daemon.
//!
//! Not implemented yet. This binary currently only reports its version.

use std::process::ExitCode;

fn main() -> ExitCode {
    let version = env!("CARGO_PKG_VERSION");
    if let Some("--version" | "-V") = std::env::args().nth(1).as_deref() {
        println!("serafd {version}");
        ExitCode::SUCCESS
    } else {
        eprintln!("serafd {version}: not implemented yet");
        ExitCode::from(2)
    }
}
