//! `seraf`: the Seraf CLI used on CI runners.
//!
//! Not implemented yet. This binary currently only reports its version.

use std::process::ExitCode;

fn main() -> ExitCode {
    let version = env!("CARGO_PKG_VERSION");
    if let Some("--version" | "-V") = std::env::args().nth(1).as_deref() {
        println!("seraf {version}");
        ExitCode::SUCCESS
    } else {
        eprintln!("seraf {version}: not implemented yet");
        ExitCode::from(2)
    }
}
