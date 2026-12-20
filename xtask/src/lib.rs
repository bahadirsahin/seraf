//! Maintainer tools for the seraf repository, run as `cargo xtask COMMAND`.
//!
//! No command has real behaviour yet; the helper modules are what later commands are built from.

pub mod fail;
pub mod run;
pub mod scratch;
pub mod text;

use std::ffi::OsString;

use fail::Fail;

/// The one internal command: the cleanup helper that `scratch::Scratch` starts.
const SCRATCH_HELPER: &str = "__scratch-cleanup";

/// Run the command named by `args` (the arguments after the program name).
///
/// # Errors
/// An unknown or missing command is a usage error (exit code 2); a command's own failure carries
/// that command's exit code.
pub fn run(args: &[OsString]) -> Result<(), Fail> {
    let Some(first) = args.first() else {
        return Err(Fail::usage("no command given"));
    };
    if first == SCRATCH_HELPER && args.len() == 1 {
        scratch::cleanup_helper(std::io::stdin().lock());
        return Ok(());
    }
    Err(Fail::usage(format!(
        "unknown command '{}'",
        fail::clean(&first.to_string_lossy())
    )))
}
