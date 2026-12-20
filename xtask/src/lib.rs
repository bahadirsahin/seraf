//! Maintainer tools for the seraf repository, run as `cargo xtask COMMAND`.
//!
//! Commands: `docs-check`, `clippy-linux`, `ui`, `fuzz-ci`, `release-changelog`, `release-prep` and `release-tag`. The
//! helper modules are what later commands are built from.

pub mod clippy_linux;
pub mod docs_check;
pub mod fail;
pub mod fuzz_ci;
pub mod release;
pub mod repo;
pub mod run;
pub mod scratch;
pub mod text;
pub mod ui;

use std::ffi::OsString;

use fail::Fail;

/// The one internal command: the cleanup helper that `scratch::Scratch` starts.
const SCRATCH_HELPER: &str = "__scratch-cleanup";
/// The other internal command: the functions of `release::` for the shared test table.
const RELEASE_LIB: &str = "__release-lib";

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
    let rest = &args[1..];
    if first == "docs-check" {
        return docs_check::run(rest);
    }
    if first == "clippy-linux" {
        return clippy_linux::run(rest);
    }
    if first == "ui" {
        return ui::run(rest);
    }
    if first == "fuzz-ci" {
        return fuzz_ci::run(rest);
    }
    match first.to_str() {
        Some("release-changelog") => return release::changelog::run(rest),
        Some("release-prep") => return release::prep::run(rest),
        Some("release-tag") => return release::tag::run(rest),
        Some(RELEASE_LIB) => return release::lib_command(rest),
        _ => {}
    }
    Err(Fail::usage(format!(
        "unknown command '{}'",
        fail::clean(&first.to_string_lossy())
    )))
}
