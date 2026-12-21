//! The commands.
//!
//! [`dispatch`] has one arm per variant of [`crate::cli::Command`]. A command that needs
//! the server calls [`prepare`] itself, so a command that does not (a later `ui`, for
//! example) is not forced to load credentials.

pub mod claims;
pub mod enroll;
pub mod export;
pub mod get;
pub mod ls;
pub mod renew;
pub mod run;
pub mod select;
pub mod status;
pub mod unenroll;

use std::io::Write;

use crate::Options;
use crate::cli::{Cli, Command};
use crate::env::Env;
use crate::exit::Failure;
use crate::output::Output;
use crate::session::Access;
use crate::signin::Method;

/// What a command is given.
pub struct Ctx<'a> {
    /// The parsed command line.
    pub cli: &'a Cli,
    /// The environment variables.
    pub env: &'a Env,
    /// How this run was set up.
    pub options: &'a Options,
    /// Standard output.
    pub out: &'a mut dyn Output,
    /// Standard error.
    pub err: &'a mut dyn Write,
}

/// Runs the command of `ctx.cli`.
///
/// # Errors
///
/// The failure to print, with its exit code.
pub async fn dispatch(ctx: &mut Ctx<'_>) -> Result<(), Failure> {
    match &ctx.cli.command {
        Command::Enroll(args) => enroll::run(ctx, args).await,
        Command::Renew(args) => renew::run(ctx, args).await,
        Command::Unenroll(args) => unenroll::run(ctx, args).await,
        Command::Get(args) => get::run(ctx, args).await,
        Command::Run(args) => run::run(ctx, args).await,
        Command::Export(args) => export::run(ctx, args).await,
        Command::Ls(args) => ls::run(ctx, args).await,
        Command::Status(args) => status::run(ctx, args).await,
        // No server and no credentials: the token is only read.
        Command::Claims => claims::run(ctx).await,
        // No credentials and no server: `prepare` is not called.
        #[cfg(unix)]
        Command::Ui(args) => crate::ui::run(args, &mut *ctx.out, &mut *ctx.err),
        #[cfg(not(unix))]
        Command::Ui(_) => Err(Failure::new(
            crate::exit::ERROR,
            "`seraf ui` needs a Unix system: run it from Linux or macOS, or forward the UI socket with ssh by hand",
        )),
    }
}

/// Chooses how to sign in, loads what that needs and prints the renewal warning (C3).
/// `auth` is the `--auth` flag of the command.
///
/// # Errors
///
/// See [`Access::load`].
pub fn prepare(ctx: &mut Ctx<'_>, auth: Option<Method>) -> Result<Access, Failure> {
    let prepared = Access::load(
        ctx.cli,
        auth,
        ctx.env,
        ctx.options.now(),
        ctx.options.detect,
    )?;
    if let Some(warning) = prepared.warning() {
        // A warning that cannot be printed is not worth failing for.
        let _ = writeln!(ctx.err, "seraf: {warning}");
    }
    Ok(prepared)
}
