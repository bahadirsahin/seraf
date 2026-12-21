//! `seraf unenroll`: the server revokes this machine's certificates, then the local files
//! are deleted (ADR 0019).
//!
//! The files go only after the server has said yes. If it cannot be reached, nothing is
//! deleted and the command can be run again; the credentials are the proof that this
//! machine may ask.

use super::Ctx;
use crate::cli::UnenrollArgs;
use crate::config::resolve_dir;
use crate::exit::Failure;
use crate::files::{self, Dir, Lock};
use crate::messages;
use crate::session::Machine;
use crate::signin::{self, Method};

/// Revokes this machine on the server and deletes the files.
///
/// # Errors
///
/// C22 if another command holds the lock, the errors of loading the credentials and of
/// asking the server, and C25 for a file that cannot be deleted.
pub async fn run(ctx: &mut Ctx<'_>, args: &UnenrollArgs) -> Result<(), Failure> {
    // A job token leaves nothing to remove, and this command never holds one.
    if signin::method(args.auth.auth, ctx.env)? == Method::JobToken {
        return Err(messages::unenroll_with_token());
    }
    let dir = resolve_dir(ctx.cli.config_dir.as_deref(), ctx.env);
    let dir = Dir::open(&dir)?;
    let lock = Lock::acquire("unenroll", &dir, None)?;
    let prepared = Machine::load(ctx.cli, ctx.env, ctx.options.now(), ctx.options.detect)?;
    let session = prepared.connect(&ctx.options.retry).await?;
    session.unenroll().await?;
    files::remove_all(&dir)?;
    drop(lock);
    let line = format!("{}\n", messages::unenrolled(dir.path()));
    ctx.out
        .write_all(line.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}
