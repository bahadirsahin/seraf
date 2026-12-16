//! `seraf unenroll`: the server revokes this machine's certificates, then the local files
//! are deleted (ADR 0019).
//!
//! The files go only after the server has said yes. If it cannot be reached, nothing is
//! deleted and the command can be run again; the credentials are the proof that this
//! machine may ask.

use super::Ctx;
use crate::config::resolve_dir;
use crate::exit::Failure;
use crate::files::{self, Dir, Lock};
use crate::messages;
use crate::session::Prepared;

/// Revokes this machine on the server and deletes the files.
///
/// # Errors
///
/// C22 if another command holds the lock, the errors of loading the credentials and of
/// asking the server, and C25 for a file that cannot be deleted.
pub async fn run(ctx: &mut Ctx<'_>) -> Result<(), Failure> {
    let dir = resolve_dir(ctx.cli.config_dir.as_deref(), ctx.env);
    let dir = Dir::open(&dir)?;
    let lock = Lock::acquire("unenroll", &dir, None)?;
    let prepared = Prepared::load(ctx.cli, ctx.env, ctx.options.now(), ctx.options.detect)?;
    let session = prepared.connect(&ctx.options.retry).await?;
    session.unenroll().await?;
    files::remove_all(&dir)?;
    drop(lock);
    let line = format!("{}\n", messages::unenrolled(dir.path()));
    ctx.out
        .write_all(line.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}
