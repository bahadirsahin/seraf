//! `seraf renew`: replace the certificate with one for a new key (ADR 0019).
//!
//! Renewal happens when less than a third of the lifetime is left, or with `--force`. The
//! command holds the lock of the directory from the start, before it reads the
//! credentials, so that a second `renew` waits for the first to finish instead of
//! renewing from credentials that have just been replaced.
//!
//! Two files change, in this order: `ca.pem`, then `credentials.pem`. The bundle is
//! replaced by the one in the server's answer (not added to), provided it still holds a
//! CA that was trusted until now, so that this server can still be verified. A crash
//! between the two leaves the old credentials. Normally `ca.pem` is still the old
//! bundle and everything works as before. In a renewal after a CA rollover has been
//! activated (ADR 0023), `ca.pem` is already the new bundle, [B], while `credentials.pem`
//! still holds a certificate signed by the old CA, A. That still works: the server keeps A
//! in its roots until no certificate it signed is accepted any more, and the server's own
//! certificate comes from B, which `ca.pem` holds. The next run renews again.

use seraf_pki::ClientKey;

use super::Ctx;
use crate::answer;
use crate::cli::RenewArgs;
use crate::config::{CA_PEM, CREDENTIALS_PEM, resolve_dir};
use crate::exit::Failure;
use crate::files::{self, Dir, Entry, Lock};
use crate::messages;
use crate::session::Machine;
use crate::signin::{self, Method};

/// Renews the certificate if it is due, or if `args.force`.
///
/// # Errors
///
/// C22 if another command holds the lock, the errors of loading the credentials (C1 to
/// C5), of connecting and asking, C43 for an answer that fails the checks, and C25.
pub async fn run(ctx: &mut Ctx<'_>, args: &RenewArgs) -> Result<(), Failure> {
    // A job token is never renewed, and this command never holds one: it loads a `Machine`.
    if signin::method(args.auth.auth, ctx.env)? == Method::JobToken {
        return Err(messages::renew_with_token());
    }
    let dir = resolve_dir(ctx.cli.config_dir.as_deref(), ctx.env);
    let dir = Dir::open(&dir)?;
    let _lock = Lock::acquire("renew", &dir, None)?;
    dir.clean_stale();

    let now = ctx.options.now();
    // No renewal warning: renewing is the answer to it.
    let prepared = Machine::load(ctx.cli, ctx.env, now, ctx.options.detect)?;
    let validity = prepared.identity.validity;
    if !args.force && !validity.renewal_due(now) {
        let secs = |t: seraf_pki::UnixTime| i64::try_from(t.as_secs()).unwrap_or(i64::MAX);
        let (from, until) = (secs(validity.not_before), secs(validity.not_after));
        let line = format!(
            "{}\n",
            messages::renewal_not_due(until, until - (until - from).max(0) / 3)
        );
        return ctx
            .out
            .write_all(line.as_bytes())
            .map_err(|e| messages::cannot_write_output(&e));
    }

    // The same kind of key as before: a P-256 machine stays P-256.
    let key = ClientKey::generate_with(prepared.identity.algorithm)
    .map_err(|e| {
        Failure::new(
            crate::exit::ERROR,
            format!(
                "cannot make a key: {e}: check that the operating system random source is available, then try again"
            ),
        )
    })?;
    let csr = key.csr_der().map_err(|e| {
        Failure::new(
            crate::exit::ERROR,
            format!("cannot make a certificate request: {e}: try again"),
        )
    })?;
    let session = prepared.connect(&ctx.options.retry).await?;
    let response = session.renew(csr).await?;

    let issued = response
        .certificate
        .as_ref()
        .ok_or_else(|| messages::answer_refused("renew", messages::AnswerFault::Unreadable))?;
    let accepted = answer::check(
        "renew",
        issued,
        &key,
        answer::Anchor::OneOf(&prepared.ca),
        now,
    )?;

    let credentials = answer::credentials_text(&key, &accepted.certificate_pem);
    let entries = [
        Entry {
            name: CA_PEM,
            bytes: accepted.ca_pem.as_bytes(),
        },
        Entry {
            name: CREDENTIALS_PEM,
            bytes: credentials.as_bytes(),
        },
    ];
    files::commit(
        &dir,
        &entries,
        None,
        "the old credentials are unchanged and still work: run `seraf renew` again",
        ctx.options.fail_write_at,
    )?;

    let line = format!(
        "renewed: the certificate is valid until {}\n",
        messages::date(
            i64::try_from(accepted.identity.validity.not_after.as_secs()).unwrap_or(i64::MAX)
        )
    );
    ctx.out
        .write_all(line.as_bytes())
        .map_err(|e| messages::cannot_write_output(&e))
}
