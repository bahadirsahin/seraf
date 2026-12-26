//! The list reads as they were before lists were built one row at a time, unchanged but for
//! their names, as the reference that the tests compare against. Test code only.

use super::*;
use crate::variables::reference;

impl Store {
    /// Writes the `variable.read` entry for the secured values in an answer. If it
    /// cannot be written the values must not be sent.
    fn old_audit_secured(
        conn: &Connection,
        principal: &Principal,
        ctx: &Context,
        values: &[&Variable],
        peer: SocketAddr,
    ) -> Result<(), AccessError> {
        let secured: Vec<String> = values
            .iter()
            .filter(|v| v.secured)
            .map(|v| format!("{} ({:?}, version {})", v.name, v.scope, v.version))
            .collect();
        if secured.is_empty() {
            return Ok(());
        }
        let detail = format!(
            "{ctx}; {}; {}",
            secured.join(", "),
            who_detail(principal, peer)
        );
        // The entry names a variable only if it is about exactly one.
        let actor = identity_actor(&principal.name);
        let one: Vec<&&Variable> = values.iter().filter(|v| v.secured).collect();
        let written = match one.as_slice() {
            [v] => {
                let subject =
                    subject_in_context(v.scope, &ctx.repository, ctx.environment.as_ref(), &v.name);
                audit::record_subject_as(
                    conn,
                    &actor,
                    action::VARIABLE_READ,
                    AuditOutcome::Success,
                    &detail,
                    &subject,
                )
            }
            _ => audit::record_as(
                conn,
                &actor,
                action::VARIABLE_READ,
                AuditOutcome::Success,
                &detail,
            ),
        };
        written.map_err(|e| {
            tracing::error!(
                "cannot write the audit entry for a secured read: the value was not sent; check free space on the volume"
            );
            AccessError::Store(e)
        })
    }

    /// Reads every variable `principal` sees in `ctx` (only `names`, if not empty).
    /// Secured values are included only if `include_secured`; a secured winner that is
    /// left out hides the name, with no fallback. Withheld names are left out as missing ones
    /// are, also when asked for by name; see [`Store::read_variable`].
    ///
    /// # Errors
    ///
    /// As [`Store::read_variable`].
    pub(crate) fn old_read_variables(
        &self,
        principal: &Principal,
        ctx: &Context,
        include_secured: bool,
        names: &[VariableName],
        peer: SocketAddr,
    ) -> Result<Vec<Variable>, AccessError> {
        self.with_unsealed_as(|mk, conn| {
            let (decision, snap, now) = self.authorize(conn, principal, ctx, peer)?;
            let gate = Gate {
                rows: &snap.data.lifecycle,
                now,
            };
            let mut hits = Vec::new();
            let found = reference::resolve_all_in(
                mk,
                conn,
                &ctx.repository,
                ctx.environment.as_ref(),
                include_secured,
                names,
                decision.include_global,
                Some(&gate),
                &mut hits,
            )?;
            self.queue_withheld(
                principal.identity,
                &identity_actor(&principal.name),
                ctx,
                &who_detail(principal, peer),
                &hits,
                now,
            );
            let refs: Vec<&Variable> = found.iter().collect();
            Self::old_audit_secured(conn, principal, ctx, &refs, peer)?;
            Ok(found)
        })
    }

    /// [`Store::read_variable_names`], each with the expiry of the served definition, in Unix
    /// seconds, if it has one. Nothing is reported about withheld variables, and neither the
    /// switch nor the reminders are ever returned here (ADR 0024).
    ///
    /// # Errors
    ///
    /// As [`Store::read_variable`].
    pub(crate) fn old_read_variable_names_with_expiry(
        &self,
        principal: &Principal,
        ctx: &Context,
        peer: SocketAddr,
    ) -> Result<Vec<(VariableInfo, Option<i64>)>, AccessError> {
        self.with_unsealed_as(|_, conn| {
            let (decision, snap, now) = self.authorize(conn, principal, ctx, peer)?;
            let gate = Gate {
                rows: &snap.data.lifecycle,
                now,
            };
            Ok(reference::resolve_info_in(
                conn,
                &ctx.repository,
                ctx.environment.as_ref(),
                decision.include_global,
                Some(&gate),
            )?)
        })
    }
}
