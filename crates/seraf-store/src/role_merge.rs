//! The conversion of the `viewer` and `editor` accounts into `user` accounts (ADR 0025).
//!
//! Migration 0005 rewrites the role column and records every account it changed in
//! `operator_role_merge`. The role is part of the context of the encrypted credentials, so the
//! blobs still open only under the old role's name. Re-encrypting needs the master key, which a
//! migration does not have: [`Store::unseal`](crate::Store::unseal) (and `recover`, when it
//! unseals) calls [`merge_roles`], which in one `BEGIN IMMEDIATE` transaction opens each
//! account's blobs under the old context, seals them under the context for `user`, raises
//! `auth_epoch`, deletes the marker and writes the audit entry.
//!
//! The conversion only ever writes the role `user`, so it can never raise a role. An account
//! that does not qualify (its role is not `user`, or a blob does not open under the old
//! context) is left as it is, loses its marker and gets an `error` entry with
//! `reason=integrity`; `serafd user reset` repairs it.

use rusqlite::{Connection, TransactionBehavior, params};
use seraf_auth::types::{Role, UserId, Username};
use zeroize::Zeroizing;

use crate::audit::{self, AuditOutcome};
use crate::auth::{FIELD_TOTP, context_for_role_name, parse_state, password_field};
use crate::crypto::{MasterKey, open_value, seal_value};
use crate::error::StoreError;

/// The audit action written for every converted (or failed) account.
pub(crate) const ACTION_ROLE_MERGE: &str = "user.role.merge";

/// The old role names. They exist only here: the rest of the code knows `user` and `admin`.
const OLD_VIEWER: &str = "viewer";
const OLD_EDITOR: &str = "editor";

/// The role an account had before it became a `user`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormerRole {
    /// Read-only.
    Viewer,
    /// Could change variables.
    Editor,
}

impl FormerRole {
    /// The name the role had, as written to the audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => OLD_VIEWER,
            Self::Editor => OLD_EDITOR,
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            OLD_VIEWER => Some(Self::Viewer),
            OLD_EDITOR => Some(Self::Editor),
            _ => None,
        }
    }
}

/// What the conversion of the first unseal after the upgrade did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleMergeReport {
    /// The accounts that became `user`, by username, with the role they had.
    pub converted: Vec<(String, FormerRole)>,
    /// The accounts that could not be converted and need `serafd user reset NAME`. A name
    /// that is not a valid username is shown escaped.
    pub failed: Vec<String>,
    /// Whether the whole conversion failed and rolled back (for example, a full disk). It runs
    /// again at the next unseal; until then the accounts it would convert cannot sign in.
    pub transaction_failed: bool,
    /// Whether an enabled admin exists who can sign in (not disabled, not still `pending_setup`). Only meaningful when something was converted.
    pub admin_left: bool,
}

impl RoleMergeReport {
    /// Whether the conversion found nothing to do.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.converted.is_empty() && self.failed.is_empty() && !self.transaction_failed
    }

    /// The names of the former editors: the people who lost the right to change variables.
    #[must_use]
    pub fn former_editors(&self) -> Vec<&str> {
        self.converted
            .iter()
            .filter(|(_, from)| *from == FormerRole::Editor)
            .map(|(name, _)| name.as_str())
            .collect()
    }
}

/// A marker joined with its account, blobs still encrypted.
struct Pending {
    id: i64,
    old_role: String,
    username: String,
    role: String,
    state: String,
    epoch: i64,
    password_blob: Vec<u8>,
    totp_blob: Option<Vec<u8>>,
}

/// The name for audit details and the report: as it is if it is a valid username, otherwise
/// escaped, so a damaged name cannot inject control characters.
fn display_name(raw: &str) -> String {
    if Username::parse(raw).is_ok() {
        raw.to_owned()
    } else {
        format!("{raw:?}")
    }
}

/// Re-encrypts the blobs of one account. `None` if the account does not qualify.
fn convert(
    tx: &rusqlite::Transaction<'_>,
    mk: &MasterKey,
    p: &Pending,
) -> Result<Option<FormerRole>, StoreError> {
    let Some(from) = FormerRole::parse(&p.old_role) else {
        return Ok(None);
    };
    if p.role != Role::User.as_str() {
        return Ok(None);
    }
    let Ok(username) = Username::parse(&p.username) else {
        return Ok(None);
    };
    let Ok(state) = parse_state(&p.state) else {
        return Ok(None);
    };
    let Ok(epoch) = u32::try_from(p.epoch) else {
        return Ok(None);
    };
    // An exhausted epoch cannot be raised.
    let Some(next) = epoch.checked_add(1) else {
        return Ok(None);
    };
    let id = UserId(p.id);
    let field_password = password_field(state);

    // A row that does not open is an integrity failure (`Ok(None)`); a failure to seal
    // (for example the random source) is an error that rolls the whole conversion back,
    // so the marker stays and the next unseal tries again.
    let sealed = |field: &str, blob: &[u8]| -> Result<Option<Vec<u8>>, StoreError> {
        let (Ok(old), Ok(new)) = (
            context_for_role_name(id, &username, from.as_str(), field),
            context_for_role_name(id, &username, Role::User.as_str(), field),
        ) else {
            return Ok(None);
        };
        let Ok(plain) = open_value(mk, &old, blob) else {
            return Ok(None);
        };
        let plain: Zeroizing<Vec<u8>> = plain;
        Ok(Some(seal_value(mk, &new, &plain)?))
    };
    let Some(password) = sealed(field_password, &p.password_blob)? else {
        return Ok(None);
    };
    let totp = match &p.totp_blob {
        Some(blob) => {
            let Some(t) = sealed(FIELD_TOTP, blob)? else {
                return Ok(None);
            };
            Some(t)
        }
        None => None,
    };
    let changed = tx.execute(
        "UPDATE operator_users SET password_blob = ?1, totp_blob = ?2, auth_epoch = ?3 \
         WHERE id = ?4 AND auth_epoch = ?5 AND role = 'user'",
        params![password, totp, next, p.id, epoch],
    )?;
    Ok((changed == 1).then_some(from))
}

/// Converts every account in `operator_role_merge`. See the module docs.
///
/// # Errors
///
/// Any database error. The transaction is then rolled back and nothing was changed.
pub(crate) fn merge_roles(
    conn: &mut Connection,
    mk: &MasterKey,
) -> Result<RoleMergeReport, StoreError> {
    let waiting: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM operator_role_merge)",
        [],
        |r| r.get(0),
    )?;
    if !waiting {
        return Ok(RoleMergeReport::default());
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // A marker with no account can only come from tampering.
    tx.execute(
        "DELETE FROM operator_role_merge WHERE user_id NOT IN (SELECT id FROM operator_users)",
        [],
    )?;
    let pending: Vec<Pending> = {
        let mut stmt = tx.prepare(
            "SELECT m.user_id, m.old_role, u.username, u.role, u.state, u.auth_epoch, \
             u.password_blob, u.totp_blob \
             FROM operator_role_merge m JOIN operator_users u ON u.id = m.user_id \
             ORDER BY m.user_id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Pending {
                id: r.get(0)?,
                old_role: r.get(1)?,
                username: r.get(2)?,
                role: r.get(3)?,
                state: r.get(4)?,
                epoch: r.get(5)?,
                password_blob: r.get(6)?,
                totp_blob: r.get(7)?,
            })
        })?;
        rows.collect::<Result<_, _>>()?
    };

    let mut report = RoleMergeReport::default();
    for p in &pending {
        let name = display_name(&p.username);
        tx.execute("DELETE FROM operator_role_merge WHERE user_id = ?1", [p.id])?;
        if let Some(from) = convert(&tx, mk, p)? {
            audit::record(
                &tx,
                ACTION_ROLE_MERGE,
                AuditOutcome::Success,
                &format!("user={name} role=user from={}", from.as_str()),
            )?;
            report.converted.push((p.username.clone(), from));
        } else {
            audit::record(
                &tx,
                ACTION_ROLE_MERGE,
                AuditOutcome::Error,
                &format!(
                    "user={name} role=user from={} reason=integrity",
                    display_name(&p.old_role)
                ),
            )?;
            report.failed.push(name);
        }
    }
    report.admin_left = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM operator_users \
         WHERE role = 'admin' AND disabled = 0 AND state != 'pending_setup')",
        [],
        |r| r.get(0),
    )?;
    tx.commit()?;
    Ok(report)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::too_many_lines)]
mod tests {
    use std::sync::Arc;

    use seraf_auth::password::{Hasher, PasswordParams};
    use seraf_auth::store::UserStore;
    use seraf_auth::totp::TotpSecret;
    use seraf_auth::types::TempCredential;

    use super::*;
    use crate::auth::AuthStore;
    use crate::kdf::KdfParams;
    use crate::passphrase::Passphrase;
    use crate::recovery::RecoveryKey;
    use crate::store::{RecoveryOutcome, SealState, Store};

    const PASS: &str = "correct horse battery staple";

    fn pass() -> Passphrase {
        Passphrase::from_bytes(PASS.as_bytes()).unwrap()
    }

    fn hasher() -> Hasher {
        Hasher::new(PasswordParams::insecure_for_tests()).unwrap()
    }

    /// A database on disk with an initialized, unsealed store.
    struct World {
        _dir: tempfile::TempDir,
        store: Arc<Store>,
        recovery: RecoveryKey,
    }

    /// One account as the upgrade leaves it: the role column already says what migration 0005
    /// wrote, the blobs are sealed under `blob_role`.
    struct Seed {
        id: i64,
        name: &'static str,
        role: &'static str,
        blob_role: &'static str,
        marker: Option<&'static str>,
        state: &'static str,
        disabled: bool,
        epoch: i64,
    }

    impl Seed {
        const fn new(id: i64, name: &'static str, role: &'static str) -> Self {
            Self {
                id,
                name,
                role,
                blob_role: role,
                marker: None,
                state: "active",
                disabled: false,
                epoch: 3,
            }
        }

        /// A former editor or viewer: role `user`, blobs under the old name, a marker.
        const fn waiting(id: i64, name: &'static str, old: &'static str) -> Self {
            let mut s = Self::new(id, name, "user");
            s.blob_role = old;
            s.marker = Some(old);
            s
        }
    }

    impl World {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("seraf.db");
            let store = Store::open(&path).unwrap();
            let recovery = RecoveryKey::generate().unwrap();
            store
                .initialize(&pass(), &recovery, KdfParams::insecure_for_tests())
                .unwrap();
            Self {
                _dir: dir,
                store: Arc::new(store),
                recovery,
            }
        }

        fn auth(&self) -> AuthStore {
            AuthStore::new(self.store.clone())
        }

        /// Writes an account. Returns the password hash text and the TOTP key it holds.
        fn seed(&self, s: &Seed) -> (String, Option<Vec<u8>>) {
            let name = Username::parse(s.name).unwrap();
            let pending = s.state == "pending_setup";
            let field = if pending { "temp-password" } else { "password" };
            let hash = hasher().hash(&format!("pw-{}", s.name)).unwrap();
            let totp = (!pending).then(|| TotpSecret::generate().unwrap().expose().to_vec());
            self.store
                .with_unsealed(|mk, conn| {
                    let ctx = |f: &str| {
                        context_for_role_name(UserId(s.id), &name, s.blob_role, f).unwrap()
                    };
                    let password = seal_value(mk, &ctx(field), hash.as_str().as_bytes())?;
                    let totp_blob = totp
                        .as_ref()
                        .map(|t| seal_value(mk, &ctx(FIELD_TOTP), t))
                        .transpose()?;
                    conn.execute(
                        "INSERT INTO operator_users (id, username, role, state, disabled, \
                         auth_epoch, temp_expires_at, temp_used_at, created_at, last_login_at, \
                         password_blob, totp_blob, totp_last_step) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 100, 200, ?8, ?9, ?10)",
                        params![
                            s.id,
                            s.name,
                            s.role,
                            s.state,
                            i64::from(s.disabled),
                            s.epoch,
                            pending.then_some(4_000_000_000_i64),
                            password,
                            totp_blob,
                            totp.as_ref().map(|_| 77_i64),
                        ],
                    )?;
                    if let Some(old) = s.marker {
                        conn.execute(
                            "INSERT INTO operator_role_merge (user_id, old_role) VALUES (?1, ?2)",
                            params![s.id, old],
                        )?;
                    }
                    conn.execute(
                        "INSERT INTO operator_recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
                        params![s.id, vec![u8::try_from(s.id).unwrap(); 32]],
                    )?;
                    Ok(())
                })
                .unwrap();
            (hash.as_str().to_owned(), totp)
        }

        fn sql<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
            self.store.with_conn_raw(f)
        }

        fn count(&self, sql: &str) -> i64 {
            self.sql(|c| c.query_row(sql, [], |r| r.get(0)).unwrap())
        }

        fn epoch(&self, id: i64) -> i64 {
            self.sql(|c| {
                c.query_row(
                    "SELECT auth_epoch FROM operator_users WHERE id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
            })
        }

        /// The whole row, every column, as text.
        fn row(&self, id: i64) -> String {
            self.sql(|c| {
                c.query_row(
                    "SELECT quote(role) || quote(state) || quote(disabled) || quote(auth_epoch) \
                     || quote(temp_expires_at) || quote(temp_used_at) || quote(created_at) \
                     || quote(last_login_at) || quote(password_blob) || quote(totp_blob) \
                     || quote(totp_last_step) FROM operator_users WHERE id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
            })
        }

        fn merge_rows(&self) -> Vec<(String, String, String)> {
            self.sql(|c| {
                c.prepare(
                    "SELECT actor, outcome, detail FROM audit_log WHERE action = 'user.role.merge' \
                     ORDER BY id",
                )
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
            })
        }

        fn reseal(&self) {
            self.store.seal();
            assert_eq!(self.store.state(), SealState::Sealed);
        }

        fn unseal(&self) {
            self.store.unseal(&pass()).unwrap();
            assert_eq!(self.store.state(), SealState::Unsealed);
        }

        fn signs_in(&self, id: i64, password_hash: &str, totp: Option<&[u8]>) -> bool {
            let Ok(Some(c)) = self.auth().credentials(UserId(id)) else {
                return false;
            };
            c.password_hash.as_str() == password_hash
                && c.totp.as_ref().map(|t| t.expose().to_vec()) == totp.map(<[u8]>::to_vec)
        }
    }

    fn temp(world: &World) -> TempCredential {
        let _ = world;
        TempCredential {
            hash: hasher().hash("a temp password").unwrap(),
            expires_at: 4_100_000_000,
        }
    }

    fn audit_record(detail: &str) -> seraf_auth::audit::AuditRecord {
        seraf_auth::audit::AuditRecord {
            at: 1,
            actor: seraf_auth::audit::Actor::Container,
            action: "user.reset",
            outcome: seraf_auth::audit::AuditOutcome::Success,
            detail: detail.to_owned(),
        }
    }

    #[test]
    fn every_waiting_account_is_converted_at_the_first_unseal_only() {
        let w = World::new();
        let ann = w.seed(&Seed::new(1, "ann", "admin"));
        let mut pending = Seed::waiting(2, "bob", "editor");
        pending.state = "pending_setup";
        pending.epoch = 0;
        let bob = w.seed(&pending);
        let cy = w.seed(&Seed::waiting(3, "cy", "viewer"));
        let mut disabled = Seed::waiting(4, "di", "editor");
        disabled.disabled = true;
        let di = w.seed(&disabled);
        let mut codes = Seed::waiting(5, "ed", "viewer");
        codes.state = "recovery_codes_pending";
        let ed = w.seed(&codes);
        let admin_row = w.row(1);

        // The conversion runs inside unseal and nowhere else: not while unsealed.
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 4);
        assert!(!w.signs_in(3, &cy.0, cy.1.as_deref()));
        assert!(w.take_report_is_none());

        w.reseal();
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 4);
        w.unseal();

        let report = w.store.take_role_merge_report().unwrap();
        assert_eq!(
            report.converted,
            vec![
                ("bob".to_owned(), FormerRole::Editor),
                ("cy".to_owned(), FormerRole::Viewer),
                ("di".to_owned(), FormerRole::Editor),
                ("ed".to_owned(), FormerRole::Viewer),
            ]
        );
        assert_eq!(report.former_editors(), ["bob", "di"]);
        assert_eq!(report.failed.len(), 0);
        assert!(report.admin_left);
        assert!(w.store.take_role_merge_report().is_none());

        // Everyone signs in under the new role; the admin's row is untouched byte for byte.
        assert!(w.signs_in(1, &ann.0, ann.1.as_deref()));
        assert!(w.signs_in(2, &bob.0, None));
        assert!(w.signs_in(3, &cy.0, cy.1.as_deref()));
        assert!(w.signs_in(4, &di.0, di.1.as_deref()));
        assert!(w.signs_in(5, &ed.0, ed.1.as_deref()));
        assert_eq!(w.row(1), admin_row);
        assert_eq!(w.epoch(1), 3);
        for (id, before) in [(2, 0), (3, 3), (4, 3), (5, 3)] {
            assert_eq!(w.epoch(id), before + 1, "user {id}");
        }
        // Everything else is kept: pending setup, disabled, last step, recovery codes.
        assert_eq!(
            w.count(
                "SELECT count(*) FROM operator_users WHERE id = 2 AND state = 'pending_setup' \
                 AND temp_expires_at = 4000000000 AND temp_used_at IS NULL AND totp_blob IS NULL"
            ),
            1
        );
        assert_eq!(
            w.count("SELECT count(*) FROM operator_users WHERE id = 4 AND disabled = 1"),
            1
        );
        assert_eq!(
            w.count(
                "SELECT count(*) FROM operator_users WHERE id IN (1, 3, 4, 5) \
                 AND totp_last_step = 77 AND last_login_at = 200 AND created_at = 100"
            ),
            4
        );
        assert_eq!(w.count("SELECT count(*) FROM operator_recovery_codes"), 5);
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 0);

        // One entry each, by the container.
        assert_eq!(
            w.merge_rows(),
            [
                ("container", "success", "user=bob role=user from=editor"),
                ("container", "success", "user=cy role=user from=viewer"),
                ("container", "success", "user=di role=user from=editor"),
                ("container", "success", "user=ed role=user from=viewer"),
            ]
            .map(|(a, b, c)| (a.to_owned(), b.to_owned(), c.to_owned()))
        );

        // A second unseal changes nothing.
        let rows = (w.row(2), w.row(3), w.row(4), w.row(5));
        w.reseal();
        w.unseal();
        assert!(w.store.take_role_merge_report().is_none());
        assert_eq!((w.row(2), w.row(3), w.row(4), w.row(5)), rows);
        assert_eq!(w.merge_rows().len(), 4);
    }

    impl World {
        fn take_report_is_none(&self) -> bool {
            self.store.take_role_merge_report().is_none()
        }
    }

    #[test]
    fn recover_converts_too_when_it_unseals() {
        let w = World::new();
        let cy = w.seed(&Seed::waiting(3, "cy", "viewer"));
        w.reseal();
        let outcome = w
            .store
            .recover(
                &w.recovery,
                &Passphrase::from_bytes(b"a brand new passphrase").unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        assert_eq!(outcome, RecoveryOutcome::Unsealed);
        let report = w.store.take_role_merge_report().unwrap();
        assert_eq!(report.converted, [("cy".to_owned(), FormerRole::Viewer)]);
        // No enabled admin exists in this database.
        assert!(!report.admin_left);
        assert!(w.signs_in(3, &cy.0, cy.1.as_deref()));
        assert_eq!(w.merge_rows().len(), 1);
    }

    #[test]
    fn an_admin_who_has_not_finished_setup_does_not_count_as_left() {
        let w = World::new();
        let mut admin = Seed::new(1, "ann", "admin");
        admin.state = "pending_setup";
        admin.epoch = 0;
        w.seed(&admin);
        w.seed(&Seed::waiting(3, "cy", "viewer"));
        w.reseal();
        w.unseal();
        let report = w.store.take_role_merge_report().unwrap();
        assert_eq!(report.converted.len(), 1);
        assert!(!report.admin_left);
    }

    #[test]
    fn recover_that_only_replaces_the_passphrase_does_not_convert() {
        let w = World::new();
        w.seed(&Seed::waiting(3, "cy", "viewer"));
        let outcome = w
            .store
            .recover(
                &w.recovery,
                &Passphrase::from_bytes(b"a brand new passphrase").unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        assert_eq!(outcome, RecoveryOutcome::PassphraseReplaced);
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 1);
    }

    #[test]
    fn tampering_before_the_unseal_never_raises_a_role() {
        let w = World::new();
        // A planted marker for an admin, a marker with the wrong old role, a role edited to
        // admin under a marker, and a marker that was deleted.
        let ann = w.seed(&Seed::new(1, "ann", "admin"));
        w.sql(|c| {
            c.execute(
                "INSERT INTO operator_role_merge (user_id, old_role) VALUES (1, 'editor')",
                [],
            )
            .unwrap();
        });
        let wrong = w.seed(&Seed::waiting(2, "bob", "editor"));
        w.sql(|c| {
            c.execute(
                "UPDATE operator_role_merge SET old_role = 'viewer' WHERE user_id = 2",
                [],
            )
            .unwrap();
        });
        let promoted = w.seed(&Seed::waiting(3, "cy", "viewer"));
        w.sql(|c| {
            c.execute("UPDATE operator_users SET role = 'admin' WHERE id = 3", [])
                .unwrap();
        });
        let unmarked = w.seed(&Seed::waiting(4, "di", "editor"));
        w.sql(|c| {
            c.execute("DELETE FROM operator_role_merge WHERE user_id = 4", [])
                .unwrap();
        });
        let admin_row = w.row(1);
        let (bob_row, cy_row, di_row) = (w.row(2), w.row(3), w.row(4));

        w.reseal();
        w.unseal();

        let report = w.store.take_role_merge_report().unwrap();
        assert_eq!(report.converted.len(), 0);
        assert_eq!(report.failed, ["ann", "bob", "cy"]);
        assert!(report.admin_left);
        // Nothing was written to any of them, and every marker is gone.
        assert_eq!(w.row(1), admin_row);
        assert_eq!((w.row(2), w.row(3), w.row(4)), (bob_row, cy_row, di_row));
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 0);
        assert_eq!(
            w.count("SELECT count(*) FROM operator_users WHERE role = 'admin'"),
            2
        );
        // The admin still works. The others cannot sign in: they need a reset.
        assert!(w.signs_in(1, &ann.0, ann.1.as_deref()));
        assert!(!w.signs_in(2, &wrong.0, wrong.1.as_deref()));
        assert!(!w.signs_in(3, &promoted.0, promoted.1.as_deref()));
        assert!(!w.signs_in(4, &unmarked.0, unmarked.1.as_deref()));
        let rows = w.merge_rows();
        assert_eq!(rows.len(), 3);
        assert!(
            rows.iter().all(|(a, o, d)| a == "container"
                && o == "error"
                && d.ends_with("reason=integrity"))
        );

        // A reset repairs an account that was left behind.
        let issued = w
            .auth()
            .reset(UserId(2), &temp(&w), &audit_record("x"))
            .unwrap();
        assert_eq!(issued, 4);
        assert!(w.auth().credentials(UserId(2)).unwrap().is_some());
    }

    #[test]
    fn reset_removes_the_marker_of_an_account_still_waiting() {
        let w = World::new();
        w.seed(&Seed::waiting(2, "bob", "editor"));
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 1);
        w.auth()
            .reset(UserId(2), &temp(&w), &audit_record("x"))
            .unwrap();
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 0);
        // Removing an account takes its marker with it (the cascade).
        w.seed(&Seed::waiting(3, "cy", "viewer"));
        w.auth().remove(UserId(3), &audit_record("x")).unwrap();
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 0);
        w.reseal();
        w.unseal();
        assert!(w.take_report_is_none());
    }

    #[test]
    fn an_exhausted_epoch_or_a_damaged_name_fails_only_that_account() {
        let w = World::new();
        let mut maxed = Seed::waiting(2, "bob", "editor");
        maxed.epoch = i64::from(u32::MAX);
        w.seed(&maxed);
        let ok = w.seed(&Seed::waiting(3, "cy", "viewer"));
        w.sql(|c| {
            c.pragma_update(None, "foreign_keys", "OFF").unwrap();
            c.execute(
                "INSERT INTO operator_users (id, username, role, state, disabled, auth_epoch, \
                 created_at, password_blob, totp_blob) \
                 VALUES (9, 'a' || char(10) || 'b', 'user', 'active', 0, 0, 1, x'00', x'00')",
                [],
            )
            .unwrap();
            c.execute(
                "INSERT INTO operator_role_merge (user_id, old_role) VALUES (9, 'viewer')",
                [],
            )
            .unwrap();
            c.pragma_update(None, "foreign_keys", "ON").unwrap();
        });
        w.reseal();
        w.unseal();
        let report = w.store.take_role_merge_report().unwrap();
        assert_eq!(report.converted, [("cy".to_owned(), FormerRole::Viewer)]);
        assert_eq!(report.failed, ["bob", "\"a\\nb\""]);
        assert!(w.signs_in(3, &ok.0, ok.1.as_deref()));
        let rows = w.merge_rows();
        assert_eq!(rows.len(), 3);
        // The damaged name is escaped: no control character reaches the log.
        assert!(rows.iter().all(|(_, _, d)| !d.contains('\n')));
        assert!(rows.iter().any(|(_, _, d)| d.contains("\"a\\nb\"")));
    }

    #[test]
    fn a_marker_without_an_account_is_dropped_quietly() {
        let w = World::new();
        w.seed(&Seed::waiting(2, "bob", "editor"));
        w.sql(|c| {
            c.pragma_update(None, "foreign_keys", "OFF").unwrap();
            c.execute(
                "INSERT INTO operator_role_merge (user_id, old_role) VALUES (99, 'editor')",
                [],
            )
            .unwrap();
            c.pragma_update(None, "foreign_keys", "ON").unwrap();
        });
        w.reseal();
        w.unseal();
        let report = w.store.take_role_merge_report().unwrap();
        assert_eq!(report.converted.len(), 1);
        assert_eq!(report.failed.len(), 0);
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 0);
    }

    #[test]
    fn a_failing_transaction_rolls_back_and_the_unseal_still_works() {
        let w = World::new();
        let bob = w.seed(&Seed::waiting(2, "bob", "editor"));
        let cy = w.seed(&Seed::waiting(3, "cy", "viewer"));
        let before = (w.row(2), w.row(3));
        w.sql(|c| {
            c.execute_batch(
                "CREATE TRIGGER full_disk BEFORE INSERT ON audit_log \
                 WHEN NEW.action = 'user.role.merge' AND NEW.outcome = 'success' \
                 BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
            )
            .unwrap();
        });
        w.reseal();
        w.unseal();
        let report = w.store.take_role_merge_report().unwrap();
        assert!(report.transaction_failed);
        assert_eq!(report.converted.len(), 0);
        // Nothing changed, the markers are still there, and the failure is audited.
        assert_eq!((w.row(2), w.row(3)), before);
        assert_eq!(w.count("SELECT count(*) FROM operator_role_merge"), 2);
        let rows = w.merge_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, "error");
        assert!(rows[0].2.contains("reason=transaction"));
        assert!(!w.signs_in(2, &bob.0, bob.1.as_deref()));

        // It runs again at the next unseal.
        w.sql(|c| c.execute_batch("DROP TRIGGER full_disk;").unwrap());
        w.reseal();
        w.unseal();
        let report = w.store.take_role_merge_report().unwrap();
        assert!(!report.transaction_failed);
        assert_eq!(report.converted.len(), 2);
        assert!(w.signs_in(2, &bob.0, bob.1.as_deref()));
        assert!(w.signs_in(3, &cy.0, cy.1.as_deref()));
    }

    #[test]
    fn rekey_reports_an_account_still_waiting_and_a_reset_clears_it() {
        use crate::rekey::RekeyBlocker;
        let w = World::new();
        w.seed(&Seed::new(1, "ann", "admin"));
        w.seed(&Seed::waiting(2, "bob", "editor"));
        let plan = w.store.rekey_plan().unwrap();
        assert_eq!(
            plan.blockers,
            [RekeyBlocker::Credential {
                username: "bob".to_owned(),
                resettable: true
            }]
        );
        w.auth()
            .reset(UserId(2), &temp(&w), &audit_record("x"))
            .unwrap();
        assert_eq!(w.store.rekey_plan().unwrap().blockers.len(), 0);
    }

    #[test]
    fn rekey_after_the_conversion_keeps_the_accounts() {
        let w = World::new();
        w.seed(&Seed::new(1, "ann", "admin"));
        w.seed(&Seed::waiting(2, "bob", "editor"));
        w.reseal();
        w.unseal();
        assert_eq!(w.store.rekey_plan().unwrap().blockers.len(), 0);
    }

    #[test]
    fn the_report_is_empty_when_nothing_waits() {
        let w = World::new();
        w.seed(&Seed::new(1, "ann", "admin"));
        w.reseal();
        w.unseal();
        assert!(w.take_report_is_none());
        assert_eq!(w.merge_rows().len(), 0);
        assert!(RoleMergeReport::default().is_empty());
    }
}
