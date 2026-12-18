# 25. Merge the editor and viewer roles into one user role

- Status: Accepted (supersedes the role table of [ADR 0020](0020-admin-ui-and-operator-authentication.md) and amends its account commands, errors and audit)
- Date: 2026-12-18

## Context

ADR 0020 gives operators three roles. `viewer` reads variable names, metadata and plain values. `editor` can also set and delete variables. `admin` can also read the audit log and manage runners. No role reads secured values or manages users; users are managed only from inside the container.

Two reasons to change this:
- **Writing a variable is a high privilege.** A variable that a job reads can influence that job (ADR 0019, amendment 2026-12-17). An editor can act on every runner that reads the variables it can write. In effect that is close to what an admin can do, and the difference is easy to misjudge when choosing a role.
- **Fewer roles, fewer mistakes.** Two roles split along the one line that matters, read or change, are easier to choose, review and test.

How the role is stored today:
- `operator_users.role` is `TEXT` with `CHECK (role IN ('viewer', 'editor', 'admin'))`. It has no row MAC and is not part of the access data's set MAC (ADR 0019).
- It is protected by the credential encryption. The context of `password_blob` and `totp_blob` is `lp8("operator-credential") | user id (u64) | lp8(username) | lp8(role) | lp8(field)`, so a role edited in the database makes sign-in fail.
- That binding has a cost here: changing a role means re-encrypting the account's blobs, which needs the master key. Migrations are plain SQL and run when the database is opened, while the store is sealed.
- SQLite cannot change a `CHECK` in place; the table must be rebuilt.
- Recovery-code hashes bind the user id, not the role. Sessions live only in memory and end at every seal and restart.

Attackers considered, as in ADR 0020 and ADR 0022:
- an operator with a `user` session, or someone who stole its cookie;
- someone who can write the volume, before the first unseal after the upgrade or later;
- someone who swaps a backup or rolls the database back.

## Decision

### Roles

Two roles: `admin` and `user`. This table replaces the one in ADR 0020.

| Permission | user | admin |
|---|---|---|
| Variable names, metadata and plain values | yes | yes |
| Set and delete variables; make a plain one secured | no | yes |
| Read secured values | no | no |
| Audit log | no | yes |
| Runners (with the runner API) | no | yes |
| Settings (webhooks, amendment 2026-12-18) | no | yes |
| Manage users | no | no (container only) |
| Own password, TOTP key, recovery codes, sessions | yes | yes |

- `user` has exactly the rights of the former `viewer`. Only admins change variables or runners; users are managed only in the container.
- `Permission` keeps its five values. `VariablesRead` is the only one a `user` holds.
- Access is still denied by default: every route declares one permission, and a single function maps roles to permissions.
- The stored names are `user` and `admin`. The context format of the credential encryption does not change; only the role name in it does.

### Upgrade: every editor and viewer becomes a user

Least privilege: nobody gains a right, and former editors lose writes. An admin promotes anyone who still needs them with `serafd user set-role NAME admin`. The conversion has two parts, because re-encrypting needs the master key.

**Migration 0005 (SQL, when the database is opened)**

1. It creates `operator_role_merge (user_id, old_role)`. `user_id` references `operator_users` with `ON DELETE CASCADE`, and `old_role` is `viewer` or `editor`. Every viewer and editor is recorded in it.
2. It rebuilds `operator_users` with `CHECK (role IN ('user', 'admin'))`: create a new table, copy every row with `editor` and `viewer` written as `user`, drop the old table, rename the new one.
   - Ids, every other column and the AUTOINCREMENT high-water mark are kept, so ids are still never reused.
   - Recovery codes stay.
3. serafd runs every migration with foreign keys off and `legacy_alter_table` off, as SQLite's documented procedure for rebuilding a table requires. With foreign keys on, dropping the old table would delete every recovery code through `ON DELETE CASCADE`.
   - Before the commit it runs `foreign_key_check` and refuses the migration if the check finds more violations than before.
   - The exact-schema check of ADR 0015 then compares the result with a fresh database, as for every migration.

**At unseal (`unseal`, and `recover` when it unseals)**

One `BEGIN IMMEDIATE` transaction handles each row of `operator_role_merge`:
- the account must have the role `user`;
- its blobs are opened under the old role's context and sealed again under the context for `user`;
- `auth_epoch` is raised;
- the row of `operator_role_merge` is deleted;
- one audit entry is written: actor `container`, action `user.role.merge`, outcome `success`, detail `user=NAME role=user from=editor` (or `from=viewer`).

**Accounts that do not qualify**
- This covers an account whose role is not `user`, or whose blob does not open under the old context.
- The account is left as it is, except that its row in `operator_role_merge` is deleted. It gets an entry with the outcome `error` and `reason=integrity`.
- It cannot sign in, as before, and `serafd user reset NAME` repairs it.
- The conversion only ever writes the role `user`, so it can never raise a role.

**Failures**
- The conversion never stops the unseal, like the access check of ADR 0019.
- If the transaction fails as a whole (for example, a full disk), it is rolled back, logged and audited as an error. It runs again at the next unseal. Until then, the accounts it would convert cannot sign in.
- `user reset` also deletes the account's row in `operator_role_merge`.

**What the operator sees**

The answer of `unseal` (and `recover`) says:
- how many accounts became `user`;
- the names of the former editors, with the command to promote them;
- the accounts that could not be converted, with `serafd user reset NAME`;
- a warning if no enabled admin is left.

### Sessions

Converted accounts are signed out. This needs no new code: the upgrade restarts serafd, the store starts sealed, and sessions live only in memory. The epoch is raised anyway, because ADR 0020 raises it for every role change and a later design might keep sessions.

### Backups, restore and rekey

- **Restore of an older backup.** `serafd restore` does not migrate (ADR 0022). `serve` migrates the restored database through 0005, and its first unseal converts the accounts and writes the entries. A backup taken between the upgrade and the first unseal still holds rows in `operator_role_merge`; they are converted at its first unseal.
- **Downgrade.** An older serafd refuses a database at version 5 (`SchemaTooNew`) and a backup of one (`BackupTooNew`). The way back is a backup taken before the upgrade, restored with the older image. Take one before upgrading.
- **Rollback.** A database rolled back to a copy from before the upgrade and opened with the new serafd is converted again. The editor role cannot come back that way.
- **Rekey.** It re-encrypts under the same context, so it is unchanged. An account still waiting for conversion does not open under `user` and is reported as a credential blocker; `user reset` clears it.
- **Access data.** The operator tables are not part of the access set MAC. The conversion changes no generation and needs no `access accept`.

### Commands and control protocol

- **Roles accepted.** `serafd user add NAME --role admin|user` and `serafd user set-role NAME admin|user`.
- **`editor` and `viewer`** exit 2 with: "`editor` and `viewer` were merged into the role `user`, which is read-only: use `user`, or `admin` for someone who must change variables".
- **Any other text** gets: "not a role: use `admin` or `user` (`admin` changes variables, manages runners and reads the audit log; `user` is read-only)".
- **`user list`** shows `user`.
- **Control protocol.** The role byte keeps 0 for `user` (the former viewer, same rights) and 2 for `admin`. Code 1, the former editor, is refused as malformed and is never reused. The protocol version does not change for this: an older client that sends 0 gets the same rights, and one that sends 1 is refused.

### UI

- **Variables page.** A `user` sees it without "Add variable", "Edit" and "Delete". The navigation has no Runners or Audit. An empty list says "No variables in this scope yet."
- **Refusals.** A refused page or form answers 403 "Not allowed" and records `ui.request.denied` with `reason=permission`, as before. The texts say who may do it:
  - "Only admins can change variables. Your role (user) is read-only. Ask an admin."
  - "Only admins can read the audit log. Ask an admin."
  - "Only admins can see and manage runners. Ask an admin."
  - anything else: "Only admins can do this. Ask an admin."

### Audit

- There is one new action, `user.role.merge`, described above.
- Existing entries keep the old role names: the log is history.
- `user.add` and `user.role` record `role=user` or `role=admin`.

### Threats

| Attacker | Prevented | Not prevented |
|---|---|---|
| A `user` session (an operator, or a stolen cookie) | Every change. Each write route needs an admin permission, a test checks every route for every role, and a forged form is refused and audited | Reading names, metadata and plain values, as for the former viewer |
| Volume write access before the first unseal | Raising a role. The conversion only writes `user` and skips any account whose role is not `user`, and an edited role still fails decryption. A planted `operator_role_merge` row for an admin changes nothing | Breaking accounts (editing `old_role`, deleting rows), which `user reset` repairs. Denial of service was already possible |
| Volume write access later, a swapped backup or a rollback | As in ADR 0020 and ADR 0022; a rolled-back copy is converted again | Bringing back removed accounts as `user` from an older copy, as ADR 0015 accepts |
| Former editors | Writing after the upgrade | Asking for admin, which also grants the audit log and runners |

### Tests

- **seraf-auth:**
  - `allows` against a literal table for every role and permission;
  - `editor`, `viewer` and `Viewer` do not parse.
- **seraf-store, migration:**
  - setup: a version-4 database with an admin, an editor and a viewer, covering every state (pending setup, recovery codes pending, active, disabled), with recovery codes and with the highest id removed;
  - after opening it: version 5, the exact schema and the new roles; `operator_role_merge` filled; every recovery code and the sequence kept.
- **seraf-store, conversion:**
  - after unseal: sign-in works for each account; epochs + 1 for the converted accounts only; the admin's row unchanged byte for byte; one `user.role.merge` entry each; no marker rows left;
  - a second unseal changes nothing;
  - the same through `recover`;
  - tamper cases: a planted marker for an admin, a wrong `old_role`, a role edited to `admin`, a deleted marker;
  - a conversion that fails as a whole leaves the unseal working and runs again;
  - the old context bytes match those version 4 wrote.
- **seraf-store, other paths:**
  - restore of a version-4 backup, then serve and unseal;
  - rekey after the conversion;
  - rekey with an account still waiting reports it, and `user reset` clears it;
  - a migration that drops a parent table keeps the children;
  - a migration that adds a foreign-key violation is refused and rolled back.
- **seraf-web:**
  - every route for both roles against a literal table;
  - for every route a `user` may not reach: a request with a valid session, CSRF token, Origin, `HX-Request` and form body gets 403, exactly one `ui.request.denied` entry and no change;
  - every POST route is either sign-in, setup, sign-out or the user's own account, or needs an admin permission;
  - the Variables page of a `user` has no write controls and no Runners or Audit links;
  - the refusal texts.
- **serafd:**
  - the role parser and its messages;
  - role codes 0, 1, 2 and 3;
  - `user list`;
  - the unseal answer;
  - a process test that upgrades a version-4 data directory.

## Alternatives considered

- **Keep storing `viewer` for the new role.** No table rebuild, and viewers need no conversion. But the database would say `viewer` where everything else says `user`, and `editor` would stay allowed by the schema. A later rebuild that "fixes" the name would break every credential. This is the fallback if SQLite cannot keep the AUTOINCREMENT high-water mark through the rebuild.
- **Editors become admins.** Nobody loses a right, but editors would gain the audit log and runners without anyone deciding that. Rejected: least privilege.
- **Convert in the migration only.** The blobs need the master key, which a migration does not have.
- **Write the audit entries in the migration.** The change happens at unseal, so an entry written earlier could report a conversion that later fails. ADR 0016 writes a change and its entry in one transaction.
- **Refuse the unseal when a conversion fails.** One damaged account would stop the runner API for everyone.
- **No marker table; try the old contexts at every unseal.** Implicit and permanent: any row from an older copy would be converted silently.
- **Drop the role from the credential context.** A volume writer could then promote a `user` to `admin` with one `UPDATE`.

## Consequences

- Only admins change anything in the UI. Teams that relied on editors promote those people to admin, or make changes with `serafd var` in the container.
- Promoting someone to admin so they can change variables also gives them the audit log and runners. A narrower write right (per scope, for example) would need a new ADR.
- The first unseal after the upgrade converts the accounts and says so. The restart signs everyone out anyway.
- `operator_role_merge` stays in the schema, empty, so that older backups can still be converted.
- serafd runs migrations with foreign keys off and checks them before the commit. Later table rebuilds use the same procedure.
- A database at version 5 cannot be opened by an older serafd. Take a backup before upgrading.
- The release notes say:
  - editors and viewers become `user`, which is read-only;
  - promote with `serafd user set-role NAME admin`;
  - `--role editor|viewer` is refused;
  - take a backup first;
  - the audit log has one `user.role.merge` entry per account.
- Follow-ups, in this PR order:
  0. `docs/adr-0025-user-role`: this ADR, the note in ADR 0020 and the index.
  1. `feat/store-migration-fk-off` (seraf-store): migrations with foreign keys off and the check before the commit.
  2. `feat/merge-user-role` (seraf-auth, seraf-store, seraf-web, serafd): the role, migration 0005, the conversion, the commands, the UI texts and the tests. One PR, because `Role` is shared by all four crates.
  3. `docs/user-role`: the operations guide and the CHANGELOG upgrade note.
- What would change this:
  - SQLite refusing to keep the sequence through the rebuild: then store `viewer` (see Alternatives considered);
  - a need for operators who write variables without seeing runners or the audit log: then a scoped write right, in a new ADR.

## Amendments

- 2026-12-18 ([ADR 0024](0024-variable-expiry-disable-and-notifications.md)): `Permission` gains a value, `Settings` (the webhook settings), granted to Admin only. Expiry, enable and disable are variable changes, so they stay Admin only too.
