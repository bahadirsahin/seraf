# 28. A note on each variable

- Status: Accepted (amends [ADR 0015](0015-encrypted-store-key-hierarchy-and-database-layout.md) and [ADR 0022](0022-master-key-rotation-backup-and-restore.md))
- Date: 2026-12-19

## Context

An admin often needs to say where a value comes from or whom to ask about it. Today there is no place for this. The name of the variable is the only hint.

Decided by the user (2026-12-19), release v0.5.0:
- **A separate command.** The note is set with `serafd var note show|set|clear`. `serafd var set` gets no note option.
- **A damaged note in the edit form.** Saving replaces it, or removes it if the field is empty. The form says so.
- **A damaged note and `rekey`.** `rekey` stops until the note is cleared, as it does for a damaged value.
- **Hidden characters.** They are refused and the line is named. The text is never changed silently.
- **The texts** of the UI and the command.

Existing constraints:
- Every signed-in user of the admin UI can read the note. It is not a place for secrets.
- Runners must never receive it, and a damaged note must never block the runner API.
- Encrypted items carry a context that binds them to their place (ADR 0015).
- `rekey` re-seals every encrypted item and blocks on one that does not decrypt (ADR 0022).

## Decision

### The main choices

| Choice | Decided | Rejected | Why |
|---|---|---|---|
| Where the note lives | Its own table, `variable_notes` | A column in `variables` | The runner queries read `variables`. A table they never name is easy to prove in a test, and runner timing stays the same. |
| Protection | Sealed like a value, under its own context label; not access data | Access data with a MAC, as in ADR 0024 | Access data that fails its check closes the runner API. A damaged note must not do that. |
| Command | `serafd var note show\|set\|clear` | An option on `var set` | An argument shows in `ps` and in shell history. Standard input already carries the value. |
| Damaged note in the edit form | Saving replaces it, or removes it if the field is empty; the form says so | A separate box "Remove the damaged note" | Nothing readable is lost, and there is no extra step. |
| Damaged note and `rekey` | Block, and name the clear command | Drop the note and report it | The same rule as for a damaged value. Nothing is lost without the admin knowing. |
| Hidden characters | Refuse and name the line | Remove them on save | Nothing inside the text changes without the admin knowing. Only line endings and blank space at both ends are cleaned up. |

### Storage

```sql
CREATE TABLE variable_notes (
    variable_id INTEGER PRIMARY KEY REFERENCES variables (id) ON DELETE CASCADE,
    revision    INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 4294967295),
    note_blob   BLOB CHECK (note_blob IS NULL OR length(note_blob) <= 4096)
) STRICT;
```

- Migration 0008 only adds this empty table.
- `note_blob` is NULL after a clear. A clear keeps the row and raises the revision, so "clear, then set" never returns to an old revision.
- Deleting a variable deletes its note. A variable added again starts with no note.
- A note change never touches `variables.updated_at`, because runners receive it. It writes no value version.
- After a replace or a clear, the store runs `checkpoint`, as a delete does.
- All SQL for the table is in `notes.rs`. A source test checks that no other file names it.

### Encryption context

The note is sealed with `seal_value` under a fresh data key, as the webhook settings are. There is no new subkey and no new crypto function.

The context is:

`lp8("variable-note") | scope | repository_id | environment_id | lp8(slug) | lp8(environment) | lp8(name)`

Value contexts start with `lp8("variable")`, and both AADs include the context. A note cannot open as a value, and a value cannot open as a note.

**Bound:** scope, ids and names.

**Not bound:**
- *The secured flag.* Every signed-in user reads the note anyway. Binding the flag would let a damaged note block securing a variable.
- *The row id.* SQLite reuses it.
- *Creation time and revision.* They are plain columns that the same attacker can edit.

An attacker who can change the volume while serafd is stopped:

| Action | Result |
|---|---|
| Reads a note, writes their own text, moves a note to another variable or scope | Prevented. The text stays unreadable, and a note that was written or moved shows as damaged. |
| Deletes a note, or puts back an older note of the same variable | Not detected |

### The limit

A note deleted in the database file, or an older note of the same variable put back, is not noticed.

This is accepted:
- The attacker can only choose among texts that an admin wrote for that same name and scope.
- ADR 0015 accepts the same for values, where it is worse.
- Making the note access data would detect it, but a damaged note would then close the runner API.

Renamed or swapped names in the database show the note as damaged. A future rename of a repository must re-seal its notes.

### Counting and checks

The rules are in `seraf-core/src/note.rs`. The store enforces them.

The limit is 500 Unicode code points of the note as it is stored. Four steps, in this order:
1. Remove one leading U+FEFF.
2. Turn CRLF and a lone CR into LF.
3. Remove spaces, tabs and LF, and only these three, at both ends.
4. Count code points.

An empty result means no note. The stored size is at most 2,000 bytes.

Examples:
- Composed ş (U+015F) counts 1. Decomposed ş (s and U+0327) counts 2.
- The warning sign with U+FE0F counts 2.
- The technologist emoji (person, U+200D, laptop) counts 3.

The browser does the same four steps and counts with `[...text].length`. It never uses `trim()` or `.length`. The server decides. The form has no `maxlength`, because browsers count differently and cut pasted text silently. One shared fixture file with texts and their expected count and result is read by the Rust test and the browser test, as `fixtures/value-checks.json` is.

Combining marks are ordinary characters. There is no normalization.

### Hidden characters

Refused, with the code and the line:
- control characters except LF and tab;
- every character of `is_hidden_char` (`value_format.rs`), which includes U+200C and U+200D;
- U+FE0E.

U+200D and U+FE0F are allowed only inside a valid emoji sequence (the structure of UTS #51):
- **Keycap:** one of `0-9 # *`, U+FE0F, U+20E3.
- **Element:** an Extended_Pictographic character, then optionally U+FE0F or one skin tone (U+1F3FB to U+1F3FF).
- **Joined:** an element, then one or more of (U+200D, element). A U+200D that is first, last, doubled or next to anything else is refused.
- **Subdivision flags:** exactly three: U+1F3F4, the tag letters of `gbeng`, `gbsct` or `gbwls`, U+E007F. Any other tag character is refused, because tags can carry hidden text.

Flags of two regional indicators contain nothing hidden and need no rule. The Extended_Pictographic ranges are a constant table made with Node (Unicode 17). There is no new crate.

**Known effect:** U+200C and U+200D between letters, as some scripts use them, are refused.

The file-name rules stay as they are. The note rules are not repeated when a stored note is read, so they can be tightened later.

### Where a note never goes

The note is returned only by `Store::variable_note`. It is never a field of `Variable`, `VariableInfo` or `VariableRow`. The first two feed the runner API.

A note never appears in:
- runner calls, `seraf ls`, `seraf get`, `seraf run` or `seraf export`;
- error messages;
- webhooks;
- the audit log or any other log. The audit entry has the action `variable.note` and the detail `<target> <name>; note=added|changed|removed`, plus `was=damaged` where it applies. It holds no text and no length.

A test sets a marker text and checks that it is absent from all of these.

### Edit and outdated forms

- The edit and delete forms carry a hidden `note_was` with the revision the admin saw. A different revision always refuses the save and writes nothing.
- After an outdated refusal with a changed note, the field shows the stored note and the typed one appears below it to copy.
- An equal text writes nothing: no revision, no audit entry.
- A note change is allowed when no intact version exists, and while the access data fails its check, like a value change. Creating and deleting stay refused then.

### Damaged notes

| Place | Result |
|---|---|
| List | Never reads notes |
| Variable page | A badge and one sentence. The page works. |
| Edit form | Empty field and a notice. Saving replaces the note, or removes it if the field is empty. |
| Command `show` | Exit code 1 and the replace and clear commands named |
| `rekey` | Blocks and names the clear command |
| Backup and restore | Copied as they are |
| Runner API | Not affected |

### Rekey, backup, upgrade and the way back

- `rekey` re-seals notes in the same release as the migration. Its plan, outcome and audit text gain a note count.
- A note whose variable is gone, which only an edit of the database file can leave, also stops `rekey`. No command can reach such a note, so the message says to restore a backup.
- A backup holds notes as sealed blobs. Restore copies them and never migrates (ADR 0022).
- An upgrade runs migration 0008, which adds an empty table. No value changes.
- An older serafd refuses the new database. The way back is a backup made before the upgrade.
- Tests migrate databases of every release from 0.1.0 on. Each must unseal with all values unchanged and no notes, then set, change, clear and rekey a note. Fixtures that are missing are generated with each tag's own code.

### The command

`serafd var note show|set|clear (--global | --repo SLUG [--env NAME]) NAME`

- `set` reads standard input to its end: a pipe, a file, or typing ended with Ctrl-D.
- It asks the daemon first, so a typo or a sealed store shows before the admin types.
- Empty input is refused and never clears. Use `clear`.
- **A note is never taken as an argument.** It would show in `ps` and in shell history. Extra words are refused without being repeated, and the message says to rotate the value if it was a secret.
- `var set` leaves the note alone. `var ls` does not change.
- Exit codes are as for other `var` commands. `show` without a note exits 0.
- `show` prints LF and tab as they are and escapes any other character on the refused list.
- The control protocol goes from version 9 to 10 with three opcodes. The 4 KiB payload limit is unchanged.

### Admin UI

- The existing routes and permissions apply: admins write, every signed-in user reads the page.
- The note shows as escaped plain text in its own block, with `dir="auto"`. There are no links and no Markdown.
- The form warns: "Do not enter passwords, tokens or keys here. Every signed-in user can read the note."

## Alternatives considered

- **A column in `variables`.** Rejected, see the table above.
- **The note as access data.** Rejected, see the table above.
- **Binding the secured flag or a version into the context.** Rejected. It would add no protection for a text that every user can read, and a damaged note could block securing.
- **A timestamp for the outdated-form check.** Rejected. It is too coarse. A plain revision number is exact.
- **`maxlength` on the field.** Rejected. Browsers count differently and cut pasted text silently.
- **Removing hidden characters on save.** Rejected. The text would change without the admin knowing.
- **A "Remove the damaged note" box.** Rejected. Saving an empty field already removes it, and nothing readable is lost.
- **Allowing U+200C and U+200D everywhere.** Rejected. They can hide text. Emoji sequences are the only exception.

## Consequences

- A note is plain, short text next to a variable. Runners cannot see it.
- Deleting a note, or putting an older one back, outside serafd is not noticed. The effect is limited to texts an admin wrote for that name.
- Text with U+200C or U+200D between letters is refused.
- If a secret was typed into a note, clear the note and rotate the secret. Old backups still hold it.
- The upgrade cannot be undone in place. Make a backup first.

## Amendments to other ADRs

- **ADR 0015:** one more encrypted item, `variable_notes.note_blob`, with the context above and without the secured flag.
- **ADR 0022:** `rekey` also re-seals `variable_notes.note_blob` and blocks on a note that does not decrypt. The BLOB and label allow-list gains `variable_notes.note_blob`.
