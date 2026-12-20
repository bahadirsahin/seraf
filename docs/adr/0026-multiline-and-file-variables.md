# 26. Multiline and file variables

- Status: Accepted (amends [ADR 0010](0010-a-cli-for-runners-secrets-stay-out-of-argv-and-files.md), [ADR 0015](0015-encrypted-store-key-hierarchy-and-database-layout.md), [ADR 0019](0019-runner-api-and-identities.md) and [ADR 0020](0020-admin-ui-and-operator-authentication.md))
- Date: 2026-12-18

## Context

Today a value is, in practice, one line of text:
- The admin UI's value field is a single-line password input. Browsers drop line breaks from it, so an SSH key or a PEM certificate cannot be entered there.
- `serafd var set --stdin` accepts line breaks, but nothing marks the value as multi-line, and a missing final line break is easy to miss.
- Binary files (a `.p12`, a `.jks` keystore) cannot be stored at all. A value is UTF-8 text without NUL bytes (`SecretValue`), and the runner API carries it as a protobuf `string`.
- Many tools want a path, not a value: `ssh -i`, Gradle's `storeFile`, `gcloud --key-file`, `kubectl --kubeconfig`, `security import`. Jobs then write `seraf get NAME > file`, which creates the file with the shell's umask, often readable by every local user.

Decided by the user (2026-12-18):
- **Three value formats**, not typed parameters: Text (today), Multiline text, File.
- **Text** refuses line breaks in new values. `serafd var set` without `--format` picks Multiline for input with a line break.
- **Multiline:** Windows line endings (CRLF) become LF. A final line break is kept as entered.
- **File:** binary content, stored as base64 with the original file name, decoded when fetched. At most 48 KiB for now, because `MAX_VALUE_LEN` (64 KiB) applies to the stored base64.
- **Switching on edit:** Text ↔ Multiline without a new value; the server saves the value again under the new format, secured values included. To or from File needs a new value.
- **Light checks** that warn and never block. They are shown live in the form, in the notice after saving and by `serafd var set`, with the same wording.
- **`seraf get NAME --to-file PATH`:** mode 0600, atomic, no overwrite without `--force`, decodes File values.
- **`seraf run`:** Text and Multiline as environment variables, as today. A File value as `NAME_FILE=<path to a 0600 file>`, removed when the command exits. `seraf` stays the command's parent only when File values are present.
- **Admin UI,** as in the approved v0.4.0 mockups (screens 1 to 8g):
  - a format choice;
  - a secured textarea is hidden when the field loses focus and is opened again with Show; there is no CSS masking. An existing secured value offers Replace only;
  - "Load from file…", and a counter "N lines · N bytes";
  - Multiline and File are secured by default and can be unticked;
  - the variables list shows Format, Created and Updated columns; a lock icon (SVG) in the Format badge marks secured values, and the Secured column goes.
- **Release:** v0.4.0, after v0.3.0. The control protocol goes to version 9.

Existing constraints:
- A value is encrypted under a context that binds its scope, ids, names, `secured` flag and version (ADR 0015). Old values must stay readable after any change.
- Withheld and missing names cost the same work on the fetch path: no value read, nothing proportional to a value's size (ADR 0024).
- ADR 0010 and ADR 0019 say `seraf` never writes a value to a file. `seraf run` replaces itself with the command (`exec`), so nothing is left to clean up after it.
- A UI POST must have an `application/x-www-form-urlencoded` body sent by htmx, scripts come only from the server itself, and a body is at most 256 KiB. Secured values never go to the browser, and no UI method returns one (ADR 0020).
- `seraf` runs on Linux and macOS only (ADR 0021).

Attackers considered, in addition to those of ADRs 0015, 0019, 0020 and 0024:
- **Someone who can write the volume, without the master key.** They may try to relabel a value's format or file name.
- **An admin, or a stolen admin session.** They may try to make runners write a file at a chosen place or with a chosen name, or to read a secured value back through a format switch.
- **Another local user on a runner host.** They may try to read or swap a file that `seraf` writes.
- **A job on the runner.** It already reads everything its runner may read (ADR 0019).
- **Readers of logs, job logs and the audit log.**

## Decision

### Three formats

| Format | For | Stored as | Rule for a new value | Runners get |
|---|---|---|---|---|
| Text (1) | tokens, URLs, flags | the text | no line break (CR or LF) | the text |
| Multiline (2) | SSH keys, PEM, kubeconfig, JSON credentials | the text, CRLF → LF | UTF-8, no NUL | the text, every line break kept |
| File (3) | `.p12`, `.jks`, other binary files | standard base64 (padded, one line) and the file name | 1 to 49,152 bytes | the decoded bytes |

- **Size.** `MAX_VALUE_LEN` (65,536 bytes) applies to what is stored. Base64 is 4/3 of the file, so a file has at most 49,152 bytes (48 KiB). That fits SSH keys, PEM chains, kubeconfigs, service-account JSON, Android keystores and Apple `.p12` files.
- **Every format can be secured or plain.** Secured stays write-only (ADR 0017).
- **Text and Multiline differ only in input, checks and display.** Runners receive both the same way. A Text value with line breaks written before 0.4.0 (through `--stdin`) keeps format Text and is served exactly as before, until an admin switches it.
- **File names.**
  - Only the last path component is kept (anything up to the last `/` or `\` is dropped).
  - 1 to 128 bytes of UTF-8, no control characters, not `.` or `..`.
  - Not only spaces.
  - No hidden characters (invisible, blank or text-direction), which can make a name display as something else: U+00AD, U+034F, U+061C, U+115F to U+1160, U+17B4 to U+17B5, U+180B to U+180F, U+200B to U+200F, U+2028 to U+202E, U+2060 to U+206F, U+2800, U+3164, U+FE00 to U+FE0D, U+FEFF, U+FFA0, U+FFF0 to U+FFFB, U+1BCA0 to U+1BCA3, U+1D173 to U+1D17A and U+E0000 to U+E0FFF. The error reads "The file name contains a hidden character. Rename the file and try again."
    - Stored names are checked again when read. After the first release this list may shrink but never grow, because a longer list would make existing files unreadable.
    - U+FE0F stays allowed, because common emoji contain it. U+200C and U+200D are refused, which also refuses some Persian and Indic names and joined emoji: rename the file, or leave the name out on the command line.
  - Optional on the command line.
  - Shown to people, and gives the extension of the files `seraf run` writes. Never used as a path.
- **Lines.** A value's line count is the number of LF characters, plus one if the value is not empty and does not end with LF. The server and the form's script count the same way.

### Changing the format

- **Text ↔ Multiline, without a new value.** The admin switches the format in the edit form and leaves the value alone. The browser sends only the new format; it never holds a secured value. On the server, in one transaction:
  1. the current version is opened under its own context;
  2. the same bytes are sealed as a new version under the new format's context, with a fresh data key;
  3. `current_version` and `updated_at` move on, and the audit entry is written (see "Audit").

  Secured values work the same way; the store's existing keep-value path (used by the secured upgrade) does it. Older versions keep their format.
  - **The content is kept byte for byte.** Normalization applies to new values only. The checks run on the kept content and warn as usual.
  - **Multiline → Text** is refused if the content has a line break, with the error "A Text value cannot contain a line break. Choose Multiline text for values with line breaks."
  - The answer to the browser carries the new line and byte counts, never content.
- **To or from File** needs a new value or file. Bytes are never reinterpreted as base64, or the other way round.
- **Otherwise,** keeping the current value keeps its format and file name.
- The command line always sets a value, so switching without a new value is in the UI only.

### Checks

One implementation in `seraf-core`, used by the store, the UI handler and `serafd var set`. The store enforces the format rules on every new value.

- **Normalization, Multiline only.** CRLF → LF, and a leading UTF-8 byte order mark is removed. Values pasted from Windows carry CRLF, and browsers may send a textarea's line breaks as CRLF. File content is never changed.
- **Warnings never block the save.** Each one has a code and one text, used in three places:
  - **live in the form,** from the first-party script, which repeats the checks as the admin types or loads a file;
  - **in the notice after saving,** from the server; its result is the one recorded;
  - **on standard error of `serafd var set`,** after `warning: `, with exit code 0.
- They name a code at most, never content. The audit entry records the codes.

| Code | Format | When | Text |
|---|---|---|---|
| `private-key` | Multiline | a block whose label ends in `PRIVATE KEY`, ending with a line break | "Looks like a private key: kept with its final newline." |
| `no-final-newline` | Multiline | the same, without a final line break. OpenSSH refuses such keys | "Looks like a private key without a final newline. Some tools, such as OpenSSH, refuse it." |
| `pem-invalid` | Multiline | a `-----BEGIN X-----` without its `-----END X-----`, a mismatched label, or a body that is not base64 (RFC 7468; `Proc-Type` and `DEK-Info` headers allowed) | "Looks like a PEM block, but it does not parse. It is saved as typed." |

- There is no other parsing: no DER, no X.509, no JSON. Checks also run on secured values, at save time, where the server holds the plaintext anyway.
- The script and the server must agree. UI tests run both on the same fixtures.

### Storage and integrity

Migration 0007 adds three columns to `variable_versions`:

    ALTER TABLE variable_versions ADD COLUMN format INTEGER NOT NULL DEFAULT 1
        CHECK (format IN (1, 2, 3));
    ALTER TABLE variable_versions ADD COLUMN file_name TEXT
        CHECK (file_name IS NULL OR (format = 3 AND length(CAST(file_name AS BLOB)) BETWEEN 1 AND 128));
    ALTER TABLE variable_versions ADD COLUMN line_count INTEGER
        CHECK (line_count IS NULL OR line_count >= 0);

- **Per version, not per variable.** `seraf get --version N` must decode version N as it was written, and a variable may change format between versions.
- **Existing rows become Text** through the default, with no line count. No step at unseal, no re-encryption.
- **Bound into the encryption context.** For Multiline and File, ADR 0015's context gets a suffix:

      ... | secured (u8) | version (u32) | lp8(name) | format (u8) | lp8(file_name, empty if none)

  - Text appends nothing. A Text context is byte for byte ADR 0015's, so every existing value stays readable.
  - ADR 0015's context ends with a length-prefixed field, so a context with a suffix never equals one without it.
  - The blob layout (version byte 1) does not change.
- **Why the context, and not access data.**
  - ADR 0024 kept lifecycle out of the context because it changes without a new version. A format change always writes a new version, a switch included, which is encrypted anyway. Binding it costs nothing.
  - Relabelling the format or the file name in the database makes the value fail to decrypt. The fetch fails with `internal`, and nothing reaches a job. `secured` is protected the same way (ADR 0015).
  - The access set and its recovery commands do not grow.
- **Sizes for display.** The UI shows sizes without decrypting, so no UI method ever opens a secured value:
  - bytes come from the stored blob's length (93 bytes of overhead; for a File, three quarters of the base64);
  - `line_count` is written with each version: lines for Text and Multiline; for a File, lines if the file is UTF-8 text, otherwise NULL, which the UI shows as "binary".
  - Rows from before 0.4.0 have no line count and show bytes only.
  - `line_count` is display data and is not bound. A writer who changes it changes a number on a screen.
- **What stays unauthenticated.** Listings (`seraf ls`, `serafd var ls`, the UI) read the plain columns without decrypting, as they read names today. A writer can make a listing show a wrong format or size. They cannot make a fetch deliver content in another format.
- **Every re-encryption keeps the suffix.** The secured upgrade (`reencrypt_all`) and `serafd rekey` build each version's context with that version's format and file name. Tests cover rekey, backup and restore of Multiline and File values, and a switch of a secured value.
- **Fetch path.** `format` and `file_name` are read with the served winner's value, after the lifecycle decision. The withheld and missing paths read nothing new, so ADR 0024's work class is unchanged. The new columns sit after `value_blob` in the row, and reading them may walk the value's overflow pages. That is why they are never read for a name that is not served.
- **Created and Updated.** No new column is needed:
  - `variables.created_at` and `updated_at` exist since migration 0001 and are set on every row. Existing rows show their real creation time.
  - The read model gains `created_at`: the store's `VariableInfo` and `ListedVariable`, and the UI's variable rows.
  - Created is when the variable was first written at its scope. Deleting it and adding it again starts over.
  - Updated is the time of the newest version. A secured upgrade and a format switch each write one. Lifecycle changes leave both alone (ADR 0024).
  - Backups and restores keep both.

### Runner API

The change is additive. The API revision stays 1.

    enum ValueFormat {
      VALUE_FORMAT_UNSPECIFIED = 0;   // an older server: treat as TEXT
      VALUE_FORMAT_TEXT = 1;
      VALUE_FORMAT_MULTILINE = 2;
      VALUE_FORMAT_FILE = 3;
    }
    message Variable     { ...; ValueFormat format = 6; optional string file_name = 7; }
    message VariableInfo { ...; ValueFormat format = 7; }

- For a File, `Variable.value` carries the stored base64 text. The client decodes it, so the value stays text everywhere else (`SecretValue`, the control protocol, the UI).
- The answer limit of `ListVariables` (4 MiB) counts the base64 text.
- **An older `seraf` with a File value** ignores the new fields and treats the base64 as text:
  - `get` prints it, `run` sets `NAME=<base64>` and no `NAME_FILE`, and `export` includes it;
  - nothing is lost (`seraf get NAME | base64 -d` works), and no path is invented;
  - a job written for `NAME_FILE` fails with an empty path, which never prints the content;
  - the release notes say: upgrade `seraf` on runners before adding File variables.
- **A newer `seraf` with an older server** sees `UNSPECIFIED` and treats every value as Text, which is what older servers hold.

### `seraf get`

    seraf get NAME [--version N] [--reveal] [--base64] [--to-file PATH [--force]]

- **To a pipe:** Text and Multiline exactly as stored, as today. File as the decoded bytes.
- **To a terminal:** a File value is always refused, even with `--reveal`, unless `--base64` asks for its text form, which follows the rule for text: secured needs `--reveal`. Binary output can garble a terminal and is never useful there. The message names `--to-file PATH` and piping. Text and Multiline keep today's rule: secured needs `--reveal`.
- **`--base64`** (File only) checks and writes the stored base64 text, for manifests and steps that want base64 (a Kubernetes `Secret`, an existing `| base64 -d`).
- **`--to-file PATH`** writes the value (decoded for File) to PATH and nothing to standard output. Standard error gets one line: name, format, size, path and mode, never content.
  - **Atomic.** A temporary file with a random name is created in PATH's directory with `O_EXCL` and mode 0600, whatever the umask. It is written, synced and moved into place. A crash leaves the old file or none, never half a file.
  - **Without `--force`,** PATH must not exist. The last step cannot overwrite: a hard link, or `renameat2` with `RENAME_NOREPLACE`, fails if PATH appeared in the meantime.
  - **With `--force`,** an existing file or symlink at PATH is replaced with `rename`. A symlink is replaced, its target is never followed. A directory is refused.
  - **The whole path is checked,** not only the last directory, because the tool that reads the file follows the path again.
    - Every directory on the path must belong to the user or root. If group or others can write it, it must be sticky like `/tmp`.
    - Every symlink on the path must belong to the user or root, and the directories it leads to are checked the same way.
    - Otherwise another user could swap the file before the tool reads it. The refusal names the directory or symlink, says why, and gives the way out: a private directory from `mktemp -d`.
    - **The cost:** some common places are refused. A job that runs as root in a container, with a workspace owned by another user id, cannot write anywhere inside that workspace, not even in a subdirectory it made itself. Directories that are group-writable, as a umask of 002 creates them, are refused too. `/tmp` and `mktemp -d` work in both cases. The rule starts strict because it can be loosened later, but not tightened without breaking jobs.
  - **The mode and the owner are read back** before anything is written. If the file system gives group or others access anyway, or gives the file to another user (some network shares do), the command refuses.
  - **On a Mac shared with other users, these checks cannot prove that the directory is private.** Access control lists are not checked there: one can let other users read new files whatever their mode, or replace them. Nor is who mounted a disk image: another user's image can report you as the owner of everything on it.
  - **On Linux, a FUSE file system that another user mounted with `allow_other`** can misreport owners in the same way. This works only where the administrator set `user_allow_other` in `/etc/fuse.conf`, which is off by default. Refusing every FUSE file system would break rootless containers.
  - **An interrupted write.** SIGINT, SIGTERM and SIGHUP are held back until the short write has finished or failed; then `seraf` exits with 128 + the signal number. PATH has its old state or the whole new file. SIGKILL or a power cut can leave the temporary file behind, with mode 0600.
  - Secured values need no `--reveal`: a file is not a terminal.
  - PATH always comes from the command line, never from the server.

**Why this reverses ADR 0010 for one flag.** Tools that take only a path are common in CI: SSH, code signing, cloud SDKs, Kubernetes. Without the flag, jobs write `seraf get NAME > file`:
- the shell creates the file before `seraf` runs, with the shell's umask, often 0644 (readable by every local user);
- a failure leaves an empty or partial file;
- the secured-to-terminal check does not apply.

Process substitution (`<(seraf get NAME)`) fails with tools that read twice, check the file's mode, or open the path from another process (Gradle's daemon). `--to-file` is safer than every workaround, and it is bounded:
- one explicit flag per command;
- a fixed mode, an atomic write, no overwrite by default and a directory check.

`seraf export` still writes only to standard output. Its test `export_has_no_option_to_write_a_file` stays.

### `seraf ls` and `seraf export`

- `seraf ls` adds a FORMAT column (`text`, `multiline`, `file`) and the JSON key `format`. Its SECURED column stays.
- `seraf export` leaves File values out, in both formats.
  - One line on standard error names them and the next step: `seraf get NAME --to-file PATH`, or `seraf run`.
  - Naming a File variable with `--only` exits 64 with the same advice.
- Multiline values export as today. The shell format keeps line breaks inside single quotes, which `eval` restores exactly; JSON writes `\n`.

### `seraf run` with File values

**Without File values, nothing changes:** `seraf` replaces itself with the command (`exec`).

**With at least one File value,** `seraf` must still be there when the command ends, to remove the files:

1. **Directory.** `seraf` creates a private directory `seraf-run-<pid>-<16 random hex>`, mode 0700, in the first usable place:
   - `--files-dir DIR`, if given;
   - `$XDG_RUNTIME_DIR` (per user, in memory), if it belongs to the user and has mode 0700;
   - on Linux, `/dev/shm` (in memory);
   - `$TMPDIR`, then `/tmp`.

   The base directory is judged by the same whole-path check as `--to-file`: a directory that others can write must be sticky, or it is refused. An automatic place that cannot be used is skipped, also when writing there fails. `--files-dir` has no fallback. If a file cannot be written and the directory cannot be removed either, the run stops with an error instead of trying the next place.
2. **Files.** Each File value becomes `<NAME><.ext>` there, mode 0600.
   - It is created relative to the directory's descriptor, with `O_EXCL`, without following symlinks.
   - `.ext` is the stored file name's extension if it has 1 to 16 ASCII letters or digits, so that `security import` and similar tools recognize the type. Otherwise there is none.
   - Two File values whose file names differ only in upper and lower case are refused, because some file systems treat them as one file.
3. **Variables.** `PREFIX + NAME + "_FILE"` holds the file's absolute path. `NAME` itself is not set.
   - The derived name must pass the refused-name check (`GIT_CONFIG_FILE` is refused, for example).
   - It must not collide with another variable being set.
   - Either problem stops the run before anything is written.
4. **Command.** `seraf` starts the command as its child, in the same process group, with the caller's umask, and waits.
   - **Signals.** `seraf` catches SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGUSR1 and SIGUSR2, so it is not killed before it cleans up, and forwards them to the child. In the foreground of a terminal, SIGINT and SIGQUIT come from the terminal and already reach the child, so they are not sent twice. The limits:
     - SIGINT or SIGQUIT sent only to `seraf` in the foreground of a terminal does not reach the child, since `seraf` cannot tell it from Ctrl-C. Example: a container with a terminal and `STOPSIGNAL SIGINT`. SIGTERM, the default, is always forwarded.
     - A signal sent to the whole process group reaches the child twice, once directly and once forwarded. Some tools treat a second signal as "quit at once" and skip their clean shutdown, so a supervisor should signal `seraf` only.
     - Signals that were ignored at the start (`nohup`) stay ignored on Linux. On macOS, `seraf` cannot ask which ones are ignored without `unsafe` code, so there the child gets the default action.
   - **Exit.** After the child exits, `seraf` removes the files and the directory, then exits with the child's code. If a signal killed the child, it exits with 128 + the signal number, which is what a shell reports.
   - **Memory.** The values are dropped once the child has started. The copy the standard library made for the child's environment is freed, not wiped. The memory of a running process is out of scope (SECURITY.md).
5. **Leftovers.** SIGKILL, a crash or a power cut leaves the directory behind.
   - Every `seraf run` that writes files first removes this user's leftovers in the same base directory, without a message.
   - A process id does not prove that a run is over: containers that share a `/tmp` or `/dev/shm` have separate process ids, and ids are reused. So each run holds an exclusive `flock` on its directory until it ends, and the child does not inherit it.
   - A directory is removed only if its name matches exactly, it is a real directory of this user with mode 0700, it is at least 60 seconds old (a time in the future counts as young), and its lock can be taken at once.
   - **Only where the lock protects everyone who can see the directory.** A lock on a directory works only within one machine's kernel. On NFS, SMB, FUSE, 9p or a folder shared with a virtual machine, another machine's live files could be deleted.
     - The run that cleans up leaves everything on a file system that is not known to be local.
     - The run that writes checks too, since a folder can be local for one side and shared for the other. If it is not known to be local, the directory is named `seraf-run-shared-<pid>-<16 random hex>`, which no later run removes. After a crash it must be deleted by hand.
   - `seraf` deletes its own files first, then the directory with everything the command added. It never deletes into a file system mounted inside the directory: then the directory stays. At the end of a run `seraf` says so; a run that removes leftovers stays silent.
   - **The limit:** the lock belongs to `seraf`, not to the command. If `seraf` is killed with SIGKILL while its command keeps running, a later run may remove the files that the command still uses, once the directory is 60 seconds old.
   - Memory-backed places also empty at reboot.
   - On macOS, `$TMPDIR` is on disk, on the encrypted system volume.

- A process that outlives the command, such as a daemon it started, loses the file when the command exits. A job that needs the file longer uses `seraf get --to-file`.
- ADR 0019's exit codes stay: the command's code once it has started, 126 or 127 if it cannot start.

### `serafd var set` and `var ls`

    serafd var set SCOPE NAME [--format text|multiline|file] [--file-name NAME] [--stdin] [...existing flags]

- `--format multiline` and `--format file` need `--stdin`. At most 65,536 bytes are read for text, 49,152 for a file. Example: `docker exec -i serafd /serafd var set --repo app --format file --file-name release.jks ANDROID_KEYSTORE --stdin < release.jks`. The container cannot read host paths, so the file name is given, not taken from a path.
- **Without `--format`:** input with a line break becomes Multiline, other input Text. `var set --stdin < key.pem` keeps working as in 0.3.0.
- Input that is not UTF-8 or holds a NUL byte is refused, with the advice to add `--format file`.
- `--format text` with a line break is refused, naming `--format multiline`.
- New variables stay secured by default on the command line, in every format.
- Warnings go to standard error with the texts of "Checks". The exit code stays 0.
- `serafd var ls` adds FORMAT and, for File, the file name and size.
- The control protocol goes to version 9. Older clients are refused as before.

### Admin UI

The approved v0.4.0 mockups (screens 1 to 8g) are the reference. Texts quoted here are theirs, except two that were approved separately on 2026-12-18: the `no-final-newline` warning and the "This file is not text" message. The forms keep ADR 0020's mechanics: `hx-post`, the CSRF header, urlencoded bodies, no inline script, secured values never sent to the browser.

**Variables list** (`GET /variables`, screen 5)
- **Columns:** Key, Value, Format, State, Scope, Expires (UTC), Created (UTC), Updated (UTC), Actions. Created and Updated show the UTC day.
- **The Format badge** reads `text`, `multiline` or `file` with the extension (`file .jks`). A secured variable's badge starts with a lock icon, and the Secured column goes.
  - The lock is an inline SVG drawn in `currentColor`, with `aria-hidden="true"` and `focusable="false"`, followed by the screen-reader text "Secured, ".
  - There is no `style` attribute or script, so ADR 0020's template test still passes.
  - The hint below the list adds: "A lock in the Format column marks a secured variable."
- **The Value column** shows:
  - plain Text: the value, as today;
  - plain Multiline: "{first} + {n} lines";
  - File, secured or plain: "{name} · {size}", for example "release.jks · 2.7 KiB" (metadata only);
  - secured Text or Multiline: the mask.

**Variable page** (`GET /variables/view`, ADR 0024; screens 6a to 6c)
- Adds Format, Size ("27 lines · 1742 bytes", or for a File "2.7 KiB · binary"), and Created and Updated with the time.
- **For a File** it adds File name and "Runner command" (`seraf get KEYSTORE --to-file release.jks`). The value reads "The content of a file is never shown.", secured or plain.
- **A secured Text value** shows no Size: a password's length helps guessing.

**Add and edit form** (`GET /variables/edit`, `POST /variables/set`; screens 1 to 4c and 7a to 8g)
- **Format** is a group of three radio buttons, "Text", "Multiline text" and "File", each with its approved hint. The value control follows the choice:
  - **Text:** today's single-line field.
  - **Multiline text:** a `<textarea class="mono">` with `autocomplete="off"`, `spellcheck="false"`, `autocorrect="off"` and `autocapitalize="off"`, with **Load from file…** and the counter.
  - **File:** **Choose file…**, then "{name} · {size} · {kind}" (`binary` or `text`) and "Runners: seraf get {key} --to-file {name}".
- **Hiding a secured value** (screens 2a to 2c and 8a):
  - **A new secured value** is typed in an open box. The script hides it when the field loses focus, leaving the counter with **Show value** and **Replace value**. Show opens it again with **Hide value**; Replace empties it. Hint: "The value is hidden when you leave this field. Select Show to check it."
  - The box is a `<details>` element, so without the script it stays closed behind Show and Replace until the admin opens it. There is no CSS masking.
  - **An existing secured value** is never in the page. The counter shows its stored size, with **Replace value** only. Hint: "The current value is kept unless you replace it. Secured values are never shown." A secured File shows the same with **Replace file**.
  - A plain value is shown and prefilled. The template writes a line break right after `<textarea>`, because HTML drops a first one.
- **Counter:** "{lines} lines · {bytes} bytes" ("1 line" when there is one), counted as the server counts, after CRLF → LF. It stays visible while the box is hidden.
- **Load from file…** reads a text file into the box without showing a secured box. A file that is not UTF-8 gets this text: "This file is not text. Choose File as the format."
- **Warnings** appear under the box as the admin types or loads, with the texts of "Checks", and again in the notice after saving.
- **Secured by default for Multiline and File.** Choosing either for a new variable ticks Secured, unless the admin has already changed the box. It can be unticked. Text keeps today's default (unticked). *Changed on 2026-12-19 for v0.5.0: Secured is ticked for a new variable in every format, Text included, as on the command line.*
- **Switching on edit** (screens 8c to 8g), with these hints:
  - Text ↔ Multiline: "The current value is kept. Text and Multiline text can be switched without a new value."
  - To File: "Changing the format to File needs a file. The current value is not kept."
  - From File: "Changing the format from File needs a new value. Enter it, or load it from a file."
- **The script.** One first-party file, `/static/value-field.js`, served like htmx. It:
  - switches the controls, hides and shows the box, and keeps the counter;
  - runs the checks live and ticks Secured for Multiline and File;
  - reads files (`FileReader`) and base64-encodes a File into the hidden fields `file_b64` and `file_name`.

  The file input has no `name`, and the controls of the other formats are disabled, so only one value is sent. The body stays urlencoded: at most about 200 KiB even when every byte is percent-encoded, under the 256 KiB limit.
- **The server** decodes `file_b64` strictly; checks the limits, the file name and the switch; normalizes Multiline; and runs the checks. It never trusts the script's counts or warnings.
- **The runner hint and the runner command** quote the file name for a POSIX shell (`'my key.p12'`) unless it has only letters, digits, `.`, `_` and `-`. A name chosen by one admin must not become a command when another admin copies the hint.
- **Errors** show the form again, never echoing what was typed. After an error a chosen file must be chosen again: "No file chosen. Choose the file again."

| Case | Text |
|---|---|
| Multiline over 64 KiB | "The value must be 64 KiB or smaller. It is {size} KiB." |
| File over 48 KiB | "The file must be 48 KiB or smaller, which is 64 KiB as base64. {name} is {size} KiB." |
| Empty file | "The file is empty. Choose a file that has content." |
| Line break in Text, or a switch to Text of a value with one | "A Text value cannot contain a line break. Choose Multiline text for values with line breaks." |
| To File without a file | "Choose a file. Changing the format to File needs a new value." |
| From File without a value | "Enter a value. Changing the format from File needs a new value." |

### Audit

Every change shares a transaction with its entry (ADR 0016). Never content.

| Action | Actor | Detail added by this ADR |
|---|---|---|
| `variable.set` with a new value | admin or `container` | `format=text\|multiline\|file`; for File `file_name="…"` (quoted and escaped) and `bytes=…`; `normalized=crlf` or `normalized=bom` when it applied; `warnings=<codes>` |
| `variable.set`, format switch | admin | `format=multiline from=text value=kept` (or the reverse), the new version, `warnings=<codes>` |

- A file name in an audit detail is in double quotes, with quotes, backslashes and control characters escaped. A name such as `k.p12 uid=0 session=…` therefore cannot pass for another field of the entry.
- `variable.read` is unchanged. The server cannot see whether a runner wrote a file: `--to-file` and the files of `seraf run` are local and are not audited on the server.
- The variable page's History shows a switch as a value change with that detail.
- The container log never shows values or content, as before.

### Threats

| Attacker | Asset | Prevented | Not prevented |
|---|---|---|---|
| A writer of the volume, without the key | A value's format and file name | Relabelling either: the value no longer decrypts and the fetch fails, so no job gets content in another form | Wrong labels and sizes in listings; rolling back whole versions (ADR 0015) |
| An admin or a stolen admin session | Secured values | Reading one back through a switch: it runs on the server, the browser gets only counts, and File ↔ text switches need new content | Switching Text ↔ Multiline, which is audited and changes nothing runners receive |
| An admin or a stolen admin session | Runner hosts | Choosing where a file is written or its name (`seraf` picks the path and keeps only a checked extension); writing an executable file (mode 0600); any path coming from the server; a shell command through a file name in the runner hint (quoted) | Delivering any content up to 48 KiB into a job's private directory: any variable can influence a job (ADR 0019, 2026-12-17) |
| Another local user on a runner | Files `seraf` writes | Reading them (0700 directory, 0600 files); swapping them (private directory; `--to-file` checks every directory and symlink on the path); planting names or symlinks (random names, `O_EXCL`, no symlink followed) | Root on the host; on macOS, users whom an access control list lets in, or who mounted the disk image (not checked); on Linux, a FUSE mount of another user where `user_allow_other` is set |
| A job on the runner | Files | — | Reading them, as it reads values and the runner's key (ADR 0019) |
| SIGKILL, a crash, a power cut | Files left behind | Leftovers are removed by the next `seraf run`; memory-backed places come first | A file stays until then, or until reboot. On a network or shared file system it stays until someone deletes `seraf-run-shared-*` |
| Hostile upload content | serafd | Parser bugs: no multipart parser, no DER or JSON parsing, only line and base64 checks on bounded input | — |
| Binary output | The user's terminal | File content written to a terminal | Control characters in a plain text value printed by `get` (unchanged) |
| Readers of logs, job logs and the audit | Values | Content in any log line or audit entry | File names, formats, sizes and warning codes |
| Someone watching the admin's screen | Secured values | Seeing a new value after the admin leaves the field; ever seeing a stored one (never sent) | What the admin shows on purpose |

## Alternatives considered

- **Typed parameters (integer, boolean, enum, URL, JSON schema).** Rejected. Environment variables are strings, and a job's tools parse them anyway. Types would duplicate that validation and add schema migrations and UI, and they would still not say how a value reaches a job, which is the actual problem. Formats are about delivery. The warnings cover the common mistakes (keys and PEM).
- **Raising the size limit.** Not now.
  - At 64 KiB every Text and Multiline value fits one environment string (Linux allows 128 KiB, `MAX_ARG_STRLEN`).
  - Answers stay far below 4 MiB.
  - A fully percent-encoded form fits the UI's 256 KiB body.
  - A larger limit for File values only can come later: they never go into the environment.
- **Raw bytes in a `bytes` field of the API.** Rejected. Older clients would get an empty string, and `SecretValue`, the control protocol and the UI would each need a second value type. Base64 costs a third more space and keeps every path text.
- **The format inside the encrypted value.** Rejected. Listings would have to decrypt every value, including secured values that the UI never decrypts.
- **The format as MAC'd access data, like ADR 0024's lifecycle.** Rejected. A format change always writes a new version, so the encryption context gives the same protection without growing the access set.
- **One format per variable.** Rejected: older versions must decode as they were written.
- **Counting lines of a secured value when a page is shown.** Rejected. The UI would need a method that opens secured values. The count is stored at write time instead.
- **A switch that relabels the current version in place.** Rejected. It would rewrite a stored version under a new context; a new version keeps history and rollback as for any other change.
- **`NAME` holding the path instead of `NAME_FILE`.** Rejected, though well-known names (`KUBECONFIG`, `GOOGLE_APPLICATION_CREDENTIALS`) would then work directly.
  - Tools would pick up a delivered file without the job asking: `KUBECONFIG` can run exec plugins, `AWS_CONFIG_FILE` runs `credential_process`, and `SSL_CERT_FILE` chooses the trusted CAs.
  - With an older client, `NAME` would hold base64 where a path is expected, and tools print a missing path in their errors: the content would land in job logs.
  - With `_FILE`, the job opts in: `KUBECONFIG="$KUBECONFIG_FILE" kubectl …`.
- **memfd, FIFO or `/dev/fd/N` instead of files.** Rejected. memfd is Linux only, and a FIFO can be read only once. `/dev/fd/N` breaks with tools that close inherited descriptors (OpenSSH does at start) or open the path from another process (Gradle's daemon).
- **Keep `exec` and leave a watcher process behind.** Rejected. The command would get an unknown child, and a command that waits for all its children would hang.
- **Always stay the parent in `seraf run`.** A close alternative. Rejected to keep today's `exec` behaviour (same process id, no extra process) when no file is involved.
- **Masking the textarea with CSS (`-webkit-text-security`).** Rejected by the user. The property is not standard, and a hidden box shows nothing at all, not even the shape of the text.
- **Multipart upload in the UI.** Rejected. ADR 0020 accepts only urlencoded bodies, and a multipart parser is more code that every session can reach. The first-party script keeps one body type.
- **Guessing the format from the content.** Rejected. The admin chooses; the File line shows `binary` or `text`.

## Consequences

- Multiline secrets can be entered in the UI, binary files can be stored, and jobs get files with safe permissions.
- `seraf` writes values to files in two explicit cases: `get --to-file`, and File values in `run`. Values still never go into arguments.
- `seraf run` with File values keeps a parent process until the command ends, so the command's process id differs from `seraf`'s.
- The UI list loses its Secured column. The lock in the Format badge replaces it, and the list gains Format and Created.
- The checks exist twice, in Rust and in the form's script. The server's result is authoritative, and shared fixtures keep the two in step.
- Older `seraf` clients get File values as base64 text. Upgrade runners first.
- serafd 0.3.x refuses a database migrated to version 7. Take a backup before upgrading.
- The control protocol goes to version 9. The gRPC API changes additively.
- Dependencies: tokio's `signal` feature in `seraf`. `base64ct` is already in the workspace.
- `docs/runners.md` gets recipes (SSH deploy keys, kubeconfig, Android signing, Apple `.p12`, cloud service-account JSON) and a warning that `$(seraf get NAME)` strips final line breaks.

## Later

- Downloading plain File values in the UI, and a SHA-256 fingerprint to check which file is stored.
- `seraf run --path-var VAR=NAME`, so that a job itself can put a file's path into a well-known name.
- Certificate expiry read from PEM values, as a hint for ADR 0024's expiry.
- A larger limit for File values.

## Implementation plan

The mockups and all texts are approved.

The work is split into these steps. An Opus security review is required where marked.

| Step | Content | Opus security review |
|---|---|---|
| B1 | `seraf-core` formats, rules, line counting and checks; migration 0007; per-version format and line count; context suffix; switches; `reencrypt_all`, rekey, backup and restore tests; audit detail; `created_at` in the read model | Yes |
| B2 | Proto fields; `seraf get` (decode, terminal refusal, `--base64`, `--to-file`); `ls` FORMAT; `export` | Yes |
| B3 | `seraf run` files, parent mode, signals, leftover sweep; `seraf get --to-file` finishes its write before it reacts to SIGINT, SIGTERM and SIGHUP | Yes |
| B4 | Control protocol 9, `serafd var set --format/--file-name`, warnings, `var ls` | No |
| D1 | UI list, variable page, form, hiding, switches, `value-field.js` with live checks and shared fixtures | Yes |
| Docs | Docs, release notes, amendment lines in ADRs 0010, 0015, 0019 and 0020 | No |

Order: B1 first, then B2, B4 and D1. B3 follows B2.

## Amendments to other ADRs

- **ADR 0010 and ADR 0019:** `seraf` writes a value to a file only with `get --to-file`, and for File values in `run` (private directory, removed at exit). `get` refuses File values on a terminal. `run` stays the parent while it has files. `export` is unchanged.
- **ADR 0015:** the context suffix for Multiline and File values; the per-version columns; a format switch writes a new version.
- **ADR 0020:** one more first-party script, `value-field.js`; the textarea, file and format controls; the lock badge in place of the Secured column; sizes come from stored metadata, never from opening a secured value.
