# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
`just release-prep` fills in each release section from the Conventional Commits on `main` (ADR 0013).

## [Unreleased]

## [0.5.0](https://github.com/bahadirsahin/seraf/releases/tag/v0.5.0) - 2026-12-20

### Upgrade notes

- **Before you upgrade, write down the generation.** This applies to 0.4.1 and older. `serafd access verify` can miss an older copy of the database that was put back while the server runs. So note the generation that `serafd status` shows, and compare it with `status` after you have upgraded and unsealed. If it is lower, the server is using an older copy: run `serafd access reset`, unless you know the reason, such as a restore, and check your variables, because they can be older too.
- **Back up first.** Take `docker exec serafd /serafd backup > seraf-before-upgrade.db` before you switch images (`docs/release.md`, "Upgrading and rolling back"). This release adds database migration 0008 (notes), and migrations only go forward: an older image cannot open the upgraded database. **To go back you need that backup**, restored with the old image.
- **Refused access data stays refused after a restart.** When the server finds that its access data is not what it verified last, it saves that beside the database in `seraf.db-access-refused`. Only `serafd access accept` or `serafd access reset` ends it. Do not delete the file.
- **The database path may not be a symbolic link.** serafd refuses to start on one. Move the real file to that path first, together with its `-wal` file if there is one.
- **At most 16 requests in progress for each runner identity.** Further requests wait up to 10 seconds and are then refused with the new reason `too-many-requests` (exit code 4). An older `seraf` prints the server's message.
- **Enrollment limits can be set.** `serve --enroll-limit` (1 to 600) and `--enroll-limit-per-source` (1 to 60), or `SERAF_ENROLL_LIMIT` and `SERAF_ENROLL_LIMIT_PER_SOURCE` for `run.sh deploy`. The defaults stay 10 and 3 a minute.
- **The admin UI no longer replaces a variable when you add one.** Adding a name that already exists in the same scope is refused; change it on its Edit page. `serafd var set` still replaces.
- **New variables are secured by default in the admin UI,** in every format, as with `serafd var set`. Untick Secured to keep a value readable.
- **`serafd var set` can refuse to make a secured variable plain.** Without `--secured`, or with `--plain`, it checks the stored versions first. If the current one is damaged and an intact one was secured, nothing is written and the exit code is 1.
- **Notes.** Each variable can have a note that says what it is for. Runners never get it. Don't put secrets in it: every signed-in user can read it.
- **Each log event is one line.** Control characters and text direction marks in it are escaped, and an event is cut off at 8 KiB. Check tools that parse the log.
- **Control protocol v10.** The `serafd` command and the running server must be the same version. Both come from the same image.

### Added

- *(release)* let run.sh deploy set the enrollment limits ([#165](https://github.com/bahadirsahin/seraf/pull/165))
- *(store)* remember refused access data across a restart ([#164](https://github.com/bahadirsahin/seraf/pull/164))
- add an optional note to each variable ([#155](https://github.com/bahadirsahin/seraf/pull/155))
- *(web)* open the variable list when a value in it is damaged ([#148](https://github.com/bahadirsahin/seraf/pull/148))
- *(web)* check the version more strictly when editing and deleting ([#142](https://github.com/bahadirsahin/seraf/pull/142))
- *(web)* refuse to add a variable whose name already exists ([#141](https://github.com/bahadirsahin/seraf/pull/141))
- *(web)* shorten the variable form to one page with three sections ([#135](https://github.com/bahadirsahin/seraf/pull/135))
- *(serafd)* make the enrollment limits configurable ([#132](https://github.com/bahadirsahin/seraf/pull/132))
- *(serafd)* limit the requests in progress of one identity ([#131](https://github.com/bahadirsahin/seraf/pull/131))

### Fixed

- *(serafd)* say in status when the runner API is starting ([#163](https://github.com/bahadirsahin/seraf/pull/163))
- *(serafd)* write every log event on one line ([#157](https://github.com/bahadirsahin/seraf/pull/157))
- *(serafd)* check the stored versions in var set ([#149](https://github.com/bahadirsahin/seraf/pull/149))

### Other

- update the pinned Rust builder images ([#167](https://github.com/bahadirsahin/seraf/pull/167))
- *(seraf-store)* keep random ids out of the note length check ([#166](https://github.com/bahadirsahin/seraf/pull/166))
- *(docs)* record that v0.4.1 was rebuilt and matched on both Linux platforms ([#162](https://github.com/bahadirsahin/seraf/pull/162))
- *(serafd)* wait for the runner API to open again after ca activate ([#161](https://github.com/bahadirsahin/seraf/pull/161))
- check the fuzz crates locally without the nightly ([#160](https://github.com/bahadirsahin/seraf/pull/160))
- *(docs)* describe the v0.5.0 changes in the operations guide ([#159](https://github.com/bahadirsahin/seraf/pull/159))
- *(serafd)* allow for the time the enrollment limit tests take ([#156](https://github.com/bahadirsahin/seraf/pull/156))
- *(store)* upgrade databases made by every release ([#154](https://github.com/bahadirsahin/seraf/pull/154))
- *(ci)* fuzz the parsers every night ([#143](https://github.com/bahadirsahin/seraf/pull/143))
- rebuild a published release and compare it ([#139](https://github.com/bahadirsahin/seraf/pull/139))
- *(ci)* check the published releases every day ([#138](https://github.com/bahadirsahin/seraf/pull/138))
- add fuzz targets for the parsers of untrusted bytes ([#136](https://github.com/bahadirsahin/seraf/pull/136))
- lint the Linux-only code in just check on a Mac ([#133](https://github.com/bahadirsahin/seraf/pull/133))
- *(docs)* add an mdBook docs site with a link and origin check ([#130](https://github.com/bahadirsahin/seraf/pull/130))

## [0.5.0-rc.1](https://github.com/bahadirsahin/seraf/releases/tag/v0.5.0-rc.1) - 2026-12-20

### Upgrade notes

- **Before you upgrade, write down the generation.** This applies to 0.4.1 and older. `serafd access verify` can miss an older copy of the database that was put back while the server runs. So note the generation that `serafd status` shows, and compare it with `status` after you have upgraded and unsealed. If it is lower, the server is using an older copy: run `serafd access reset`, unless you know the reason, such as a restore, and check your variables, because they can be older too.
- **Back up first.** Take `docker exec serafd /serafd backup > seraf-before-upgrade.db` before you switch images (`docs/release.md`, "Upgrading and rolling back"). This release adds database migration 0008 (notes), and migrations only go forward: an older image cannot open the upgraded database. **To go back you need that backup**, restored with the old image.
- **Refused access data stays refused after a restart.** When the server finds that its access data is not what it verified last, it saves that beside the database in `seraf.db-access-refused`. Only `serafd access accept` or `serafd access reset` ends it. Do not delete the file.
- **The database path may not be a symbolic link.** serafd refuses to start on one. Move the real file to that path first, together with its `-wal` file if there is one.
- **At most 16 requests in progress for each runner identity.** Further requests wait up to 10 seconds and are then refused with the new reason `too-many-requests` (exit code 4). An older `seraf` prints the server's message.
- **Enrollment limits can be set.** `serve --enroll-limit` (1 to 600) and `--enroll-limit-per-source` (1 to 60), or `SERAF_ENROLL_LIMIT` and `SERAF_ENROLL_LIMIT_PER_SOURCE` for `run.sh deploy`. The defaults stay 10 and 3 a minute.
- **The admin UI no longer replaces a variable when you add one.** Adding a name that already exists in the same scope is refused; change it on its Edit page. `serafd var set` still replaces.
- **New variables are secured by default in the admin UI,** in every format, as with `serafd var set`. Untick Secured to keep a value readable.
- **`serafd var set` can refuse to make a secured variable plain.** Without `--secured`, or with `--plain`, it checks the stored versions first. If the current one is damaged and an intact one was secured, nothing is written and the exit code is 1.
- **Notes.** Each variable can have a note that says what it is for. Runners never get it. Don't put secrets in it: every signed-in user can read it.
- **Each log event is one line.** Control characters and text direction marks in it are escaped, and an event is cut off at 8 KiB. Check tools that parse the log.
- **Control protocol v10.** The `serafd` command and the running server must be the same version. Both come from the same image.

### Added

- *(store)* remember refused access data across a restart ([#164](https://github.com/bahadirsahin/seraf/pull/164))
- add an optional note to each variable ([#155](https://github.com/bahadirsahin/seraf/pull/155))
- *(web)* open the variable list when a value in it is damaged ([#148](https://github.com/bahadirsahin/seraf/pull/148))
- *(web)* check the version more strictly when editing and deleting ([#142](https://github.com/bahadirsahin/seraf/pull/142))
- *(web)* refuse to add a variable whose name already exists ([#141](https://github.com/bahadirsahin/seraf/pull/141))
- *(web)* shorten the variable form to one page with three sections ([#135](https://github.com/bahadirsahin/seraf/pull/135))
- *(serafd)* make the enrollment limits configurable ([#132](https://github.com/bahadirsahin/seraf/pull/132))
- *(serafd)* limit the requests in progress of one identity ([#131](https://github.com/bahadirsahin/seraf/pull/131))

### Fixed

- *(serafd)* say in status when the runner API is starting ([#163](https://github.com/bahadirsahin/seraf/pull/163))
- *(serafd)* write every log event on one line ([#157](https://github.com/bahadirsahin/seraf/pull/157))
- *(serafd)* check the stored versions in var set ([#149](https://github.com/bahadirsahin/seraf/pull/149))

### Other

- update the pinned Rust builder images ([#167](https://github.com/bahadirsahin/seraf/pull/167))
- *(seraf-store)* keep random ids out of the note length check ([#166](https://github.com/bahadirsahin/seraf/pull/166))
- *(serafd)* wait for the runner API to open again after ca activate ([#161](https://github.com/bahadirsahin/seraf/pull/161))
- *(serafd)* allow for the time the enrollment limit tests take ([#156](https://github.com/bahadirsahin/seraf/pull/156))
- *(store)* upgrade databases made by every release ([#154](https://github.com/bahadirsahin/seraf/pull/154))
- add fuzz targets for the parsers of untrusted bytes ([#136](https://github.com/bahadirsahin/seraf/pull/136))

## [0.4.1](https://github.com/bahadirsahin/seraf/releases/tag/v0.4.1) - 2026-12-19

### Upgrade notes

- **Upgrade soon.** This release fixes a security problem in `serafd access verify`, see "Security" below. There is no database migration, and the control protocol stays at version 9.
- **Before you upgrade, check the access data on the running server.** The upgrade restarts serafd, and after a restart a complete older copy of the access data passes the check. Run `serafd access verify`, then `serafd status`. Upgrade if `verify` lists no "differences from the data the server verified" **and** `status` says `access: verified`. In 0.4.0 and older, the line "everything verifies" alone is not enough. If you have just restored a backup, review and accept the data first. Otherwise do not restart, seal or unseal the server: stop whoever can write to the volume, then run `serafd access reset`, after which every machine must enroll again.
- **A running server that finds access data it did not verify itself stops using it.** If `serafd access verify` or `serafd backup` finds such data, the runner API closes until you run `serafd access accept` or `serafd access reset`. Do not restart, seal or unseal the server then; `serafd access verify` says what to do (`docs/operations.md`, section 12).
- **`serafd backup` is refused in that case**, so that no backup of such data looks verified. Scripts that take backups should check the exit code.
- **More rows can be marked `(unverified)`.** `serafd identity ls`, the other access lists and the Runners page now also mark rows that differ from the data the server verified last. After a restore, every row is marked until you accept the data.
- **Changed advice after a restore.** Accepting the data opens the runner API at once. If something was revoked or removed after the backup, block the runners' access to the port first, then accept, then revoke and remove it again (`docs/operations.md`, sections 9 and 12).
- **`serafd access verify` prints more.** It lists each difference with the old and the new state of the row. Scripts that read this output need updating.
- **`serafd access accept`** always continues with a generation above the last verified one, and its audit entry says when older data was accepted.

### Security

- `serafd access verify` could report rolled-back access data as verified. 0.1.0 to 0.4.0 are affected, and the severity is low. See "Before you upgrade" above ([#152](https://github.com/bahadirsahin/seraf/pull/152))
- `serafd backup` could make a backup of such data that looked verified; it is now refused ([#152](https://github.com/bahadirsahin/seraf/pull/152))
- Text from a changed database can no longer control the terminal in the output of `serafd access verify` ([#152](https://github.com/bahadirsahin/seraf/pull/152))

## [0.4.0](https://github.com/bahadirsahin/seraf/releases/tag/v0.4.0) - 2026-12-19

### Upgrade notes

- **Back up first.** Take `docker exec serafd /serafd backup > seraf-before-upgrade.db` before you switch images (see `docs/release.md`, "Upgrading and rolling back"). This release adds database migration 0007 (value formats and file names), and migrations only go forward: an older image cannot open the upgraded database. **To go back you need that backup**; restore it with the old image as described in `docs/release.md`. The first start after the upgrade logs once, at level info: "database upgraded from schema version N to M: an older serafd cannot open it any more, so keep the backup from before the upgrade until you are sure you will not go back".
- **Variables have a format: text, multiline or file.** Existing values become text and are served exactly as before, even a text value that has line breaks. New values follow the format rules (`docs/operations.md`, section 11). Admin UI and `serafd var set` can add multiline values and binary files of at most 48 KiB.
- **`serafd var set --stdin` changes.** Input with a line break is now saved as **multiline** when `--format` is not given. That includes a one-line value with a final line break, such as from `echo`; the bytes stay the same. In multiline values, Windows line endings (CRLF) become LF and a byte order mark at the start is removed, and a note on standard error says so. A text value with a line break is refused when you ask for `--format text`. To keep the bytes exactly, use `--format file`; runners then get a file, not a text value. Scripts that strip the final newline should use `tr -d '\r\n'`, not `tr -d '\n'`.
- **Upgrade `seraf` on the runners before you add file variables.** An older `seraf` prints a file's base64 text, sets `NAME` to it with no `NAME_FILE`, and includes it in `export`. Multiline values work with any version (`docs/runners.md`, section 1).
- **New runner commands and options.** `seraf get --to-file PATH [--force]` and `--base64`; `seraf run` writes file variables to private files and sets `NAME_FILE` (and stays the command's parent until it ends); `seraf export` leaves file variables out; `seraf ls` has a FORMAT column and the JSON key `format`. `--to-file` and `--files-dir` refuse directories that other users could use to swap a file: use a private directory from `mktemp -d`. On network and shared file systems, directories named `seraf-run-shared-*` that a crash left behind must be deleted by hand (`docs/runners.md`, section 5).
- **Control protocol v9.** The `serafd` CLI and the daemon must be the same version. This matters only inside the one container, where both come from the same image. A restore or a rollback to an older image must change both.
- **`serafd webhook show` spelling.** The failure reason for a receiver that answered with a bad status is now printed as `http_status`, not `http-status`. Scripts that read this output need updating.
- **Wording of the CA rollover.** `serafd status`, `ca show` and `ca rotate` now say "ready once every machine has renewed, by DATE at the latest". Scripts that match the old text `ready by DATE at the latest` need updating.

### Added

- *(web)* add and edit multiline and file values in the admin UI ([#126](https://github.com/bahadirsahin/seraf/pull/126))
- *(seraf)* give file values to a command with seraf run ([#125](https://github.com/bahadirsahin/seraf/pull/125))
- *(serafd)* set multiline and file values with var set ([#119](https://github.com/bahadirsahin/seraf/pull/119))
- *(seraf)* read multiline and file values with seraf get ([#117](https://github.com/bahadirsahin/seraf/pull/117))
- *(store)* store multiline and file values with their format ([#115](https://github.com/bahadirsahin/seraf/pull/115))

### Fixed

- *(serafd)* make operator messages about expiry, CA rotation and webhooks clearer ([#128](https://github.com/bahadirsahin/seraf/pull/128))
- *(web)* refuse an outdated variable form instead of replacing a newer value ([#129](https://github.com/bahadirsahin/seraf/pull/129))

### Other

- *(serafd)* in the tests, don't restart the test server's listener after it opens ([#146](https://github.com/bahadirsahin/seraf/pull/146))
- *(web)* in the browser tests, wait until a chosen file is read before checking the form ([#137](https://github.com/bahadirsahin/seraf/pull/137))
- *(docs)* document multiline and file variables for v0.4.0 ([#127](https://github.com/bahadirsahin/seraf/pull/127))
- *(docs)* say when install-cli needs root and what seraf ls needs ([#124](https://github.com/bahadirsahin/seraf/pull/124))
- *(adr)* record the multiline and file variables design (ADR 0026) ([#112](https://github.com/bahadirsahin/seraf/pull/112))

## [0.4.0-rc.1](https://github.com/bahadirsahin/seraf/releases/tag/v0.4.0-rc.1) - 2026-12-19

### Upgrade notes

- **Back up first.** Take `docker exec serafd /serafd backup > seraf-before-upgrade.db` before you switch images (see `docs/release.md`, "Upgrading and rolling back"). This release adds database migration 0007 (value formats and file names), and migrations only go forward: an older image cannot open the upgraded database. **To go back you need that backup**; restore it with the old image as described in `docs/release.md`. The first start after the upgrade logs once, at level info: "database upgraded from schema version N to M: an older serafd cannot open it any more, so keep the backup from before the upgrade until you are sure you will not go back".
- **Variables have a format: text, multiline or file.** Existing values become text and are served exactly as before, even a text value that has line breaks. New values follow the format rules (`docs/operations.md`, section 11). Admin UI and `serafd var set` can add multiline values and binary files of at most 48 KiB.
- **`serafd var set --stdin` changes.** Input with a line break is now saved as **multiline** when `--format` is not given. That includes a one-line value with a final line break, such as from `echo`; the bytes stay the same. In multiline values, Windows line endings (CRLF) become LF and a byte order mark at the start is removed, and a note on standard error says so. A text value with a line break is refused when you ask for `--format text`. To keep the bytes exactly, use `--format file`; runners then get a file, not a text value. Scripts that strip the final newline should use `tr -d '\r\n'`, not `tr -d '\n'`.
- **Upgrade `seraf` on the runners before you add file variables.** An older `seraf` prints a file's base64 text, sets `NAME` to it with no `NAME_FILE`, and includes it in `export`. Multiline values work with any version (`docs/runners.md`, section 1).
- **New runner commands and options.** `seraf get --to-file PATH [--force]` and `--base64`; `seraf run` writes file variables to private files and sets `NAME_FILE` (and stays the command's parent until it ends); `seraf export` leaves file variables out; `seraf ls` has a FORMAT column and the JSON key `format`. `--to-file` and `--files-dir` refuse directories that other users could use to swap a file: use a private directory from `mktemp -d`. On network and shared file systems, directories named `seraf-run-shared-*` that a crash left behind must be deleted by hand (`docs/runners.md`, section 5).
- **Control protocol v9.** The `serafd` CLI and the daemon must be the same version. This matters only inside the one container, where both come from the same image. A restore or a rollback to an older image must change both.
- **`serafd webhook show` spelling.** The failure reason for a receiver that answered with a bad status is now printed as `http_status`, not `http-status`. Scripts that read this output need updating.
- **Wording of the CA rollover.** `serafd status`, `ca show` and `ca rotate` now say "ready once every machine has renewed, by DATE at the latest". Scripts that match the old text `ready by DATE at the latest` need updating.

### Added

- *(web)* add and edit multiline and file values in the admin UI ([#126](https://github.com/bahadirsahin/seraf/pull/126))
- *(seraf)* give file values to a command with seraf run ([#125](https://github.com/bahadirsahin/seraf/pull/125))
- *(serafd)* set multiline and file values with var set ([#119](https://github.com/bahadirsahin/seraf/pull/119))
- *(seraf)* read multiline and file values with seraf get ([#117](https://github.com/bahadirsahin/seraf/pull/117))
- *(store)* store multiline and file values with their format ([#115](https://github.com/bahadirsahin/seraf/pull/115))

### Fixed

- *(serafd)* make operator messages about expiry, CA rotation and webhooks clearer ([#128](https://github.com/bahadirsahin/seraf/pull/128))
- *(web)* refuse an outdated variable form instead of replacing a newer value ([#129](https://github.com/bahadirsahin/seraf/pull/129))

### Other

- *(web)* in the browser tests, wait until a chosen file is read before checking the form ([#137](https://github.com/bahadirsahin/seraf/pull/137))
- *(docs)* document multiline and file variables for v0.4.0 ([#127](https://github.com/bahadirsahin/seraf/pull/127))
- *(docs)* say when install-cli needs root and what seraf ls needs ([#124](https://github.com/bahadirsahin/seraf/pull/124))
- *(adr)* record the multiline and file variables design (ADR 0026) ([#112](https://github.com/bahadirsahin/seraf/pull/112))

## [0.3.0](https://github.com/bahadirsahin/seraf/releases/tag/v0.3.0) - 2026-12-19

### Upgrade notes

- **Back up first.** Take `docker exec serafd /serafd backup > seraf-before-upgrade.db` before you switch images (see `docs/release.md`, "Upgrading and rolling back"). This release adds database migration 0006 (variable expiry and the webhook), and migrations only go forward.
- **Variables can expire and be disabled.** A runner gets "not found" for an expired or disabled variable. The answer is the same in every context where that name is withheld: it does not fall back to the repository or global value of the same name. A job that needs the variable fails until you set a new expiry or enable it (`serafd var expire`, `serafd var enable`; `docs/operations.md`, section 11). Existing variables are enabled and never expire. `serafd var ls --expiring` and `seraf ls --expiring` list what is due.
- **Expiry webhook (opt-in).** Nothing is sent until you set a URL with `serafd webhook set -` (reads the URL from standard input). It is the first outbound network use of the container: allow TCP 443, or the port of the URL, out of it. Receivers verify each message as described in `docs/operations.md`, section 11. `serafd webhook set --allow-internal` is needed for an internal receiver.
- **Control protocol v8.** The `serafd` CLI and the daemon must be the same version. This matters only inside the one container, where both come from the same image. A `serafd` v7 client is refused by a v8 daemon and the other way round. A restore or a rollback to an older image must change both.
- **Planned CA rotation.** `serafd ca rotate` and `serafd ca activate` move to a new CA before the old one expires, without a leak and without runners enrolling again (`docs/operations.md`, section 7, "Plan a CA rollover"). **The enrollment pin changes at activation.** Update provisioning and any script that hard-codes the pin. Unused enrollment tokens are kept: give their holders the new pin. After a leak, still run `serafd rekey`, then `serafd ca replace`.
- **Fixed audit detail formats.** `variable.enable`, `variable.disable`, `variable.reminder`, `variable.expired` and `webhook.delivery` now have machine-readable details that tools may parse (`docs/adr/0024-variable-expiry-disable-and-notifications.md`, "Audit" and its 2026-12-18 amendment). The other new entries are text for people and may change.

### Added

- *(web)* show each reminder's status on the variable page ([#113](https://github.com/bahadirsahin/seraf/pull/113))
- *(seraf)* tell a runner that a pin mismatch may mean a rotated CA, and test the rollover bundles ([#111](https://github.com/bahadirsahin/seraf/pull/111))
- *(web)* manage the webhook from a Settings page ([#109](https://github.com/bahadirsahin/seraf/pull/109))
- *(serafd)* rotate and activate the CA with serafd ca rotate/activate ([#104](https://github.com/bahadirsahin/seraf/pull/104))
- *(store)* rotate and activate the CA (planned rollover) ([#103](https://github.com/bahadirsahin/seraf/pull/103))
- *(serafd)* expose the webhook display URL, delivery state and test outcome for the admin UI ([#102](https://github.com/bahadirsahin/seraf/pull/102))
- *(serafd)* send expiry notices to a signed webhook ([#100](https://github.com/bahadirsahin/seraf/pull/100))
- *(serafd)* schedule expiry reminders and the expired notice ([#97](https://github.com/bahadirsahin/seraf/pull/97))
- *(ui)* show and change variable expiry, enable and disable ([#101](https://github.com/bahadirsahin/seraf/pull/101))
- *(serafd)* manage variable expiry and enable/disable with serafd var ([#92](https://github.com/bahadirsahin/seraf/pull/92))
- *(api)* give runners expiry dates and seraf ls --expiring ([#90](https://github.com/bahadirsahin/seraf/pull/90))
- *(store)* query a variable's audit history by subject ([#99](https://github.com/bahadirsahin/seraf/pull/99))
- *(store)* add the variable lifecycle (enable, expiry, masking) ([#89](https://github.com/bahadirsahin/seraf/pull/89))

### Fixed

- *(web)* save an expiry-only change without a new version ([#116](https://github.com/bahadirsahin/seraf/pull/116))
- *(ui)* cache the cargo registry in the UI check image ([#106](https://github.com/bahadirsahin/seraf/pull/106))

### Other

- *(docs)* update the README roadmap ([#121](https://github.com/bahadirsahin/seraf/pull/121))
- *(serafd)* connect the slow client before the server accepts ([#122](https://github.com/bahadirsahin/seraf/pull/122))
- *(serafd)* ignore the date header when comparing refusals ([#118](https://github.com/bahadirsahin/seraf/pull/118))
- *(docs)* add the planned CA rollover runbook, ADR amendments and the v0.3.0 upgrade notes ([#110](https://github.com/bahadirsahin/seraf/pull/110))
- *(serafd)* give the notify test's expiry a margin of a few seconds ([#108](https://github.com/bahadirsahin/seraf/pull/108))
- *(docs)* document variable expiry, scope masking and the expiry webhook ([#107](https://github.com/bahadirsahin/seraf/pull/107))
- *(serafd)* tolerate a broken pipe when a command exits before reading its input ([#105](https://github.com/bahadirsahin/seraf/pull/105))

## [0.3.0-rc.2](https://github.com/bahadirsahin/seraf/releases/tag/v0.3.0-rc.2) - 2026-12-19

### Fixed

- *(web)* save an expiry-only change without a new version ([#116](https://github.com/bahadirsahin/seraf/pull/116))

### Other

- *(serafd)* ignore the date header when comparing refusals ([#118](https://github.com/bahadirsahin/seraf/pull/118))

## [0.3.0-rc.1](https://github.com/bahadirsahin/seraf/releases/tag/v0.3.0-rc.1) - 2026-12-19

### Upgrade notes

- **Back up first.** Take `docker exec serafd /serafd backup > seraf-before-upgrade.db` before you switch images (see `docs/release.md`, "Upgrading and rolling back"). This release adds database migration 0006 (variable expiry and the webhook), and migrations only go forward.
- **Variables can expire and be disabled.** A runner gets "not found" for an expired or disabled variable. The answer is the same in every context where that name is withheld: it does not fall back to the repository or global value of the same name. A job that needs the variable fails until you set a new expiry or enable it (`serafd var expire`, `serafd var enable`; `docs/operations.md`, section 11). Existing variables are enabled and never expire. `serafd var ls --expiring` and `seraf ls --expiring` list what is due.
- **Expiry webhook (opt-in).** Nothing is sent until you set a URL with `serafd webhook set -` (reads the URL from standard input). It is the first outbound network use of the container: allow TCP 443, or the port of the URL, out of it. Receivers verify each message as described in `docs/operations.md`, section 11. `serafd webhook set --allow-internal` is needed for an internal receiver.
- **Control protocol v8.** The `serafd` CLI and the daemon must be the same version. This matters only inside the one container, where both come from the same image. A `serafd` v7 client is refused by a v8 daemon and the other way round. A restore or a rollback to an older image must change both.
- **Planned CA rotation.** `serafd ca rotate` and `serafd ca activate` move to a new CA before the old one expires, without a leak and without runners enrolling again (`docs/operations.md`, section 7, "Plan a CA rollover"). **The enrollment pin changes at activation.** Update provisioning and any script that hard-codes the pin. Unused enrollment tokens are kept: give their holders the new pin. After a leak, still run `serafd rekey`, then `serafd ca replace`.
- **Fixed audit detail formats.** `variable.enable`, `variable.disable`, `variable.reminder`, `variable.expired` and `webhook.delivery` now have machine-readable details that tools may parse (`docs/adr/0024-variable-expiry-disable-and-notifications.md`, "Audit" and its 2026-12-18 amendment). The other new entries are text for people and may change.

### Added

- *(web)* show each reminder's status on the variable page ([#113](https://github.com/bahadirsahin/seraf/pull/113))
- *(seraf)* tell a runner that a pin mismatch may mean a rotated CA, and test the rollover bundles ([#111](https://github.com/bahadirsahin/seraf/pull/111))
- *(web)* manage the webhook from a Settings page ([#109](https://github.com/bahadirsahin/seraf/pull/109))
- *(serafd)* rotate and activate the CA with serafd ca rotate/activate ([#104](https://github.com/bahadirsahin/seraf/pull/104))
- *(store)* rotate and activate the CA (planned rollover) ([#103](https://github.com/bahadirsahin/seraf/pull/103))
- *(serafd)* expose the webhook display URL, delivery state and test outcome for the admin UI ([#102](https://github.com/bahadirsahin/seraf/pull/102))
- *(serafd)* send expiry notices to a signed webhook ([#100](https://github.com/bahadirsahin/seraf/pull/100))
- *(serafd)* schedule expiry reminders and the expired notice ([#97](https://github.com/bahadirsahin/seraf/pull/97))
- *(ui)* show and change variable expiry, enable and disable ([#101](https://github.com/bahadirsahin/seraf/pull/101))
- *(serafd)* manage variable expiry and enable/disable with serafd var ([#92](https://github.com/bahadirsahin/seraf/pull/92))
- *(api)* give runners expiry dates and seraf ls --expiring ([#90](https://github.com/bahadirsahin/seraf/pull/90))
- *(store)* query a variable's audit history by subject ([#99](https://github.com/bahadirsahin/seraf/pull/99))
- *(store)* add the variable lifecycle (enable, expiry, masking) ([#89](https://github.com/bahadirsahin/seraf/pull/89))

### Fixed

- *(ui)* cache the cargo registry in the UI check image ([#106](https://github.com/bahadirsahin/seraf/pull/106))

### Other

- *(docs)* add the planned CA rollover runbook, ADR amendments and the v0.3.0 upgrade notes ([#110](https://github.com/bahadirsahin/seraf/pull/110))
- *(serafd)* give the notify test's expiry a margin of a few seconds ([#108](https://github.com/bahadirsahin/seraf/pull/108))
- *(docs)* document variable expiry, scope masking and the expiry webhook ([#107](https://github.com/bahadirsahin/seraf/pull/107))
- *(serafd)* tolerate a broken pipe when a command exits before reading its input ([#105](https://github.com/bahadirsahin/seraf/pull/105))

## [0.2.0](https://github.com/bahadirsahin/seraf/releases/tag/v0.2.0) - 2026-12-18

### Upgrade notes

- **Back up first.** Take `docker exec serafd /serafd backup > seraf-before-upgrade.db` before you switch images (see `docs/release.md`, "Upgrading and rolling back"). This release adds database migration 0005, and migrations only go forward.
- **Editor and viewer are merged into one read-only role, `user`.** At the first unseal after the upgrade, every editor and viewer account becomes `user`, its sessions end, and a `user.role.merge` audit entry is written. The unseal answer names the former editors. Former editors can no longer change anything: promote anyone who still needs to edit with `docker exec serafd /serafd user set-role NAME admin`. An account that could not be converted cannot sign in until `serafd user reset NAME`. `serafd user add` and `set-role` now take `admin` or `user` only (`docs/operations.md`, section 13).
- **Runner certificates must come from the CA their record names.** A certificate issued by another CA is refused like an unknown one. Runners enrolled with this server's CA are not affected. After a CA leak, follow the new `serafd ca replace` procedure in `docs/operations.md`.
- **Admin UI socket.** `run.sh deploy --ui [--ui-user USER]` now sets up the UI socket directory, its group and the boot-time `tmpfiles.d` entry. Deploys without `--ui` run the same container as before.

### Added

- *(serafd)* replace the CA after a leak with serafd ca replace ([#86](https://github.com/bahadirsahin/seraf/pull/86))
- *(store)* let actor-aware writes add a session detail to their audit row ([#84](https://github.com/bahadirsahin/seraf/pull/84))
- *(auth)* merge the editor and viewer roles into one read-only user role ([#81](https://github.com/bahadirsahin/seraf/pull/81))
- *(release)* run.sh deploy --ui sets up the admin UI socket ([#80](https://github.com/bahadirsahin/seraf/pull/80))
- *(store)* record the acting user on access changes ([#79](https://github.com/bahadirsahin/seraf/pull/79))
- *(store)* run migrations with foreign keys off and check them ([#77](https://github.com/bahadirsahin/seraf/pull/77))
- *(ui)* mobile layout for the admin UI ([#74](https://github.com/bahadirsahin/seraf/pull/74))
- *(store)* replace the CA after a leak and bind certificates to their issuer ([#69](https://github.com/bahadirsahin/seraf/pull/69))

### Fixed

- *(cli)* keep seraf ui's tunnel its own and its probes quiet ([#94](https://github.com/bahadirsahin/seraf/pull/94))
- *(serafd)* say how to check a ca replace by pin, and fix two plurals ([#96](https://github.com/bahadirsahin/seraf/pull/96))
- *(serafd)* never echo the value of --repo in usage errors ([#93](https://github.com/bahadirsahin/seraf/pull/93))
- *(store)* compare foreign-key violations by row and count only usable admins ([#87](https://github.com/bahadirsahin/seraf/pull/87))
- *(image)* stop local builds reusing crates from another checkout ([#85](https://github.com/bahadirsahin/seraf/pull/85))
- *(ui)* say a script is needed when a form arrives without HX-Request ([#78](https://github.com/bahadirsahin/seraf/pull/78))

### Other

- *(docs)* fix the ca replace recovery check ([#95](https://github.com/bahadirsahin/seraf/pull/95))
- *(docs)* add the Replace the CA after a leak section ([#91](https://github.com/bahadirsahin/seraf/pull/91))
- *(adr)* record variable expiry, enable/disable and expiry notifications (ADR 0024) ([#83](https://github.com/bahadirsahin/seraf/pull/83))
- *(ui)* record each runner action once, as the signed-in user ([#82](https://github.com/bahadirsahin/seraf/pull/82))

## [0.2.0-rc.1](https://github.com/bahadirsahin/seraf/releases/tag/v0.2.0-rc.1) - 2026-12-18

### Upgrade notes

- **Back up first.** Take `docker exec serafd /serafd backup > seraf-before-upgrade.db` before you switch images (see `docs/release.md`, "Upgrading and rolling back"). This release adds database migration 0005, and migrations only go forward.
- **Editor and viewer are merged into one read-only role, `user`.** At the first unseal after the upgrade, every editor and viewer account becomes `user`, its sessions end, and a `user.role.merge` audit entry is written. The unseal answer names the former editors. Former editors can no longer change anything: promote anyone who still needs to edit with `docker exec serafd /serafd user set-role NAME admin`. An account that could not be converted cannot sign in until `serafd user reset NAME`. `serafd user add` and `set-role` now take `admin` or `user` only (`docs/operations.md`, section 13).
- **Runner certificates must come from the CA their record names.** A certificate issued by another CA is refused like an unknown one. Runners enrolled with this server's CA are not affected.
- **Admin UI socket.** `run.sh deploy --ui [--ui-user USER]` now sets up the UI socket directory, its group and the boot-time `tmpfiles.d` entry. Deploys without `--ui` run the same container as before.

### Added

- *(store)* let actor-aware writes add a session detail to their audit row ([#84](https://github.com/bahadirsahin/seraf/pull/84))
- *(auth)* merge the editor and viewer roles into one read-only user role ([#81](https://github.com/bahadirsahin/seraf/pull/81))
- *(release)* run.sh deploy --ui sets up the admin UI socket ([#80](https://github.com/bahadirsahin/seraf/pull/80))
- *(store)* record the acting user on access changes ([#79](https://github.com/bahadirsahin/seraf/pull/79))
- *(store)* run migrations with foreign keys off and check them ([#77](https://github.com/bahadirsahin/seraf/pull/77))
- *(ui)* mobile layout for the admin UI ([#74](https://github.com/bahadirsahin/seraf/pull/74))
- *(store)* replace the CA after a leak and bind certificates to their issuer ([#69](https://github.com/bahadirsahin/seraf/pull/69))

### Fixed

- *(image)* stop local builds reusing crates from another checkout ([#85](https://github.com/bahadirsahin/seraf/pull/85))
- *(ui)* say a script is needed when a form arrives without HX-Request ([#78](https://github.com/bahadirsahin/seraf/pull/78))

### Other

- *(adr)* record variable expiry, enable/disable and expiry notifications (ADR 0024) ([#83](https://github.com/bahadirsahin/seraf/pull/83))
- *(ui)* record each runner action once, as the signed-in user ([#82](https://github.com/bahadirsahin/seraf/pull/82))

## [0.1.0](https://github.com/bahadirsahin/seraf/releases/tag/v0.1.0) - 2026-12-18

### Added

- *(ui)* enrollment tokens and revoke on the Runners page ([#67](https://github.com/bahadirsahin/seraf/pull/67))
- *(ui)* read-only Runners page ([#63](https://github.com/bahadirsahin/seraf/pull/63))
- *(serafd)* back up online and restore with serafd backup and serafd restore ([#62](https://github.com/bahadirsahin/seraf/pull/62))
- *(serafd)* replace the master key with serafd rekey over control protocol v6 ([#59](https://github.com/bahadirsahin/seraf/pull/59))
- *(store)* back up online and restore into an empty volume ([#58](https://github.com/bahadirsahin/seraf/pull/58))
- *(store)* rotate the master key with a full rekey ([#56](https://github.com/bahadirsahin/seraf/pull/56))
- *(seraf)* support and document the CLI on macOS ([#51](https://github.com/bahadirsahin/seraf/pull/51))
- *(serafd)* manage operator accounts with serafd user over control protocol v5 ([#50](https://github.com/bahadirsahin/seraf/pull/50))
- *(image)* compile the admin UI into the serafd image; check default features in CI ([#49](https://github.com/bahadirsahin/seraf/pull/49))
- *(serafd)* serve the admin UI on its own socket with serve --ui ([#48](https://github.com/bahadirsahin/seraf/pull/48))
- *(seraf)* add the run and export commands ([#45](https://github.com/bahadirsahin/seraf/pull/45))
- *(seraf)* add the enroll, renew and unenroll commands ([#44](https://github.com/bahadirsahin/seraf/pull/44))
- *(cli)* add seraf ui to open the admin UI through an SSH tunnel ([#41](https://github.com/bahadirsahin/seraf/pull/41))
- *(seraf)* add the get, ls and status commands ([#40](https://github.com/bahadirsahin/seraf/pull/40))
- *(web)* design tokens, error summaries, confirmations and UI checks in CI ([#39](https://github.com/bahadirsahin/seraf/pull/39))
- *(serafd)* enroll, renew and unenroll runners ([#38](https://github.com/bahadirsahin/seraf/pull/38))
- *(serafd)* serve the runner API over mutual TLS ([#36](https://github.com/bahadirsahin/seraf/pull/36))
- *(serafd)* add the access commands on control protocol v4 ([#31](https://github.com/bahadirsahin/seraf/pull/31))
- *(store)* operator accounts and UI audit storage for seraf-auth ([#30](https://github.com/bahadirsahin/seraf/pull/30))
- *(serafd)* link seraf-pki and create the internal CA ([#29](https://github.com/bahadirsahin/seraf/pull/29))
- *(store)* add identities, access rules and MAC-protected access data ([#28](https://github.com/bahadirsahin/seraf/pull/28))
- *(web)* add the seraf-web admin UI shell behind the ui feature ([#27](https://github.com/bahadirsahin/seraf/pull/27))
- *(proto)* add the runner API protobufs and the seraf-proto crate ([#25](https://github.com/bahadirsahin/seraf/pull/25))
- *(auth)* add the seraf-auth crate for operator sign-in ([#24](https://github.com/bahadirsahin/seraf/pull/24))
- *(pki)* add the seraf-pki crate for the internal CA and enrollment ([#21](https://github.com/bahadirsahin/seraf/pull/21))
- *(server)* add var set, ls and rm commands ([#18](https://github.com/bahadirsahin/seraf/pull/18))
- *(server)* add recovery, passphrase and rotation commands ([#16](https://github.com/bahadirsahin/seraf/pull/16))
- *(store)* add the recovery key and the audit log ([#15](https://github.com/bahadirsahin/seraf/pull/15))
- *(server)* add serve, init, unseal, seal, status and health commands ([#11](https://github.com/bahadirsahin/seraf/pull/11))
- *(store)* add encrypted variables with scopes and versions ([#10](https://github.com/bahadirsahin/seraf/pull/10))
- *(store)* add the keystore and database layer ([#9](https://github.com/bahadirsahin/seraf/pull/9))

### Fixed

- *(serafd)* name the slug rule for --repo and --env, and drop the v0.2.0 UI note ([#72](https://github.com/bahadirsahin/seraf/pull/72))
- *(release)* run.sh deploy names init as the next step on a new volume ([#71](https://github.com/bahadirsahin/seraf/pull/71))
- *(serafd)* say what to do next in the M1 error messages ([#46](https://github.com/bahadirsahin/seraf/pull/46))
- *(release)* let run.sh deploy pass the server names ([#42](https://github.com/bahadirsahin/seraf/pull/42))

### Other

- *(release)* release-prep refuses releases release-plz cannot see ([#75](https://github.com/bahadirsahin/seraf/pull/75))
- *(ui)* match the removed M2 placeholder exactly ([#70](https://github.com/bahadirsahin/seraf/pull/70))
- *(docker)* re-pin the Rust builder image to its current digest ([#60](https://github.com/bahadirsahin/seraf/pull/60))
- *(serafd)* wait for the UI accept loop before socket checks ([#57](https://github.com/bahadirsahin/seraf/pull/57))
- rename variable scopes to global, repository and environment ([#17](https://github.com/bahadirsahin/seraf/pull/17))
- initial project scaffold ([#1](https://github.com/bahadirsahin/seraf/pull/1))

## [0.1.0-rc.2](https://github.com/bahadirsahin/seraf/releases/tag/v0.1.0-rc.2) - 2026-12-17

### Added

- *(ui)* enrollment tokens and revoke on the Runners page ([#67](https://github.com/bahadirsahin/seraf/pull/67))
- *(ui)* read-only Runners page ([#63](https://github.com/bahadirsahin/seraf/pull/63))

### Fixed

- *(serafd)* name the slug rule for --repo and --env, and drop the v0.2.0 UI note ([#72](https://github.com/bahadirsahin/seraf/pull/72))
- *(release)* run.sh deploy names init as the next step on a new volume ([#71](https://github.com/bahadirsahin/seraf/pull/71))

### Other

- *(ui)* match the removed M2 placeholder exactly ([#70](https://github.com/bahadirsahin/seraf/pull/70))

## [0.1.0-rc.1](https://github.com/bahadirsahin/seraf/releases/tag/v0.1.0-rc.1) - 2026-12-17

### Added

- *(serafd)* back up online and restore with serafd backup and serafd restore ([#62](https://github.com/bahadirsahin/seraf/pull/62))
- *(serafd)* replace the master key with serafd rekey over control protocol v6 ([#59](https://github.com/bahadirsahin/seraf/pull/59))
- *(store)* back up online and restore into an empty volume ([#58](https://github.com/bahadirsahin/seraf/pull/58))
- *(store)* rotate the master key with a full rekey ([#56](https://github.com/bahadirsahin/seraf/pull/56))
- *(seraf)* support and document the CLI on macOS ([#51](https://github.com/bahadirsahin/seraf/pull/51))
- *(serafd)* manage operator accounts with serafd user over control protocol v5 ([#50](https://github.com/bahadirsahin/seraf/pull/50))
- *(image)* compile the admin UI into the serafd image; check default features in CI ([#49](https://github.com/bahadirsahin/seraf/pull/49))
- *(serafd)* serve the admin UI on its own socket with serve --ui ([#48](https://github.com/bahadirsahin/seraf/pull/48))
- *(seraf)* add the run and export commands ([#45](https://github.com/bahadirsahin/seraf/pull/45))
- *(seraf)* add the enroll, renew and unenroll commands ([#44](https://github.com/bahadirsahin/seraf/pull/44))
- *(cli)* add seraf ui to open the admin UI through an SSH tunnel ([#41](https://github.com/bahadirsahin/seraf/pull/41))
- *(seraf)* add the get, ls and status commands ([#40](https://github.com/bahadirsahin/seraf/pull/40))
- *(web)* design tokens, error summaries, confirmations and UI checks in CI ([#39](https://github.com/bahadirsahin/seraf/pull/39))
- *(serafd)* enroll, renew and unenroll runners ([#38](https://github.com/bahadirsahin/seraf/pull/38))
- *(serafd)* serve the runner API over mutual TLS ([#36](https://github.com/bahadirsahin/seraf/pull/36))
- *(serafd)* add the access commands on control protocol v4 ([#31](https://github.com/bahadirsahin/seraf/pull/31))
- *(store)* operator accounts and UI audit storage for seraf-auth ([#30](https://github.com/bahadirsahin/seraf/pull/30))
- *(serafd)* link seraf-pki and create the internal CA ([#29](https://github.com/bahadirsahin/seraf/pull/29))
- *(store)* add identities, access rules and MAC-protected access data ([#28](https://github.com/bahadirsahin/seraf/pull/28))
- *(web)* add the seraf-web admin UI shell behind the ui feature ([#27](https://github.com/bahadirsahin/seraf/pull/27))
- *(proto)* add the runner API protobufs and the seraf-proto crate ([#25](https://github.com/bahadirsahin/seraf/pull/25))
- *(auth)* add the seraf-auth crate for operator sign-in ([#24](https://github.com/bahadirsahin/seraf/pull/24))
- *(pki)* add the seraf-pki crate for the internal CA and enrollment ([#21](https://github.com/bahadirsahin/seraf/pull/21))
- *(server)* add var set, ls and rm commands ([#18](https://github.com/bahadirsahin/seraf/pull/18))
- *(server)* add recovery, passphrase and rotation commands ([#16](https://github.com/bahadirsahin/seraf/pull/16))
- *(store)* add the recovery key and the audit log ([#15](https://github.com/bahadirsahin/seraf/pull/15))
- *(server)* add serve, init, unseal, seal, status and health commands ([#11](https://github.com/bahadirsahin/seraf/pull/11))
- *(store)* add encrypted variables with scopes and versions ([#10](https://github.com/bahadirsahin/seraf/pull/10))
- *(store)* add the keystore and database layer ([#9](https://github.com/bahadirsahin/seraf/pull/9))

### Fixed

- *(serafd)* say what to do next in the M1 error messages ([#46](https://github.com/bahadirsahin/seraf/pull/46))
- *(release)* let run.sh deploy pass the server names ([#42](https://github.com/bahadirsahin/seraf/pull/42))

### Other

- *(docker)* re-pin the Rust builder image to its current digest ([#60](https://github.com/bahadirsahin/seraf/pull/60))
- *(serafd)* wait for the UI accept loop before socket checks ([#57](https://github.com/bahadirsahin/seraf/pull/57))
- rename variable scopes to global, repository and environment ([#17](https://github.com/bahadirsahin/seraf/pull/17))
- initial project scaffold ([#1](https://github.com/bahadirsahin/seraf/pull/1))

