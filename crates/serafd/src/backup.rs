//! `serafd backup` and `serafd restore` (ADR 0022).
//!
//! `backup` asks the running daemon for a consistent copy of its database. Without `--dir`
//! the daemon writes a staging file next to the database, and this client streams it to
//! standard output and deletes it, whether or not streaming worked. With `--dir` the daemon
//! writes the final file. The summary goes to standard error, so a redirect of standard
//! output holds the backup and nothing else.
//!
//! `restore` never talks to the daemon: it reads a backup from standard input and writes a
//! new database with [`seraf_store::restore`], into an empty data directory.
//!
//! Neither command prints a secret: the copy is ciphertext, and the summaries hold only ids,
//! counts and times.

use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use seraf_core::format_utc;
use seraf_store::{RecoveryKeyId, RestoreSummary, StoreCounts};

use crate::cli::{BackupArgs, RestoreArgs};
use crate::commands::{EXIT_ERROR, EXIT_OK, Kind, exit_code_for_error, exit_code_for_response};
use crate::control::records::BackupSummaryRecord;
use crate::control::{ClientError, ProtocolError, Request, Response, Status, Timeouts, call_with};

/// What `restore` exits with for a call that cannot work: the usage was wrong.
pub const EXIT_USAGE: u8 = 2;

/// A backup of a big database can take a while: `VACUUM INTO` runs before the daemon answers.
const BACKUP_TIMEOUTS: Timeouts = Timeouts {
    write: std::time::Duration::from_secs(10),
    read: std::time::Duration::from_secs(1800),
};

/// Standard output is a terminal, so a backup cannot be written to it.
pub const STDOUT_IS_TERMINAL: &str = "standard output is a terminal, and a backup is binary data: redirect it to a file (docker exec serafd /serafd backup > seraf-backup.db), or write into a directory with `serafd backup --dir DIR`";

/// `--dir` is not absolute.
pub const DIR_NOT_ABSOLUTE: &str = "--dir must be an absolute path to a directory inside the container, such as /backup: pass the full path, then run the command again";

/// Standard input is a terminal, so there is no backup to read.
pub const STDIN_IS_TERMINAL: &str = "standard input is a terminal, and restore reads the backup from it: redirect the backup file into the command (restore < seraf-backup.db), then run the command again";

/// The daemon named a file that is not a staging file of a backup.
#[must_use]
pub fn unexpected_staging_file(path: &Path) -> String {
    format!(
        "serafd named {}, which is not a staging file of a backup, so it was left alone: use the `serafd` command of the same version as the daemon, then run the command again",
        path.display()
    )
}

/// The staging file cannot be opened or read.
#[must_use]
pub fn cannot_read_staging_file(path: &Path, err: &io::Error) -> String {
    format!(
        "cannot read the backup file {}: {err}: check the free space and that this command runs as the user that runs serafd, then run the command again",
        path.display()
    )
}

/// Writing the backup to standard output failed.
#[must_use]
pub fn cannot_write_backup(err: &io::Error) -> String {
    format!(
        "cannot write the backup to standard output: {err}: delete the partial file, then run the command again"
    )
}

/// The staging file is not the size the daemon reported.
#[must_use]
pub fn wrong_size(found: u64, expected: u64) -> String {
    format!(
        "the backup file has {found} bytes, not the {expected} that serafd reported: delete the partial file, then run the command again"
    )
}

/// The daemon's answer to a backup request carried no usable summary.
#[must_use]
pub fn bad_summary(err: &ProtocolError) -> String {
    format!(
        "bad answer from serafd: {err}: use the `serafd` command of the same version as the daemon, then run the command again"
    )
}

/// The staging file could not be deleted. It is not an error of the backup itself.
#[must_use]
pub fn staging_file_left(path: &Path, err: &io::Error) -> String {
    format!(
        "warning: cannot delete {}: {err}: check the permissions of the data directory; serafd removes it at its next start, or by a backup more than an hour later",
        path.display()
    )
}

/// Runs `serafd backup` and returns its exit code: 0, 1 for an error, 4 if the daemon is not
/// running.
#[must_use]
pub fn run_backup(args: &BackupArgs) -> u8 {
    backup_with(
        args,
        io::stdout().is_terminal(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

/// [`run_backup`] with its environment given: whether standard output is a terminal, where
/// the backup goes and where the messages go.
pub(crate) fn backup_with(
    args: &BackupArgs,
    stdout_is_terminal: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let request = match &args.dir {
        None if stdout_is_terminal => {
            let _ = writeln!(err, "serafd: {STDOUT_IS_TERMINAL}");
            return EXIT_ERROR;
        }
        None => Request::Backup {
            dir: None,
            staging: true,
        },
        Some(dir) if !dir.is_absolute() => {
            let _ = writeln!(err, "serafd: {DIR_NOT_ABSOLUTE}");
            return EXIT_ERROR;
        }
        Some(dir) => Request::Backup {
            dir: Some(dir.clone()),
            staging: false,
        },
    };
    let response = match call_with(&args.socket, &request, BACKUP_TIMEOUTS) {
        Ok(response) => response,
        Err(e) => return call_failed(&e, err),
    };
    if response.status != Status::Ok {
        let _ = writeln!(err, "serafd: {}", response.message);
        return exit_code_for_response(Kind::Backup, &response);
    }
    let record = match summary_of(&response) {
        Ok(record) => record,
        Err(e) => {
            let _ = writeln!(err, "serafd: {}", bad_summary(&e));
            return EXIT_ERROR;
        }
    };
    if args.dir.is_some() {
        let _ = writeln!(err, "backup written to {}", record.path.display());
    } else {
        if let Err(message) = stream_and_delete(&record, out, err) {
            let _ = writeln!(err, "serafd: {message}");
            return EXIT_ERROR;
        }
        let _ = writeln!(
            err,
            "backup of {} bytes written to standard output",
            record.bytes
        );
    }
    for line in backup_lines(&record) {
        let _ = writeln!(err, "{line}");
    }
    EXIT_OK
}

fn summary_of(response: &Response) -> Result<BackupSummaryRecord, ProtocolError> {
    BackupSummaryRecord::decode(&response.body)
}

fn call_failed(e: &ClientError, err: &mut impl Write) -> u8 {
    let _ = match e {
        ClientError::Protocol(ProtocolError::Truncated | ProtocolError::Io(_)) => {
            writeln!(err, "serafd: {e}, then run the command again")
        }
        _ => writeln!(err, "serafd: {e}"),
    };
    exit_code_for_error(Kind::Backup, e)
}

#[allow(clippy::case_sensitive_file_extension_comparisons)] // our own fixed suffix
/// Whether `path` looks like the staging file of a backup: `.seraf-backup-<random>.tmp`.
fn is_staging_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(".seraf-backup-") && n.ends_with(".tmp"))
}

/// Streams the staging file to `out` and deletes it, also when streaming fails.
fn stream_and_delete(
    record: &BackupSummaryRecord,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), String> {
    let path = &record.path;
    if !is_staging_file(path) {
        return Err(unexpected_staging_file(path));
    }
    let streamed = stream(record, out);
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            let _ = writeln!(err, "serafd: {}", staging_file_left(path, &e));
        }
    }
    streamed
}

fn stream(record: &BackupSummaryRecord, out: &mut impl Write) -> Result<(), String> {
    let path = &record.path;
    let mut file: File = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| cannot_read_staging_file(path, &e))?;
    let meta = file
        .metadata()
        .map_err(|e| cannot_read_staging_file(path, &e))?;
    if !meta.is_file() {
        return Err(unexpected_staging_file(path));
    }
    if meta.len() != record.bytes {
        return Err(wrong_size(meta.len(), record.bytes));
    }
    let mut copied = 0_u64;
    let mut buffer = vec![0_u8; 1 << 16];
    loop {
        let n = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(cannot_read_staging_file(path, &e)),
        };
        out.write_all(&buffer[..n])
            .map_err(|e| cannot_write_backup(&e))?;
        copied += n as u64;
    }
    out.flush().map_err(|e| cannot_write_backup(&e))?;
    if copied != record.bytes {
        return Err(wrong_size(copied, record.bytes));
    }
    Ok(())
}

/// `YYYY-MM-DD HH:MM UTC`.
fn utc(secs: i64) -> String {
    format!("{} UTC", format_utc(secs))
}

fn counts_line(counts: &StoreCounts) -> String {
    format!(
        "contents: {} repositories, {} environments, {} variables, {} identities, {} audit entries",
        counts.repositories,
        counts.environments,
        counts.variables,
        counts.identities,
        counts.audit_entries
    )
}

fn opens_with(passphrase_set_at: i64, recovery_key: Option<[u8; 4]>) -> String {
    match recovery_key {
        Some(id) => format!(
            "it opens with the passphrase set on {}, or with the recovery key {}",
            utc(passphrase_set_at),
            RecoveryKeyId::from_bytes(id)
        ),
        None => format!(
            "it opens with the passphrase set on {}; it has no recovery key",
            utc(passphrase_set_at)
        ),
    }
}

/// The summary of a backup, line by line. Holds no secret.
#[must_use]
pub fn backup_lines(record: &BackupSummaryRecord) -> Vec<String> {
    let mut lines = vec![format!(
        "schema {}, master key id {}",
        record.schema_version, record.master_key_id
    )];
    let change = record
        .access_changed_at
        .map_or_else(String::new, |t| format!(", last change {}", utc(t)));
    lines.push(match (record.generation, record.generation_verified) {
        (Some(g), true) => format!("access data: verified, generation {g}{change}"),
        (Some(g), false) => format!(
            "access data: generation {g} as stored, not verified because the store is sealed{change}"
        ),
        (None, _) => "access data: none stored yet".to_owned(),
    });
    lines.push(opens_with(record.passphrase_set_at, record.recovery_key));
    lines.push(counts_line(&record.counts));
    if let Some(t) = record.newest_audit_at {
        lines.push(format!("newest audit entry: {}", utc(t)));
    }
    lines
}

/// Runs `serafd restore` and returns its exit code: 0, 1 for an invalid input or a target that
/// is not empty, 2 if standard input is a terminal.
#[must_use]
pub fn run_restore(args: &RestoreArgs) -> u8 {
    let stdin = io::stdin();
    let is_terminal = stdin.is_terminal();
    restore_with(
        args,
        is_terminal,
        &mut stdin.lock(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

/// [`run_restore`] with its environment given.
pub(crate) fn restore_with(
    args: &RestoreArgs,
    stdin_is_terminal: bool,
    input: &mut impl Read,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    if stdin_is_terminal {
        let _ = writeln!(err, "serafd: {STDIN_IS_TERMINAL}");
        return EXIT_USAGE;
    }
    match seraf_store::restore(input, &args.db) {
        Ok(summary) => {
            for line in restore_lines(&summary, &args.db) {
                let _ = writeln!(out, "{line}");
            }
            EXIT_OK
        }
        Err(e) => {
            let _ = writeln!(err, "serafd: {e}");
            EXIT_ERROR
        }
    }
}

/// What a restore did and what to do next. Holds no secret.
#[must_use]
pub fn restore_lines(summary: &RestoreSummary, db: &Path) -> Vec<String> {
    let mut lines = vec![format!(
        "restored {} ({} bytes, schema {}, master key id {})",
        db.display(),
        summary.bytes,
        summary.schema_version,
        summary.master_key_id
    )];
    let change = summary
        .access_changed_at
        .map_or_else(String::new, |t| format!(", last change {}", utc(t)));
    lines.push(match summary.generation {
        Some(g) => format!("access data: generation {g} as stored{change}"),
        None => "access data: none stored yet".to_owned(),
    });
    lines.push(opens_with(
        summary.passphrase_set_at,
        summary.recovery_key.map(RecoveryKeyId::to_bytes),
    ));
    lines.push(counts_line(&summary.counts));
    if let Some(t) = summary.newest_audit_at {
        lines.push(format!("newest audit entry: {}", utc(t)));
    }
    lines.push("next steps:".to_owned());
    lines.push(
        "  1. start serafd on this volume: SERAF_VOLUME=NAME bash run.sh deploy --server-name SERVER_NAME (set SERAF_VOLUME on every later deploy too, or run.sh starts an empty server on serafd-data), or docker run with -v NAME:/data"
            .to_owned(),
    );
    lines.push(
        "  2. unseal with `serafd unseal`: use the passphrase valid when the backup was taken, or `serafd unseal --recovery` with the recovery key named above"
            .to_owned(),
    );
    lines.push(
        "  3. review `serafd identity ls` and `serafd rule ls`; if something was revoked or removed after the backup, first block the runners' access to the port"
            .to_owned(),
    );
    if summary.access_review_required {
        let generation = summary.generation.map_or_else(
            || "the generation it prints".to_owned(),
            |g| format!("--generation {g}"),
        );
        lines.push(format!(
            "  4. run `serafd access verify`, then `serafd access accept {generation} --fingerprint FINGERPRINT` with the fingerprint it prints; until then the runner API stays closed; then revoke and remove again what was revoked or removed after the backup"
        ));
    } else {
        lines.push(
            "  4. this backup has no access data to review; run `serafd access verify` once serafd is up"
                .to_owned(),
        );
    }
    lines.push("  5. remove the old volume when you are satisfied".to_owned());
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::assert_is_empty)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn record(path: &Path, bytes: u64) -> BackupSummaryRecord {
        BackupSummaryRecord {
            path: path.to_path_buf(),
            schema_version: 4,
            master_key_id: 1,
            recovery_key: Some([1, 2, 3, 4]),
            passphrase_set_at: 1_800_000_000,
            generation: Some(3),
            generation_verified: true,
            access_changed_at: Some(1_800_000_060),
            newest_audit_at: Some(1_800_000_120),
            counts: StoreCounts::default(),
            bytes,
        }
    }

    fn staging(dir: &Path, content: &[u8]) -> PathBuf {
        let path = dir.join(".seraf-backup-0123456789abcdef.tmp");
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn the_staging_file_is_streamed_and_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let path = staging(dir.path(), b"backup bytes");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        stream_and_delete(&record(&path, 12), &mut out, &mut err).unwrap();
        assert_eq!(out, b"backup bytes");
        assert!(!path.exists());
        assert!(err.is_empty());
    }

    #[test]
    fn a_failed_write_still_deletes_the_staging_file_and_says_what_to_do() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = staging(dir.path(), b"backup bytes");
        let message =
            stream_and_delete(&record(&path, 12), &mut Broken, &mut Vec::new()).unwrap_err();
        assert!(message.contains("delete the partial file"), "{message}");
        assert!(!path.exists());
    }

    #[test]
    fn a_wrong_size_or_a_foreign_file_is_refused_and_a_foreign_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = staging(dir.path(), b"backup bytes");
        let message =
            stream_and_delete(&record(&path, 99), &mut Vec::new(), &mut Vec::new()).unwrap_err();
        assert!(message.contains("12 bytes, not the 99"), "{message}");
        assert!(!path.exists(), "the staging file is deleted anyway");

        let other = dir.path().join("seraf.db");
        std::fs::write(&other, b"the live database").unwrap();
        let message =
            stream_and_delete(&record(&other, 17), &mut Vec::new(), &mut Vec::new()).unwrap_err();
        assert!(message.contains("not a staging file"), "{message}");
        assert!(other.exists(), "only a staging file is ever deleted");
    }

    #[test]
    fn a_symlink_is_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("secret");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.path().join(".seraf-backup-fedcba9876543210.tmp");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut out = Vec::new();
        assert!(stream_and_delete(&record(&link, 1), &mut out, &mut Vec::new()).is_err());
        assert!(out.is_empty());
        assert!(target.exists());
    }

    #[test]
    fn a_terminal_is_refused_before_anything_is_sent() {
        let args = BackupArgs {
            socket: "/nonexistent/none.sock".into(),
            dir: None,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(backup_with(&args, true, &mut out, &mut err), EXIT_ERROR);
        assert!(out.is_empty());
        let text = String::from_utf8(err).unwrap();
        assert!(text.contains("standard output is a terminal"), "{text}");
        assert!(text.contains("serafd backup --dir DIR"), "{text}");

        let relative = BackupArgs {
            socket: "/nonexistent/none.sock".into(),
            dir: Some("backup".into()),
        };
        let mut err = Vec::new();
        assert_eq!(
            backup_with(&relative, false, &mut Vec::new(), &mut err),
            EXIT_ERROR
        );
        assert!(String::from_utf8(err).unwrap().contains("absolute path"));
    }

    #[test]
    fn restore_refuses_a_terminal_with_usage_exit_code() {
        let dir = tempfile::tempdir().unwrap();
        let args = RestoreArgs {
            db: dir.path().join("seraf.db"),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = restore_with(&args, true, &mut io::empty(), &mut out, &mut err);
        assert_eq!(code, EXIT_USAGE);
        assert!(out.is_empty());
        assert!(!args.db.exists());
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("standard input is a terminal")
        );
    }

    #[test]
    fn restore_refuses_garbage_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let args = RestoreArgs {
            db: dir.path().join("seraf.db"),
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = restore_with(
            &args,
            false,
            &mut &b"this is not a database"[..],
            &mut out,
            &mut err,
        );
        assert_eq!(code, EXIT_ERROR);
        assert!(out.is_empty());
        assert!(!args.db.exists());
        let text = String::from_utf8(err).unwrap();
        assert!(text.contains("not usable"), "{text}");
    }

    #[test]
    fn summaries_name_what_to_do_and_never_hold_a_secret() {
        let lines = backup_lines(&record(Path::new("/x"), 1)).join("\n");
        assert!(
            lines.contains("verified, generation 3, last change "),
            "{lines}"
        );
        assert!(lines.contains("recovery key "), "{lines}");
        let mut sealed = record(Path::new("/x"), 1);
        sealed.generation_verified = false;
        sealed.recovery_key = None;
        let lines = backup_lines(&sealed).join("\n");
        assert!(lines.contains("as stored, not verified"), "{lines}");
        assert!(lines.contains("no recovery key"), "{lines}");
    }
}
