//! Whether what this process reads is what a restart would read (ADR 0029).
//!
//! The database is open in exclusive mode, so SQLite never checks whether its file changed
//! and rereads only pages that left its cache. A check of the access data must therefore
//! empty that cache first ([`read_from_disk`]). A file that was replaced is not seen that way
//! at all, because the open handle still points at the old one: [`OpenFiles`] compares the
//! file at the path with the one that was opened, like SQLite's own "has moved" check, and looks for a planted rollback journal.
//!
//! Never open the database by its path in this process to look at it: closing any handle to
//! the file drops the process's locks on it (POSIX), and a second server could then open it.

use std::ffi::OsString;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use rusqlite::{Connection, ErrorCode, ffi};

use crate::access::FileProblem;
use crate::error::StoreError;

/// Device and inode, and whether it is a symbolic link.
type FileId = (u64, u64, bool);

/// What is at `path` itself, without following a link: one can be pointed at another file.
/// With an error that is about the path (a link loop, no permission) a restart would not read
/// the file this process has open either, so nothing is there. Any other error is returned.
fn file_id(path: &Path) -> io::Result<Option<FileId>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(Some((m.dev(), m.ino(), m.file_type().is_symlink()))),
        Err(e)
            if e.raw_os_error().map(Errno::from_raw).is_some_and(|e| {
                matches!(
                    e,
                    Errno::ENOENT
                        | Errno::ENOTDIR
                        | Errno::ELOOP
                        | Errno::EACCES
                        | Errno::ENAMETOOLONG
                )
            }) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

fn beside(db: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(db);
    name.push(suffix);
    PathBuf::from(name)
}

/// Refuses a database path that is a symbolic link, before it is opened. The saved refusal
/// lies beside the real file, so a link could hide it, and the link could be pointed at an
/// older copy later.
pub(crate) fn refuse_link(db: &Path) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(db) {
        Ok(m) if m.file_type().is_symlink() => Err(StoreError::DatabaseIsLink(db.to_path_buf())),
        _ => Ok(()),
    }
}

struct Opened {
    db: (PathBuf, FileId),
    log: (PathBuf, FileId),
    journal: PathBuf,
}

/// The database file and its write-ahead log, as they were when this process opened them.
/// Both stay open as long as the store. `None` for a database in memory.
pub(crate) struct OpenFiles(Option<Opened>);

impl OpenFiles {
    /// Notes the files of the database at `db`, right after it was opened. `db` is the path
    /// as it was given, not the one SQLite resolved: if a folder in it is a link, a restart
    /// follows that link again. `None` for a database in memory.
    pub(crate) fn of(db: Option<&Path>) -> Result<Self, StoreError> {
        let Some(db) = db.map(std::path::absolute).transpose()? else {
            return Ok(Self(None));
        };
        let id = |path: PathBuf| match file_id(&path)? {
            Some(id @ (_, _, false)) => Ok((path, id)),
            Some(_) => Err(StoreError::DatabaseIsLink(path)),
            None => Err(StoreError::File(FileProblem::Replaced(
                path.display().to_string(),
            ))),
        };
        let journal = beside(&db, "-journal");
        // SQLite has played back a journal that counts by now, and makes none in this mode.
        match std::fs::remove_file(&journal) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        Ok(Self(Some(Opened {
            log: id(beside(&db, "-wal"))?,
            db: id(db)?,
            journal,
        })))
    }

    /// The path a restart opens, if the database is a file. The saved refusal lies beside it.
    pub(crate) fn db_path(&self) -> Option<&Path> {
        self.0.as_ref().map(|open| open.db.0.as_path())
    }

    /// Why a restart would not read what this process has open, if so: the database or its
    /// log was replaced, moved or deleted, or a rollback journal appeared, which the next
    /// open would play back.
    pub(crate) fn problem(&self) -> Result<Option<FileProblem>, StoreError> {
        let Some(open) = &self.0 else {
            return Ok(None);
        };
        let changed = |(path, id): &(PathBuf, FileId)| {
            file_id(path).map(|now| (now != Some(*id)).then(|| path.display().to_string()))
        };
        if let Some(path) = changed(&open.db)? {
            return Ok(Some(FileProblem::Replaced(path)));
        }
        if let Some(path) = changed(&open.log)? {
            return Ok(Some(FileProblem::LogReplaced(path)));
        }
        Ok(file_id(&open.journal)?
            .map(|_| FileProblem::Journal(open.journal.display().to_string())))
    }

    /// Refuses a write that a restart would lose.
    pub(crate) fn check(&self) -> Result<(), StoreError> {
        match self.problem()? {
            Some(problem) => Err(StoreError::File(problem)),
            None => Ok(()),
        }
    }
}

/// Folds the write-ahead log into the database file and drops every cached page, so that the
/// next read comes from the file. Not inside a transaction: pages in use are not dropped.
pub(crate) fn read_from_disk(conn: &Connection) -> Result<(), StoreError> {
    crate::store::checkpoint(conn);
    conn.execute_batch("PRAGMA shrink_memory")?;
    Ok(())
}

/// Whether `e` can pass by itself and says nothing about the data in the file.
pub(crate) fn is_transient(e: &StoreError) -> bool {
    match e {
        StoreError::Io(_) | StoreError::Random => true,
        // A file or log that is too short, or that the file system calls damaged, is no passing
        // fault: cutting the log off gives exactly this.
        StoreError::Database(rusqlite::Error::SqliteFailure(e, _))
            if matches!(
                e.extended_code.get(),
                ffi::SQLITE_IOERR_SHORT_READ | ffi::SQLITE_IOERR_DATA | ffi::SQLITE_IOERR_CORRUPTFS
            ) =>
        {
            false
        }
        StoreError::Database(rusqlite::Error::SqliteFailure(e, _)) => matches!(
            e.code,
            ErrorCode::SystemIoFailure
                | ErrorCode::DiskFull
                | ErrorCode::OutOfMemory
                | ErrorCode::DatabaseBusy
                | ErrorCode::DatabaseLocked
                | ErrorCode::CannotOpen
                | ErrorCode::OperationInterrupted
        ),
        _ => false,
    }
}
