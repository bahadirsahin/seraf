//! The end of the process (ADR 0029, ADR 0022).
//!
//! Two things happen when the server stops:
//!
//! - A running backup is cancelled, so that the seal does not wait for it
//!   ([`Store::begin_stop`]).
//! - The last seal leaves nothing to write: [`Store::seal_for_exit`] ends with the
//!   checkpoint of the write-ahead log and returns a guard that keeps the connection lock, so
//!   no other thread of the process can write after it.
//!
//! An ordinary seal does neither: it waits for a backup and lets writers go on.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rusqlite::{Connection, InterruptHandle};

use crate::error::StoreError;
use crate::store::{Store, checkpoint};

/// How long [`Store::begin_stop`] repeats its interrupt, at most. A backup that is not
/// cancelled by then (a slow disk) is waited for, as in an ordinary seal.
const CANCEL_WAIT: Duration = Duration::from_secs(3);

/// How often the interrupt is repeated: one sent while no statement runs is lost.
const REPEAT_EVERY: Duration = Duration::from_millis(2);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the process is stopping, and the one thing a stop may interrupt.
#[derive(Default)]
pub(crate) struct StopState {
    stopping: AtomicBool,
    /// The connection a backup is running its statements on, only while it can be cancelled.
    /// A backup holds the connection lock for as long as this is set, so nothing else runs
    /// statements on that connection then; the slot is cleared before that lock is released.
    target: Mutex<Option<InterruptHandle>>,
    /// Whether an interrupt was sent to the current backup.
    sent: AtomicBool,
    /// Test hook for the stages of a backup.
    #[cfg(any(test, feature = "test-util"))]
    hook: Mutex<Option<BackupHook>>,
}

impl StopState {
    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    /// [`StoreError::BackupCancelled`] if the process is stopping.
    pub(crate) fn check(&self) -> Result<(), StoreError> {
        if self.is_stopping() {
            Err(StoreError::BackupCancelled)
        } else {
            Ok(())
        }
    }

    /// Marks the backup that holds the connection lock as cancellable, on `handle`'s
    /// connection. It is registered first and the flag is read after, so that a stop that
    /// begins now either interrupts this backup or has set the flag before it starts.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackupCancelled`] if the process is stopping.
    pub(crate) fn cancellable(
        &self,
        handle: InterruptHandle,
    ) -> Result<Cancellable<'_>, StoreError> {
        self.sent.store(false, Ordering::SeqCst);
        *lock(&self.target) = Some(handle);
        let cancellable = Cancellable { state: self };
        cancellable.check()?;
        Ok(cancellable)
    }

    fn begin(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + CANCEL_WAIT;
        loop {
            {
                let target = lock(&self.target);
                let Some(handle) = target.as_ref() else {
                    return;
                };
                // `sent` is set before the interrupt, both under the `target` lock: the
                // backup thread may see the interrupt the moment it is sent, and its error
                // is turned into the cancellation only if `sent` is already set then.
                self.sent.store(true, Ordering::SeqCst);
                handle.interrupt();
            }
            if Instant::now() >= deadline {
                tracing::warn!(
                    "a backup is still running: the seal waits for it; if the container is stopped before it ends, there is no clean stop"
                );
                return;
            }
            std::thread::sleep(REPEAT_EVERY);
        }
    }
}

/// A backup that a stop may cancel. Dropping it ends that: no interrupt is sent after.
pub(crate) struct Cancellable<'a> {
    state: &'a StopState,
}

impl Cancellable<'_> {
    /// [`StoreError::BackupCancelled`] if the process is stopping. Called between the steps
    /// of a backup.
    pub(crate) fn check(&self) -> Result<(), StoreError> {
        self.state.check()
    }

    /// From now on interrupts go to `handle`'s connection (the copy that is checked).
    pub(crate) fn retarget(&self, handle: InterruptHandle) {
        *lock(&self.state.target) = Some(handle);
    }

    /// `result`, except that a failure after an interrupt was sent is the cancellation: a
    /// cancelled statement fails in ways that look like other errors.
    ///
    /// # Errors
    ///
    /// [`StoreError::BackupCancelled`], or the error of `result`.
    pub(crate) fn explain<T, E: Into<StoreError>>(
        &self,
        result: Result<T, E>,
    ) -> Result<T, StoreError> {
        result.map_err(|e| {
            if self.state.sent.load(Ordering::SeqCst) {
                StoreError::BackupCancelled
            } else {
                e.into()
            }
        })
    }

    /// Runs the test hook for `stage`. If it asks for it, the stage hangs in a statement
    /// that only an interrupt ends.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn stage(&self, stage: BackupStage, conn: &Connection) -> Result<(), StoreError> {
        let hook = lock(&self.state.hook).clone();
        if hook.is_some_and(|hook| hook(stage)) {
            conn.query_row(
                "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT max(x) FROM c",
                [],
                |r| r.get::<_, i64>(0),
            )?;
        }
        Ok(())
    }
}

impl Drop for Cancellable<'_> {
    fn drop(&mut self) {
        *lock(&self.state.target) = None;
        self.state.sent.store(false, Ordering::SeqCst);
    }
}

/// The steps of a backup that the test hook is called for, in the order they run.
#[cfg(any(test, feature = "test-util"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupStage {
    /// Before `VACUUM INTO` makes the copy.
    Vacuum,
    /// After the copy is opened to be checked, before the checks.
    Check,
}

/// A test hook: called at each stage of a backup. If it returns `true`, the stage hangs in a
/// statement that only a cancellation ends.
#[cfg(any(test, feature = "test-util"))]
pub type BackupHook = std::sync::Arc<dyn Fn(BackupStage) -> bool + Send + Sync>;

/// The connection lock, kept after the last seal of the process. While it is held, no other
/// thread can use the database: a thread that waits for the connection never continues.
///
/// Keep it until the process ends. The thread that holds it must not use the store again, and
/// nothing it runs may need the connection, including drop code and the logging.
#[must_use = "the last seal holds the connection only while this is kept: keep it until the process exits"]
pub struct ExitGuard<'a> {
    _conn: MutexGuard<'a, Connection>,
}

impl std::fmt::Debug for ExitGuard<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExitGuard").finish_non_exhaustive()
    }
}

impl Store {
    /// Tells the store that the process is stopping, before the seal.
    ///
    /// A backup that runs is cancelled at once (its staging file is removed and it fails with
    /// [`StoreError::BackupCancelled`]), and a backup that is asked for later is refused. Only
    /// the backup is interrupted: no other operation is. A seal without this waits for a
    /// backup. The flag is never reset: the process is going to end. A wait at the door of
    /// [`Store::set_door`] ends too.
    pub fn begin_stop(&self) {
        // First: the seal must not wait for a derivation that waits at the door.
        if let Some(door) = self.door() {
            door.stop();
        }
        self.stop.begin();
    }

    /// Seals like [`Store::seal`], for the last time in this process.
    ///
    /// The checkpoint of the write-ahead log is the last thing done, under the connection
    /// lock, and the returned guard keeps that lock. A write that waited for the connection
    /// therefore cannot run between the checkpoint and the end of the process. Lock order as in
    /// `seal`; the `keys` and `kdf_gate` locks are released when this returns, the connection
    /// lock is not.
    pub fn seal_for_exit(&self) -> ExitGuard<'_> {
        let (_, conn) = self.seal_then(|| {
            let conn = self.lock_conn();
            checkpoint(&conn);
            conn
        });
        ExitGuard { _conn: conn }
    }

    /// Sets the hook that is called at each stage of a backup (tests only).
    #[cfg(any(test, feature = "test-util"))]
    pub fn set_backup_hook(&self, hook: Option<BackupHook>) {
        *lock(&self.stop.hook) = hook;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicU64;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use seraf_core::{SecretValue, VariableName};
    use tempfile::TempDir;

    use super::*;
    use crate::audit::{self, AuditOutcome};
    use crate::kdf::KdfParams;
    use crate::passphrase::Passphrase;
    use crate::recovery::RecoveryKey;
    use crate::store::SealState;
    use crate::variables::Target;

    const WAIT: Duration = Duration::from_secs(60);
    const TEXT: &str = "the server is stopping, so this backup was cancelled and no backup file was made: start serafd again, then run the backup again";

    fn private_dir() -> TempDir {
        // Canonical, as the backup directory check refuses symlinks (macOS `/var` is one).
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = tempfile::tempdir_in(base).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn pass() -> Passphrase {
        Passphrase::from_bytes(b"a throwaway test passphrase").unwrap()
    }

    /// An initialized, unsealed store in a file, with a variable.
    fn file_store() -> (TempDir, PathBuf, Arc<Store>) {
        let dir = private_dir();
        let path = dir.path().join("seraf.db");
        let store = Store::open(&path).unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        write_variable(&store, "ONE").unwrap();
        (dir, path, Arc::new(store))
    }

    fn write_variable(store: &Store, name: &str) -> Result<(), StoreError> {
        store
            .set_variable(
                &Target::Global,
                &VariableName::new(name).unwrap(),
                &SecretValue::new("a value".to_owned()).unwrap(),
                false,
            )
            .map(|_| ())
    }

    fn log_len(db: &Path) -> u64 {
        let mut name = db.as_os_str().to_owned();
        name.push("-wal");
        std::fs::metadata(PathBuf::from(name)).map_or(0, |m| m.len())
    }

    fn entries(dir: &Path) -> usize {
        std::fs::read_dir(dir).unwrap().count()
    }

    /// A hook that tells the test when `stage` starts, and hangs there.
    fn hang_at(stage: BackupStage) -> (BackupHook, mpsc::Receiver<()>) {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let hook: BackupHook = Arc::new(move |s| {
            if s == stage {
                tx.lock().unwrap().send(()).unwrap();
                true
            } else {
                false
            }
        });
        (hook, rx)
    }

    /// Runs a backup on another thread; the result comes through the channel.
    fn backup_in_thread(
        store: &Arc<Store>,
        dir: &Path,
        staging: bool,
    ) -> mpsc::Receiver<Result<(), StoreError>> {
        let (tx, rx) = mpsc::channel();
        let (store, dir) = (Arc::clone(store), dir.to_path_buf());
        thread::spawn(move || {
            let _ = tx.send(store.backup_into(&dir, staging).map(|_| ()));
        });
        rx
    }

    /// Stops the writers also when the test fails, so that it ends.
    struct StopWriters<'a>(&'a AtomicBool);

    impl Drop for StopWriters<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_writer_that_waits_during_the_final_seal_leaves_no_log() {
        let (_dir, path, store) = file_store();
        let stop = AtomicBool::new(false);
        let written = AtomicU64::new(0);
        thread::scope(|scope| {
            let _stop = StopWriters(&stop);
            for _ in 0..2 {
                scope.spawn(|| {
                    while !stop.load(Ordering::SeqCst) {
                        store.with_conn_raw(|conn| {
                            audit::record_best_effort(
                                conn,
                                "test.write",
                                AuditOutcome::Success,
                                "a short write",
                            );
                        });
                        written.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
            while written.load(Ordering::SeqCst) < 10 {
                thread::yield_now();
            }
            // A late guard (a writer that gets through between the checkpoint and the
            // guard) shows only sometimes, so the seal and the check are repeated.
            for round in 0..20 {
                let guard = store.seal_for_exit();
                assert_eq!(
                    log_len(&path),
                    0,
                    "round {round}: nothing was written after the checkpoint"
                );
                assert_eq!(store.state(), SealState::Sealed);
                // The writers are held for as long as the guard is. (A wait that ends proves
                // nothing; a log that grows in it would be the failure.)
                for _ in 0..5 {
                    thread::sleep(Duration::from_millis(2));
                    assert_eq!(
                        log_len(&path),
                        0,
                        "round {round}: a writer got through the guard"
                    );
                }
                // The writers go on once the guard is gone: they were held by it, and they
                // do write to the log.
                let before = written.load(Ordering::SeqCst);
                drop(guard);
                while written.load(Ordering::SeqCst) < before + 10 {
                    thread::yield_now();
                }
                assert!(log_len(&path) > 0, "round {round}: the writers write");
            }
        });
    }

    #[test]
    fn the_exit_guard_keeps_the_connection_until_it_is_dropped() {
        let (_dir, _path, store) = file_store();
        let guard = store.seal_for_exit();
        let (tx, rx) = mpsc::channel();
        let waiting = Arc::clone(&store);
        let writer = thread::spawn(move || {
            waiting.with_conn_raw(|_| ());
            tx.send(()).unwrap();
        });
        // A wait that ends proves nothing, but one that does not end is what must happen.
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(200)),
            Err(RecvTimeoutError::Timeout)
        );
        drop(guard);
        rx.recv_timeout(WAIT).unwrap();
        writer.join().unwrap();
    }

    #[test]
    fn a_stop_cancels_a_backup_while_the_copy_is_made() {
        let (_dir, _path, store) = file_store();
        let backups = private_dir();
        let (hook, running) = hang_at(BackupStage::Vacuum);
        store.set_backup_hook(Some(hook));
        let result = backup_in_thread(&store, backups.path(), false);
        running.recv_timeout(WAIT).unwrap();

        store.begin_stop();

        let err = result.recv_timeout(WAIT).unwrap().unwrap_err();
        assert!(matches!(err, StoreError::BackupCancelled), "{err:?}");
        assert_eq!(err.to_string(), TEXT);
        assert_eq!(entries(backups.path()), 0, "no staging file, no final file");
        // The seal does not wait for anything now.
        assert_eq!(store.seal(), SealState::Sealed);
    }

    #[test]
    fn a_stop_cancels_a_backup_while_the_copy_is_checked() {
        let (_dir, _path, store) = file_store();
        let backups = private_dir();
        let (hook, running) = hang_at(BackupStage::Check);
        store.set_backup_hook(Some(hook));
        let result = backup_in_thread(&store, backups.path(), true);
        running.recv_timeout(WAIT).unwrap();

        store.begin_stop();

        let err = result.recv_timeout(WAIT).unwrap().unwrap_err();
        assert!(matches!(err, StoreError::BackupCancelled), "{err:?}");
        assert_eq!(entries(backups.path()), 0, "the copy was removed");
        assert_eq!(store.seal(), SealState::Sealed);
    }

    #[test]
    fn a_big_backup_is_cancelled_by_a_stop() {
        let (_dir, _path, store) = file_store();
        // Some megabytes, so that the copy takes a while on any machine.
        store.with_conn_raw(|conn| {
            conn.execute_batch(
                "CREATE TABLE filler (x BLOB); \
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 20000) \
                 INSERT INTO filler SELECT randomblob(2000) FROM n;",
            )
            .unwrap();
        });
        let backups = private_dir();
        let (tx, started) = mpsc::channel();
        let tx = Mutex::new(tx);
        store.set_backup_hook(Some(Arc::new(move |stage| {
            if stage == BackupStage::Vacuum {
                tx.lock().unwrap().send(()).unwrap();
            }
            false
        })));
        let result = backup_in_thread(&store, backups.path(), false);
        started.recv_timeout(WAIT).unwrap();

        store.begin_stop();

        // Cancelled, or refused if the stop came first; never a backup.
        let err = result.recv_timeout(WAIT).unwrap().unwrap_err();
        assert!(matches!(err, StoreError::BackupCancelled), "{err:?}");
        assert_eq!(entries(backups.path()), 0);
        assert_eq!(store.seal(), SealState::Sealed);
    }

    #[test]
    fn an_ordinary_seal_waits_for_a_backup_and_the_backup_succeeds() {
        let (_dir, _path, store) = file_store();
        let backups = private_dir();
        let (in_tx, running) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let (in_tx, go_rx) = (Mutex::new(in_tx), Mutex::new(go_rx));
        store.set_backup_hook(Some(Arc::new(move |stage| {
            if stage == BackupStage::Vacuum {
                in_tx.lock().unwrap().send(()).unwrap();
                go_rx.lock().unwrap().recv().unwrap();
            }
            false
        })));
        let result = backup_in_thread(&store, backups.path(), false);
        running.recv_timeout(WAIT).unwrap();

        let (sealed_tx, sealed) = mpsc::channel();
        let sealing = Arc::clone(&store);
        thread::spawn(move || sealed_tx.send(sealing.seal()).unwrap());
        assert_eq!(
            sealed.recv_timeout(Duration::from_millis(300)),
            Err(RecvTimeoutError::Timeout),
            "the seal waits for the backup"
        );

        go_tx.send(()).unwrap();
        result.recv_timeout(WAIT).unwrap().unwrap();
        assert_eq!(sealed.recv_timeout(WAIT).unwrap(), SealState::Sealed);
        assert_eq!(entries(backups.path()), 1, "the backup was made");
    }

    #[test]
    fn a_backup_asked_for_after_the_stop_began_is_refused() {
        let (_dir, _path, store) = file_store();
        let backups = private_dir();
        store.begin_stop();
        for staging in [false, true] {
            let err = store.backup_into(backups.path(), staging).unwrap_err();
            assert!(matches!(err, StoreError::BackupCancelled), "{err:?}");
            assert_eq!(err.to_string(), TEXT);
        }
        assert_eq!(entries(backups.path()), 0);
    }

    #[test]
    fn a_stop_does_not_interrupt_writes_or_a_rekey() {
        let (_dir, _path, store) = file_store();
        store.begin_stop();
        write_variable(&store, "TWO").unwrap();
        let new = Passphrase::from_bytes(b"another throwaway passphrase").unwrap();
        store
            .rekey(
                &pass(),
                &new,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        write_variable(&store, "THREE").unwrap();
    }

    #[test]
    fn a_cancelled_backup_leaves_nothing_that_interrupts_the_next_operation() {
        let (_dir, _path, store) = file_store();
        let backups = private_dir();
        let (hook, running) = hang_at(BackupStage::Vacuum);
        store.set_backup_hook(Some(hook));
        let result = backup_in_thread(&store, backups.path(), false);
        running.recv_timeout(WAIT).unwrap();
        store.begin_stop();
        result.recv_timeout(WAIT).unwrap().unwrap_err();

        let new = Passphrase::from_bytes(b"another throwaway passphrase").unwrap();
        store
            .rekey(
                &pass(),
                &new,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        write_variable(&store, "TWO").unwrap();
        assert_eq!(store.seal(), SealState::Sealed);
    }
}
