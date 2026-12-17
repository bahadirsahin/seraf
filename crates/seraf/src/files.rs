//! Writing the files of the configuration directory (ADR 0019 B5, "Writes").
//!
//! The directory is opened once, as a descriptor ([`Dir`]), and everything after that is
//! done relative to that descriptor (`openat`, `renameat`, `unlinkat`), never by path
//! again. `seraf enroll` may run as root and give the files to another user, so a path
//! that someone else can swap for a symlink must never be followed by a `chown`:
//!
//! * the directory is opened without following a symlink, and an existing one is refused
//!   unless root, this user or the owner owns it, nobody else can write it and it holds
//!   only `seraf`'s own file names;
//! * when root or `--owner` is involved, every parent directory must be changeable only
//!   by root, this user or the owner (a sticky directory such as `/tmp` owned by root
//!   counts), so that nobody can swap the directory itself. Root is stricter: every
//!   parent must belong to root and be closed to group and others, `/tmp` included;
//! * `.lock` is opened without following a symlink and must be a regular file with one
//!   link, owned by this user or the owner, before it is given to anyone.
//!
//! Every file is written the same way: a temporary file in the directory (created with
//! mode 0600, so the key is never readable by others, not even for a moment), then
//! `fsync`, then `rename` over the old file, and at the end `fsync` of the directory. A
//! crash leaves each file either as it was or complete, never half written. Files are
//! written in the order the caller gives, so that the order alone makes a crash safe.
//!
//! `enroll`, `renew` and `unenroll` hold an exclusive `flock` on `.lock` while they work,
//! so that two of them never run at once for one directory.

use std::ffi::OsStr;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag, openat, renameat};
use nix::sys::stat::Mode;
use nix::unistd::{Gid, Uid, UnlinkatFlags, User, fchown, geteuid, unlinkat};

use crate::config::{CA_PEM, CLIENT_TOML, CREDENTIALS_PEM};
use crate::exit::Failure;
use crate::messages;
use crate::trust::check_trusted;

/// The name of the lock file.
pub const LOCK: &str = ".lock";

/// The user that owns the files, when that is not the user running `seraf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    uid: Uid,
    gid: Gid,
}

impl Owner {
    /// Finds the user `name`.
    ///
    /// # Errors
    ///
    /// C44 if there is no such user, C45 if `seraf` does not run as root and `name` is
    /// someone else.
    pub fn lookup(name: &str) -> Result<Self, Failure> {
        let user = User::from_name(name)
            .ok()
            .flatten()
            .ok_or_else(|| messages::unknown_owner(name))?;
        if !geteuid().is_root() && user.uid != geteuid() {
            return Err(messages::owner_needs_root(name));
        }
        Ok(Self {
            uid: user.uid,
            gid: user.gid,
        })
    }

    fn give(self, file: &File) -> io::Result<()> {
        fchown(file, Some(self.uid), Some(self.gid)).map_err(io::Error::from)
    }
}

/// Whether `uid` may own what `seraf` trusts: this user, or the owner.
fn is_ours(uid: u32, owner: Option<Owner>) -> bool {
    uid == geteuid().as_raw() || owner.is_some_and(|o| o.uid.as_raw() == uid)
}

/// One file to write.
#[derive(Debug)]
pub struct Entry<'a> {
    /// The file name, inside the directory.
    pub name: &'static str,
    /// What to write. The caller keeps it in a zeroizing buffer if it is secret.
    pub bytes: &'a [u8],
}

/// The mode of every file `seraf` writes. The directory is 0700 as well; nothing in it is
/// for anyone but its owner.
const FILE_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;

/// The names `seraf` itself puts in its directory (and temporary files, `.NAME.PID.tmp`).
fn is_seraf_name(name: &OsStr) -> bool {
    let name = name.to_string_lossy();
    [CLIENT_TOML, CA_PEM, CREDENTIALS_PEM, LOCK].contains(&name.as_ref())
        || (name.starts_with('.') && name.ends_with(".tmp"))
}

/// An open configuration directory. Work is done through the descriptor.
#[derive(Debug)]
pub struct Dir {
    file: File,
    path: PathBuf,
}

fn dir_flags(follow: bool) -> i32 {
    let mut flags = OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    if !follow {
        flags |= OFlag::O_NOFOLLOW;
    }
    flags.bits()
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

impl Dir {
    /// The path, for messages.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens an existing directory for `renew` and `unenroll`, and checks its owner and
    /// mode on the descriptor.
    ///
    /// # Errors
    ///
    /// C1 if it does not exist, otherwise the refusals of the trust rule.
    pub fn open(path: &Path) -> Result<Self, Failure> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(dir_flags(true))
            .open(path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(messages::not_enrolled(path));
            }
            Err(e) => return Err(messages::cannot_read(path, &e)),
        };
        let meta = file
            .metadata()
            .map_err(|e| messages::cannot_read(path, &e))?;
        check_trusted(meta.uid(), meta.mode(), geteuid().as_raw(), path)?;
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    /// Makes or opens the directory for `enroll`, and gives it to `owner`.
    ///
    /// A directory that is made has mode 0700. A symlink is never followed. See the
    /// module documentation for what an existing directory and its parents must be.
    ///
    /// # Errors
    ///
    /// C48 for a directory or parent that cannot be trusted, C25 for I/O errors.
    pub fn prepare(path: &Path, owner: Option<Owner>) -> Result<Self, Failure> {
        let fail = |e: &io::Error| messages::cannot_write(path, e, "nothing was written");
        let absolute = std::path::absolute(path).map_err(|e| fail(&e))?;
        let name = absolute
            .file_name()
            .ok_or_else(|| messages::unsafe_directory(path, "it is not a directory name"))?
            .to_owned();
        let parent = absolute
            .parent()
            .ok_or_else(|| messages::unsafe_directory(path, "it has no parent directory"))?
            .to_owned();
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(&parent)
            .map_err(|e| fail(&e))?;
        // Root, or a file given to someone else, must not be steered by a directory that
        // others can swap.
        if geteuid().is_root() || owner.is_some() {
            let real = parent.canonicalize().map_err(|e| fail(&e))?;
            check_parents(&real, path, owner)?;
        }
        let real = parent.canonicalize().map_err(|e| fail(&e))?.join(&name);

        let open = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(dir_flags(false))
                .open(&real)
        };
        let file = match open() {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new()
                    .mode(DIR_MODE)
                    .create(&real)
                    .map_err(|e| fail(&e))?;
                open().map_err(|e| fail(&e))?
            }
            Err(e) => {
                return Err(if is_symlink(&real) {
                    messages::unsafe_directory(path, "it is a symbolic link")
                } else {
                    fail(&e)
                });
            }
        };
        let meta = file.metadata().map_err(|e| fail(&e))?;
        if !meta.file_type().is_dir() {
            return Err(messages::wrong_file_type(path, true));
        }
        // An owner of root, this user or the new owner (a directory from an earlier
        // enrollment), and nobody else able to write it.
        if meta.uid() != 0 && !is_ours(meta.uid(), owner) {
            return Err(messages::owned_by_stranger(path, meta.uid()));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(messages::writable_by_others(path));
        }
        let strange = std::fs::read_dir(&real)
            .map_err(|e| fail(&e))?
            .filter_map(Result::ok)
            .any(|entry| !is_seraf_name(&entry.file_name()));
        if strange {
            return Err(messages::unsafe_directory(
                path,
                "it holds files that seraf did not make",
            ));
        }
        if let Some(owner) = owner {
            // Only now, on the descriptor that was just checked.
            file.set_permissions(std::fs::Permissions::from_mode(DIR_MODE))
                .map_err(|e| fail(&e))?;
            owner.give(&file).map_err(|e| fail(&e))?;
        }
        Ok(Self {
            file,
            path: path.to_owned(),
        })
    }

    /// Deletes the temporary files that a crashed run left, under the lock.
    pub fn clean_stale(&self) {
        let Ok(entries) = std::fs::read_dir(&self.path) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name();
            let text = name.to_string_lossy();
            if text.starts_with('.') && text.ends_with(".tmp") {
                // Best effort: a file that stays is only clutter.
                let _ = unlinkat(&self.file, name.as_os_str(), UnlinkatFlags::NoRemoveDir);
            }
        }
    }
}

/// Every directory from `start` up must be changeable only by root, this user or the
/// owner. A sticky directory owned by root (`/tmp`) is fine.
fn check_parents(start: &Path, shown: &Path, owner: Option<Owner>) -> Result<(), Failure> {
    for ancestor in start.ancestors() {
        let meta = std::fs::metadata(ancestor)
            .map_err(|e| messages::cannot_write(ancestor, &e, "nothing was written"))?;
        let uid = meta.uid();
        let writable = meta.mode() & 0o022 != 0;
        let bad = if geteuid().is_root() {
            // Root trusts only what root alone controls: no sticky `/tmp`.
            uid != 0 || writable
        } else {
            let sticky_root = uid == 0 && meta.mode() & 0o1000 != 0;
            (uid != 0 && !is_ours(uid, owner)) || (writable && !sticky_root)
        };
        if bad {
            return Err(messages::unsafe_directory(
                shown,
                "a directory above it can be changed by other users",
            ));
        }
    }
    Ok(())
}

/// The lock of a configuration directory, held until it is dropped.
#[derive(Debug)]
pub struct Lock {
    _held: Flock<File>,
}

impl Lock {
    /// Takes the lock without waiting.
    ///
    /// The lock file is opened without following a symlink and must be a regular file
    /// with one link, owned by this user or the owner, before it is given to the owner.
    ///
    /// # Errors
    ///
    /// C22 if another `seraf` command holds it, C48 for a lock file that is not what it
    /// must be, C25 if it cannot be made.
    pub fn acquire(command: &str, dir: &Dir, owner: Option<Owner>) -> Result<Self, Failure> {
        let path = dir.path.join(LOCK);
        let fail = |e: &io::Error| messages::cannot_write(&path, e, "nothing was changed");
        let fd = openat(
            &dir.file,
            LOCK,
            OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_NOFOLLOW
                | OFlag::O_NONBLOCK
                | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .map_err(|e| {
            if e == Errno::ELOOP {
                messages::unsafe_directory(&path, "the lock file is a symbolic link")
            } else {
                fail(&io::Error::from(e))
            }
        })?;
        let file = File::from(fd);
        let meta = file.metadata().map_err(|e| fail(&e))?;
        if !meta.file_type().is_file() || meta.nlink() != 1 || !is_ours(meta.uid(), owner) {
            return Err(messages::unsafe_directory(
                &path,
                "the lock file is not a plain file of this user",
            ));
        }
        if let Some(owner) = owner {
            owner.give(&file).map_err(|e| fail(&e))?;
        }
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(held) => Ok(Self { _held: held }),
            Err((_, Errno::EWOULDBLOCK)) => Err(messages::already_running(command, &dir.path)),
            Err((_, errno)) => Err(fail(&io::Error::from(errno))),
        }
    }
}

/// The steps of [`commit`], counted for fault injection in tests: for each file, the
/// write of the temporary file, its `fsync` and the rename; then the `fsync` of the
/// directory.
#[derive(Debug)]
struct Steps {
    done: usize,
    fail_at: Option<usize>,
}

impl Steps {
    fn next(&mut self) -> io::Result<()> {
        let now = self.done;
        self.done += 1;
        if self.fail_at == Some(now) {
            return Err(io::Error::other("injected failure"));
        }
        Ok(())
    }
}

/// How many steps [`commit`] takes for `files` files.
#[must_use]
pub const fn steps_for(files: usize) -> usize {
    files * 3 + 1
}

/// Writes `entries` in order, each atomically, then syncs the directory.
///
/// `fail_at` makes the step with that number fail, as if the machine had crashed there;
/// it is for tests. `unchanged` says in the failure what the old files still are.
///
/// # Errors
///
/// C25 for the first failure. Files written before it stay as they are, whole.
pub fn commit(
    dir: &Dir,
    entries: &[Entry<'_>],
    owner: Option<Owner>,
    unchanged: &str,
    fail_at: Option<usize>,
) -> Result<(), Failure> {
    let mut steps = Steps { done: 0, fail_at };
    for entry in entries {
        replace(dir, entry, owner, &mut steps)
            .map_err(|e| messages::cannot_write(&dir.path.join(entry.name), &e, unchanged))?;
    }
    steps
        .next()
        .and_then(|()| dir.file.sync_all())
        .map_err(|e| messages::cannot_write(&dir.path, &e, unchanged))
}

fn temp_name(name: &str) -> String {
    format!(".{name}.{}.tmp", std::process::id())
}

fn replace(
    dir: &Dir,
    entry: &Entry<'_>,
    owner: Option<Owner>,
    steps: &mut Steps,
) -> io::Result<()> {
    let temp = temp_name(entry.name);
    let result = write_temp(dir, &temp, entry.bytes, owner, steps)
        .and_then(|()| steps.next())
        .and_then(|()| {
            renameat(&dir.file, temp.as_str(), &dir.file, entry.name).map_err(io::Error::from)
        });
    if result.is_err() {
        // Nothing sensitive is left under the temporary name. Best effort: the failure
        // that matters is the one being returned.
        let _ = unlinkat(&dir.file, temp.as_str(), UnlinkatFlags::NoRemoveDir);
    }
    result
}

fn write_temp(
    dir: &Dir,
    temp: &str,
    bytes: &[u8],
    owner: Option<Owner>,
    steps: &mut Steps,
) -> io::Result<()> {
    steps.next()?;
    // A leftover from a crashed run of this process id is not trusted.
    match unlinkat(&dir.file, temp, UnlinkatFlags::NoRemoveDir) {
        Ok(()) | Err(Errno::ENOENT) => {}
        Err(e) => return Err(io::Error::from(e)),
    }
    let fd = openat(
        &dir.file,
        temp,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )
    .map_err(io::Error::from)?;
    let mut file = File::from(fd);
    if let Some(owner) = owner {
        owner.give(&file)?;
    }
    file.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))?;
    file.write_all(bytes)?;
    steps.next()?;
    file.sync_all()
}

/// Deletes the files of an enrollment, the lock last, and the directory if nothing else
/// is in it. A file that is already gone is not a failure.
///
/// # Errors
///
/// C25 for the first file that cannot be deleted.
pub fn remove_all(dir: &Dir) -> Result<(), Failure> {
    for name in [CREDENTIALS_PEM, CA_PEM, CLIENT_TOML] {
        match unlinkat(&dir.file, name, UnlinkatFlags::NoRemoveDir) {
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(e) => {
                return Err(messages::cannot_write(
                    &dir.path.join(name),
                    &io::Error::from(e),
                    "delete the files yourself; the server already revoked this machine",
                ));
            }
        }
    }
    // The lock is still held by the caller; unlinking it is fine on every system that
    // has `flock`.
    let _ = unlinkat(&dir.file, LOCK, UnlinkatFlags::NoRemoveDir);
    // Only an empty directory goes: anything else in it is not ours.
    let _ = std::fs::remove_dir(&dir.path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::exit;

    fn entries<'a>(a: &'a [u8], b: &'a [u8]) -> [Entry<'a>; 2] {
        [
            Entry {
                name: CA_PEM,
                bytes: a,
            },
            Entry {
                name: CREDENTIALS_PEM,
                bytes: b,
            },
        ]
    }

    fn read(dir: &Path, name: &str) -> Option<Vec<u8>> {
        std::fs::read(dir.join(name)).ok()
    }

    fn me() -> Owner {
        let user = User::from_uid(geteuid()).unwrap().unwrap();
        Owner {
            uid: user.uid,
            gid: user.gid,
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_etc_resolves_to_a_root_directory_that_check_parents_accepts() {
        // `/etc` is a symlink to `/private/etc`; both are root's and closed to others.
        let etc = Path::new("/private/etc");
        let real = std::fs::canonicalize("/etc").unwrap();
        assert!(real == etc, "/etc is /private/etc");
        let meta = std::fs::metadata(etc).unwrap();
        assert!(meta.uid() == 0 && meta.mode() & 0o022 == 0);
        // Root's directories are fine for root and for any other user.
        assert!(check_parents(etc, &etc.join("seraf"), None).is_ok());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_a_parent_that_others_can_change_is_refused() {
        // A directory like a Homebrew prefix: made by a user, open to its group.
        let tmp = tempfile::tempdir().unwrap();
        let brew = tmp.path().join("homebrew");
        std::fs::create_dir(&brew).unwrap();
        std::fs::set_permissions(&brew, std::fs::Permissions::from_mode(0o775)).unwrap();
        let target = brew.join("etc").join("seraf");
        let refused = check_parents(&brew, &target, None).is_err();
        assert!(refused, "a group-writable parent is refused");
        std::fs::set_permissions(&brew, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Owned by a user and closed: fine for that user, refused for root.
        assert!(check_parents(&brew, &target, None).is_ok() != geteuid().is_root());
    }

    #[test]
    fn files_are_written_with_mode_0600_and_no_temporary_files_stay() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("seraf");
        let dir = Dir::prepare(&path, None).unwrap();
        assert!(std::fs::metadata(&path).unwrap().mode() & 0o777 == 0o700);
        commit(&dir, &entries(b"ca", b"creds"), None, "x", None).unwrap();
        for name in [CA_PEM, CREDENTIALS_PEM] {
            assert!(std::fs::metadata(path.join(name)).unwrap().mode() & 0o777 == 0o600);
        }
        assert!(read(&path, CA_PEM).unwrap() == b"ca");
        assert!(std::fs::read_dir(&path).unwrap().count() == 2);
    }

    // Test 71: a crash at any step leaves each file whole, old or new.
    #[test]
    fn a_failure_at_any_step_leaves_old_or_new_files() {
        for at in 0..steps_for(2) {
            let tmp = tempfile::tempdir().unwrap();
            let dir = Dir::prepare(&tmp.path().join("s"), None).unwrap();
            let path = dir.path().to_owned();
            commit(&dir, &entries(b"old-ca", b"old-creds"), None, "x", None).unwrap();
            let err =
                commit(&dir, &entries(b"new-ca", b"new-creds"), None, "x", Some(at)).unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(err.message.contains("cannot write"));
            let ca = read(&path, CA_PEM).unwrap();
            let creds = read(&path, CREDENTIALS_PEM).unwrap();
            assert!(ca == b"old-ca" || ca == b"new-ca");
            assert!(creds == b"old-creds" || creds == b"new-creds");
            assert!(creds != b"new-creds" || ca == b"new-ca");
            assert!(std::fs::read_dir(&path).unwrap().count() == 2);
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = Dir::prepare(&tmp.path().join("s"), None).unwrap();
        commit(&dir, &entries(b"a", b"b"), None, "x", Some(steps_for(2))).unwrap();
    }

    #[test]
    fn a_second_lock_is_refused_until_the_first_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Dir::prepare(&tmp.path().join("s"), None).unwrap();
        let first = Lock::acquire("renew", &dir, None).unwrap();
        let err = Lock::acquire("renew", &dir, None).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(
            err.message
                .starts_with("another `seraf renew` is running for ")
        );
        drop(first);
        assert!(Lock::acquire("renew", &dir, None).is_ok());
    }

    #[test]
    fn a_directory_others_can_write_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("s");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = Dir::prepare(&path, None).unwrap_err();
        assert!(err.message.contains("can be changed by other users"));
    }

    // H1: a symlink in place of the directory is never followed.
    #[test]
    fn a_symlinked_directory_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.path().join("link");
        symlink(&target, &link).unwrap();
        for owner in [None, Some(me())] {
            let err = Dir::prepare(&link, owner).unwrap_err();
            assert!(err.message.contains("symbolic link"));
        }
        assert!(
            std::fs::metadata(&target).unwrap().mode() & 0o777 == 0o755,
            "nothing was changed behind the link"
        );
    }

    #[test]
    fn a_directory_with_strangers_files_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("s");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(path.join("notes.txt"), b"x").unwrap();
        let err = Dir::prepare(&path, None).unwrap_err();
        assert!(err.message.contains("did not make"));
    }

    #[test]
    fn a_parent_others_can_write_is_refused_when_files_are_given_away() {
        let tmp = tempfile::tempdir().unwrap();
        let open = tmp.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = Dir::prepare(&open.join("s"), Some(me())).unwrap_err();
        assert!(err.message.contains("a directory above it"));
    }

    // H2: a planted lock file is refused, and nothing is given away.
    #[test]
    fn a_planted_lock_symlink_or_hardlink_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("victim");
        std::fs::write(&victim, b"x").unwrap();
        let before = std::fs::metadata(&victim).unwrap().mode();
        let dir = Dir::prepare(&tmp.path().join("s"), None).unwrap();
        let lock = dir.path().join(LOCK);
        symlink(&victim, &lock).unwrap();
        let err = Lock::acquire("enroll", &dir, Some(me())).unwrap_err();
        assert!(err.message.contains("symbolic link"));
        std::fs::remove_file(&lock).unwrap();
        std::fs::hard_link(&victim, &lock).unwrap();
        let err = Lock::acquire("enroll", &dir, Some(me())).unwrap_err();
        assert!(err.message.contains("not a plain file"));
        assert!(std::fs::metadata(&victim).unwrap().mode() == before);
    }

    #[test]
    fn stale_temporary_files_are_deleted() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Dir::prepare(&tmp.path().join("s"), None).unwrap();
        std::fs::write(dir.path().join(".credentials.pem.1.tmp"), b"old").unwrap();
        dir.clean_stale();
        assert!(std::fs::read_dir(dir.path()).unwrap().count() == 0);
    }

    #[test]
    fn remove_all_deletes_the_files_and_an_empty_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = Dir::prepare(&tmp.path().join("seraf"), None).unwrap();
        commit(&dir, &entries(b"a", b"b"), None, "x", None).unwrap();
        let lock = Lock::acquire("unenroll", &dir, None).unwrap();
        remove_all(&dir).unwrap();
        drop(lock);
        assert!(!dir.path().exists());
        let dir = Dir::prepare(&tmp.path().join("seraf"), None).unwrap();
        std::fs::write(dir.path().join("notes.txt"), b"mine").unwrap();
        remove_all(&dir).unwrap();
        assert!(dir.path().join("notes.txt").exists());
    }

    #[test]
    fn owners_are_looked_up() {
        assert!(Owner::lookup("no-such-user-here").unwrap_err().code == exit::USAGE);
    }
}
