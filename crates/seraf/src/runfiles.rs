//! The private directory where `seraf run` puts the files of File values (ADR 0026).
//!
//! * **Where.** `seraf-run-<pid>-<16 hex>` (or `seraf-run-shared-<pid>-<16 hex>`, see "Local file
//!   systems only"), mode 0700, in the first usable base directory:
//!   `--files-dir`, then `$XDG_RUNTIME_DIR` (this user's own, mode 0700), on Linux `/dev/shm`,
//!   `$TMPDIR` and `/tmp`. An automatic place that cannot be used is skipped without a word,
//!   also when making the directory or writing a file there fails (a full `/dev/shm`): what
//!   was made there is removed, and the next place is tried. `--files-dir` is the user's
//!   choice: if it cannot be used that is an error, with no fallback. If no place works, the
//!   error names each place and why.
//! * **Which base directory is usable.** The same whole-path check as `get --to-file`
//!   ([`crate::tofile::open_trusted_directory`]): every directory and symlink on the way
//!   belongs to this user or root, and a directory that others can write is sticky. The rule
//!   itself is in `tofile` (`trusted_owner` and `directory_fault`) and nowhere else.
//! * **Files.** Created relative to the directory's descriptor with `O_EXCL`, `O_NOFOLLOW` and
//!   mode 0600. The mode and the owner of the directory and of each file are read back before
//!   any content is written. The name is the variable's name and, if the stored file name has
//!   one, its checked extension (1 to 16 ASCII letters or digits); nothing else of the stored
//!   name reaches a path.
//! * **Lock.** A process id does not prove that a run is over: containers that share a `/tmp`
//!   or `/dev/shm` have separate process ids, and ids are reused. So an exclusive `flock` is
//!   held on the directory's descriptor, which is close-on-exec (a command that leaves a
//!   background process behind does not keep the lock), for as long as the run lasts. After
//!   locking, the directory must still exist under its name and be the same inode. If the lock
//!   is taken by someone else, or the directory is gone, another one is made, up to
//!   [`MAX_TRIES`] times; then the reason says to run again.
//! * **Leftovers.** Before creating its directory, in the same base only, and only if the base
//!   is on a local file system (see below), a run removes a `seraf-run-<pid>-<16 hex>`
//!   directory only if all of this holds: the name matches exactly; `lstat` says it is a real
//!   directory, not a symlink; this user owns it and its mode is 0700; its lock can be taken
//!   without waiting; and, once the lock is held, it is at least 60 seconds old. A directory
//!   younger than that is left, even if its process id is gone, and so is one whose
//!   modification time is in the future. An old one is removed whether or not its process id
//!   exists, since ids are reused: the lock is what says that a run is going on. The regular
//!   files at its top level are removed first, through the descriptor, and then the rest; one
//!   entry that cannot be removed (a read-only subdirectory the command left) does not keep
//!   the files of `seraf`. A candidate's own file system is asked too, on its descriptor and
//!   before the lock (it can be a mount point), and its age is read before the lock as well as
//!   after it. If locking is not supported, or on any doubt, it is left. Failures of the
//!   sweep are silent and never stop the run. Nothing is followed out of the directory.
//! * **Local file systems only.** On NFS, SMB, FUSE and 9p a `flock` on a directory may
//!   succeed and yet hold only within one machine, so another machine's live files could be
//!   swept. The base directory is asked with `fstatfs`. On Linux the sweep runs only for
//!   tmpfs, ramfs, ext2/3/4, xfs, btrfs, overlayfs, zfs and f2fs; on macOS only if the mount
//!   has `MNT_LOCAL` and its type is exactly `apfs`, `hfs` or `tmpfs`. An unknown type, or an
//!   error, counts as not local. Then there is no sweep and no message; making and using the
//!   directory works there as anywhere, and each run still removes its own.
//!
//!   The writer decides too: a directory can be local to the kernel that sweeps and shared for
//!   the kernel that wrote it (an NFS server and its client, a VM shared folder), and then the
//!   sweeper cannot see the writer's `flock`. So the base and the new directory itself are both
//!   asked (the base before the directory is made, so that its name is right from the start);
//!   if either is not known to be local, or the check fails, the name is
//!   `seraf-run-shared-<pid>-<16 hex>`, which no sweep ever matches. **Such a directory, if a
//!   crashed run left it, is never removed by `seraf`: delete it by hand.**
//! * **Cleanup.** [`RunDir::remove`] first removes the files that `seraf` itself wrote, through
//!   the held directory descriptor (so also if the command renamed the directory, and before
//!   anything else can stop it). Then, if the name still leads to the directory, it is removed:
//!   `unlinkat` first (an empty directory is the normal case), and only if it is not empty the
//!   rest of it, recursively, and only after a check that nothing is mounted in it, because a
//!   recursive removal would go into a mounted file system (a bind mount the command left) and
//!   delete that data. On Linux the check reads `/proc/self/mountinfo` for a mount point that is
//!   the directory or below it (whole path components); on macOS, which has no bind mounts, it
//!   compares the device of every directory in the tree with the directory's own, following no
//!   symlinks. A mount, or a check that cannot be made, means no recursive removal: the
//!   directory is left, [`NotRemoved::Failed`] says "something is mounted in it" or "it cannot
//!   be checked for mounts", and a sweep leaves it silently. A mount made in the moment between
//!   the check and the removal is not caught.
//!
//!   If the name is gone (the command renamed or removed the directory) and the directory still
//!   exists (on Linux it has a link left; on macOS `F_GETPATH` of the held descriptor leads to
//!   the same inode), the result is always [`NotRemoved::Moved`], whatever `seraf` could unlink:
//!   the command may have left a copy in it, and its old path is not where it is. If it no
//!   longer exists, that is a normal, silent end. If the name leads to something else (another
//!   directory, a symlink, a file), nothing is touched: [`NotRemoved::Replaced`].
//!
//!   If writing a file fails, the directory is removed at once with `remove`. If that fails too,
//!   no other place is tried and nothing is run: `PlaceFault::NotCleaned` (C81), for
//!   `--files-dir` and the automatic places alike.
//!   A guard does the same as `remove`, silently, if the run ends early or a panic unwinds. A
//!   release build of `seraf` aborts on panic and so runs no guard: a directory left that way
//!   is removed by the next run's sweep. If the directory cannot be removed, [`NotRemoved`] says
//!   why, and the message never claims that the values are gone.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{AtFlags, Flock, FlockArg, OFlag, openat};
use nix::sys::stat::{Mode, SFlag, fchmod, fstat, fstatat, mkdirat};
use nix::sys::statfs::fstatfs;
use nix::unistd::{UnlinkatFlags, geteuid, unlinkat};

use crate::env::Env;
use crate::exit::Failure;
use crate::messages::{self, PlaceFault};
use crate::tofile::{
    DirProblem, TrustedDir, identity, is_directory, mode_bits, open_trusted_directory, random_hex,
};

const DIR_MODE: Mode = Mode::from_bits_truncate(0o700);
const FILE_MODE: Mode = Mode::from_bits_truncate(0o600);
const GROUP_OTHERS_ANY: u32 = 0o077;
/// A leftover directory younger than this is kept, whatever its process id says.
const MIN_AGE_SECS: i64 = 60;
const NAME_PREFIX: &str = "seraf-run-";

/// One file to write: its name in the directory and its content.
pub struct Item<'a> {
    /// A single path component: the variable's name and its checked extension.
    pub name: &'a str,
    /// The decoded content.
    pub bytes: &'a [u8],
}

/// The directory that was made and the full path of each file, in the order of the items.
pub struct Created {
    /// The directory, locked, until [`RunDir::remove`] or the drop.
    pub dir: RunDir,
    /// The path of each file.
    pub paths: Vec<PathBuf>,
}

/// How many directories `create` makes before it gives up: a name in use, a lock held by
/// someone else or a directory removed under it each use one up.
const MAX_TRIES: usize = 8;

/// A moment of [`RunDir::create_with`] where a test can act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The directory was made; it is about to be opened.
    BeforeOpen,
    /// It is open, and the lock is about to be taken.
    BeforeLock,
    /// It is locked, and its name is about to be checked again: the moment at which a
    /// directory can be swapped.
    AfterLock,
}

/// Why [`RunDir::remove`] did not remove everything. None of these claims that the values are
/// gone.
#[derive(Debug)]
pub enum NotRemoved {
    /// The directory (or a file of `seraf`) could not be removed.
    Failed(io::Error),
    /// The name leads to another directory or thing than the one that was made: it was not
    /// touched.
    Replaced,
    /// The name is gone and the directory still exists: the command renamed it, and may have
    /// left a copy of the values in it.
    Moved,
}

/// What [`RunDir::adopt`] made of the directory that was just created.
enum Adopted {
    Ready(Box<RunDir>),
    /// Not usable: another one is made.
    Retry,
    /// Its file system is not known to be local.
    NotLocal,
}

/// The name of a run directory: `seraf-run-<pid>-<hex>`, or with `shared` (the file system may
/// not be local) `seraf-run-shared-<pid>-<hex>`, which [`leftover_pid`] never matches.
fn run_dir_name(shared: bool, pid: u32, hex: &str) -> String {
    if shared {
        format!("{NAME_PREFIX}shared-{pid}-{hex}")
    } else {
        format!("{NAME_PREFIX}{pid}-{hex}")
    }
}

/// A directory made for one run, locked for as long as this value lives.
pub struct RunDir {
    /// The name inside the base directory.
    name: String,
    /// The absolute path, with the base directory's symlinks resolved.
    path: PathBuf,
    /// The base directory, to look the name up again.
    base: OwnedFd,
    /// The directory itself, with the exclusive lock.
    dir: Flock<OwnedFd>,
    /// Device and inode of the directory.
    id: (i128, i128),
    euid: u32,
    /// The names of the files `seraf` wrote in it.
    written: Vec<String>,
    removed: bool,
}

impl RunDir {
    /// Makes the directory in `base`, locks it and checks it.
    fn create(base: &TrustedDir, is_local: &dyn Fn(&OwnedFd) -> bool) -> Result<Self, PlaceFault> {
        Self::create_with(base, is_local, &|_, _| {})
    }

    /// [`RunDir::create`], calling `at` with the step and the directory's path at each [`Step`]. For
    /// tests.
    fn create_with(
        base: &TrustedDir,
        is_local: &dyn Fn(&OwnedFd) -> bool,
        at: &dyn Fn(Step, &Path),
    ) -> Result<Self, PlaceFault> {
        let euid = geteuid().as_raw();
        let base_fd = base.fd.try_clone().map_err(PlaceFault::Create)?;
        // Decided from the base before the directory exists, so that its name is right from the
        // first moment. Not local, or not known to be: the sweep must never match the name.
        let mut shared = !is_local(&base_fd);
        for _ in 0..MAX_TRIES {
            let random = random_hex().map_err(PlaceFault::Create)?;
            let name = run_dir_name(
                shared,
                std::process::id(),
                random.get(..16).unwrap_or(&random),
            );
            match mkdirat(&base_fd, name.as_str(), DIR_MODE) {
                Ok(()) => {}
                Err(Errno::EEXIST) => continue,
                Err(e) => return Err(PlaceFault::Create(io::Error::from(e))),
            }
            // It exists now and is ours. If it cannot be used, it goes again.
            let own_check = if shared { None } else { Some(is_local) };
            match Self::adopt(&base_fd, &base.path, &name, euid, own_check, at) {
                Ok(Adopted::Ready(dir)) => return Ok(*dir),
                // Locked by someone else, removed, or not under its name any more: another
                // directory is made. What is left under the old name is not ours to remove.
                Ok(Adopted::Retry) => {}
                // The new directory itself is not known to be local: it is empty and ours, so
                // it goes, and one with the shared name is made.
                Ok(Adopted::NotLocal) => {
                    let _ = unlinkat(&base_fd, name.as_str(), UnlinkatFlags::RemoveDir);
                    shared = true;
                }
                Err(fault) => {
                    let _ = unlinkat(&base_fd, name.as_str(), UnlinkatFlags::RemoveDir);
                    return Err(fault);
                }
            }
        }
        Err(PlaceFault::Busy)
    }

    /// Opens the directory that was just made, reads back its mode and owner, asks its file
    /// system (if `own_check` is given), locks it and checks that the name still leads to it.
    /// `Retry` if someone else holds the lock (the empty directory is then removed), or the
    /// directory is gone or is not under its name any more.
    fn adopt(
        base_fd: &OwnedFd,
        base_path: &Path,
        name: &str,
        euid: u32,
        own_check: Option<&dyn Fn(&OwnedFd) -> bool>,
        at: &dyn Fn(Step, &Path),
    ) -> Result<Adopted, PlaceFault> {
        let path = base_path.join(name);
        at(Step::BeforeOpen, &path);
        let Some(fd) = or_vanished(openat(
            base_fd,
            name,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        ))?
        else {
            return Ok(Adopted::Retry);
        };
        if let Some(is_local) = own_check
            && !is_local(&fd)
        {
            return Ok(Adopted::NotLocal);
        }
        // The umask may have changed the mode.
        if or_vanished(fchmod(&fd, DIR_MODE))?.is_none() {
            return Ok(Adopted::Retry);
        }
        let Some(st) = or_vanished(fstat(&fd))? else {
            return Ok(Adopted::Retry);
        };
        let mode = mode_bits(&st) & 0o7777;
        if mode & GROUP_OTHERS_ANY != 0 {
            return Err(PlaceFault::DirMode(mode));
        }
        if st.st_uid != euid {
            return Err(PlaceFault::DirOwner(st.st_uid));
        }
        at(Step::BeforeLock, &path);
        let dir = match Flock::lock(fd, FlockArg::LockExclusiveNonblock) {
            Ok(dir) => dir,
            // Someone else holds it, a sweep of another run for instance: not ours to use. It is
            // empty, and only an empty directory is removed, so that no one is left with it.
            Err((_, Errno::EAGAIN)) => {
                let _ = unlinkat(base_fd, name, UnlinkatFlags::RemoveDir);
                return Ok(Adopted::Retry);
            }
            Err((_, e)) => return Err(PlaceFault::Lock(io::Error::from(e))),
        };
        at(Step::AfterLock, &path);
        // Now that the lock is held: is the name still this directory?
        let id = identity(&st);
        match fstatat(base_fd, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(now) if identity(&now) == id => {}
            _ => return Ok(Adopted::Retry),
        }
        Ok(Adopted::Ready(Box::new(Self {
            name: name.to_owned(),
            path,
            base: base_fd.try_clone().map_err(PlaceFault::Create)?,
            dir,
            id,
            euid,
            written: Vec::new(),
            removed: false,
        })))
    }

    /// The absolute path of the directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes one file: `O_EXCL`, `O_NOFOLLOW`, mode 0600 (set again with `fchmod`, so that no
    /// umask changes it), the mode and owner read back before any content is written.
    fn write(&mut self, name: &str, bytes: &[u8]) -> Result<PathBuf, PlaceFault> {
        if !is_component(name) {
            return Err(PlaceFault::Write(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a file name",
            )));
        }
        let fd = openat(
            &*self.dir,
            name,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            FILE_MODE,
        )
        .map_err(|e| PlaceFault::Write(io::Error::from(e)))?;
        // From here on it is ours, and removing it is `remove`'s first job.
        self.written.push(name.to_owned());
        fchmod(&fd, FILE_MODE).map_err(|e| PlaceFault::Write(io::Error::from(e)))?;
        let st = fstat(&fd).map_err(|e| PlaceFault::Write(io::Error::from(e)))?;
        let mode = mode_bits(&st) & 0o7777;
        if mode & GROUP_OTHERS_ANY != 0 {
            return Err(PlaceFault::FileMode(mode));
        }
        if st.st_uid != self.euid {
            return Err(PlaceFault::FileOwner(st.st_uid));
        }
        File::from(fd).write_all(bytes).map_err(PlaceFault::Write)?;
        Ok(self.path.join(name))
    }

    /// Removes the files that `seraf` wrote, through the directory's descriptor. Returns the
    /// first failure that leaves one of them in place. A name that is gone, or is a directory
    /// now, is not a failure: the command moved or replaced it.
    fn unlink_own_files(&self) -> Option<io::Error> {
        let mut first = None;
        for name in &self.written {
            match unlinkat(&*self.dir, name.as_str(), UnlinkatFlags::NoRemoveDir) {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(e) => {
                    let replaced = matches!(
                        fstatat(&*self.dir, name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW),
                        Ok(st) if is_directory(&st)
                    );
                    if !replaced && first.is_none() {
                        first = Some(io::Error::from(e));
                    }
                }
            }
        }
        first
    }

    /// Whether the directory still exists, under any name. Linux: it has a link left.
    #[cfg(target_os = "linux")]
    fn still_exists(&self) -> bool {
        fstat(&*self.dir).map_or(true, |st| st.st_nlink > 0)
    }

    /// Whether the directory still exists, under any name. macOS keeps the link count of a
    /// removed directory above 0, so the path of the held descriptor is asked (`F_GETPATH`) and
    /// looked at with `lstat`: the same device and inode means it exists, `ENOENT` or another
    /// identity means it is gone, and any other error counts as existing.
    #[cfg(target_os = "macos")]
    fn still_exists(&self) -> bool {
        let mut path = PathBuf::new();
        if let Err(e) = nix::fcntl::fcntl(&*self.dir, nix::fcntl::FcntlArg::F_GETPATH(&mut path)) {
            return e != Errno::ENOENT;
        }
        match nix::sys::stat::lstat(&path) {
            Ok(st) => identity(&st) == self.id,
            Err(e) => e != Errno::ENOENT,
        }
    }

    /// Whether the directory still exists, under any name: not known, so yes.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn still_exists(&self) -> bool {
        true
    }

    /// Removes the directory under its name and everything in it, if the name still leads to
    /// this directory.
    fn remove_tree(&self) -> io::Result<Tree> {
        match fstatat(&self.base, self.name.as_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
            // Gone already: nothing is left under the name.
            Err(Errno::ENOENT) => return Ok(Tree::Gone),
            Ok(st) if identity(&st) == self.id => {}
            Ok(_) => return Ok(Tree::Replaced),
            Err(e) => return Err(io::Error::from(e)),
        }
        remove_directory(&self.base, &self.name, &self.path, self.id.0)?;
        Ok(Tree::Removed)
    }

    /// Removes the files `seraf` wrote, then the directory and everything in it, whatever the
    /// command added, unless something is mounted in it. Nothing is followed: a symlink in it is
    /// removed as a link. The files go first, so that an entry the command left that cannot be
    /// removed (a read-only subdirectory, say) does not keep them. The command may have moved a
    /// file into such a subdirectory, so a failure never says that the values are gone.
    ///
    /// # Errors
    ///
    /// [`NotRemoved`], which says why.
    pub fn remove(&mut self) -> Result<(), NotRemoved> {
        if self.removed {
            return Ok(());
        }
        // The command may have changed the mode of the directory.
        let _ = fchmod(&*self.dir, DIR_MODE);
        let own = self.unlink_own_files();
        match self.remove_tree() {
            Ok(Tree::Removed) => {}
            Ok(Tree::Gone) => {
                // The command renamed the directory and it may hold a copy of the values: that
                // is so whatever of `seraf`'s files could be unlinked. If the directory is gone
                // too, this is a normal end.
                if self.still_exists() {
                    return Err(NotRemoved::Moved);
                }
            }
            Ok(Tree::Replaced) => return Err(NotRemoved::Replaced),
            Err(error) => return Err(NotRemoved::Failed(own.unwrap_or(error))),
        }
        self.removed = true;
        Ok(())
    }
}

/// What [`RunDir::remove_tree`] found.
enum Tree {
    Removed,
    /// The name is gone.
    Gone,
    /// The name leads to something else.
    Replaced,
}

/// What a look for mounts in a directory found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MountCheck {
    /// Nothing is mounted in it.
    Clear,
    /// Something is mounted in it, or it is a mount point itself.
    Mounted,
    /// It could not be determined.
    Unknown,
}

/// Linux: whether `mountinfo` (the text of `/proc/self/mountinfo`, `None` if it could not be
/// read) lists a mount point that is `dir` or below it. Whole path components are compared, so
/// `/a/b-c` is not below `/a/b`. A line that cannot be read, or no line at all, is `Unknown`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn mount_check_from_mountinfo(mountinfo: Option<&[u8]>, dir: &Path) -> MountCheck {
    use std::os::unix::ffi::OsStrExt;
    let Some(text) = mountinfo else {
        return MountCheck::Unknown;
    };
    let mut seen = false;
    let mut found = false;
    for line in text.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        // `36 35 98:0 /root /mnt/point opts ... - fstype source options`: the fifth field.
        let Some(field) = line.split(|b| *b == b' ').nth(4) else {
            return MountCheck::Unknown;
        };
        seen = true;
        let point = unescape_mountinfo(field);
        if Path::new(std::ffi::OsStr::from_bytes(&point)).starts_with(dir) {
            found = true;
        }
    }
    match (seen, found) {
        (false, _) => MountCheck::Unknown,
        (true, true) => MountCheck::Mounted,
        (true, false) => MountCheck::Clear,
    }
}

/// The kernel writes a space, a tab, a newline and a backslash in a mountinfo field as `\040`,
/// `\011`, `\012` and `\134`.
fn unescape_mountinfo(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut at = 0;
    while let Some(&byte) = field.get(at) {
        let code = field.get(at + 1..at + 4);
        let decoded = match (byte, code) {
            (b'\\', Some(b"040")) => Some(b' '),
            (b'\\', Some(b"011")) => Some(b'\t'),
            (b'\\', Some(b"012")) => Some(b'\n'),
            (b'\\', Some(b"134")) => Some(b'\\'),
            _ => None,
        };
        if let Some(plain) = decoded {
            out.push(plain);
            at += 4;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    out
}

/// Whether something is mounted at `dir` or below it, on Linux.
#[cfg(target_os = "linux")]
fn look_for_mounts(dir: &Path, _own_dev: i128) -> MountCheck {
    let text = std::fs::read("/proc/self/mountinfo").ok();
    mount_check_from_mountinfo(text.as_deref(), dir)
}

/// Whether something is mounted at `dir` or below it, on macOS, which has no bind mounts: every
/// directory in the tree, `dir` included, must be on the device `own_dev`. Nothing is followed.
#[cfg(target_os = "macos")]
fn look_for_mounts(dir: &Path, own_dev: i128) -> MountCheck {
    use std::os::unix::fs::MetadataExt;
    let mut todo = vec![dir.to_owned()];
    while let Some(path) = todo.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return MountCheck::Unknown;
        };
        if !meta.is_dir() {
            continue;
        }
        if i128::from(meta.dev()) != own_dev {
            return MountCheck::Mounted;
        }
        let Ok(entries) = std::fs::read_dir(&path) else {
            return MountCheck::Unknown;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return MountCheck::Unknown;
            };
            todo.push(entry.path());
        }
    }
    MountCheck::Clear
}

/// Not known on other systems.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn look_for_mounts(_dir: &Path, _own_dev: i128) -> MountCheck {
    MountCheck::Unknown
}

/// Whether something is mounted at `dir` or below it. `own_dev` is the device of the directory
/// itself. A test can give the answer.
fn mount_check(dir: &Path, own_dev: i128) -> MountCheck {
    #[cfg(test)]
    if let Some(answer) = tests::MOUNT_ANSWER.with(std::cell::Cell::get) {
        return answer;
    }
    look_for_mounts(dir, own_dev)
}

/// Why [`remove_directory`] did not remove the directory.
fn mount_blocked(check: MountCheck) -> io::Error {
    io::Error::other(match check {
        MountCheck::Mounted => "something is mounted in it",
        _ => "it cannot be checked for mounts",
    })
}

/// Removes the directory `name` of `base` (at `path`, on the device `dev`), the files of `seraf`
/// being gone already: `unlinkat` first, which is all that an empty directory needs. Otherwise,
/// and only if nothing is mounted in it, everything in it is removed, since a recursive removal
/// would go into a mounted file system and delete its data. A mount made in the moment between
/// the check and the removal is not caught.
fn remove_directory(base: &OwnedFd, name: &str, path: &Path, dev: i128) -> io::Result<()> {
    match unlinkat(base, name, UnlinkatFlags::RemoveDir) {
        Ok(()) => return Ok(()),
        Err(Errno::ENOTEMPTY | Errno::EEXIST) => {}
        Err(e) => return Err(io::Error::from(e)),
    }
    match mount_check(path, dev) {
        MountCheck::Clear => std::fs::remove_dir_all(path),
        other => Err(mount_blocked(other)),
    }
}

/// `Ok(None)` for "no such file or directory": the directory was removed under us.
fn or_vanished<T>(result: nix::Result<T>) -> Result<Option<T>, PlaceFault> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Errno::ENOENT) => Ok(None),
        Err(e) => Err(PlaceFault::Create(io::Error::from(e))),
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        // The guard: an early return or an unwinding panic. Silent; the normal end calls
        // `remove` and reports its failure.
        let _ = self.remove();
    }
}

/// Whether `name` is one path component that is safe to create.
fn is_component(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\0'])
}

/// A base directory to try.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    path: PathBuf,
    /// `$XDG_RUNTIME_DIR`, which must be this user's own with mode 0700.
    runtime: bool,
    /// One of the automatic places, which must be an absolute path. `--files-dir` may be
    /// relative to the current directory.
    automatic: bool,
}

/// The automatic places, in the order of ADR 0026, without repeats.
fn automatic_places(env: &Env) -> Vec<Candidate> {
    let mut all = Vec::new();
    let mut add = |path: &str, runtime: bool| {
        let path = PathBuf::from(path);
        if !all.iter().any(|c: &Candidate| c.path == path) {
            all.push(Candidate {
                path,
                runtime,
                automatic: true,
            });
        }
    };
    if let Some(dir) = env.non_empty("XDG_RUNTIME_DIR") {
        add(dir, true);
    }
    #[cfg(target_os = "linux")]
    add("/dev/shm", false);
    if let Some(dir) = env.non_empty("TMPDIR") {
        add(dir, false);
    }
    add("/tmp", false);
    all
}

/// Makes the directory and writes the files.
///
/// With `files_dir` only that directory is tried. Otherwise the automatic places are tried in
/// order and a place that does not work is skipped.
///
/// # Errors
///
/// C74 if `files_dir` cannot be used, C75 if no automatic place can. Nothing is left behind,
/// except with C81: a file could not be written and the directory could not be removed, so
/// nothing is run and no other place is tried.
pub fn prepare(
    items: &[Item<'_>],
    files_dir: Option<&Path>,
    env: &Env,
) -> Result<Created, Failure> {
    if let Some(dir) = files_dir {
        let candidate = Candidate {
            path: dir.to_owned(),
            runtime: false,
            automatic: false,
        };
        return try_place(&candidate, items).map_err(|fault| match fault {
            PlaceFault::NotCleaned { dir, write, why } => {
                messages::files_not_cleaned(&dir, &write, &why)
            }
            fault => messages::files_dir_unusable(dir, &fault),
        });
    }
    prepare_in(&automatic_places(env), items)
}

fn prepare_in(places: &[Candidate], items: &[Item<'_>]) -> Result<Created, Failure> {
    let mut tried = Vec::new();
    for place in places {
        match try_place(place, items) {
            Ok(created) => return Ok(created),
            // The directory could not be removed: it may hold values, so no other place is tried.
            Err(PlaceFault::NotCleaned { dir, write, why }) => {
                return Err(messages::files_not_cleaned(&dir, &write, &why));
            }
            Err(fault) => tried.push((place.path.clone(), fault)),
        }
    }
    Err(messages::no_place_for_files(&tried))
}

/// One base directory: check it, sweep it, make the directory and write the files. Whatever was
/// made is removed again (by the guard) if a step fails; if a file cannot be written, the
/// directory is removed at once and, if that fails too, the fault is `NotCleaned`, which ends
/// the search for a place.
fn try_place(place: &Candidate, items: &[Item<'_>]) -> Result<Created, PlaceFault> {
    try_place_with(place, items, &is_local_filesystem)
}

/// [`try_place`] with the file system check given: the one place where production and tests
/// share it, for the sweep and for the name of the new directory.
fn try_place_with(
    place: &Candidate,
    items: &[Item<'_>],
    is_local: &dyn Fn(&OwnedFd) -> bool,
) -> Result<Created, PlaceFault> {
    if place.automatic && !place.path.is_absolute() {
        return Err(PlaceFault::NotAbsolute);
    }
    let base = open_trusted_directory(&place.path).map_err(|problem| match problem {
        DirProblem::Untrusted { at, fault } => PlaceFault::Untrusted { at, fault },
        DirProblem::Io(e) => PlaceFault::Unusable(e),
        DirProblem::Changed => PlaceFault::Changed,
    })?;
    if place.runtime && (base.uid != geteuid().as_raw() || base.mode != 0o700) {
        return Err(PlaceFault::NotPrivate {
            uid: base.uid,
            mode: base.mode,
        });
    }
    sweep(&base, is_local);
    let mut dir = RunDir::create(&base, is_local)?;
    let mut paths = Vec::with_capacity(items.len());
    for item in items {
        match dir.write(item.name, item.bytes) {
            Ok(path) => paths.push(path),
            Err(fault) => {
                before_cleanup(dir.path());
                return Err(match dir.remove() {
                    Ok(()) => fault,
                    Err(left) => PlaceFault::NotCleaned {
                        dir: dir.path().to_owned(),
                        write: Box::new(fault),
                        why: not_removed_reason(&left),
                    },
                });
            }
        }
    }
    Ok(Created { dir, paths })
}

/// The reason that [`RunDir::remove`] gave, as one phrase.
fn not_removed_reason(left: &NotRemoved) -> String {
    match left {
        NotRemoved::Failed(e) => e.to_string(),
        NotRemoved::Replaced => "something else is now under its name".to_owned(),
        NotRemoved::Moved => "the directory was moved".to_owned(),
    }
}

/// A moment, between a failed write and the removal of the directory, where a test can act.
#[cfg_attr(not(test), allow(unused_variables))]
fn before_cleanup(dir: &Path) {
    #[cfg(test)]
    if let Some(hook) = tests::BEFORE_CLEANUP.with(std::cell::Cell::get) {
        hook(dir);
    }
}

/// The process id in a leftover's name, if the name is exactly `seraf-run-<pid>-<16 hex>` with
/// a process id that is a positive number. Anything else is not ours and is left alone.
fn leftover_pid(name: &str) -> Option<i32> {
    let rest = name.strip_prefix(NAME_PREFIX)?;
    let (pid, hex) = rest.split_once('-')?;
    if pid.is_empty() || pid.len() > 10 || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if hex.len() != 16 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    // A process id of 0 would mean "my own process group" to `kill`.
    pid.parse::<i32>().ok().filter(|p| *p >= 1)
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Whether a Linux file system, by its `f_type` magic number, is local to this machine and so
/// keeps `flock` honest: an allow list. NFS, SMB and CIFS, FUSE, 9p, Ceph and anything not
/// listed are not.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_filesystem_is_local(magic: u32) -> bool {
    matches!(
        magic,
        0x0102_1994 // tmpfs
            | 0x8584_58f6 // ramfs
            | 0xef53 // ext2, ext3 and ext4
            | 0x5846_5342 // xfs
            | 0x9123_683e // btrfs
            | 0x794c_7630 // overlayfs
            | 0x2fc1_2fc1 // zfs
            | 0xf2f5_2010 // f2fs
    )
}

/// Whether a macOS mount is local: an allow list. It has `MNT_LOCAL` and its type is exactly
/// `apfs`, `hfs` or `tmpfs`: virtiofs, FUSE and the like may set the flag for a file system
/// that lives elsewhere.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn macos_mount_is_local(mnt_local: bool, type_name: &str) -> bool {
    mnt_local && matches!(type_name, "apfs" | "hfs" | "tmpfs")
}

/// Whether the file system of `fd` is local. An error counts as not local.
fn is_local_filesystem(fd: &OwnedFd) -> bool {
    // A test can make the answer, to see that the places really ask this function.
    #[cfg(test)]
    {
        tests::LOCAL_ASKED.with(|c| c.set(c.get() + 1));
        if let Some(answer) = tests::LOCAL_ANSWER.with(std::cell::Cell::get) {
            return answer;
        }
    }
    statfs_is_local(&fstatfs(fd))
}

/// [`is_local_filesystem`] from the answer of `fstatfs`: a failed one is not local.
fn statfs_is_local(answer: &nix::Result<nix::sys::statfs::Statfs>) -> bool {
    let Ok(stat) = answer else {
        return false;
    };
    #[cfg(target_os = "linux")]
    {
        u32::try_from(stat.filesystem_type().0).is_ok_and(linux_filesystem_is_local)
    }
    #[cfg(target_os = "macos")]
    {
        macos_mount_is_local(
            stat.flags().contains(nix::mount::MntFlags::MNT_LOCAL),
            stat.filesystem_type_name(),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = stat;
        false
    }
}

/// Whether a directory last changed at `mtime` may be swept at `now`: at least 60 seconds ago.
/// One that changed in the future, by a clock that was set back or a file system that lies,
/// is young.
fn old_enough(now: i64, mtime: i64) -> bool {
    // A time in the future gives a negative age, which is below the limit.
    now.saturating_sub(mtime) >= MIN_AGE_SECS
}

/// Removes the leftovers of finished runs from `base`, if it is on a local file system.
/// Silent: a failure here never stops the run.
fn sweep(base: &TrustedDir, is_local: &dyn Fn(&OwnedFd) -> bool) {
    sweep_with(base, is_local, now_secs(), &|_| {});
}

/// [`sweep`] with the file system check, the time and a hook (called with the candidate's path
/// once its lock is held) given. For tests.
fn sweep_with(
    base: &TrustedDir,
    is_local: &dyn Fn(&OwnedFd) -> bool,
    now: i64,
    after_lock: &dyn Fn(&Path),
) {
    if !is_local(&base.fd) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&base.path) else {
        return;
    };
    let euid = geteuid().as_raw();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if leftover_pid(&name).is_some() {
            sweep_one(base, &name, euid, now, is_local, after_lock);
        }
    }
}

/// Whether `st` is a regular file.
fn is_regular(st: &nix::sys::stat::FileStat) -> bool {
    st.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFREG.bits()
}

/// Removes the regular files at the top level of the directory `fd`, through the descriptor.
/// Nothing is followed; what cannot be removed is left to the recursive removal.
fn unlink_regular_files(fd: &OwnedFd) {
    let Ok(copy) = fd.try_clone() else {
        return;
    };
    let Ok(mut dir) = Dir::from_fd(copy) else {
        return;
    };
    let names: Vec<std::ffi::CString> = dir
        .iter()
        .flatten()
        .map(|entry| entry.file_name().to_owned())
        .filter(|name| name.as_bytes() != b"." && name.as_bytes() != b"..")
        .collect();
    for name in names {
        if let Ok(st) = fstatat(fd, name.as_c_str(), AtFlags::AT_SYMLINK_NOFOLLOW)
            && is_regular(&st)
        {
            let _ = unlinkat(fd, name.as_c_str(), UnlinkatFlags::NoRemoveDir);
        }
    }
}

/// One candidate. Every `None` is "leave it".
fn sweep_one(
    base: &TrustedDir,
    name: &str,
    euid: u32,
    now: i64,
    is_local: &dyn Fn(&OwnedFd) -> bool,
    after_lock: &dyn Fn(&Path),
) -> Option<()> {
    let ours = |st: &nix::sys::stat::FileStat| {
        is_directory(st) && st.st_uid == euid && mode_bits(st) & 0o7777 == 0o700
    };
    // `lstat`: a symlink is not a directory here, and is never followed.
    let seen = fstatat(&base.fd, name, AtFlags::AT_SYMLINK_NOFOLLOW).ok()?;
    if !ours(&seen) {
        return None;
    }
    let fd = openat(
        &base.fd,
        name,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let opened = fstat(&fd).ok()?;
    if !ours(&opened) || identity(&opened) != identity(&seen) {
        return None;
    }
    // The candidate can be a mount point itself: ask its own file system too, before the lock.
    if !is_local(&fd) {
        return None;
    }
    // A young one is left without even taking its lock, which would only get in the way of the
    // run that is making it.
    if !old_enough(now, opened.st_mtime) {
        return None;
    }
    // A run that is going on holds this lock, whatever its process id looks like from here.
    // If the lock cannot be taken, or not here, the directory is left.
    let lock = Flock::lock(fd, FlockArg::LockExclusiveNonblock).ok()?;
    after_lock(&base.path.join(name));
    // The age is read again now that the lock is held: a run that began meanwhile has changed
    // the directory. A process id says nothing, since ids are reused.
    let locked = fstat(&*lock).ok()?;
    if !ours(&locked) || identity(&locked) != identity(&opened) || !old_enough(now, locked.st_mtime)
    {
        return None;
    }
    // Still the same entry under that name?
    let again = fstatat(&base.fd, name, AtFlags::AT_SYMLINK_NOFOLLOW).ok()?;
    if identity(&again) != identity(&opened) {
        return None;
    }
    // The files first, so that an entry that cannot be removed does not keep the values.
    // Then the rest, never into a mount: if there is one, or it cannot be checked, the directory
    // is left, silently.
    unlink_regular_files(&lock);
    let _ = remove_directory(&base.fd, name, &base.path.join(name), identity(&locked).0);
    Some(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use nix::sys::stat::{UtimensatFlags, utimensat};
    use nix::sys::time::TimeSpec;

    use std::cell::Cell;

    use super::*;

    thread_local! {
        /// Called with the directory's path between a failed write and its removal.
        pub(super) static BEFORE_CLEANUP: Cell<Option<fn(&Path)>> = const { Cell::new(None) };
        /// The answer of `is_local_filesystem`, if a test gives one.
        pub(super) static LOCAL_ANSWER: Cell<Option<bool>> = const { Cell::new(None) };
        /// The answer of `mount_check`, if a test gives one.
        pub(super) static MOUNT_ANSWER: Cell<Option<MountCheck>> = const { Cell::new(None) };
        /// How often `is_local_filesystem` was asked.
        pub(super) static LOCAL_ASKED: Cell<u32> = const { Cell::new(0) };
    }

    /// Sets a test override of this thread for as long as it lives.
    struct Override<T: Copy + 'static>(&'static std::thread::LocalKey<Cell<Option<T>>>);

    impl<T: Copy + 'static> Override<T> {
        fn set(key: &'static std::thread::LocalKey<Cell<Option<T>>>, value: T) -> Self {
            key.with(|c| c.set(Some(value)));
            Self(key)
        }
    }

    impl<T: Copy + 'static> Drop for Override<T> {
        fn drop(&mut self) {
            self.0.with(|c| c.set(None));
        }
    }

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn place(dir: &Path) -> Candidate {
        Candidate {
            path: dir.to_owned(),
            runtime: false,
            automatic: true,
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut all: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        all.sort();
        all
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn items() -> Vec<Item<'static>> {
        vec![
            Item {
                name: "KEYSTORE.jks",
                bytes: &[0, 1, 2, 255],
            },
            Item {
                name: "CONF",
                bytes: b"a=1\r\n",
            },
        ]
    }

    /// A process id that has ended.
    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    /// A leftover directory for `pid` with the given mode, as an earlier run would have made it.
    fn leftover(base: &Path, pid: u32, mode: u32) -> PathBuf {
        let path = base.join(format!("{NAME_PREFIX}{pid}-0123456789abcdef"));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("KEY"), b"x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn set_mtime(path: &Path, secs: i64) {
        let at = TimeSpec::new(secs, 0);
        utimensat(
            nix::fcntl::AT_FDCWD,
            path,
            &at,
            &at,
            UtimensatFlags::NoFollowSymlink,
        )
        .unwrap();
    }

    fn make_old(path: &Path) {
        set_mtime(path, now_secs() - 3600);
    }

    /// The sweep with the real file system check and the real clock.
    fn sweep_now(base: &Path) {
        sweep(&open_trusted_directory(base).unwrap(), &is_local_filesystem);
    }

    #[test]
    fn the_names_that_a_sweep_may_touch_are_exact() {
        assert!(leftover_pid("seraf-run-123-0123456789abcdef") == Some(123));
        for bad in [
            "seraf-run-123-0123456789abcde",
            "seraf-run-123-0123456789abcdeff",
            "seraf-run-123-0123456789ABCDEF",
            "seraf-run--0123456789abcdef",
            "seraf-run-12a-0123456789abcdef",
            "seraf-run-0-0123456789abcdef",
            "seraf-run-99999999999-0123456789abcdef",
            "seraf-run-2147483648-0123456789abcdef",
            "seraf-run-123-0123456789abcdeg",
            "xseraf-run-123-0123456789abcdef",
            "seraf-run-123-0123456789abcdef.bak",
            "seraf-run-123",
            "seraf-run-",
            "",
        ] {
            assert!(leftover_pid(bad).is_none(), "{bad:?} must not match");
        }
    }

    #[test]
    fn a_directory_is_private_and_holds_the_files_with_mode_0600() {
        let base = private_dir();
        let created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        assert!(
            dir.parent().unwrap().canonicalize().unwrap() == base.path().canonicalize().unwrap()
        );
        let name = dir.file_name().unwrap().to_str().unwrap();
        assert!(leftover_pid(name) == Some(i32::try_from(std::process::id()).unwrap()));
        assert!(mode_of(&dir) == 0o700);
        assert!(created.paths == [dir.join("KEYSTORE.jks"), dir.join("CONF")]);
        assert!(std::fs::read(&created.paths[0]).unwrap() == [0, 1, 2, 255]);
        assert!(std::fs::read(&created.paths[1]).unwrap() == b"a=1\r\n");
        for path in &created.paths {
            assert!(mode_of(path) == 0o600);
        }
        assert!(dir.is_absolute());
    }

    #[test]
    fn remove_deletes_everything_the_command_added_and_a_symlink_is_not_followed() {
        let base = private_dir();
        let outside = private_dir();
        std::fs::write(outside.path().join("precious"), b"keep").unwrap();
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        // The command adds a file, a subdirectory with a file, and a symlink to somewhere else.
        std::fs::write(dir.join("extra"), b"x").unwrap();
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/deep"), b"y").unwrap();
        symlink(outside.path(), dir.join("link")).unwrap();
        // And closes its own directory.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        created.dir.remove().unwrap();
        assert!(!dir.exists());
        assert!(names(base.path()).is_empty());
        assert!(std::fs::read(outside.path().join("precious")).unwrap() == b"keep");
    }

    #[test]
    fn the_guard_removes_the_directory_when_it_is_dropped() {
        let base = private_dir();
        let created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        assert!(names(base.path()).len() == 1);
        drop(created);
        assert!(names(base.path()).is_empty());
    }

    #[test]
    fn the_guard_runs_when_a_panic_unwinds() {
        let base = private_dir();
        let path = base.path().to_owned();
        let result = std::panic::catch_unwind(move || {
            let _created = prepare_in(&[place(&path)], &items()).unwrap_or_else(|_| {
                panic!("the files should be written");
            });
            panic!("a failure while the files exist");
        });
        assert!(result.is_err());
        assert!(names(base.path()).is_empty());
    }

    #[test]
    fn a_failing_place_is_skipped_and_what_it_got_is_removed() {
        let first = private_dir();
        let second = private_dir();
        // The second item cannot be written anywhere, after the first one was.
        let bad = [
            Item {
                name: "OK",
                bytes: b"1",
            },
            Item {
                name: "a/b",
                bytes: b"2",
            },
        ];
        let Err(failure) = prepare_in(&[place(first.path()), place(second.path())], &bad) else {
            panic!("a name with a slash cannot be written anywhere");
        };
        // Both places were tried, both were cleaned, and the error names both.
        assert!(names(first.path()).is_empty() && names(second.path()).is_empty());
        let shown_first = first.path().display().to_string();
        let shown_second = second.path().display().to_string();
        assert!(failure.message.contains(&shown_first));
        assert!(failure.message.contains(&shown_second));
        assert!(failure.message.contains("a file cannot be written in it"));
        assert!(failure.message.contains("--files-dir"));
        assert!(failure.message.contains("mktemp -d"));
        // The first place that works is used.
        let created = prepare_in(
            &[place(&first.path().join("missing")), place(second.path())],
            &items(),
        )
        .unwrap_or_else(|_| panic!("the second place works"));
        assert!(
            created
                .dir
                .path()
                .starts_with(second.path().canonicalize().unwrap())
        );
        assert!(names(first.path()).is_empty());
    }

    #[test]
    fn an_unusable_files_dir_is_an_error_with_no_fallback() {
        let work = private_dir();
        let missing = work.path().join("nope");
        let Err(failure) = prepare(&items(), Some(&missing), &Env::default()) else {
            panic!("a missing --files-dir must fail");
        };
        assert!(failure.code == crate::exit::ERROR);
        assert!(failure.message.contains("cannot put the files"));
        assert!(failure.message.contains("it cannot be opened"));
        assert!(
            failure
                .message
                .contains("give --files-dir a private directory")
        );
        // A directory that others can write and that is not sticky.
        let shared = work.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let Err(failure) = prepare(&items(), Some(&shared), &Env::default()) else {
            panic!("a shared --files-dir must fail");
        };
        assert!(failure.message.contains("is not sticky"));
        assert!(names(&shared).is_empty());
        // Sticky is fine, like /tmp.
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(prepare(&items(), Some(&shared), &Env::default()).is_ok());
    }

    #[test]
    fn the_automatic_places_come_in_the_order_of_the_adr() {
        let env = Env::from_pairs([("XDG_RUNTIME_DIR", "/run/user/7"), ("TMPDIR", "/var/t")]);
        let paths: Vec<PathBuf> = automatic_places(&env).into_iter().map(|c| c.path).collect();
        let mut want = vec![PathBuf::from("/run/user/7")];
        if cfg!(target_os = "linux") {
            want.push(PathBuf::from("/dev/shm"));
        }
        want.push(PathBuf::from("/var/t"));
        want.push(PathBuf::from("/tmp"));
        assert!(paths == want);
        // Unset, empty and repeated.
        let env = Env::from_pairs([("XDG_RUNTIME_DIR", ""), ("TMPDIR", "/tmp")]);
        let paths: Vec<PathBuf> = automatic_places(&env).into_iter().map(|c| c.path).collect();
        let mut want = Vec::new();
        if cfg!(target_os = "linux") {
            want.push(PathBuf::from("/dev/shm"));
        }
        want.push(PathBuf::from("/tmp"));
        assert!(paths == want);
        assert!(automatic_places(&Env::from_pairs([("XDG_RUNTIME_DIR", "/r")]))[0].runtime);
    }

    #[test]
    fn the_runtime_directory_must_be_the_users_own_with_mode_0700() {
        let base = private_dir();
        let runtime = Candidate {
            path: base.path().to_owned(),
            runtime: true,
            automatic: true,
        };
        assert!(try_place(&runtime, &items()).is_ok());
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let Err(fault) = try_place(&runtime, &items()) else {
            panic!("mode 0750 is not private enough for $XDG_RUNTIME_DIR");
        };
        assert!(matches!(fault, PlaceFault::NotPrivate { mode: 0o750, .. }));
        // Another place with the same mode is fine: only the runtime directory is that strict.
        assert!(try_place(&place(base.path()), &items()).is_ok());
    }

    #[test]
    fn an_untrusted_place_is_refused_by_the_walk_of_to_file() {
        let work = private_dir();
        let shared = work.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        let Err(fault) = try_place(&place(&shared), &items()) else {
            panic!("a directory others can write is refused");
        };
        assert!(matches!(fault, PlaceFault::Untrusted { .. }));
        assert!(names(&shared).is_empty());
    }

    #[test]
    fn a_sweep_removes_a_dead_runs_directory_and_keeps_everything_else() {
        let base = private_dir();
        let dead = dead_pid();
        let gone = leftover(base.path(), dead, 0o700);
        make_old(&gone);
        // Not ours to remove: another mode, a symlink, an unrelated name, a file with the name.
        let other_mode = leftover(base.path(), dead + 1, 0o750);
        make_old(&other_mode);
        let target = private_dir();
        let link = base
            .path()
            .join(format!("{NAME_PREFIX}{}-0123456789abcdef", dead + 2));
        symlink(target.path(), &link).unwrap();
        std::fs::write(target.path().join("inside"), b"i").unwrap();
        let unrelated = base.path().join("seraf-run-notes");
        std::fs::create_dir(&unrelated).unwrap();
        let file = base
            .path()
            .join(format!("{NAME_PREFIX}{}-0123456789abcdef", dead + 3));
        std::fs::write(&file, b"f").unwrap();
        // A live run's directory, young, with a live process id.
        let live = leftover(base.path(), std::process::id(), 0o700);
        // A young one is kept even if its process id is gone.
        let young_dead = leftover(base.path(), dead + 4, 0o700);

        let created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        assert!(!gone.exists(), "the dead run's directory is removed");
        assert!(other_mode.exists(), "a directory of another mode is kept");
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(
            target.path().join("inside").exists(),
            "nothing was followed"
        );
        assert!(unrelated.exists());
        assert!(file.exists(), "a plain file with the name is kept");
        assert!(live.exists(), "a young directory of a live process is kept");
        assert!(
            young_dead.exists(),
            "a young directory is kept even if its process id is gone"
        );
        assert!(created.dir.path().exists());
    }

    #[test]
    fn a_sweep_removes_an_old_directory_whose_process_id_looks_alive() {
        let base = private_dir();
        // Our own process id is alive, as a reused one would be.
        let old = leftover(base.path(), std::process::id(), 0o700);
        make_old(&old);
        let created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        assert!(!old.exists());
        drop(created);
    }

    #[test]
    fn a_locked_directory_is_kept_even_if_it_is_old_and_its_process_is_gone() {
        let base = private_dir();
        let dead = dead_pid();
        let path = leftover(base.path(), dead, 0o700);
        make_old(&path);
        // Another run holds the lock, as one in a container with other process ids would.
        let held = std::fs::File::open(&path).unwrap();
        let lock = Flock::lock(held, FlockArg::LockExclusiveNonblock)
            .unwrap_or_else(|_| panic!("the lock should be free"));
        let created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        assert!(
            path.join("KEY").exists(),
            "a locked directory is never removed"
        );
        drop(created);
        // Without the lock it goes.
        drop(lock);
        let created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        assert!(!path.exists());
        drop(created);
    }

    #[test]
    fn a_run_in_progress_is_not_swept_by_another() {
        let base = private_dir();
        let first = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        make_old(first.dir.path());
        let second = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        assert!(
            first.paths[0].exists(),
            "the first run's files are still there"
        );
        assert!(names(base.path()).len() == 2);
        drop(second);
        drop(first);
        assert!(names(base.path()).is_empty());
    }

    // After the lock is taken, the name must still lead to the directory that was locked.
    // Here it is swapped at that moment: that directory is somebody else's, is left alone, and
    // another one is made.
    #[test]
    fn a_directory_that_was_swapped_before_the_check_is_not_used() {
        let base = private_dir();
        let trusted = open_trusted_directory(base.path()).unwrap();
        let swapped = std::cell::RefCell::new(None::<PathBuf>);
        let dir = RunDir::create_with(&trusted, &|_| true, &|step, path| {
            if step == Step::AfterLock && swapped.borrow().is_none() {
                std::fs::rename(path, path.with_extension("moved")).unwrap();
                std::fs::create_dir(path).unwrap();
                *swapped.borrow_mut() = Some(path.to_owned());
            }
        })
        .unwrap_or_else(|_| panic!("a second directory should be made"));
        let first = swapped.borrow().clone().unwrap();
        assert!(dir.path() != first, "the swapped name is not used");
        assert!(
            first.exists(),
            "what is under the old name is not ours to remove"
        );
        assert!(first.with_extension("moved").exists());
        assert!(names(base.path()).len() == 3);
    }

    #[test]
    fn a_relative_automatic_place_is_refused_and_a_relative_files_dir_is_not() {
        let relative = Candidate {
            path: PathBuf::from("relative/dir"),
            runtime: false,
            automatic: true,
        };
        assert!(matches!(
            try_place(&relative, &items()),
            Err(PlaceFault::NotAbsolute)
        ));
    }

    #[test]
    fn a_name_that_is_not_a_file_name_is_refused() {
        for bad in ["", ".", "..", "a/b", "../x", "a\0b"] {
            assert!(!is_component(bad), "{bad:?}");
        }
        assert!(is_component("KEY.p12"));
    }

    // ---- Local file systems only ----------------------------------------------------------

    #[test]
    fn only_local_file_systems_are_swept() {
        // Linux, by `f_type`.
        for (magic, name, local) in [
            (0x0102_1994_u32, "tmpfs", true),
            (0x8584_58f6, "ramfs", true),
            (0xef53, "ext2/3/4", true),
            (0x5846_5342, "xfs", true),
            (0x9123_683e, "btrfs", true),
            (0x794c_7630, "overlayfs", true),
            (0x2fc1_2fc1, "zfs", true),
            (0xf2f5_2010, "f2fs", true),
            (0x6969, "nfs", false),
            (0x517b, "smb", false),
            (0xff53_4d42, "cifs", false),
            (0xfe53_4d42, "smb2", false),
            (0x6573_5546, "fuse", false),
            (0x0102_1997, "9p", false),
            (0x00c3_6400, "ceph", false),
            (0x0000_0000, "zero", false),
            (0xdead_beef, "unknown", false),
        ] {
            assert!(linux_filesystem_is_local(magic) == local, "{name}");
        }
        // macOS, by `MNT_LOCAL` and the type name.
        for (mnt_local, name, local) in [
            (true, "apfs", true),
            (true, "hfs", true),
            (true, "tmpfs", true),
            (true, "virtiofs", false),
            (true, "acfs", false),
            (true, "macfuse", false),
            (true, "unknown-fs", false),
            (true, "APFS", false),
            (true, "", false),
            (false, "nfs", false),
            (false, "smbfs", false),
            (false, "apfs", false),
            (true, "osxfuse", false),
            (true, "FUSEFS", false),
            (false, "macfuse", false),
        ] {
            assert!(macos_mount_is_local(mnt_local, name) == local, "{name}");
        }
    }

    #[test]
    fn the_sweep_asks_the_file_system_and_does_nothing_where_it_is_not_local() {
        let base = private_dir();
        let old = leftover(base.path(), dead_pid(), 0o700);
        make_old(&old);
        let trusted = open_trusted_directory(base.path()).unwrap();
        let asked = std::cell::Cell::new(0_u32);
        sweep_with(
            &trusted,
            &|_| {
                asked.set(asked.get() + 1);
                false
            },
            now_secs(),
            &|_| {},
        );
        assert!(asked.get() == 1);
        assert!(old.join("KEY").exists(), "not local: nothing is swept");
        sweep_with(&trusted, &|_| true, now_secs(), &|_| {});
        assert!(!old.exists(), "local: it is swept");
        // A failed check is not local.
        assert!(!statfs_is_local(&Err(Errno::EIO)));
        // The directory of a test is on a local file system, wherever it runs.
        assert!(is_local_filesystem(&trusted.fd));
        // And a descriptor that is no directory of a file system that can be asked is refused
        // by `fstatfs` itself (a pipe has none that counts as local).
        let (read, _write) = nix::unistd::pipe().unwrap();
        assert!(!is_local_filesystem(&read));
    }

    // ---- Age ------------------------------------------------------------------------------

    #[test]
    fn a_directory_must_be_at_least_60_seconds_old_and_the_future_is_young() {
        let now = 1_000_000_000_i64;
        assert!(!old_enough(now, now));
        assert!(!old_enough(now, now - 59));
        assert!(old_enough(now, now - 60));
        assert!(old_enough(now, now - 61));
        assert!(!old_enough(now, now + 1));
        assert!(!old_enough(now, now + 3600));
        assert!(!old_enough(now, i64::MAX));
        assert!(old_enough(now, i64::MIN + 1));
    }

    #[test]
    fn the_sweep_uses_the_age_and_not_the_process_id() {
        let now = 1_700_000_000_i64;
        let base = private_dir();
        let trusted = open_trusted_directory(base.path()).unwrap();
        let dead = dead_pid();
        // A process id that is gone, and one that is alive (ours), at each age.
        for (age, removed) in [
            (-3600_i64, false),
            (0, false),
            (59, false),
            (60, true),
            (61, true),
        ] {
            for pid in [dead, std::process::id()] {
                let path = leftover(base.path(), pid, 0o700);
                set_mtime(&path, now - age);
                sweep_with(&trusted, &|_| true, now, &|_| {});
                assert!(
                    path.exists() != removed,
                    "age {age} with process id {pid}: removed={removed}"
                );
                if !removed {
                    std::fs::remove_dir_all(&path).unwrap();
                }
            }
        }
        assert!(names(base.path()).is_empty());
    }

    // The age is read after the lock is taken: a run that began meanwhile has changed it.
    #[test]
    fn the_age_is_read_again_after_the_lock() {
        let now = 1_700_000_000_i64;
        let base = private_dir();
        let trusted = open_trusted_directory(base.path()).unwrap();
        let path = leftover(base.path(), dead_pid(), 0o700);
        set_mtime(&path, now - 3600);
        // Between the first look and the lock, the directory is used again.
        sweep_with(&trusted, &|_| true, now, &|at| set_mtime(at, now));
        assert!(path.join("KEY").exists(), "it became young after the lock");
        // Without that, it goes.
        set_mtime(&path, now - 3600);
        sweep_with(&trusted, &|_| true, now, &|_| {});
        assert!(!path.exists());
    }

    // ---- Create and sweep -----------------------------------------------------------------

    #[test]
    fn a_lock_that_someone_else_holds_means_another_directory() {
        let base = private_dir();
        let trusted = open_trusted_directory(base.path()).unwrap();
        let held = std::cell::RefCell::new(None::<Flock<std::fs::File>>);
        let taken = std::cell::RefCell::new(None::<PathBuf>);
        let dir = RunDir::create_with(&trusted, &|_| true, &|step, path| {
            if step == Step::BeforeLock && taken.borrow().is_none() {
                // Another process, with its own open file description.
                let file = std::fs::File::open(path).unwrap();
                let lock = Flock::lock(file, FlockArg::LockExclusiveNonblock)
                    .unwrap_or_else(|_| panic!("the lock should be free"));
                *held.borrow_mut() = Some(lock);
                *taken.borrow_mut() = Some(path.to_owned());
            }
        })
        .unwrap_or_else(|_| panic!("a second directory should be made"));
        let first = taken.borrow().clone().unwrap();
        assert!(dir.path() != first);
        assert!(
            !first.exists(),
            "the empty directory that someone else locked is removed, not left behind"
        );
        assert!(dir.path().exists());
    }

    #[test]
    fn a_directory_that_is_removed_before_it_is_opened_or_locked_means_another_one() {
        for step in [Step::BeforeOpen, Step::BeforeLock, Step::AfterLock] {
            let base = private_dir();
            let trusted = open_trusted_directory(base.path()).unwrap();
            let removed = std::cell::RefCell::new(None::<PathBuf>);
            let dir = RunDir::create_with(&trusted, &|_| true, &|at, path| {
                if at == step && removed.borrow().is_none() {
                    std::fs::remove_dir(path).unwrap();
                    *removed.borrow_mut() = Some(path.to_owned());
                }
            })
            .unwrap_or_else(|_| panic!("{step:?}: a second directory should be made"));
            let first = removed.borrow().clone().unwrap();
            assert!(dir.path() != first, "{step:?}");
            assert!(dir.path().exists());
            assert!(names(base.path()).len() == 1, "{step:?}");
        }
    }

    #[test]
    fn after_the_last_try_the_reason_says_what_to_do_next() {
        for step in [Step::BeforeOpen, Step::BeforeLock] {
            let base = private_dir();
            let trusted = open_trusted_directory(base.path()).unwrap();
            let count = std::cell::Cell::new(0_usize);
            let Err(fault) = RunDir::create_with(&trusted, &|_| true, &|at, path| {
                if at == step {
                    count.set(count.get() + 1);
                    std::fs::remove_dir(path).unwrap();
                }
            }) else {
                panic!("{step:?}: every directory is removed: it cannot work");
            };
            assert!(matches!(fault, PlaceFault::Busy), "{step:?}");
            assert!(count.get() == 8, "{step:?}: tried {} times", count.get());
            let said = messages::place_fault(&fault);
            assert!(said.contains("run again"), "{said}");
            assert!(names(base.path()).is_empty());
        }
    }

    // A sweep that runs between the making of a directory and its lock leaves it: it is young.
    #[test]
    fn a_new_directory_survives_a_sweep_that_runs_before_its_lock() {
        let base = private_dir();
        let trusted = open_trusted_directory(base.path()).unwrap();
        let other = open_trusted_directory(base.path()).unwrap();
        let dir = RunDir::create_with(&trusted, &|_| true, &|step, _| {
            if step == Step::BeforeLock {
                sweep_with(&other, &|_| true, now_secs(), &|_| {});
            }
        })
        .unwrap_or_else(|_| panic!("the directory should be made"));
        assert!(dir.path().exists());
        assert!(names(base.path()).len() == 1);
    }

    // ---- Our own files go first -----------------------------------------------------------

    #[test]
    fn a_read_only_subdirectory_does_not_keep_the_files_of_seraf() {
        if nix::unistd::geteuid().is_root() {
            return; // Root is not stopped by modes.
        }
        let base = private_dir();
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        // Many entries, so that some come after the subdirectory whatever the order.
        for n in 0..30 {
            std::fs::write(dir.join(format!("extra{n}")), b"x").unwrap();
        }
        std::fs::create_dir(dir.join("000-sub")).unwrap();
        std::fs::write(dir.join("000-sub/deep"), b"y").unwrap();
        std::fs::set_permissions(dir.join("000-sub"), std::fs::Permissions::from_mode(0o500))
            .unwrap();
        let Err(left) = created.dir.remove() else {
            panic!("a read-only subdirectory cannot be removed");
        };
        assert!(matches!(left, NotRemoved::Failed(_)), "{left:?}");
        for path in &created.paths {
            assert!(!path.exists(), "{}", path.display());
        }
        assert!(dir.join("000-sub/deep").exists());
        std::fs::set_permissions(dir.join("000-sub"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        // Now it can be finished.
        created.dir.remove().unwrap();
        assert!(names(base.path()).is_empty());
    }

    #[test]
    fn a_renamed_directory_loses_the_files_of_seraf_through_the_descriptor() {
        let base = private_dir();
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        let moved = base.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::write(moved.join("theirs"), b"t").unwrap();
        // The name is gone but the directory exists: it is always said, whatever was unlinked,
        // since the command may have left a copy in it. The files of `seraf` were removed.
        let Err(left) = created.dir.remove() else {
            panic!("a renamed directory is never left silently");
        };
        assert!(matches!(left, NotRemoved::Moved), "{left:?}");
        assert!(!moved.join("KEYSTORE.jks").exists() && !moved.join("CONF").exists());
        assert!(moved.join("theirs").exists(), "what is not ours is kept");
        // Another directory under the old name: not ours, and it is said so.
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        let moved = base.path().join("moved2");
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("KEYSTORE.jks"), b"not ours").unwrap();
        let Err(left) = created.dir.remove() else {
            panic!("another directory under the name must not be removed");
        };
        assert!(matches!(left, NotRemoved::Replaced), "{left:?}");
        assert!(!moved.join("KEYSTORE.jks").exists(), "ours is gone");
        assert!(
            std::fs::read(dir.join("KEYSTORE.jks")).unwrap() == b"not ours",
            "what is under the name is not touched"
        );
        // The guard tries again at the drop and leaves it alone as well.
        drop(created);
        assert!(dir.join("KEYSTORE.jks").exists());
    }

    #[test]
    fn a_sweep_removes_the_files_before_it_meets_a_read_only_subdirectory() {
        if nix::unistd::geteuid().is_root() {
            return; // Root is not stopped by modes.
        }
        let base = private_dir();
        let path = leftover(base.path(), dead_pid(), 0o700);
        for n in 0..30 {
            std::fs::write(path.join(format!("extra{n}")), b"x").unwrap();
        }
        std::fs::create_dir(path.join("000-sub")).unwrap();
        std::fs::write(path.join("000-sub/deep"), b"y").unwrap();
        std::fs::set_permissions(path.join("000-sub"), std::fs::Permissions::from_mode(0o500))
            .unwrap();
        make_old(&path);
        sweep_now(base.path());
        assert!(
            names(&path) == ["000-sub"],
            "only the subdirectory is left: {:?}",
            names(&path)
        );
        std::fs::set_permissions(path.join("000-sub"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }

    // ---- The writer decides too -----------------------------------------------------------

    #[test]
    fn the_name_says_whether_a_sweep_may_ever_touch_it() {
        let local = run_dir_name(false, 77, "0123456789abcdef");
        let shared = run_dir_name(true, 77, "0123456789abcdef");
        assert!(local == "seraf-run-77-0123456789abcdef");
        assert!(shared == "seraf-run-shared-77-0123456789abcdef");
        assert!(leftover_pid(&local) == Some(77));
        assert!(leftover_pid(&shared).is_none());
    }

    #[test]
    fn a_directory_gets_the_shared_name_unless_the_base_and_itself_are_local() {
        let name_for = |check: &dyn Fn(&OwnedFd) -> bool| {
            let base = private_dir();
            let trusted = open_trusted_directory(base.path()).unwrap();
            let _dir = RunDir::create_with(&trusted, check, &|_, _| {})
                .unwrap_or_else(|_| panic!("the directory should be made"));
            let all = names(base.path());
            // Exactly one directory is left, whatever was tried first.
            assert!(all.len() == 1, "{all:?}");
            all[0].clone()
        };
        let local = name_for(&|_| true);
        assert!(leftover_pid(&local).is_some(), "{local}");
        let not_local = name_for(&|_| false);
        assert!(not_local.starts_with("seraf-run-shared-"), "{not_local}");
        let failed = name_for(&|_| statfs_is_local(&Err(Errno::EIO)));
        assert!(failed.starts_with("seraf-run-shared-"), "{failed}");
        // The base is local, the new directory is not: it is removed while empty, and the one
        // that is kept has the shared name. The base is asked first, the directory second.
        let calls = std::cell::Cell::new(0_u32);
        let second = name_for(&|_| {
            calls.set(calls.get() + 1);
            calls.get() == 1
        });
        assert!(second.starts_with("seraf-run-shared-"), "{second}");
        assert!(calls.get() == 2, "asked {} times", calls.get());
    }

    #[test]
    fn a_sweep_never_removes_a_shared_name_even_if_old_and_unlocked() {
        let base = private_dir();
        let shared = base.path().join(format!(
            "{NAME_PREFIX}shared-{}-0123456789abcdef",
            dead_pid()
        ));
        std::fs::create_dir(&shared).unwrap();
        std::fs::write(shared.join("KEY"), b"x").unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o700)).unwrap();
        make_old(&shared);
        sweep_now(base.path());
        assert!(shared.join("KEY").exists());
    }

    // ---- Wiring of the check --------------------------------------------------------------

    #[test]
    fn the_check_given_to_a_place_reaches_the_sweep_and_the_name() {
        let base = private_dir();
        let old = leftover(base.path(), dead_pid(), 0o700);
        make_old(&old);
        let created = try_place_with(&place(base.path()), &items(), &|_| false)
            .unwrap_or_else(|_| panic!("the files should be written"));
        assert!(old.join("KEY").exists(), "not local: nothing is swept");
        let name = created.dir.path().file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("seraf-run-shared-"), "{name}");
        drop(created);
        // And the real check is the default of `try_place`: a local directory is swept.
        let created = try_place(&place(base.path()), &items())
            .unwrap_or_else(|_| panic!("the files should be written"));
        assert!(!old.exists(), "local: swept");
        drop(created);
    }

    #[test]
    fn a_candidate_that_is_not_local_itself_is_left() {
        let now = 1_700_000_000_i64;
        let base = private_dir();
        let trusted = open_trusted_directory(base.path()).unwrap();
        let path = leftover(base.path(), dead_pid(), 0o700);
        set_mtime(&path, now - 3600);
        let calls = std::cell::Cell::new(0_u32);
        // The base is local; the candidate, asked right after it is opened, is not.
        sweep_with(
            &trusted,
            &|_| {
                calls.set(calls.get() + 1);
                calls.get() == 1
            },
            now,
            &|_| {},
        );
        assert!(calls.get() == 2);
        assert!(path.join("KEY").exists());
    }

    #[test]
    fn a_young_directory_is_left_without_taking_its_lock() {
        let now = 1_700_000_000_i64;
        let base = private_dir();
        let trusted = open_trusted_directory(base.path()).unwrap();
        let path = leftover(base.path(), dead_pid(), 0o700);
        let locked = std::cell::Cell::new(0_u32);
        set_mtime(&path, now - 5);
        sweep_with(&trusted, &|_| true, now, &|_| locked.set(locked.get() + 1));
        assert!(locked.get() == 0, "a young directory is not even locked");
        assert!(path.exists());
        set_mtime(&path, now - 3600);
        sweep_with(&trusted, &|_| true, now, &|_| locked.set(locked.get() + 1));
        assert!(locked.get() == 1);
        assert!(!path.exists());
    }

    // ---- What a failed removal says -------------------------------------------------------

    #[test]
    fn a_renamed_directory_is_always_reported_and_a_removed_one_is_not() {
        let base = private_dir();
        // A file was moved out of it.
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        let moved = base.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::rename(moved.join("CONF"), base.path().join("CONF.elsewhere")).unwrap();
        let Err(left) = created.dir.remove() else {
            panic!("a file went missing and the directory still exists: say so");
        };
        assert!(matches!(left, NotRemoved::Moved), "{left:?}");
        drop(created);
        // A copy of a file was left in it: seraf unlinks its own, and still says so.
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        let moved = base.path().join("moved2");
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::copy(moved.join("CONF"), moved.join("copy")).unwrap();
        let Err(left) = created.dir.remove() else {
            panic!("a renamed directory is never left silently");
        };
        assert!(matches!(left, NotRemoved::Moved), "{left:?}");
        assert!(moved.join("copy").exists());
        drop(created);
        // The command removed the directory with everything in it: nothing is left to find.
        // On both systems: macOS keeps the link count of a removed directory, so it is asked
        // by the path of the descriptor instead.
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        std::fs::remove_dir_all(created.dir.path()).unwrap();
        created.dir.remove().unwrap();
    }

    #[test]
    fn a_symlink_or_a_file_at_the_name_is_replaced_and_is_not_touched() {
        let base = private_dir();
        for make_file in [false, true] {
            let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
                panic!("the files should be written");
            });
            let dir = created.dir.path().to_owned();
            std::fs::rename(&dir, base.path().join("moved")).unwrap();
            if make_file {
                std::fs::write(&dir, b"f").unwrap();
            } else {
                symlink(base.path(), &dir).unwrap();
            }
            let Err(left) = created.dir.remove() else {
                panic!("something else at the name must not be removed");
            };
            assert!(matches!(left, NotRemoved::Replaced), "{left:?}");
            assert!(std::fs::symlink_metadata(&dir).is_ok());
            drop(created);
            std::fs::remove_file(&dir).unwrap();
            std::fs::remove_dir_all(base.path().join("moved")).unwrap();
        }
    }

    #[test]
    fn a_file_moved_into_a_read_only_subdirectory_is_not_reported_as_gone() {
        if nix::unistd::geteuid().is_root() {
            return; // Root is not stopped by modes.
        }
        let base = private_dir();
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::fs::rename(dir.join("CONF"), dir.join("sub/CONF")).unwrap();
        std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o500)).unwrap();
        let Err(left) = created.dir.remove() else {
            panic!("a read-only subdirectory cannot be removed");
        };
        assert!(matches!(left, NotRemoved::Failed(_)), "{left:?}");
        assert!(dir.join("sub/CONF").exists());
        std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // ---- A failed write whose cleanup fails too ------------------------------------------

    /// The command-like swap: the directory is renamed and another one made under its name, so
    /// that `remove` says `Replaced`.
    fn swap_directory(path: &Path) {
        std::fs::rename(path, path.with_extension("moved")).unwrap();
        std::fs::create_dir(path).unwrap();
    }

    fn unwritable() -> [Item<'static>; 2] {
        [
            Item {
                name: "OK",
                bytes: b"1",
            },
            Item {
                name: "a/b",
                bytes: b"2",
            },
        ]
    }

    const NOT_CLEANED_TAIL: &str = "(not a file name) and the directory could not be removed (something else is now under its name), so nothing was run: it may contain the values of file variables: delete it, then try again";

    #[test]
    fn a_failed_write_whose_cleanup_fails_too_stops_before_the_next_place() {
        let first = private_dir();
        let second = private_dir();
        let _hook = Override::set(&BEFORE_CLEANUP, swap_directory as fn(&Path));
        let Err(failure) = prepare_in(&[place(first.path()), place(second.path())], &unwritable())
        else {
            panic!("nothing can be written");
        };
        assert!(failure.code == crate::exit::ERROR);
        let shown = first.path().canonicalize().unwrap().display().to_string();
        assert!(
            failure.message.starts_with(&format!(
                "a file could not be written in {shown}/seraf-run-"
            )),
            "{}",
            failure.message
        );
        assert!(
            failure.message.ends_with(NOT_CLEANED_TAIL),
            "{}",
            failure.message
        );
        assert!(!failure.message.contains("--files-dir"));
        assert!(
            names(second.path()).is_empty(),
            "the next place is not tried"
        );
    }

    #[test]
    fn a_failed_write_whose_cleanup_fails_too_is_the_same_for_files_dir() {
        let work = private_dir();
        let _hook = Override::set(&BEFORE_CLEANUP, swap_directory as fn(&Path));
        let Err(failure) = prepare(&unwritable(), Some(work.path()), &Env::default()) else {
            panic!("nothing can be written");
        };
        assert!(failure.code == crate::exit::ERROR);
        assert!(
            failure
                .message
                .starts_with("a file could not be written in ")
        );
        assert!(
            failure.message.ends_with(NOT_CLEANED_TAIL),
            "{}",
            failure.message
        );
        assert!(!failure.message.contains("cannot put the files"));
    }

    // ---- Never delete into a mount ---------------------------------------------------------

    #[test]
    fn mountinfo_is_read_by_whole_components_with_the_escapes_undone() {
        let dir = Path::new("/tmp/run/seraf-run-1-abc");
        let head: &[u8] =
            b"22 28 0:21 / /proc rw - proc proc rw\n36 35 98:0 /r /tmp/run rw - ext4 /dev/r rw\n";
        let with = |line: &str| {
            let mut text = head.to_vec();
            text.extend_from_slice(line.as_bytes());
            mount_check_from_mountinfo(Some(&text), dir)
        };
        assert!(mount_check_from_mountinfo(Some(head), dir) == MountCheck::Clear);
        // The directory itself, and below it.
        assert!(
            with("40 35 0:30 / /tmp/run/seraf-run-1-abc rw - tmpfs t rw\n") == MountCheck::Mounted
        );
        assert!(
            with("40 35 0:30 / /tmp/run/seraf-run-1-abc/sub rw - tmpfs t rw\n")
                == MountCheck::Mounted
        );
        assert!(
            with("40 35 0:30 / /tmp/run/seraf-run-1-abc/s\\040d/\\134x rw - tmpfs t rw\n")
                == MountCheck::Mounted
        );
        // A sibling that shares the prefix, the parent and an unrelated path are not below it.
        assert!(
            with("40 35 0:30 / /tmp/run/seraf-run-1-abcd rw - tmpfs t rw\n") == MountCheck::Clear
        );
        assert!(
            with("40 35 0:30 / /tmp/run/seraf-run-1-ab rw - tmpfs t rw\n") == MountCheck::Clear
        );
        assert!(with("40 35 0:30 / /tmp rw - tmpfs t rw\n") == MountCheck::Clear);
        // The escapes: a directory with a space in its name.
        let spaced = Path::new("/tmp/a b/x");
        assert!(
            mount_check_from_mountinfo(
                Some(b"1 2 0:1 / /tmp/a\\040b/x/m rw - tmpfs t rw\n"),
                spaced
            ) == MountCheck::Mounted
        );
        assert!(
            mount_check_from_mountinfo(Some(b"1 2 0:1 / /tmp/a\\040b/y rw - tmpfs t rw\n"), spaced)
                == MountCheck::Clear
        );
        // What cannot be read cannot be said to be clear.
        assert!(mount_check_from_mountinfo(None, dir) == MountCheck::Unknown);
        assert!(mount_check_from_mountinfo(Some(b""), dir) == MountCheck::Unknown);
        assert!(mount_check_from_mountinfo(Some(b"1 2 3\n"), dir) == MountCheck::Unknown);
        assert!(unescape_mountinfo(b"a\\040b\\011c\\012d\\134e") == b"a b\tc\nd\\e");
        assert!(unescape_mountinfo(b"a\\04") == b"a\\04");
        assert!(unescape_mountinfo(b"\\999\\") == b"\\999\\");
    }

    #[test]
    fn the_real_look_for_mounts_finds_nothing_in_a_plain_directory() {
        use std::os::unix::fs::MetadataExt;
        let base = private_dir();
        std::fs::create_dir(base.path().join("sub")).unwrap();
        let dev = i128::from(std::fs::metadata(base.path()).unwrap().dev());
        assert!(look_for_mounts(base.path(), dev) == MountCheck::Clear);
        // On macOS the device of every directory is compared with the given one.
        if cfg!(target_os = "macos") {
            assert!(look_for_mounts(base.path(), dev + 1) == MountCheck::Mounted);
            assert!(look_for_mounts(&base.path().join("missing"), dev) == MountCheck::Unknown);
        }
    }

    /// A run directory with a file of `seraf`, and a subdirectory with a file the command added.
    fn run_dir_with_content(base: &Path) -> Created {
        let created = prepare_in(&[place(base)], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        let dir = created.dir.path().to_owned();
        std::fs::create_dir(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/deep"), b"y").unwrap();
        created
    }

    #[test]
    fn nothing_is_deleted_recursively_where_a_mount_is_or_cannot_be_ruled_out() {
        for (answer, reason) in [
            (MountCheck::Mounted, "something is mounted in it"),
            (MountCheck::Unknown, "it cannot be checked for mounts"),
        ] {
            let base = private_dir();
            let mut created = run_dir_with_content(base.path());
            let dir = created.dir.path().to_owned();
            let guard = Override::set(&MOUNT_ANSWER, answer);
            let Err(NotRemoved::Failed(error)) = created.dir.remove() else {
                panic!("{answer:?}: the directory must be left");
            };
            assert!(error.to_string() == reason, "{error}");
            assert!(
                dir.join("sub/deep").exists(),
                "{answer:?}: nothing was deleted into it"
            );
            for path in &created.paths {
                assert!(
                    !path.exists(),
                    "the files of seraf are still unlinked first"
                );
            }
            // The message names the reason, as C78 does.
            let said = messages::files_not_removed(&dir, &error);
            assert!(said.contains(&format!("({reason})")), "{said}");
            // Without the doubt it can be finished.
            drop(guard);
            created.dir.remove().unwrap();
            assert!(names(base.path()).is_empty());
        }
    }

    #[test]
    fn an_empty_directory_needs_no_mount_check() {
        let base = private_dir();
        let mut created = prepare_in(&[place(base.path())], &items()).unwrap_or_else(|_| {
            panic!("the files should be written");
        });
        // Even the worst answer does not matter: after the files of `seraf` it is empty.
        let _answer = Override::set(&MOUNT_ANSWER, MountCheck::Mounted);
        created.dir.remove().unwrap();
        assert!(names(base.path()).is_empty());
    }

    #[test]
    fn a_sweep_leaves_a_directory_silently_where_a_mount_is_or_cannot_be_ruled_out() {
        for (answer, removed) in [
            (MountCheck::Mounted, false),
            (MountCheck::Unknown, false),
            (MountCheck::Clear, true),
        ] {
            let base = private_dir();
            let path = leftover(base.path(), dead_pid(), 0o700);
            std::fs::create_dir(path.join("sub")).unwrap();
            std::fs::write(path.join("sub/deep"), b"y").unwrap();
            make_old(&path);
            {
                let _answer = Override::set(&MOUNT_ANSWER, answer);
                sweep_now(base.path());
            }
            assert!(path.exists() != removed, "{answer:?}");
            if !removed {
                assert!(path.join("sub/deep").exists());
                assert!(!path.join("KEY").exists(), "the files at the top go first");
            }
        }
    }

    // ---- The place asks the real check -----------------------------------------------------

    // `try_place` itself, not `try_place_with`: it must hand `is_local_filesystem` on, both to the
    // sweep and to the name of the new directory.
    #[test]
    fn try_place_asks_the_file_system_check_of_this_module() {
        let base = private_dir();
        let old = leftover(base.path(), dead_pid(), 0o700);
        make_old(&old);
        LOCAL_ASKED.with(|c| c.set(0));
        let created = {
            let _answer = Override::set(&LOCAL_ANSWER, false);
            try_place(&place(base.path()), &items())
                .unwrap_or_else(|_| panic!("the files should be written"))
        };
        // Asked for the sweep and for the name.
        assert!(LOCAL_ASKED.with(Cell::get) == 2);
        assert!(old.join("KEY").exists(), "not local: nothing is swept");
        let name = created.dir.path().file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("seraf-run-shared-"), "{name}");
        drop(created);
        let created = {
            let _answer = Override::set(&LOCAL_ANSWER, true);
            try_place(&place(base.path()), &items())
                .unwrap_or_else(|_| panic!("the files should be written"))
        };
        assert!(!old.exists(), "local: swept");
        drop(created);
    }
}
