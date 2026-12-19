//! `seraf get --to-file PATH`: one value into one file, safely (ADR 0026).
//!
//! The file is written the way `files.rs` writes the configuration, and a little more
//! strictly, because PATH is chosen by the user and may be in a shared place:
//!
//! 1. The whole path of PATH's directory is checked, as the user gave it. It is made
//!    absolute from the current directory, then walked from `/`, one component at a time and
//!    without resolving it first, so that symlinks are seen: a symlink is followed by walking
//!    its target the same way (`..` after a symlink is relative to the target, as in the
//!    kernel; at most 40 symlinks). Every directory on the way must belong to this user or
//!    root, and if group or others can write it, it must be sticky (`/tmp`). Every symlink
//!    must belong to this user or root. Otherwise another user could swap the file later,
//!    through that directory or symlink. Effective uid 0 gets no special treatment: root
//!    accepts only root's directories, so a root process in a container refuses a workspace
//!    owned by another uid. The walk uses `lstat` and needs no read permission on the
//!    ancestors. Walking top down is sound as far as the file system reports owners and modes
//!    truthfully (see "Limits"): once every parent is trusted, nobody else can
//!    change the next component. Then the final directory is opened once, as a descriptor,
//!    and its device and inode must be those that were walked. Everything after that is
//!    relative to the descriptor (`openat`, `linkat`, `renameat`, `unlinkat`), so the
//!    directory that was checked is the directory that is used.
//! 2. A temporary file with a random name (`.seraf-<32 hex>.tmp`) is created there with
//!    `O_EXCL`, `O_NOFOLLOW` and mode 0600, and its mode is set to 0600 again with `fchmod`,
//!    so that no umask can make it more or less than that. The mode and the owner are then
//!    read back (`fstat`): a file system that gives group or others any access, or gives the
//!    file to another user (some network or foreign file systems do), is refused before any
//!    content is written. The content is written, and the file is synced.
//! 3. Without `--force`, the file is moved into place with a hard link (`linkat`), which fails
//!    with `EEXIST` if PATH exists or appeared in the meantime, whatever it is, a dangling
//!    symlink included, and is never followed. The temporary name is then removed. With
//!    `--force`, `renameat` replaces a file or a symlink (never followed); a directory is
//!    refused.
//! 4. The directory is synced. A failure there is reported as a warning: the file is in place.
//!
//! The temporary file is removed explicitly on every error. If that fails, the error names
//! the file and its directory and says that it may hold the value; "nothing was left
//! behind" is said only when the removal worked. A process that is killed (SIGKILL, a power
//! cut) can leave a `.seraf-*.tmp` file with mode 0600 behind. SIGINT, SIGTERM and SIGHUP do
//! not: `seraf get` holds them back while the write runs (see [`crate::interrupt`]), so the
//! write ends, or fails and removes its temporary file, before the process exits.
//!
//! Limits:
//! - On a Mac shared with other users, these checks cannot prove that the directory is
//!   private. Access control lists are not checked, and a disk image that another user
//!   mounted can report this user as the owner of everything on it.
//! - On Linux, the same holds for a FUSE file system that another user mounted with
//!   `allow_other`, which works only if the administrator set `user_allow_other` in
//!   `/etc/fuse.conf`. Refusing every FUSE file system would break rootless containers.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, open, openat, readlink, renameat};
use nix::sys::stat::{FileStat, Mode, SFlag, fchmod, fstat, fstatat, lstat};
use nix::unistd::{UnlinkatFlags, fsync, geteuid, linkat, unlinkat};

use crate::exit::Failure;
use crate::messages::{self, DirectoryFault, Leftover};

/// The mode of the file, whatever the umask: 0600.
const FILE_MODE: Mode = Mode::from_bits_truncate(Mode::S_IRUSR.bits() | Mode::S_IWUSR.bits());
const STICKY: u32 = 0o1000;
const GROUP_OTHERS_WRITE: u32 = 0o022;
const GROUP_OTHERS_ANY: u32 = 0o077;
/// Symlinks followed on the way to the directory, like the kernel's limit.
const MAX_LINKS: u32 = 40;

/// What happened besides the file being written.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Warnings for standard error, each one line. The file is in place in every case.
    pub warnings: Vec<String>,
    /// The mode the file really has, read back after it was set.
    pub mode: u32,
}

/// Whose directories and symlinks are trusted: this user's and root's. The only place where
/// the ownership rule is written, and so the one place that the maintainers may loosen
/// (for instance to accept a group). No special case for root as the user: effective uid 0
/// accepts only uid 0.
const fn trusted_owner(uid: u32, euid: u32) -> bool {
    uid == euid || uid == 0
}

/// Why a directory is not trusted, from its owner and mode. `None` if it is. Used for every
/// directory on the way, the last one included.
#[must_use]
pub const fn directory_fault(uid: u32, mode: u32, euid: u32) -> Option<DirectoryFault> {
    if !trusted_owner(uid, euid) {
        return Some(DirectoryFault::OtherOwner(uid));
    }
    if mode & GROUP_OTHERS_WRITE != 0 && mode & STICKY == 0 {
        return Some(DirectoryFault::Shared);
    }
    None
}

/// What the check needs to know about one path component (from `lstat`).
#[derive(Clone, Copy, Debug)]
struct Facts {
    kind: Kind,
    uid: u32,
    mode: u32,
    /// Device and inode, to recognize the directory again once it is open.
    id: (i128, i128),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Directory,
    Symlink,
    Other,
}

/// The file system calls that the checks depend on, so that tests can give them facts that
/// they cannot create (files of other users, a file system that ignores `fchmod`, a removal
/// that fails).
trait Fs {
    fn lstat(&self, path: &Path) -> Result<Facts, Errno>;
    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno>;
    fn set_mode(&self, file: &OwnedFd, mode: Mode) -> Result<(), Errno>;
    fn unlink(&self, dir: &OwnedFd, name: &str) -> Result<(), Errno>;
}

/// The real file system.
struct Real;

impl Fs for Real {
    fn lstat(&self, path: &Path) -> Result<Facts, Errno> {
        let st = lstat(path)?;
        Ok(Facts {
            kind: kind_of(&st),
            uid: st.st_uid,
            mode: mode_bits(&st),
            id: identity(&st),
        })
    }

    fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
        readlink(path).map(PathBuf::from)
    }

    fn set_mode(&self, file: &OwnedFd, mode: Mode) -> Result<(), Errno> {
        fchmod(file, mode)
    }

    fn unlink(&self, dir: &OwnedFd, name: &str) -> Result<(), Errno> {
        unlinkat(dir, name, UnlinkatFlags::NoRemoveDir)
    }
}

/// What a write runs against.
struct Env<'a> {
    fs: &'a dyn Fs,
    /// This process's effective uid.
    euid: u32,
    /// The current directory, if it can be read.
    cwd: Option<PathBuf>,
}

/// Writes `bytes` to `path`. See the module documentation for every step.
///
/// # Errors
///
/// C61 to C67 and C70 to C72: a path without a file name, a directory or symlink that is not
/// trusted or cannot be opened, a target that exists (without `force`) or is a directory, a
/// file system that does not keep mode 0600, and I/O errors. Nothing is left behind on an
/// error, or the error says which file is.
pub fn write_file(path: &Path, bytes: &[u8], force: bool) -> Result<Outcome, Failure> {
    write_with(path, bytes, force, &|| {})
}

/// [`write_file`], calling `before_move` after the temporary file is complete and before it
/// is moved into place: the moment at which a file can appear at PATH. For tests.
pub(crate) fn write_with(
    path: &Path,
    bytes: &[u8],
    force: bool,
    before_move: &dyn Fn(),
) -> Result<Outcome, Failure> {
    let env = Env {
        fs: &Real,
        euid: geteuid().as_raw(),
        cwd: std::env::current_dir().ok(),
    };
    write_in(&env, path, bytes, force, before_move)
}

fn write_in(
    env: &Env<'_>,
    path: &Path,
    bytes: &[u8],
    force: bool,
    before_move: &dyn Fn(),
) -> Result<Outcome, Failure> {
    let (dir_path, name) = split(path)?;
    let walked = walk(env, &dir_path).map_err(|stop| stop.into_failure(path, &dir_path))?;
    let dir = open_walked(&walked, path, &dir_path)?;
    check_target(&dir, path, &name, force)?;

    let (temp_name, temp_fd) =
        create_temp(&dir).map_err(|e| messages::to_file_io(path, &e, None))?;
    let attempt = fill(env.fs, env.euid, temp_fd, bytes).and_then(|mode| {
        before_move();
        move_into_place(
            env,
            &dir,
            path,
            &temp_name,
            &name,
            &walked.path,
            force,
            mode,
        )
    });
    match attempt {
        Ok(outcome) => Ok(outcome),
        Err(cause) => Err(abandon(env, &dir, &walked.path, &temp_name, path, cause)),
    }
}

/// Moves the finished temporary file to PATH. An error means that the temporary name still
/// exists.
#[allow(clippy::too_many_arguments, reason = "one step of one write")]
fn move_into_place(
    env: &Env<'_>,
    dir: &OwnedFd,
    path: &Path,
    temp_name: &str,
    name: &OsStr,
    shown_dir: &Path,
    force: bool,
    mode: u32,
) -> Result<Outcome, Cause> {
    let mut outcome = Outcome {
        warnings: Vec::new(),
        mode,
    };
    if force {
        renameat(dir, temp_name, dir, name).map_err(|e| {
            if e == Errno::EISDIR || e == Errno::ENOTEMPTY || e == Errno::EEXIST {
                Cause::IsDirectory
            } else {
                Cause::Io(io::Error::from(e))
            }
        })?;
        // The temporary name is gone: it was the file that moved.
    } else {
        match linkat(dir, temp_name, dir, name, AtFlags::empty()) {
            Ok(()) => {}
            Err(Errno::EEXIST) => return Err(Cause::Exists),
            Err(e) if links_unsupported(e) => return Err(Cause::NoLinks),
            Err(e) => return Err(Cause::Io(io::Error::from(e))),
        }
        // Two names for a moment; now only the final one.
        if env.fs.unlink(dir, temp_name).is_err() {
            let full = shown_dir.join(temp_name);
            outcome
                .warnings
                .push(messages::to_file_temp_left(path, &full));
        }
    }
    if let Some(warning) = sync_directory(dir, path) {
        outcome.warnings.push(warning);
    }
    Ok(outcome)
}

/// Why a write failed after the temporary file existed.
#[derive(Debug)]
enum Cause {
    Exists,
    IsDirectory,
    NoLinks,
    /// The file system gave the file this mode and not 0600.
    Mode(u32),
    /// The file system gave the file to this uid and not to this user.
    Owner(u32),
    Io(io::Error),
}

/// Removes the temporary file after a failure and builds the error. The error says that
/// nothing was left behind only if the removal worked; otherwise it names the file and its
/// directory.
fn abandon(
    env: &Env<'_>,
    dir: &OwnedFd,
    shown_dir: &Path,
    temp_name: &str,
    path: &Path,
    cause: Cause,
) -> Failure {
    let why = match env.fs.unlink(dir, temp_name) {
        Ok(()) | Err(Errno::ENOENT) => None,
        Err(e) => Some(io::Error::from(e)),
    };
    let full = shown_dir.join(temp_name);
    let left = why.as_ref().map(|why| Leftover { file: &full, why });
    let left = left.as_ref();
    match cause {
        Cause::Exists => messages::with_leftover(messages::to_file_exists(path), left),
        Cause::IsDirectory => messages::with_leftover(messages::to_file_is_directory(path), left),
        Cause::NoLinks => messages::to_file_no_links(path, left),
        Cause::Mode(mode) => messages::to_file_mode(path, mode, left),
        Cause::Owner(uid) => messages::to_file_owner(path, uid, left),
        Cause::Io(e) => messages::to_file_io(path, &e, left),
    }
}

/// Errors of `linkat` that mean the file system has no hard links (as opposed to a real
/// failure).
fn links_unsupported(e: Errno) -> bool {
    matches!(
        e,
        Errno::EPERM | Errno::ENOTSUP | Errno::ENOSYS | Errno::EMLINK | Errno::EXDEV
    )
}

/// The directory and the file name of `path`, as a descriptor will want them.
fn split(path: &Path) -> Result<(PathBuf, OsString), Failure> {
    let bytes = path.as_os_str().as_bytes();
    let last = bytes.rsplit(|b| *b == b'/').next().unwrap_or_default();
    if last.is_empty() || last == b"." || last == b".." {
        return Err(messages::to_file_no_name(path));
    }
    let name = OsStr::from_bytes(last).to_owned();
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_owned(),
        _ => PathBuf::from("."),
    };
    Ok((dir, name))
}

/// A directory that the walk trusts, resolved (no symlink in it).
#[derive(Debug)]
struct Walked {
    path: PathBuf,
    facts: Facts,
}

/// Why the walk stopped.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    /// A directory or symlink that is not trusted.
    Fault { at: PathBuf, fault: DirectoryFault },
    /// A component that is missing or not a directory, too many symlinks, or no access.
    Io(Errno),
}

impl Stop {
    fn into_failure(self, path: &Path, dir: &Path) -> Failure {
        match self {
            Self::Fault { at, fault } => messages::to_file_unsafe_directory(path, &at, fault),
            Self::Io(e) => messages::to_file_no_directory(path, dir, &io::Error::from(e)),
        }
    }
}

/// Walks `dir` from `/` as the kernel would, one component at a time, checking every
/// directory and every symlink on the way, and returns the directory it ends in.
///
/// `lstat` goes top down and needs only search permission on the ancestors. That is sound:
/// once every parent is trusted (this user's or root's, and closed or sticky), nobody else
/// can change what the next component is, so what was seen is what the kernel will find.
fn walk(env: &Env<'_>, dir: &Path) -> Result<Walked, Stop> {
    let fs = env.fs;
    let start = if dir.is_absolute() {
        dir.to_owned()
    } else {
        env.cwd.as_ref().ok_or(Stop::Io(Errno::ENOENT))?.join(dir)
    };
    let root = PathBuf::from("/");
    let mut facts = fs.lstat(&root).map_err(Stop::Io)?;
    check_directory(&root, &facts, env.euid)?;
    let mut here = root;
    let mut pending = parts(&start);
    let mut links = 0_u32;
    while let Some(part) = pending.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            // Relative to where the walk is now: after a symlink, its target's parent.
            here.pop();
            facts = fs.lstat(&here).map_err(Stop::Io)?;
            continue;
        }
        let next = here.join(&part);
        let seen = fs.lstat(&next).map_err(Stop::Io)?;
        match seen.kind {
            Kind::Directory => {
                check_directory(&next, &seen, env.euid)?;
                here = next;
                facts = seen;
            }
            Kind::Symlink => {
                links += 1;
                if links > MAX_LINKS {
                    return Err(Stop::Io(Errno::ELOOP));
                }
                if !trusted_owner(seen.uid, env.euid) {
                    return Err(Stop::Fault {
                        at: next,
                        fault: DirectoryFault::LinkOtherOwner(seen.uid),
                    });
                }
                let target = fs.readlink(&next).map_err(Stop::Io)?;
                if target.is_absolute() {
                    here = PathBuf::from("/");
                    facts = fs.lstat(&here).map_err(Stop::Io)?;
                }
                // The target's components come next, before the rest of the path.
                for part in parts(&target).into_iter().rev() {
                    pending.push_front(part);
                }
            }
            Kind::Other => return Err(Stop::Io(Errno::ENOTDIR)),
        }
    }
    Ok(Walked { path: here, facts })
}

fn check_directory(at: &Path, facts: &Facts, euid: u32) -> Result<(), Stop> {
    match directory_fault(facts.uid, facts.mode, euid) {
        Some(fault) => Err(Stop::Fault {
            at: at.to_owned(),
            fault,
        }),
        None => Ok(()),
    }
}

/// The names of a path, `..` included, without the root.
fn parts(path: &Path) -> VecDeque<OsString> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_owned()),
            Component::ParentDir => Some(OsString::from("..")),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
        })
        .collect()
}

/// A directory that passed the whole-path check of `--to-file`, open as a descriptor.
#[derive(Debug)]
pub struct TrustedDir {
    /// The directory, open without following a symlink.
    pub fd: OwnedFd,
    /// Where it is, with every symlink on the way resolved.
    pub path: PathBuf,
    /// The owner and the permission bits (without the file type) that it had when it was opened.
    pub uid: u32,
    /// See `uid`.
    pub mode: u32,
}

/// Why a directory is not usable as a place for files.
#[derive(Debug)]
pub enum DirProblem {
    /// A directory or symlink on the way that is not trusted.
    Untrusted {
        /// The exact directory or symlink.
        at: PathBuf,
        /// Why.
        fault: DirectoryFault,
    },
    /// A component that is missing or not a directory, too many symlinks, or no access.
    Io(io::Error),
    /// The directory that was opened is not the one that was checked.
    Changed,
}

/// The whole-path check of `--to-file`, for any other place where `seraf` puts files: the same
/// walk with the same rule (`trusted_owner` and `directory_fault`, nowhere else), then the final
/// directory opened once and compared with what the walk saw. `dir` is made absolute from the
/// current directory.
///
/// # Errors
///
/// A [`DirProblem`] for a directory or symlink that is not trusted, that cannot be opened, or
/// that was swapped between the walk and the open.
pub fn open_trusted_directory(dir: &Path) -> Result<TrustedDir, DirProblem> {
    let env = Env {
        fs: &Real,
        euid: geteuid().as_raw(),
        cwd: std::env::current_dir().ok(),
    };
    let walked = walk(&env, dir).map_err(|stop| match stop {
        Stop::Fault { at, fault } => DirProblem::Untrusted { at, fault },
        Stop::Io(e) => DirProblem::Io(io::Error::from(e)),
    })?;
    let fd = open(
        &walked.path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| DirProblem::Io(io::Error::from(e)))?;
    let st = fstat(&fd).map_err(|e| DirProblem::Io(io::Error::from(e)))?;
    if identity(&st) != walked.facts.id {
        return Err(DirProblem::Changed);
    }
    Ok(TrustedDir {
        fd,
        path: walked.path,
        uid: st.st_uid,
        mode: mode_bits(&st) & 0o7777,
    })
}

/// Opens the directory that was walked and checks that it is the same directory (device and
/// inode) that the walk saw. Everything after this is relative to the descriptor.
fn open_walked(walked: &Walked, path: &Path, shown: &Path) -> Result<OwnedFd, Failure> {
    let dir = open(
        &walked.path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| messages::to_file_no_directory(path, shown, &io::Error::from(e)))?;
    let st = fstat(&dir).map_err(|e| messages::to_file_io(path, &io::Error::from(e), None))?;
    if identity(&st) != walked.facts.id {
        return Err(messages::to_file_changed(path, &walked.path));
    }
    Ok(dir)
}

#[allow(
    clippy::useless_conversion,
    reason = "st_mode is u16 on macOS and u32 on Linux"
)]
pub(crate) fn mode_bits(st: &FileStat) -> u32 {
    u32::from(st.st_mode)
}

/// Device and inode; the types differ between systems.
pub(crate) fn identity(st: &FileStat) -> (i128, i128) {
    (i128::from(st.st_dev), i128::from(st.st_ino))
}

fn kind_of(st: &FileStat) -> Kind {
    let kind = st.st_mode & SFlag::S_IFMT.bits();
    if kind == SFlag::S_IFDIR.bits() {
        Kind::Directory
    } else if kind == SFlag::S_IFLNK.bits() {
        Kind::Symlink
    } else {
        Kind::Other
    }
}

pub(crate) fn is_directory(st: &FileStat) -> bool {
    kind_of(st) == Kind::Directory
}

/// A look at the target before anything is written, for the right message. The moves that
/// follow do not depend on it: they fail by themselves if the target changed.
fn check_target(dir: &OwnedFd, path: &Path, name: &OsStr, force: bool) -> Result<(), Failure> {
    match fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(st) if is_directory(&st) => Err(messages::to_file_is_directory(path)),
        Ok(_) if !force => Err(messages::to_file_exists(path)),
        Ok(_) | Err(Errno::ENOENT) => Ok(()),
        Err(e) => Err(messages::to_file_io(path, &io::Error::from(e), None)),
    }
}

/// Random bytes as hex, from the system's generator.
pub(crate) fn random_hex() -> io::Result<String> {
    let mut bytes = [0_u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Creates `.seraf-<random>.tmp` with `O_EXCL`, mode 0600.
fn create_temp(dir: &OwnedFd) -> io::Result<(String, OwnedFd)> {
    for _ in 0..8 {
        let name = format!(".seraf-{}.tmp", random_hex()?);
        match openat(
            dir,
            name.as_str(),
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            FILE_MODE,
        ) {
            Ok(fd) => return Ok((name, fd)),
            Err(Errno::EEXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no unused temporary name",
    ))
}

/// Sets the mode (the umask may have changed it), checks that the file is private, writes and
/// syncs. Returns the mode read back. Nothing is written if group or others have any access,
/// or if the file belongs to another user.
fn fill(fs: &dyn Fs, euid: u32, fd: OwnedFd, bytes: &[u8]) -> Result<u32, Cause> {
    fs.set_mode(&fd, FILE_MODE)
        .map_err(|e| Cause::Io(io::Error::from(e)))?;
    let st = fstat(&fd).map_err(|e| Cause::Io(io::Error::from(e)))?;
    let mode = mode_bits(&st) & 0o7777;
    if mode & GROUP_OTHERS_ANY != 0 {
        return Err(Cause::Mode(mode));
    }
    if st.st_uid != euid {
        return Err(Cause::Owner(st.st_uid));
    }
    let mut file = File::from(fd);
    file.write_all(bytes).map_err(Cause::Io)?;
    file.sync_all().map_err(Cause::Io)?;
    Ok(mode)
}

/// Syncs the directory so the new name survives a crash. A file system that cannot sync a
/// directory is not a problem; any other failure is a warning.
fn sync_directory(dir: &OwnedFd, path: &Path) -> Option<String> {
    match fsync(dir) {
        Ok(())
        | Err(Errno::EINVAL | Errno::ENOTSUP | Errno::ENOSYS | Errno::EBADF | Errno::ENOTTY) => {
            None
        }
        Err(e) => Some(messages::to_file_not_synced(path, &io::Error::from(e))),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::sync::Mutex;

    use nix::sys::stat::umask;

    use super::*;
    use crate::exit;

    /// The umask belongs to the whole process: tests that change it take turns.
    static UMASK: Mutex<()> = Mutex::new(());

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut all: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        all.sort();
        all
    }

    /// Creates the directory with exactly this mode, whatever the umask of the moment (other
    /// tests change it).
    fn mkdir(path: &Path, mode: u32) {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn the_directory_rule() {
        let me = 1000;
        // Owned by this user or root, closed to group and others, or sticky.
        assert!(directory_fault(me, 0o40700, me).is_none());
        assert!(directory_fault(me, 0o40755, me).is_none());
        assert!(directory_fault(0, 0o40755, me).is_none());
        assert!(directory_fault(0, 0o41777, me).is_none(), "/tmp");
        assert!(directory_fault(me, 0o41777, me).is_none());
        assert!(directory_fault(me, 0o41770, me).is_none());
        // Group or others can write it and it is not sticky.
        assert!(directory_fault(me, 0o40775, me) == Some(DirectoryFault::Shared));
        assert!(directory_fault(me, 0o40777, me) == Some(DirectoryFault::Shared));
        assert!(directory_fault(me, 0o40770, me) == Some(DirectoryFault::Shared));
        assert!(directory_fault(me, 0o40702, me) == Some(DirectoryFault::Shared));
        assert!(directory_fault(0, 0o40777, me) == Some(DirectoryFault::Shared));
        // Somebody else's, sticky or not, closed or not.
        assert!(directory_fault(1001, 0o40700, me) == Some(DirectoryFault::OtherOwner(1001)));
        assert!(directory_fault(1001, 0o41777, me) == Some(DirectoryFault::OtherOwner(1001)));
        // Root as the user: its own and root's.
        assert!(directory_fault(0, 0o40700, 0).is_none());
        assert!(directory_fault(1001, 0o40700, 0) == Some(DirectoryFault::OtherOwner(1001)));
    }

    #[test]
    fn paths_are_split_into_a_directory_and_a_file_name() {
        let ok = |p: &str| split(Path::new(p)).unwrap();
        assert!(ok("out") == (PathBuf::from("."), OsString::from("out")));
        assert!(ok("./out") == (PathBuf::from("."), OsString::from("out")));
        assert!(ok("a/b") == (PathBuf::from("a"), OsString::from("b")));
        assert!(ok("/x") == (PathBuf::from("/"), OsString::from("x")));
        assert!(ok("/tmp/a b/c") == (PathBuf::from("/tmp/a b"), OsString::from("c")));
        assert!(ok("../k") == (PathBuf::from(".."), OsString::from("k")));
        for bad in [
            "", "/", "dir/", "a/b/", ".", "..", "a/.", "a/..", "a//", "./",
        ] {
            let err = split(Path::new(bad)).unwrap_err();
            assert!(err.code == exit::USAGE, "{bad:?} has no file name");
            assert!(err.message.contains("does not end in a file name"));
        }
    }

    #[test]
    fn the_file_has_mode_0600_whatever_the_umask_and_exactly_the_bytes() {
        let _lock = UMASK.lock().unwrap();
        let binary: Vec<u8> = (0..=255_u8).cycle().take(5000).collect();
        let multiline = b"-----BEGIN X-----\nline\r\nlast without newline".to_vec();
        for mask in [0o000, 0o022, 0o077, 0o027, 0o277, 0o377] {
            let dir = private_dir();
            let target = dir.path().join("out");
            for content in [&binary, &multiline, &b"x".to_vec()] {
                let before = umask(Mode::from_bits_truncate(mask));
                let result = write_file(&target, content, true);
                umask(before);
                let outcome = result.unwrap();
                assert!(outcome.warnings.is_empty());
                assert!(std::fs::read(&target).unwrap() == *content);
                assert!(mode_of(&target) == 0o600, "umask {mask:o} changed the mode");
            }
            assert!(names(dir.path()) == ["out"], "a temporary file was left");
        }
    }

    #[test]
    fn a_new_file_in_a_missing_place_leaves_nothing() {
        let dir = private_dir();
        let err = write_file(&dir.path().join("nope/out"), b"x", false).unwrap_err();
        assert!(err.message.contains("cannot open the directory"));
        assert!(err.message.contains("create the directory"));
        assert!(names(dir.path()).is_empty());
    }

    #[test]
    fn an_existing_file_is_kept_without_force_and_replaced_with_it() {
        let dir = private_dir();
        let target = dir.path().join("out");
        std::fs::write(&target, b"old").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = write_file(&target, b"new", false).unwrap_err();
        assert!(err.message.contains("already exists and was not changed"));
        assert!(err.message.contains("--force"));
        assert!(std::fs::read(&target).unwrap() == b"old");
        assert!(
            mode_of(&target) == 0o644,
            "an untouched file keeps its mode"
        );
        assert!(names(dir.path()) == ["out"]);
        write_file(&target, b"new", true).unwrap();
        assert!(std::fs::read(&target).unwrap() == b"new");
        assert!(mode_of(&target) == 0o600, "the new file has the safe mode");
        assert!(names(dir.path()) == ["out"]);
    }

    #[test]
    fn a_symlink_is_never_followed() {
        let dir = private_dir();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"precious").unwrap();
        let target = dir.path().join("out");
        symlink(&victim, &target).unwrap();
        // Without --force it is an existing name.
        let err = write_file(&target, b"new", false).unwrap_err();
        assert!(err.message.contains("already exists"));
        assert!(std::fs::read(&victim).unwrap() == b"precious");
        // With --force the link is replaced, not its target.
        write_file(&target, b"new", true).unwrap();
        assert!(std::fs::read(&victim).unwrap() == b"precious");
        assert!(!std::fs::symlink_metadata(&target).unwrap().is_symlink());
        assert!(std::fs::read(&target).unwrap() == b"new");
        assert!(names(dir.path()) == ["out", "victim"]);
    }

    #[test]
    fn a_dangling_symlink_is_not_followed_and_creates_nothing_behind_it() {
        let dir = private_dir();
        let behind = dir.path().join("created-if-followed");
        let target = dir.path().join("out");
        symlink(&behind, &target).unwrap();
        let err = write_file(&target, b"new", false).unwrap_err();
        assert!(err.message.contains("already exists"));
        assert!(!behind.exists(), "the link was followed");
        assert!(std::fs::symlink_metadata(&target).unwrap().is_symlink());
        assert!(names(dir.path()) == ["out"]);
        write_file(&target, b"new", true).unwrap();
        assert!(!behind.exists(), "the link was followed");
        assert!(std::fs::read(&target).unwrap() == b"new");
        assert!(names(dir.path()) == ["out"]);
    }

    #[test]
    fn a_symlink_to_a_directory_is_replaced_with_force_and_the_directory_is_untouched() {
        let dir = private_dir();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("inside"), b"i").unwrap();
        let target = dir.path().join("link");
        symlink(&real, &target).unwrap();
        assert!(write_file(&target, b"x", false).is_err());
        write_file(&target, b"x", true).unwrap();
        assert!(std::fs::read(&target).unwrap() == b"x");
        assert!(names(&real) == ["inside"]);
    }

    #[test]
    fn a_directory_as_path_is_refused_with_and_without_force() {
        let dir = private_dir();
        let target = dir.path().join("sub");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("inside"), b"i").unwrap();
        for force in [false, true] {
            let err = write_file(&target, b"x", force).unwrap_err();
            assert!(err.message.contains("it is a directory"));
            assert!(err.message.contains("not a directory"));
            assert!(names(&target) == ["inside"]);
            assert!(names(dir.path()) == ["sub"]);
        }
        // With a trailing slash there is no file name at all.
        let slash = PathBuf::from(format!("{}/", target.display()));
        assert!(write_file(&slash, b"x", true).unwrap_err().code == exit::USAGE);
    }

    #[test]
    fn a_group_writable_directory_that_is_not_sticky_is_refused() {
        let dir = private_dir();
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let target = shared.join("out");
        for mode in [0o775, 0o777, 0o770, 0o757] {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = write_file(&target, b"x", false).unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(err.message.contains("can be written by other users"));
            assert!(
                err.message
                    .contains("use a private directory, such as one from `mktemp -d`")
            );
            assert!(err.message.contains(&format!(
                "the directory {}",
                shared.canonicalize().unwrap().display()
            )));
            assert!(names(&shared).is_empty(), "nothing was written");
            assert!(write_file(&target, b"x", true).is_err());
        }
        // Sticky, like /tmp: allowed. Closed to others: allowed.
        for mode in [0o1777, 0o1775, 0o755, 0o750, 0o700] {
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(mode)).unwrap();
            write_file(&target, b"x", true).unwrap();
            assert!(names(&shared) == ["out"]);
            std::fs::remove_file(&target).unwrap();
        }
    }

    #[test]
    fn a_file_that_appears_at_the_last_moment_is_not_overwritten() {
        let dir = private_dir();
        let target = dir.path().join("out");
        let plant = || std::fs::write(dir.path().join("out"), b"raced in").unwrap();
        let err = write_with(&target, b"mine", false, &plant).unwrap_err();
        assert!(err.message.contains("already exists"));
        assert!(std::fs::read(&target).unwrap() == b"raced in");
        assert!(names(dir.path()) == ["out"], "the temporary file is gone");
        // A symlink that appears is just as much a name.
        std::fs::remove_file(&target).unwrap();
        let link = || symlink("/nonexistent-target", dir.path().join("out")).unwrap();
        let err = write_with(&target, b"mine", false, &link).unwrap_err();
        assert!(err.message.contains("already exists"));
        assert!(std::fs::symlink_metadata(&target).unwrap().is_symlink());
        assert!(names(dir.path()) == ["out"]);
    }

    #[test]
    fn a_directory_that_appears_at_the_last_moment_is_refused_with_force() {
        let dir = private_dir();
        let target = dir.path().join("out");
        let plant = || std::fs::create_dir(dir.path().join("out")).unwrap();
        let err = write_with(&target, b"mine", true, &plant).unwrap_err();
        assert!(err.message.contains("it is a directory"));
        assert!(target.is_dir());
        assert!(names(dir.path()) == ["out"], "the temporary file is gone");
    }

    #[test]
    fn a_file_that_appears_at_the_last_moment_is_replaced_with_force() {
        let dir = private_dir();
        let target = dir.path().join("out");
        let plant = || std::fs::write(dir.path().join("out"), b"raced in").unwrap();
        write_with(&target, b"mine", true, &plant).unwrap();
        assert!(std::fs::read(&target).unwrap() == b"mine");
        assert!(names(dir.path()) == ["out"]);
    }

    #[test]
    fn the_temporary_file_is_private_while_it_exists() {
        let dir = private_dir();
        let target = dir.path().join("out");
        let seen = std::cell::RefCell::new(Vec::new());
        let look = || {
            for e in std::fs::read_dir(dir.path()).unwrap() {
                let e = e.unwrap();
                seen.borrow_mut().push((
                    e.file_name().to_string_lossy().into_owned(),
                    e.metadata().unwrap().mode() & 0o7777,
                    std::fs::read(e.path()).unwrap(),
                ));
            }
        };
        write_with(&target, b"content", false, &look).unwrap();
        let seen = seen.into_inner();
        assert!(seen.len() == 1);
        let (name, mode, bytes) = &seen[0];
        assert!(name.starts_with(".seraf-") && name.rsplit('.').next() == Some("tmp"));
        // 16 random bytes as hex.
        assert!(name.len() == ".seraf-".len() + 32 + ".tmp".len());
        assert!(*mode == 0o600 && bytes == b"content");
        assert!(names(dir.path()) == ["out"]);
    }

    #[test]
    fn the_temporary_name_is_random() {
        let a = random_hex().unwrap();
        let b = random_hex().unwrap();
        assert!(a != b && a.len() == 32 && a.bytes().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn an_unwritable_directory_is_an_error_that_leaves_nothing() {
        if geteuid().is_root() {
            return;
        }
        let dir = private_dir();
        let sub = dir.path().join("closed");
        std::fs::create_dir(&sub).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = write_file(&sub.join("out"), b"x", false).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(err.message.contains("nothing was left behind"));
        assert!(err.message.contains("check the free space"));
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(names(&sub).is_empty());
    }

    #[test]
    fn errors_that_mean_no_hard_links_are_told_apart() {
        for e in [
            Errno::EPERM,
            Errno::ENOTSUP,
            Errno::ENOSYS,
            Errno::EMLINK,
            Errno::EXDEV,
        ] {
            assert!(links_unsupported(e));
        }
        for e in [Errno::EEXIST, Errno::ENOSPC, Errno::EACCES, Errno::EIO] {
            assert!(!links_unsupported(e));
        }
        let text = messages::to_file_no_links(Path::new("/mnt/k"), None).message;
        assert!(text.contains("add --force") && text.contains("nothing was written"));
    }

    // ---- The walk, with facts that the tests cannot create ----

    const ME: u32 = 1000;

    enum Entry {
        Dir { uid: u32, mode: u32 },
        Link { uid: u32, target: &'static str },
    }

    /// A small file system of made-up owners.
    struct Fake(HashMap<PathBuf, Entry>);

    impl Fake {
        fn new() -> Self {
            Self(HashMap::new()).dir("/", 0, 0o755)
        }

        fn dir(mut self, path: &str, uid: u32, mode: u32) -> Self {
            self.0.insert(PathBuf::from(path), Entry::Dir { uid, mode });
            self
        }

        fn link(mut self, path: &str, uid: u32, target: &'static str) -> Self {
            self.0
                .insert(PathBuf::from(path), Entry::Link { uid, target });
            self
        }
    }

    impl Fs for Fake {
        fn lstat(&self, path: &Path) -> Result<Facts, Errno> {
            let id = (1, i128::try_from(path.as_os_str().len()).unwrap());
            match self.0.get(path) {
                Some(Entry::Dir { uid, mode }) => Ok(Facts {
                    kind: Kind::Directory,
                    uid: *uid,
                    mode: *mode,
                    id,
                }),
                Some(Entry::Link { uid, .. }) => Ok(Facts {
                    kind: Kind::Symlink,
                    uid: *uid,
                    mode: 0o777,
                    id,
                }),
                None => Err(Errno::ENOENT),
            }
        }

        fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
            match self.0.get(path) {
                Some(Entry::Link { target, .. }) => Ok(PathBuf::from(target)),
                _ => Err(Errno::EINVAL),
            }
        }

        fn set_mode(&self, _: &OwnedFd, _: Mode) -> Result<(), Errno> {
            unreachable!("the walk does not change files")
        }

        fn unlink(&self, _: &OwnedFd, _: &str) -> Result<(), Errno> {
            unreachable!("the walk does not change files")
        }
    }

    fn walk_in(fs: &Fake, euid: u32, dir: &str) -> Result<PathBuf, Stop> {
        let env = Env {
            fs,
            euid,
            cwd: Some(PathBuf::from("/home/me")),
        };
        walk(&env, Path::new(dir)).map(|w| w.path)
    }

    fn fault_at(at: &str, fault: DirectoryFault) -> Stop {
        Stop::Fault {
            at: PathBuf::from(at),
            fault,
        }
    }

    fn home() -> Fake {
        Fake::new()
            .dir("/home", 0, 0o711)
            .dir("/home/me", ME, 0o700)
            .dir("/tmp", 0, 0o1777)
    }

    #[test]
    fn a_directory_of_another_user_is_refused_where_it_is() {
        let fs = home().dir("/home/other", 1001, 0o700);
        assert!(
            walk_in(&fs, ME, "/home/other")
                == Err(fault_at("/home/other", DirectoryFault::OtherOwner(1001)))
        );
        // Also above a directory of this user, and sticky does not help.
        let fs = home().dir("/srv", 1001, 0o1777).dir("/srv/mine", ME, 0o700);
        assert!(
            walk_in(&fs, ME, "/srv/mine")
                == Err(fault_at("/srv", DirectoryFault::OtherOwner(1001)))
        );
        assert!(walk_in(&fs, ME, "/home/me") == Ok(PathBuf::from("/home/me")));
    }

    #[test]
    fn a_symlink_of_another_user_is_refused_where_it_is() {
        let fs =
            home()
                .dir("/home/me/real", ME, 0o700)
                .link("/home/me/link", 1001, "/home/me/real");
        assert!(
            walk_in(&fs, ME, "/home/me/link")
                == Err(fault_at(
                    "/home/me/link",
                    DirectoryFault::LinkOtherOwner(1001)
                ))
        );
        // Its own, or root's, is followed.
        let fs = home()
            .dir("/home/me/real", ME, 0o700)
            .link("/home/me/mine", ME, "/home/me/real")
            .link("/home/me/roots", 0, "real");
        assert!(walk_in(&fs, ME, "/home/me/mine") == Ok(PathBuf::from("/home/me/real")));
        assert!(walk_in(&fs, ME, "/home/me/roots") == Ok(PathBuf::from("/home/me/real")));
    }

    #[test]
    fn a_symlink_of_this_user_to_a_directory_of_another_is_refused_at_the_target() {
        let fs = home()
            .dir("/data", 1001, 0o755)
            .dir("/data/in", ME, 0o700)
            .link("/home/me/link", ME, "/data/in");
        assert!(
            walk_in(&fs, ME, "/home/me/link")
                == Err(fault_at("/data", DirectoryFault::OtherOwner(1001)))
        );
    }

    #[test]
    fn a_shared_ancestor_over_a_private_directory_is_refused() {
        let fs = home()
            .dir("/home/me/shared", ME, 0o777)
            .dir("/home/me/shared/inner", ME, 0o700);
        assert!(
            walk_in(&fs, ME, "/home/me/shared/inner")
                == Err(fault_at("/home/me/shared", DirectoryFault::Shared))
        );
        let fs = home()
            .dir("/home/me/shared", ME, 0o1777)
            .dir("/home/me/shared/inner", ME, 0o700);
        assert!(walk_in(&fs, ME, "/home/me/shared/inner").is_ok());
    }

    #[test]
    fn root_accepts_only_what_root_owns() {
        // A container: root, with a workspace owned by uid 1000.
        let fs = Fake::new()
            .dir("/tmp", 0, 0o1777)
            .dir("/tmp/mk", 0, 0o700)
            .dir("/workspace", 1000, 0o755)
            .dir("/workspace/out", 0, 0o755);
        assert!(
            walk_in(&fs, 0, "/workspace")
                == Err(fault_at("/workspace", DirectoryFault::OtherOwner(1000)))
        );
        assert!(
            walk_in(&fs, 0, "/workspace/out")
                == Err(fault_at("/workspace", DirectoryFault::OtherOwner(1000))),
            "the error names the workspace, not the root-made subdirectory"
        );
        assert!(walk_in(&fs, 0, "/tmp") == Ok(PathBuf::from("/tmp")));
        assert!(walk_in(&fs, 0, "/tmp/mk") == Ok(PathBuf::from("/tmp/mk")));
        // The same tree for the user who owns the workspace: fine.
        assert!(walk_in(&fs, 1000, "/workspace/out").is_ok());
    }

    #[test]
    fn the_refusal_names_the_exact_directory_or_symlink_and_the_way_out() {
        let at = Path::new("/workspace");
        let shown = Path::new("/workspace/out/key");
        let m = Stop::Fault {
            at: at.to_owned(),
            fault: DirectoryFault::OtherOwner(1000),
        }
        .into_failure(shown, Path::new("/workspace/out"))
        .message;
        assert!(
            m == "cannot write /workspace/out/key: the directory /workspace belongs to another user (uid 1000), who could swap the file: use a private directory, such as one from `mktemp -d`"
        );
        let m = Stop::Fault {
            at: PathBuf::from("/home/me/link"),
            fault: DirectoryFault::LinkOtherOwner(7),
        }
        .into_failure(shown, Path::new("/workspace/out"))
        .message;
        assert!(m.contains("the symlink /home/me/link belongs to another user (uid 7)"));
        assert!(m.ends_with("use a private directory, such as one from `mktemp -d`"));
    }

    #[test]
    fn dot_and_dot_dot_work_like_the_kernel_also_after_a_symlink() {
        let fs = home()
            .dir("/home/me/a", ME, 0o700)
            .dir("/home/me/a/b", ME, 0o700)
            .dir("/home/me/a/z", ME, 0o700)
            .link("/home/me/ln", ME, "a/b");
        assert!(walk_in(&fs, ME, "/home/me/./a//b/..") == Ok(PathBuf::from("/home/me/a")));
        // `..` after a symlink is the parent of its target, not of the link.
        assert!(walk_in(&fs, ME, "/home/me/ln/../z") == Ok(PathBuf::from("/home/me/a/z")));
        // Above the root there is the root.
        assert!(walk_in(&fs, ME, "/../..") == Ok(PathBuf::from("/")));
        // A relative path starts in the current directory.
        assert!(walk_in(&fs, ME, "a/b") == Ok(PathBuf::from("/home/me/a/b")));
        assert!(walk_in(&fs, ME, ".") == Ok(PathBuf::from("/home/me")));
        assert!(walk_in(&fs, ME, "../..") == Ok(PathBuf::from("/")));
        // A missing component and a component that is a link to nothing.
        assert!(walk_in(&fs, ME, "/home/me/none/x") == Err(Stop::Io(Errno::ENOENT)));
    }

    #[test]
    fn a_symlink_loop_and_a_long_chain_are_refused() {
        let fs = home()
            .link("/home/me/a", ME, "b")
            .link("/home/me/b", ME, "a");
        assert!(walk_in(&fs, ME, "/home/me/a") == Err(Stop::Io(Errno::ELOOP)));
        // 40 links are followed, the 41st is not.
        let names: Vec<String> = (0..=41).map(|i| format!("/home/me/l{i}")).collect();
        let mut fs = home().dir("/home/me/end", ME, 0o700);
        for i in 0..41 {
            let target: &'static str = if i == 40 {
                "/home/me/end"
            } else {
                Box::leak(names[i + 1].clone().into_boxed_str())
            };
            fs = fs.link(&names[i], ME, target);
        }
        assert!(walk_in(&fs, ME, "/home/me/l1") == Ok(PathBuf::from("/home/me/end")));
        assert!(walk_in(&fs, ME, "/home/me/l0") == Err(Stop::Io(Errno::ELOOP)));
    }

    #[test]
    fn a_file_in_the_way_is_not_a_directory() {
        let mut fs = home();
        fs.0.insert(
            PathBuf::from("/home/me/f"),
            Entry::Link {
                uid: ME,
                target: "/etc",
            },
        );
        assert!(walk_in(&fs, ME, "/home/me/f/x") == Err(Stop::Io(Errno::ENOENT)));
    }

    // ---- The same, on the real file system ----

    fn refusal(path: &Path) -> String {
        write_file(path, b"x", false).unwrap_err().message
    }

    #[test]
    fn an_ancestor_that_others_can_write_is_refused_above_a_private_directory() {
        let dir = private_dir();
        let shared = dir.path().join("shared");
        let inner = shared.join("inner");
        mkdir(&inner, 0o700);
        mkdir(&shared, 0o777);
        // The refusal names the directory as the walk resolved it.
        let shared_real = shared.canonicalize().unwrap();
        let message = refusal(&inner.join("out"));
        assert!(message.contains(&format!(
            "the directory {} can be written by other users",
            shared_real.display()
        )));
        assert!(names(&inner).is_empty());
        // Through a symlink to it as well: the target's ancestors count.
        let link = dir.path().join("link");
        symlink(&inner, &link).unwrap();
        let message = refusal(&link.join("out"));
        assert!(message.contains(&format!(
            "the directory {} can be written by other users",
            shared_real.display()
        )));
        assert!(names(&inner).is_empty());
        // Sticky makes it acceptable.
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        write_file(&link.join("out"), b"x", false).unwrap();
        assert!(names(&inner) == ["out"]);
    }

    #[test]
    fn real_symlinks_are_followed_with_dot_dot_relative_to_the_target() {
        let dir = private_dir();
        let deep = dir.path().join("sub/deep");
        mkdir(&deep, 0o700);
        mkdir(&dir.path().join("sub"), 0o700);
        symlink(&deep, dir.path().join("link")).unwrap();
        write_file(&dir.path().join("link/../out"), b"x", false).unwrap();
        assert!(names(&dir.path().join("sub")) == ["deep", "out"]);
        assert!(!names(dir.path()).contains(&"out".to_owned()));
        // A relative symlink, and a path with `.`.
        symlink("sub/deep", dir.path().join("rel")).unwrap();
        write_file(&dir.path().join("./rel/./k"), b"x", false).unwrap();
        assert!(names(&deep) == ["k"]);
    }

    #[test]
    fn a_real_symlink_loop_is_an_error_that_writes_nothing() {
        let dir = private_dir();
        symlink("b", dir.path().join("a")).unwrap();
        symlink("a", dir.path().join("b")).unwrap();
        let err = write_file(&dir.path().join("a/out"), b"x", false).unwrap_err();
        assert!(err.message.contains("cannot open the directory"));
        assert!(err.message.to_lowercase().contains("symbolic links"));
        assert!(names(dir.path()) == ["a", "b"]);
    }

    #[test]
    fn a_relative_path_is_made_absolute_from_the_current_directory() {
        let dir = private_dir();
        mkdir(&dir.path().join("sub"), 0o700);
        let env = Env {
            fs: &Real,
            euid: geteuid().as_raw(),
            cwd: Some(dir.path().to_owned()),
        };
        write_in(&env, Path::new("sub/out"), b"x", false, &|| {}).unwrap();
        write_in(&env, Path::new("top"), b"x", false, &|| {}).unwrap();
        write_in(&env, Path::new("sub/../up"), b"x", false, &|| {}).unwrap();
        assert!(names(dir.path()) == ["sub", "top", "up"]);
        assert!(names(&dir.path().join("sub")) == ["out"]);
        // Without a readable current directory, a relative path cannot be walked.
        let lost = Env { cwd: None, ..env };
        assert!(write_in(&lost, Path::new("sub/out2"), b"x", false, &|| {}).is_err());
        // An absolute one does not need it.
        write_in(&lost, &dir.path().join("abs"), b"x", false, &|| {}).unwrap();
    }

    #[test]
    fn an_ancestor_that_cannot_be_read_but_can_be_searched_works() {
        if geteuid().is_root() {
            return;
        }
        let dir = private_dir();
        let closed = dir.path().join("closed");
        let inner = closed.join("inner");
        mkdir(&inner, 0o700);
        mkdir(&closed, 0o711);
        write_file(&inner.join("out"), b"x", false).unwrap();
        assert!(names(&inner) == ["out"]);
    }

    #[test]
    fn tmp_and_a_directory_from_mktemp_work() {
        // On macOS /tmp and /var are root-owned symlinks.
        let tmp = PathBuf::from(format!("/tmp/seraf-tofile-test-{}", random_hex().unwrap()));
        write_file(&tmp, b"x", false).unwrap();
        assert!(mode_of(&tmp) == 0o600);
        std::fs::remove_file(&tmp).unwrap();
        let made = std::process::Command::new("mktemp")
            .arg("-d")
            .output()
            .unwrap();
        assert!(made.status.success());
        let dir = PathBuf::from(String::from_utf8(made.stdout).unwrap().trim_end());
        let out = dir.join("out");
        let result = write_file(&out, b"x", false);
        let content = std::fs::read(&out);
        let _ = std::fs::remove_dir_all(&dir);
        result.unwrap();
        assert!(content.unwrap() == b"x");
    }

    /// Root in a container whose workspace belongs to another uid. Only where the test runs
    /// as root on Linux; elsewhere it says that it did not run.
    #[test]
    fn root_refuses_a_workspace_of_another_uid_and_still_uses_tmp() {
        if !(cfg!(target_os = "linux") && geteuid().is_root()) {
            eprintln!("skipped: needs root on Linux (run the tests in a container)");
            return;
        }
        let made = std::process::Command::new("mktemp")
            .arg("-d")
            .output()
            .unwrap();
        let base = PathBuf::from(String::from_utf8(made.stdout).unwrap().trim_end());
        let workspace = base.join("workspace");
        let sub = workspace.join("out");
        mkdir(&sub, 0o755);
        mkdir(&workspace, 0o755);
        std::os::unix::fs::chown(&workspace, Some(1000), Some(1000)).unwrap();
        for target in [workspace.join("key"), sub.join("key")] {
            let message = refusal(&target);
            assert!(
                message.contains(&format!(
                    "the directory {} belongs to another user (uid 1000)",
                    workspace.display()
                )),
                "{message}"
            );
            assert!(names(&workspace) == ["out"] && names(&sub).is_empty());
        }
        std::os::unix::fs::chown(&workspace, Some(0), Some(0)).unwrap();
        write_file(&sub.join("key"), b"x", false).unwrap();
        let _ = std::fs::remove_dir_all(&base);
    }

    // ---- The mode of the file, and what is left on a failure ----

    /// The real file system, with the faults of the test.
    struct Faulty {
        /// The mode that the file system gives instead of the one asked for.
        mode: Option<u32>,
        /// The removal of a temporary file fails.
        unlink_fails: bool,
    }

    impl Fs for Faulty {
        fn lstat(&self, path: &Path) -> Result<Facts, Errno> {
            Real.lstat(path)
        }

        fn readlink(&self, path: &Path) -> Result<PathBuf, Errno> {
            Real.readlink(path)
        }

        #[allow(
            clippy::useless_conversion,
            reason = "mode bits are u16 on macOS and u32 on Linux"
        )]
        fn set_mode(&self, file: &OwnedFd, mode: Mode) -> Result<(), Errno> {
            match self.mode {
                Some(bits) => fchmod(file, Mode::from_bits_truncate(bits.try_into().unwrap())),
                None => Real.set_mode(file, mode),
            }
        }

        fn unlink(&self, dir: &OwnedFd, name: &str) -> Result<(), Errno> {
            if self.unlink_fails {
                Err(Errno::EACCES)
            } else {
                Real.unlink(dir, name)
            }
        }
    }

    fn faulty(fs: &Faulty) -> Env<'_> {
        Env {
            fs,
            euid: geteuid().as_raw(),
            cwd: std::env::current_dir().ok(),
        }
    }

    #[test]
    fn a_file_system_that_does_not_keep_mode_0600_is_refused_before_any_content_is_written() {
        let dir = private_dir();
        let target = dir.path().join("out");
        for bits in [0o644, 0o640, 0o604, 0o666] {
            let fs = Faulty {
                mode: Some(bits),
                unlink_fails: false,
            };
            let seen = std::cell::RefCell::new(None);
            let look = || {
                *seen.borrow_mut() = Some(0);
            };
            let err = write_in(&faulty(&fs), &target, b"the value", false, &look).unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(
                err.message
                    .contains(&format!("gave the new file mode {bits:04o} and not 0600")),
                "{}",
                err.message
            );
            assert!(err.message.contains("nothing was written"));
            assert!(
                err.message.contains(
                    "use a directory on another file system, such as one from `mktemp -d`"
                )
            );
            assert!(!err.message.contains("the value"));
            assert!(seen.borrow().is_none(), "the move was reached");
            assert!(
                names(dir.path()).is_empty(),
                "the empty temporary file was removed"
            );
        }
        // Owner-only modes pass, and the notice shows the real one.
        let fs = Faulty {
            mode: Some(0o400),
            unlink_fails: false,
        };
        let outcome = write_in(&faulty(&fs), &target, b"v", false, &|| {}).unwrap();
        assert!(outcome.mode == 0o400);
        let outcome = write_file(&dir.path().join("plain"), b"v", false).unwrap();
        assert!(outcome.mode == 0o600);
    }

    #[test]
    fn a_file_that_belongs_to_another_user_is_refused_before_any_content_is_written() {
        let dir = private_dir();
        let path = dir.path().join("t");
        let file = File::create(&path).unwrap();
        let mine = geteuid().as_raw();
        let fd = OwnedFd::from(file.try_clone().unwrap());
        let err = fill(&Real, mine + 1, fd, b"the value").unwrap_err();
        assert!(matches!(err, Cause::Owner(uid) if uid == mine), "{err:?}");
        assert!(std::fs::read(&path).unwrap().is_empty());
        assert!(fill(&Real, mine, OwnedFd::from(file), b"the value").is_ok());
        assert!(std::fs::read(&path).unwrap() == b"the value");
    }

    #[test]
    fn a_leftover_file_is_named_in_full_under_a_long_path() {
        let long = Path::new("/w").join("d".repeat(200)).join("e".repeat(200));
        let temp = long.join("f".repeat(200)).join(".seraf-0123.tmp");
        let why = io::Error::from_raw_os_error(13);
        let left = Leftover {
            file: &temp,
            why: &why,
        };
        let target = Path::new("/w/key");
        for text in [
            messages::to_file_temp_left(target, &temp),
            messages::to_file_io(target, &why, Some(&left)).message,
            messages::to_file_owner(target, 7, Some(&left)).message,
        ] {
            assert!(text.contains("/.seraf-0123.tmp"), "{text}");
        }
    }

    #[test]
    fn a_failed_removal_names_the_leftover_file_and_its_directory() {
        let dir = private_dir();
        let target = dir.path().join("out");
        let fs = Faulty {
            mode: Some(0o644),
            unlink_fails: true,
        };
        let err = write_in(&faulty(&fs), &target, b"v", false, &|| {}).unwrap_err();
        let left = names(dir.path());
        assert!(
            left.len() == 1 && left[0].starts_with(".seraf-"),
            "the file is there"
        );
        let full = dir.path().canonicalize().unwrap().join(&left[0]);
        assert!(
            err.message.contains(&format!(
                "the empty temporary file {} could not be removed",
                full.display()
            )),
            "{}",
            err.message
        );
        assert!(
            err.message
                .contains("nothing was written; the empty temporary file")
        );
        assert!(!err.message.contains("may contain the value"));
        assert!(
            err.message
                .ends_with("use a directory on another file system, such as one from `mktemp -d`")
        );
        assert!(err.message.contains(": delete it, then use"));
        // The same on every other way to fail after the file exists.
        std::fs::remove_file(dir.path().join(&left[0])).unwrap();
        std::fs::write(&target, b"old").unwrap();
        let fs = Faulty {
            mode: None,
            unlink_fails: true,
        };
        let err = write_in(&faulty(&fs), &target, b"v", false, &|| {}).unwrap_err();
        // Without --force the file exists before anything is made: no temporary file.
        assert!(err.message.contains("already exists") && !err.message.contains("temporary"));
        let plant = || std::fs::write(dir.path().join("out"), b"raced").unwrap();
        std::fs::remove_file(&target).unwrap();
        let err = write_in(&faulty(&fs), &target, b"v", false, &plant).unwrap_err();
        assert!(err.message.contains("already exists and was not changed"));
        assert!(
            err.message.contains("could not be removed") && err.message.ends_with(": delete it")
        );
        assert!(err.message.contains("may contain the value"));
        assert!(!err.message.contains("nothing was left behind"));
        let left: Vec<String> = names(dir.path())
            .into_iter()
            .filter(|n| n.starts_with('.'))
            .collect();
        assert!(
            left.len() == 1,
            "the temporary file is reported as left: {left:?}"
        );
    }

    #[test]
    fn a_removal_that_works_says_nothing_was_left_and_a_directory_that_is_not_writable_too() {
        let dir = private_dir();
        let target = dir.path().join("out");
        let fs = Faulty {
            mode: Some(0o644),
            unlink_fails: false,
        };
        let err = write_in(&faulty(&fs), &target, b"v", false, &|| {}).unwrap_err();
        assert!(
            err.message.contains("nothing was written")
                && !err.message.contains("could not be removed")
        );
        assert!(names(dir.path()).is_empty());
        // An I/O error after the file exists: the temporary file is gone and the text says so.
        let err = messages::to_file_io(&target, &io::Error::from_raw_os_error(28), None);
        assert!(err.message.contains("nothing was left behind"));
    }
}
