//! Who may have written the files `seraf` trusts.
//!
//! `ca.pem` says whom to trust and `client.toml` says where to connect, so a file that
//! another user could have changed is as dangerous as a leaked key. Every file and the
//! directory itself are therefore checked on the open descriptor (not on the path, so
//! nothing can be swapped in between): they must be owned by the effective user or by
//! root, and neither the group nor others may write them. Opening is non-blocking and
//! only a regular file is accepted, so a FIFO cannot hang a job.
//!
//! `credentials.pem` has the stricter rule of [`crate::credentials`]: only the effective
//! user may own it and nobody else may read it.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use nix::fcntl::OFlag;

use crate::exit::Failure;
use crate::messages;

/// The largest file `seraf` reads from its directory.
pub const MAX_FILE_BYTES: u64 = 1 << 20;

/// What a path must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
}

/// The rule on plain numbers: the owner is `euid` or root, and the group and others
/// cannot write.
///
/// # Errors
///
/// A refusal that names the fix: another owner, then a mode that lets others write.
pub fn check_trusted(owner: u32, mode: u32, euid: u32, path: &Path) -> Result<(), Failure> {
    if owner != euid && owner != 0 {
        return Err(messages::owned_by_stranger(path, owner));
    }
    if mode & 0o022 != 0 {
        return Err(messages::writable_by_others(path));
    }
    Ok(())
}

/// Checks the open `file`: its type, its owner and its mode.
///
/// # Errors
///
/// A refusal that says what to do, or the error of reading its metadata.
pub fn check_open(file: &File, path: &Path, kind: Kind) -> Result<(), Failure> {
    let meta = file
        .metadata()
        .map_err(|e| messages::cannot_read(path, &e))?;
    let right_type = match kind {
        Kind::File => meta.file_type().is_file(),
        Kind::Dir => meta.file_type().is_dir(),
    };
    if !right_type {
        return Err(messages::wrong_file_type(path, kind == Kind::Dir));
    }
    check_trusted(
        meta.uid(),
        meta.mode(),
        nix::unistd::geteuid().as_raw(),
        path,
    )
}

/// Opens a file that must be trusted. `None` if there is no such file.
///
/// # Errors
///
/// The refusals of [`check_open`] or an I/O error.
pub fn open_trusted(path: &Path) -> Result<Option<File>, Failure> {
    let file = match open_nonblocking(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(messages::cannot_read(path, &e)),
    };
    check_open(&file, path, Kind::File)?;
    Ok(Some(file))
}

/// Opens without ever blocking (a FIFO would otherwise wait for a writer).
///
/// # Errors
///
/// The I/O error.
pub fn open_nonblocking(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlag::O_NONBLOCK.bits())
        .open(path)
}

/// Checks the configuration directory itself.
///
/// # Errors
///
/// C1 if it does not exist, otherwise the refusals of [`check_open`].
pub fn check_dir(dir: &Path) -> Result<(), Failure> {
    match open_nonblocking(dir) {
        Ok(handle) => check_open(&handle, dir, Kind::Dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(messages::not_enrolled(dir)),
        Err(e) => Err(messages::cannot_read(dir, &e)),
    }
}

/// Reads an open file of at most 1 MiB.
///
/// # Errors
///
/// The I/O error, or `InvalidData` for a larger file.
pub fn read_small(mut file: File) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    (&mut file).take(MAX_FILE_BYTES + 1).read_to_end(&mut out)?;
    if out.len() as u64 > MAX_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the file is larger than 1 MiB",
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::exit;

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    // Test 61: the rule, on numbers.
    #[test]
    fn owner_and_mode_rule() {
        let p = Path::new("/c/ca.pem");
        assert!(check_trusted(1000, 0o100_644, 1000, p).is_ok());
        assert!(
            check_trusted(0, 0o100_644, 1000, p).is_ok(),
            "root may own it"
        );
        assert!(check_trusted(1000, 0o100_600, 1000, p).is_ok());
        for mode in [
            0o100_664, 0o100_646, 0o100_666, 0o100_620, 0o100_602, 0o040_777,
        ] {
            let err = check_trusted(1000, mode, 1000, p).unwrap_err();
            assert!(err.code == exit::ERROR);
            assert!(err.message.contains("can be changed by other users"));
            assert!(err.message.contains("chmod go-w /c/ca.pem"));
        }
        let err = check_trusted(1234, 0o100_644, 1000, p).unwrap_err();
        assert!(err.code == exit::ERROR);
        assert!(
            err.message
                .contains("belongs to uid 1234, who is neither you nor root")
        );
        assert!(err.message.contains("chown"));
        // The owner is judged before the mode.
        assert!(
            check_trusted(1234, 0o100_666, 1000, p)
                .unwrap_err()
                .message
                .contains("uid 1234")
        );
    }

    #[test]
    fn files_that_others_can_write_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ca.pem");
        std::fs::write(&path, "x").unwrap();
        chmod(&path, 0o644);
        assert!(open_trusted(&path).unwrap().is_some());
        for mode in [0o664, 0o646, 0o666] {
            chmod(&path, mode);
            let err = open_trusted(&path).unwrap_err();
            assert!(err.message.contains("can be changed by other users"));
        }
    }

    #[test]
    fn a_missing_file_is_none_and_a_missing_directory_is_not_enrolled() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(open_trusted(&tmp.path().join("nope")).unwrap().is_none());
        let err = check_dir(&tmp.path().join("nope")).unwrap_err();
        assert!(err.code == exit::DENIED);
    }

    #[test]
    fn the_directory_is_checked_too() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("seraf");
        std::fs::create_dir(&dir).unwrap();
        chmod(&dir, 0o700);
        assert!(check_dir(&dir).is_ok());
        chmod(&dir, 0o755);
        assert!(check_dir(&dir).is_ok());
        chmod(&dir, 0o775);
        let err = check_dir(&dir).unwrap_err();
        assert!(err.message.contains("can be changed by other users"));
        chmod(&dir, 0o777);
        assert!(check_dir(&dir).is_err());
        // A file is not a directory.
        let file = tmp.path().join("f");
        std::fs::write(&file, "x").unwrap();
        let err = check_dir(&file).unwrap_err();
        assert!(err.message.contains("is not a directory"));
    }

    #[test]
    fn a_fifo_is_refused_and_does_not_hang() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("ca.pem");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let start = std::time::Instant::now();
        let err = open_trusted(&path).unwrap_err();
        assert!(err.message.contains("is not a regular file"));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn large_files_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("big");
        std::fs::write(
            &path,
            vec![b'a'; usize::try_from(MAX_FILE_BYTES + 1).unwrap()],
        )
        .unwrap();
        assert!(read_small(File::open(&path).unwrap()).is_err());
        std::fs::write(&path, vec![b'a'; usize::try_from(MAX_FILE_BYTES).unwrap()]).unwrap();
        assert!(read_small(File::open(&path).unwrap()).is_ok());
    }
}
