//! The UI socket: the directory check, bind and `chmod`, and the user-namespace check.
//!
//! The host creates the directory (mode 2710, group of the tunnel accounts); serafd never
//! does. A directory serafd made itself would be in the container's `/run` tmpfs, and the
//! tunnel accounts on the host could not reach it.

use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;

use tracing::warn;

use crate::control::ServeError;
use crate::control::server::clear_stale_socket;

/// The mode the socket gets: serafd and the directory's group, nobody else.
pub const SOCKET_MODE: u32 = 0o660;

const SETGID: u32 = 0o2000;
const GROUP_WRITE: u32 = 0o020;
const OTHERS: u32 = 0o007;

fn refuse(msg: String) -> ServeError {
    ServeError::UiSocket(msg)
}

/// The directory a socket path lives in.
fn parent_of(socket: &Path) -> &Path {
    match socket.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Checks the socket's directory, without following a symlink: a real directory owned by
/// `euid` with the setgid bit, no group write and nothing for others (2710; 2750 passes too).
///
/// # Errors
///
/// [`ServeError::UiSocket`] with the command to run on the host.
pub fn check_dir(socket: &Path, euid: u32) -> Result<(), ServeError> {
    let dir = parent_of(socket);
    let shown = dir.display();
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(refuse(format!(
                "{shown} does not exist, and serafd does not create it: the host does. \
                 On the host run `install -d -m 2710 -o {euid} -g <tunnel group> {shown}` \
                 and mount it into the container (`--mount type=bind,source={shown},target={shown}`)"
            )));
        }
        Err(e) => return Err(refuse(format!("cannot look at {shown}: {e}"))),
    };
    if !meta.is_dir() {
        return Err(refuse(format!(
            "{shown} is not a real directory (a symlink is refused too). \
             Replace it on the host with `install -d -m 2710 -o {euid} -g <tunnel group> {shown}`"
        )));
    }
    if meta.uid() != euid {
        return Err(refuse(format!(
            "{shown} is owned by uid {}, not by serafd's uid {euid}. On the host run `chown {euid} {shown}`",
            meta.uid()
        )));
    }
    let mode = meta.mode() & 0o7777;
    if mode & SETGID == 0 {
        return Err(refuse(format!(
            "{shown} has mode {mode:04o} without the setgid bit, so the socket would not get the \
             tunnel group. On the host run `chmod 2710 {shown}`"
        )));
    }
    if mode & GROUP_WRITE != 0 || mode & OTHERS != 0 {
        return Err(refuse(format!(
            "{shown} has mode {mode:04o}: it must have no group write and nothing for others. \
             On the host run `chmod 2710 {shown}`"
        )));
    }
    Ok(())
}

/// Replaces a stale socket, binds, sets mode 0660 and returns a non-blocking listener.
///
/// Under serafd's umask 077 the socket is owner-only until the `chmod`. Its group comes from
/// the setgid directory, so neither `chown` nor a capability is needed.
///
/// # Errors
///
/// [`ServeError::SocketInUse`] and [`ServeError::SocketPathOccupied`] as for the control
/// socket, or an I/O error.
pub fn bind(socket: &Path) -> Result<UnixListener, ServeError> {
    clear_stale_socket(socket)?;
    let listener = UnixListener::bind(socket)?;
    fs::set_permissions(socket, Permissions::from_mode(SOCKET_MODE))?;
    listener.set_nonblocking(true)?;
    let gid = fs::symlink_metadata(socket)?.gid();
    if gid == nix::unistd::getegid().as_raw() {
        warn!(
            socket = %socket.display(),
            "the UI socket has serafd's own group, so tunnel accounts cannot connect; \
             give the directory the tunnel group and the setgid bit"
        );
    }
    Ok(listener)
}

/// Whether a `uid_map` maps every id to itself (the host's, or a container without a user
/// namespace). An empty or unreadable map counts as identity: there is nothing to warn about.
#[must_use]
pub fn uid_map_is_identity(text: &str) -> bool {
    text.lines().filter(|l| !l.trim().is_empty()).all(|line| {
        let mut f = line.split_whitespace().map(str::parse::<u64>);
        matches!((f.next(), f.next(), f.next(), f.next()),
            (Some(Ok(inside)), Some(Ok(outside)), Some(Ok(_)), None) if inside == outside)
    })
}

/// Whether this process runs in a remapped user namespace (`/proc/self/uid_map` is not the
/// identity). Where `/proc` has no such file (not Linux), it is not.
#[must_use]
pub fn userns_remapped() -> bool {
    fs::read_to_string("/proc/self/uid_map").is_ok_and(|t| !uid_map_is_identity(&t))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{FileTypeExt, symlink};

    use super::*;

    fn own() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn dir_with_mode(mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("ui");
        fs::create_dir(&d).unwrap();
        nix::unistd::chown(&d, None, Some(nix::unistd::getegid())).unwrap();
        fs::set_permissions(&d, Permissions::from_mode(mode)).unwrap();
        (t, d)
    }

    fn msg(r: Result<(), ServeError>) -> String {
        r.unwrap_err().to_string()
    }

    #[test]
    fn accepts_2710_and_2750() {
        for mode in [0o2710, 0o2750] {
            let (_t, d) = dir_with_mode(mode);
            assert_ne!(fs::metadata(&d).unwrap().mode() & SETGID, 0);
            check_dir(&d.join("ui.sock"), own()).unwrap();
        }
    }

    #[test]
    fn a_missing_directory_is_not_created_and_the_message_has_the_install_command() {
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("missing").join("ui.sock");
        let m = msg(check_dir(&sock, own()));
        assert!(m.contains("install -d -m 2710"), "{m}");
        assert!(m.contains("does not create it"), "{m}");
        assert!(!t.path().join("missing").exists());
    }

    #[test]
    fn a_symlink_is_refused_even_to_a_good_directory() {
        let (t, d) = dir_with_mode(0o2710);
        let link = t.path().join("link");
        symlink(&d, &link).unwrap();
        let m = msg(check_dir(&link.join("ui.sock"), own()));
        assert!(m.contains("not a real directory"), "{m}");
    }

    #[test]
    fn a_foreign_owner_is_refused() {
        let (_t, d) = dir_with_mode(0o2710);
        let m = msg(check_dir(&d.join("ui.sock"), own().wrapping_add(1)));
        assert!(m.contains("is owned by uid"), "{m}");
    }

    #[test]
    fn group_write_other_access_and_a_missing_setgid_bit_are_each_refused() {
        for (mode, needle) in [
            (0o0710, "setgid"),
            (0o2770, "no group write"),
            (0o2711, "nothing for others"),
            (0o2717, "nothing for others"),
            (0o2755, "nothing for others"),
            (0o0700, "setgid"),
        ] {
            let (_t, d) = dir_with_mode(mode);
            let m = msg(check_dir(&d.join("ui.sock"), own()));
            assert!(
                m.contains(needle) && m.contains("chmod 2710"),
                "{mode:o}: {m}"
            );
        }
    }

    #[test]
    fn bind_sets_mode_0660_replaces_a_stale_socket_and_refuses_the_rest() {
        let t = tempfile::tempdir().unwrap();
        let sock = t.path().join("ui.sock");
        // A leftover socket from a crashed daemon is replaced.
        drop(UnixListener::bind(&sock).unwrap());
        let l = bind(&sock).unwrap();
        let meta = fs::symlink_metadata(&sock).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.mode() & 0o7777, SOCKET_MODE);
        // A live socket is refused.
        assert!(matches!(bind(&sock), Err(ServeError::SocketInUse(_))));
        drop(l);
        // A regular file is refused and left alone.
        let file = t.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(matches!(
            bind(&file),
            Err(ServeError::SocketPathOccupied(_))
        ));
        assert_eq!(fs::read(&file).unwrap(), b"x");
    }

    #[test]
    fn the_uid_map_parser() {
        assert!(uid_map_is_identity("         0          0 4294967295\n"));
        assert!(uid_map_is_identity("0 0 1000\n1000 1000 1\n"));
        assert!(uid_map_is_identity(""));
        assert!(!uid_map_is_identity("         0       1000          1\n"));
        assert!(!uid_map_is_identity("0 0 1\n1 100000 65536\n"));
        // Anything unparsable is not trusted to be the identity.
        assert!(!uid_map_is_identity("zero zero one\n"));
        assert!(!uid_map_is_identity("0 0\n"));
        assert!(!uid_map_is_identity("0 0 1 extra\n"));
    }
}
