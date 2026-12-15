//! Who is on the other end of a Unix socket.

use std::io;
use std::os::unix::net::UnixStream;

/// The peer's credentials as reported by the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    /// The peer's effective user id.
    pub uid: u32,
    /// The peer's process id, where the platform reports it.
    pub pid: Option<i32>,
}

/// Reads the peer credentials (`SO_PEERCRED` on Linux, `getpeereid` elsewhere).
///
/// # Errors
///
/// Fails if the kernel cannot report them.
pub fn peer_cred(stream: &UnixStream) -> io::Result<PeerCred> {
    #[cfg(target_os = "linux")]
    {
        let cred = nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
            .map_err(io::Error::from)?;
        Ok(PeerCred {
            uid: cred.uid(),
            pid: Some(cred.pid()),
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (uid, _gid) = nix::unistd::getpeereid(stream).map_err(io::Error::from)?;
        Ok(PeerCred {
            uid: uid.as_raw(),
            pid: None,
        })
    }
}

/// This process's effective user id.
#[must_use]
pub fn own_euid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Only the daemon's own user may talk to it. Root is not special.
#[must_use]
pub const fn is_authorized(peer: &PeerCred, own_euid: u32) -> bool {
    peer.uid == own_euid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_uid_passes_other_uids_fail() {
        let peer = |uid| PeerCred { uid, pid: None };
        assert!(is_authorized(&peer(1000), 1000));
        assert!(!is_authorized(&peer(1001), 1000));
        assert!(!is_authorized(&peer(0), 1000));
        assert!(is_authorized(&peer(0), 0));
    }

    #[test]
    fn socketpair_peer_is_ourselves() {
        let (a, _b) = UnixStream::pair().unwrap();
        let cred = peer_cred(&a).unwrap();
        assert!(is_authorized(&cred, own_euid()));
    }
}
