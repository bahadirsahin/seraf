//! The peer of a connection on the UI socket (`SO_PEERCRED`).

/// Who connected. [`crate::serve`] reads the uid with `UnixStream::peer_cred` and puts this
/// into the request extensions as `ConnectInfo<PeerInfo>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    /// The peer's uid.
    pub uid: Option<u32>,
}
