//! The control socket: protocol, peer checks, server and client.

mod access;
pub mod client;
pub mod peer;
pub mod protocol;
pub mod records;
pub mod server;
mod users;
mod vars;

pub use client::{ClientError, Timeouts, call, call_with};
pub use peer::{PeerCred, is_authorized, own_euid, peer_cred};
pub use protocol::{
    ProtocolError, Request, Response, Secret, Selector, Status, VarEntry, WireRecovery, WireState,
};
pub use server::{ControlServer, ServeError};
pub use users::{
    EXPIRES_MESSAGE, NO_ADMIN_LEFT, TempPasswordReply, UserAdmin, UserEntry, decode_users,
    encode_users,
};
