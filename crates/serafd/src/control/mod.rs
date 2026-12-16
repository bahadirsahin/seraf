//! The control socket: protocol, peer checks, server and client.

mod access;
pub mod client;
pub mod peer;
pub mod protocol;
pub mod records;
pub mod server;
mod vars;

pub use client::{ClientError, Timeouts, call, call_with};
pub use peer::{PeerCred, is_authorized, own_euid, peer_cred};
pub use protocol::{
    ProtocolError, Request, Response, Secret, Selector, Status, VarEntry, WireRecovery, WireState,
};
pub use server::{ControlServer, ServeError};
