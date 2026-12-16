//! The control socket: protocol, peer checks, server and client.

pub mod client;
pub mod peer;
pub mod protocol;
pub mod server;

pub use client::{ClientError, Timeouts, call, call_with};
pub use peer::{PeerCred, is_authorized, own_euid, peer_cred};
pub use protocol::{ProtocolError, Request, Response, Secret, Status, WireRecovery, WireState};
pub use server::{ControlServer, ServeError};
