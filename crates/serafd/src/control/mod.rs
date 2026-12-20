//! The control socket: protocol, peer checks, server and client.

mod access;
mod ca_replace;
mod ca_rollover;
pub mod cas;
pub mod client;
mod notes;
pub mod peer;
pub mod protocol;
pub mod records;
pub mod rows_removal;
pub mod server;
mod users;
mod vars;
pub mod webhook;

/// Token issuance, shared by the control socket and the admin UI: one implementation only.
#[cfg_attr(
    not(feature = "ui"),
    allow(
        unused_imports,
        reason = "only the admin UI (feature `ui`) calls it besides the socket's own dispatch"
    )
)]
pub(crate) use access::{Reply as AccessReply, token_create};
pub use client::{ClientError, Timeouts, call, call_with};
pub use peer::{PeerCred, is_authorized, own_euid, peer_cred};
pub use protocol::{
    NoteAction, NoteBody, ProtocolError, Request, Response, Secret, Selector, Status, VarEntry,
    VarLifecycle, VarListing, WebhookRequest, WireRecovery, WireState,
};
pub use server::{ControlServer, ServeError};
pub use users::{
    EXPIRES_MESSAGE, NO_ADMIN_LEFT, TempPasswordReply, UserAdmin, UserEntry, decode_users,
    encode_users,
};
