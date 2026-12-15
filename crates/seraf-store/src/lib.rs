//! Seraf's encrypted store: key hierarchy, sealing and the SQLite database layer.
//!
//! See ADR 0014 for the design and the normative byte formats. This crate is
//! used only by the server (`serafd`); the runner CLI never links it.

#[allow(
    dead_code,
    reason = "used by the variable operations added in a later change"
)]
mod aad;
#[allow(
    dead_code,
    reason = "used by the variable operations added in a later change"
)]
mod crypto;
mod db;
mod error;
mod kdf;
mod keystore;
mod passphrase;
mod store;

pub use error::StoreError;
pub use kdf::KdfParams;
pub use passphrase::{Passphrase, PassphraseError};
pub use store::{SealState, Store};
