//! Seraf's encrypted store: key hierarchy, sealing and the SQLite database layer.
//!
//! See ADR 0015 for the design and the normative byte formats. This crate is
//! used only by the server (`serafd`); the runner CLI never links it.

mod aad;
mod crypto;
mod db;
mod error;
mod kdf;
mod keystore;
mod passphrase;
mod store;
mod variables;

pub use error::StoreError;
pub use kdf::KdfParams;
pub use passphrase::{Passphrase, PassphraseError};
pub use store::{SealState, Store};
pub use variables::{EnvironmentId, RepositoryId, Target, Variable, VariableInfo};
