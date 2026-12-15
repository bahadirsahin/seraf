//! gRPC API definitions for Seraf.
//!
//! The protobuf schema lives in `proto/seraf/v1/` at the repository root.
//! Rust client and server code will be generated from it (with `tonic`) when
//! the API is implemented; until then this crate only exposes constants.

/// Protobuf package of the current API version.
pub const API_PACKAGE: &str = "seraf.v1";
