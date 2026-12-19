//! Outbound HTTPS connections, shared by every part of serafd that calls out (ADR 0024).
//!
//! serafd makes very few outbound connections, and each one goes through the same hardened
//! path instead of a client library of its own:
//!
//! - [`address`]: the strict URL parser, the address classes and the policy that decides which
//!   resolved addresses may be connected to.
//! - [`client`]: one HTTP/1.1 request per connection over TLS, to the addresses that passed
//!   those checks and to nothing else. No redirects, proxies, cookies, compression or session
//!   resumption.
//!
//! The webhook ([`crate::webhook`]) is the first user. It keeps its own wording of errors and
//! refusals on top of these modules.

pub mod address;
pub mod client;
