//! Entry points for the fuzz targets in `fuzz/`.
//!
//! Compiled only with `--cfg fuzzing`, which cargo-fuzz sets. A normal build, a test build and a
//! release build do not contain it.

use seraf_proto::v1;

/// Runs the check of a claimed context, and builds the answer the caller would get for a
/// refusal and the text of a context that passed.
pub fn context(context: Option<v1::Context>) {
    match super::parse_context(context) {
        Ok(context) => {
            let _ = context.to_string();
        }
        Err(refused) => {
            let _ = refused.to_status();
        }
    }
}

/// Runs the check of a variable name, and builds the answer for a refusal.
pub fn name(name: &str) {
    if let Err(refused) = super::parse_name(name) {
        let _ = refused.to_status();
    }
}
