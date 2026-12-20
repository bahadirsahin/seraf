//! Integration tests: the binary, the helpers, the test sandbox and the parity harness.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod cli;
mod clippy_linux;
mod commit_msg;
mod docs_check;
mod fuzz_ci;
mod guards;
mod parity;
mod ported;
mod release_changelog;
mod release_lib;
mod release_prep;
mod release_tag;
mod release_tag_auto;
mod sandbox;
mod scratch;
mod ui;

use std::path::{Path, PathBuf};

/// The repository root (xtask/ is one level below).
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask has a parent folder")
        .to_path_buf()
}

/// The built `xtask` binary.
const XTASK: &str = env!("CARGO_BIN_EXE_xtask");
