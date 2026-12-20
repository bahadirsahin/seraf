//! Where in the repository a command works.

use std::path::PathBuf;

use crate::fail::or_empty;
use crate::run::Cmd;

/// `cd "$(git rev-parse --show-toplevel)"`, and what `$PWD` is afterwards.
///
/// Outside a repository git says so on stderr and the command goes on in the folder it was started in:
/// that is what `cd ""` does in the bash (up to 5.2) the scripts were written for.
#[must_use]
pub fn enter_toplevel() -> PathBuf {
    let top = or_empty(
        Cmd::new("git")
            .args(["rev-parse", "--show-toplevel"])
            .capture(),
    );
    if !top.is_empty() && std::env::set_current_dir(&top).is_ok() {
        return PathBuf::from(top);
    }
    std::env::current_dir().unwrap_or_default()
}
