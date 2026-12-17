//! Process hardening, applied first in every command (ADR 0019, "Memory").
//!
//! Like `serafd`: umask 077, no core dumps and, on Linux, not dumpable. `seraf` does not
//! lock memory: it lives for milliseconds, and runner hosts should run without swap.
//!
//! **macOS.** The umask and the core limit (soft and hard 0) are the same. There is no
//! `PR_SET_DUMPABLE`: `PT_DENY_ATTACH` would need `unsafe` code and is easy to bypass.
//! Instead the release binary is signed with the hardened runtime (`codesign --options
//! runtime`). With System Integrity Protection on, macOS then refuses a debugger from a
//! non-root process, because the signature has no `get-task-allow`, and dyld ignores
//! `DYLD_*` injection variables. That is defence in depth: a process of the same user can
//! still read `credentials.pem` (ADR 0019). macOS always encrypts swap, so the advice to
//! run without swap is for Linux only.

use std::io;
use std::sync::OnceLock;

use nix::sys::resource::{Resource, setrlimit};
use nix::sys::stat::{Mode, umask};

/// The umask the process was started with, kept by the first [`harden_process`] so that
/// `seraf run` can give it back to the command it starts.
static CALLER_UMASK: OnceLock<Mode> = OnceLock::new();

/// The umask `seraf` was started with, if [`harden_process`] has run.
#[must_use]
pub fn caller_umask() -> Option<Mode> {
    CALLER_UMASK.get().copied()
}

/// Sets umask 077, disables core dumps and, on Linux, marks the process non-dumpable
/// (no ptrace or `/proc/<pid>/mem` access by other processes of the same user). On macOS
/// the hardened-runtime signature of the release binary takes that part (see the module
/// docs). Returns the umask that was in force before.
///
/// # Errors
///
/// Any failure is fatal for the caller: a process that cannot harden itself must not
/// handle secrets.
pub fn harden_process() -> io::Result<Mode> {
    let previous = umask(Mode::from_bits_truncate(0o077));
    let _ = CALLER_UMASK.set(previous);
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(io::Error::from)?;
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false).map_err(io::Error::from)?;
    Ok(previous)
}

#[cfg(test)]
mod tests {
    use nix::sys::resource::{Resource, getrlimit};

    use super::*;

    #[test]
    fn disables_core_dumps_and_sets_the_umask() {
        harden_process().unwrap();
        assert!(getrlimit(Resource::RLIMIT_CORE).unwrap() == (0, 0));
        // `umask` can only be read by setting it.
        let previous = umask(Mode::from_bits_truncate(0o077));
        assert!(previous == Mode::from_bits_truncate(0o077));
        #[cfg(target_os = "linux")]
        assert!(!nix::sys::prctl::get_dumpable().unwrap());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_has_the_core_limit_and_umask_without_a_dumpable_flag() {
        let before = umask(Mode::from_bits_truncate(0o022));
        let previous = harden_process().unwrap();
        assert!(previous == Mode::from_bits_truncate(0o022));
        assert!(getrlimit(Resource::RLIMIT_CORE).unwrap() == (0, 0));
        let now = umask(before);
        assert!(now == Mode::from_bits_truncate(0o077));
    }
}
