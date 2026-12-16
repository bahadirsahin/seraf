//! Process hardening, applied first in every command (ADR 0019, "Memory").
//!
//! Like `serafd`: umask 077, no core dumps and, on Linux, not dumpable. `seraf` does not
//! lock memory: it lives for milliseconds, and runner hosts should run without swap.

use std::io;

use nix::sys::resource::{Resource, setrlimit};
use nix::sys::stat::{Mode, umask};

/// Sets umask 077, disables core dumps and, on Linux, marks the process non-dumpable
/// (no ptrace or `/proc/<pid>/mem` access by other processes of the same user).
///
/// # Errors
///
/// Any failure is fatal for the caller: a process that cannot harden itself must not
/// handle secrets.
pub fn harden_process() -> io::Result<()> {
    umask(Mode::from_bits_truncate(0o077));
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(io::Error::from)?;
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false).map_err(io::Error::from)?;
    Ok(())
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
}
