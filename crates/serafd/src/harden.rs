//! Process hardening, applied first in every subcommand.

use std::io;

use nix::sys::resource::{Resource, setrlimit};
use nix::sys::stat::{Mode, umask};

/// Sets umask 077, disables core dumps and, on Linux, marks the process
/// non-dumpable (no ptrace or `/proc/<pid>/mem` access by other processes of
/// the same user).
///
/// # Errors
///
/// Any failure is fatal for the caller: a process that cannot harden itself
/// must not handle secrets.
pub fn harden_process() -> io::Result<()> {
    umask(Mode::from_bits_truncate(0o077));
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(io::Error::from)?;
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false).map_err(io::Error::from)?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use nix::sys::resource::{Resource, getrlimit};

    use super::*;

    #[test]
    fn disables_core_dumps_and_ptrace() {
        harden_process().unwrap();
        assert_eq!(getrlimit(Resource::RLIMIT_CORE).unwrap(), (0, 0));
        assert!(!nix::sys::prctl::get_dumpable().unwrap());
    }
}
