//! `serafd restore`: a backup file is an attacker's input (ADR 0022). The input is written to a
//! private temporary directory, restored there, and, if restore accepts it, opened the way
//! `serve` opens it (migration included). The directory is removed after every run.
//!
//! Properties: no panic; a refusal leaves no database behind; an accepted file opens or is
//! refused cleanly. The unseal itself is not run: a restored file may ask for the full 128 MiB
//! of the recommended KDF parameters, which a fuzz run cannot afford.
#![no_main]

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use libfuzzer_sys::fuzz_target;
use seraf_store::{Store, restore};

/// A directory only this user can use, removed when it goes out of scope.
struct Private(PathBuf);

impl Private {
    /// Panics if it cannot be made: a run that tests nothing must not count as clean.
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "seraf-fuzz-restore-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        DirBuilder::new().mode(0o700).create(&path)
            .expect("the private temporary directory can be made");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fuzz_target!(|data: &[u8]| {
    let dir = Private::new();
    let db = dir.path().join("seraf.db");
    let mut input = data;
    match restore(&mut input, &db) {
        Ok(_) => {
            assert!(db.is_file(), "restore said yes and wrote no database");
            if let Ok(store) = Store::open(&db) {
                let _ = store.state();
            }
        }
        Err(_) => {
            let left = fs::metadata(&db).map(|m| m.len()).unwrap_or(0);
            assert!(left == 0, "a refused restore left a database");
        }
    }
});
