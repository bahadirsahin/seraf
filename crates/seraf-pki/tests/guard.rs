//! The crate never reads the wall clock: every caller passes `now`.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

fn sources(dir: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(fs::read_to_string(&path).unwrap());
        }
    }
}

#[test]
fn source_never_reads_the_clock_or_logs() {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() >= 10);
    for forbidden in [
        "SystemTime::now",
        "UnixTime::now",
        "now_utc",
        "Instant::now",
        "tracing::",
        "println!",
        "eprintln!",
        "std::net::Tcp",
        "std::net::Udp",
    ] {
        for src in &files {
            assert!(!src.contains(forbidden), "src contains {forbidden}");
        }
    }
}
