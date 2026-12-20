//! The memory of the store while it holds far more job-token rows than a store can: the
//! resident size of this process after each step, sampled while it runs. A measurement
//! (`--ignored --nocapture`); the small run only checks that every step finishes.

#![allow(clippy::unwrap_used)]

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

use seraf_store::{KdfParams, OidcRemoval, Passphrase, RecoveryKey, Store};

fn resident_kb() -> u64 {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

/// The largest resident size since the last call, in megabytes.
struct Sampler {
    max: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl Sampler {
    fn start() -> Self {
        let max = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (m, s) = (Arc::clone(&max), Arc::clone(&stop));
        spawn(move || {
            while !s.load(Ordering::Relaxed) {
                m.fetch_max(resident_kb(), Ordering::Relaxed);
                sleep(Duration::from_millis(5));
            }
        });
        Self { max, stop }
    }

    fn lap(&self, step: &str, started: Instant) -> u64 {
        sleep(Duration::from_millis(20));
        let peak = self.max.swap(resident_kb(), Ordering::Relaxed) / 1024;
        println!(
            "    {step}: {:.2} s, peak {peak} MB, now {} MB",
            started.elapsed().as_secs_f64(),
            resident_kb() / 1024
        );
        peak
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

const DB: &str = "SERAF_PLANTED_DB";
const ISSUER: &str = "SERAF_PLANTED_ISSUER";
const FAILS: &str = "SERAF_PLANTED_FAILS";

/// The steps of a server on the file, in a process of their own so that what the planting used
/// is not counted. Prints the largest size of each step and returns the largest of all.
fn steps(db: &std::path::Path, issuer: &str, fails: bool) -> u64 {
    let pass = Passphrase::from_bytes(b"a long enough test passphrase").unwrap();
    let sampler = Sampler::start();
    let started = Instant::now();
    sampler.lap("(start)", started);
    let mut worst = 0;
    let started = Instant::now();
    let store = Store::open(db).unwrap();
    store.unseal(&pass).unwrap();
    worst = worst.max(sampler.lap("open and unseal (load)", started));
    if let Some(secs) = std::env::var("SERAF_PLANTED_PAUSE")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        sleep(Duration::from_secs(secs));
    }
    let started = Instant::now();
    let report = store.verify_access().unwrap();
    worst = worst.max(sampler.lap("verify_access", started));
    let rows = report.oidc_rows.len();
    drop(report);
    println!("    {rows} rows");
    if fails {
        let started = Instant::now();
        let what = OidcRemoval::Rows(vec![issuer.parse().unwrap()]);
        let plan = store.plan_oidc_removal(&what).unwrap();
        worst = worst.max(sampler.lap("plan_oidc_removal", started));
        let planned = plan.rows.len();
        let started = Instant::now();
        let done = store.remove_oidc_rows(&what, &plan).unwrap();
        worst = worst.max(sampler.lap("remove_oidc_rows", started));
        println!("    {planned} planned, {} removed", done.removed);
    } else {
        let started = Instant::now();
        store.reset_access().unwrap();
        worst = worst.max(sampler.lap("reset_access", started));
    }
    worst
}

/// Plants the rows in a file, then runs [`steps`] on it in a new process. Returns the largest
/// size that process reached, in megabytes.
fn measure(count: usize, per_mapping: usize, distinct: bool) -> u64 {
    let fails = !distinct;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("seraf.db");
    let pass = Passphrase::from_bytes(b"a long enough test passphrase").unwrap();
    let issuer = {
        let store = Store::open(&db).unwrap();
        store
            .initialize(
                &pass,
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        store.store_planted_policies_for_tests(count, per_mapping, distinct);
        store
            .verify_access()
            .unwrap()
            .oidc_rows
            .iter()
            .find(|r| r.safe_id.starts_with("oidc_issuers:"))
            .unwrap()
            .safe_id
            .to_string()
    };
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_server_on_planted_rows", "--nocapture"])
        .env(DB, &db)
        .env(ISSUER, issuer)
        .env(FAILS, if fails { "1" } else { "0" })
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut peak = 0;
    for line in text.lines().filter(|l| l.starts_with("    ")) {
        println!("{line}");
        if let Some(mb) = line
            .split("peak ")
            .nth(1)
            .and_then(|r| r.split(' ').next())
            .and_then(|n| n.parse::<u64>().ok())
        {
            peak = peak.max(mb);
        }
    }
    peak
}

/// Not a test of its own: the process that [`measure`] starts.
#[test]
fn a_server_on_planted_rows() {
    let Some(db) = std::env::var_os(DB) else {
        return;
    };
    let issuer = std::env::var(ISSUER).unwrap();
    let fails = std::env::var(FAILS).unwrap() == "1";
    steps(std::path::Path::new(&db), &issuer, fails);
}

#[test]
fn five_thousand_planted_policies_finish_every_step() {
    assert!(measure(5_000, 0, false) < 1024);
    assert!(measure(5_000, 0, true) < 1024);
}

#[test]
#[ignore = "measurement: cargo test --release -p seraf-store --test planted_rows_memory -- --ignored --nocapture"]
fn fifty_thousand_planted_policies() {
    for (label, per_mapping, distinct) in [
        ("50,000 policies, one mapping, any ref", 0, false),
        ("50,000 policies over 2,500 mappings", 20, false),
        (
            "50,000 policies, one mapping, different exact refs",
            0,
            true,
        ),
    ] {
        println!("{label}");
        measure(50_000, per_mapping, distinct);
    }
}

/// Whether deleting a mapping reads the policies for the foreign key: mappings without
/// policies are removed beside 50,000 policies of another mapping, 100 and then 1000 at once.
#[test]
#[ignore = "measurement: cargo test --release -p seraf-store --test planted_rows_memory -- --ignored --nocapture deleting_empty"]
fn deleting_empty_mappings_beside_many_policies() {
    let pass = Passphrase::from_bytes(b"a long enough test passphrase").unwrap();
    for count in [100_usize, 1000] {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("seraf.db");
        {
            let store = Store::open(&db).unwrap();
            store
                .initialize(
                    &pass,
                    &RecoveryKey::generate().unwrap(),
                    KdfParams::insecure_for_tests(),
                )
                .unwrap();
            let job = store.store_job_for_tests("ci-job");
            store.store_job_token_rows_for_tests(job);
            store.store_planted_policies_for_tests(50_000, 0, false);
            store.store_planted_mappings_for_tests(count);
        }
        let store = Store::open(&db).unwrap();
        store.unseal(&pass).unwrap();
        let ids: Vec<_> = store
            .verify_access()
            .unwrap()
            .oidc_rows
            .iter()
            .filter(|r| {
                r.safe_id.starts_with("oidc_repositories:") && r.detail.contains("planted-")
            })
            .map(|r| r.safe_id.parse().unwrap())
            .collect();
        assert_eq!(ids.len(), count);
        let what = OidcRemoval::Rows(ids);
        let started = Instant::now();
        let plan = store.plan_oidc_removal(&what).unwrap();
        let planned = started.elapsed().as_secs_f64();
        let started = Instant::now();
        store.remove_oidc_rows(&what, &plan).unwrap();
        println!(
            "{count} empty mappings beside 50,000 policies: plan {planned:.2} s, removal {:.2} s ({} rows)",
            started.elapsed().as_secs_f64(),
            plan.rows.len()
        );
    }
}
