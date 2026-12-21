//! Job-token rows that someone wrote into the file past the store's limits, through the real
//! binary: far more policies than a store holds, every one of them overlapping the others, or
//! spread over many mappings, or many mappings. Unseal, `access verify`, the plan and the
//! removal of `access remove-rows`, `access accept` and `access reset` all finish, and the
//! server's memory stays small. The big runs are measurements (`--ignored --nocapture`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{JoinHandle, sleep, spawn};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use seraf_store::{KdfParams, Passphrase, RecoveryKey, Store};
use serafd::control::{Request, Status, call};
use zeroize::Zeroizing;

mod common;
use common::{Served, Watched};

const BIN: &str = env!("CARGO_BIN_EXE_serafd");
const PW: &[u8] = b"a long enough test passphrase";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

fn pass() -> Passphrase {
    Passphrase::from_bytes(PW).unwrap()
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(path).is_err() {
        assert!(
            Instant::now() < deadline,
            "{} never appeared",
            path.display()
        );
        sleep(Duration::from_millis(20));
    }
}

/// The largest resident size of a process in kilobytes, sampled while it runs.
struct Peak {
    max_kb: Arc<AtomicU64>,
    overall: AtomicU64,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Peak {
    fn watch(pid: u32) -> Self {
        let max_kb = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (m, s) = (Arc::clone(&max_kb), Arc::clone(&stop));
        let thread = spawn(move || {
            while !s.load(Ordering::Relaxed) {
                let out = Command::new("ps")
                    .args(["-o", "rss=", "-p", &pid.to_string()])
                    .output();
                if let Some(kb) = out.ok().and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .parse::<u64>()
                        .ok()
                }) {
                    m.fetch_max(kb, Ordering::Relaxed);
                }
                sleep(Duration::from_millis(10));
            }
        });
        Self {
            max_kb,
            overall: AtomicU64::new(0),
            stop,
            thread: Some(thread),
        }
    }

    /// The largest size since the last lap.
    fn lap(&self) -> u64 {
        // Let the sampler see the end of the step.
        sleep(Duration::from_millis(30));
        let kb = self.max_kb.swap(0, Ordering::Relaxed);
        self.overall.fetch_max(kb, Ordering::Relaxed);
        kb
    }

    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
        self.max_kb
            .load(Ordering::Relaxed)
            .max(self.overall.load(Ordering::Relaxed))
    }
}

struct Daemon {
    child: Served,
    socket: PathBuf,
}

impl Daemon {
    fn start(db: &Path, socket: &Path) -> Self {
        let child = Command::new(BIN)
            .args([
                "serve",
                "--db",
                db.to_str().unwrap(),
                "--socket",
                socket.to_str().unwrap(),
                "--listen",
                "127.0.0.1:0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn_watched();
        wait_for(socket);
        Self {
            child,
            socket: socket.to_path_buf(),
        }
    }

    fn unseal(&self) -> Duration {
        let started = Instant::now();
        let answer = call(&self.socket, &Request::Unseal(Zeroizing::new(PW.to_vec()))).unwrap();
        assert_eq!(answer.status, Status::Ok, "{}", answer.message);
        started.elapsed()
    }

    fn cmd(&self, args: &[&str]) -> (Output, Duration) {
        let mut full = args.to_vec();
        full.extend(["--socket", self.socket.to_str().unwrap()]);
        let started = Instant::now();
        let out = Command::new(BIN)
            .args(&full)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (out, started.elapsed())
    }

    fn stop(mut self) {
        kill(
            Pid::from_raw(i32::try_from(self.child.id()).unwrap()),
            Signal::SIGTERM,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "serafd did not exit");
            sleep(Duration::from_millis(20));
        }
    }
}

#[derive(Clone, Copy)]
enum Plant {
    /// `count` policies under one mapping.
    Policies { per_mapping: usize, distinct: bool },
    /// `count` mappings.
    Mappings,
}

struct Scene {
    _dir: tempfile::TempDir,
    db: PathBuf,
    socket: PathBuf,
    /// How many job-token rows the file holds: issuers, mappings, policies.
    rows: (i64, i64, i64),
}

/// The rows of the three job-token tables in a file nobody has open.
fn counts(db: &Path) -> (i64, i64, i64) {
    let conn = rusqlite::Connection::open(db).unwrap();
    let one = |table: &str| {
        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    };
    (
        one("oidc_issuers"),
        one("oidc_repositories"),
        one("oidc_trust"),
    )
}

/// Whether `access verify` lists no job-token row and counts none as not shown.
fn no_rows_listed(verify: &str) -> bool {
    !verify.contains("job-token rows:")
        && !verify
            .lines()
            .any(|l| l.starts_with("  oidc_") || l.contains("more row(s)"))
}

/// The id of the issuer in the output of `access verify`, as `access remove-rows` takes it: the
/// list names the issuer of the rows it shows, however many rows are not shown.
fn issuer_in(verify: &str) -> String {
    verify
        .lines()
        .find_map(|l| {
            l.split_whitespace()
                .find(|w| w.starts_with("oidc_issuers:"))
        })
        .unwrap_or_else(|| panic!("no issuer in {verify}"))
        .to_owned()
}

/// A database with a CA, an issuer, a mapping and a policy, and `count` rows more written in
/// with correct MACs, as someone with the key could, and no check of the store's limits.
fn scene(count: usize, plant: Plant, doubt: bool) -> Scene {
    let dir = tempfile::Builder::new()
        .prefix("s")
        .tempdir_in("/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let db = dir.path().join("seraf.db");
    let socket = dir.path().join("c.sock");
    {
        let store = Store::open(&db).unwrap();
        store
            .initialize(
                &pass(),
                &RecoveryKey::generate().unwrap(),
                KdfParams::insecure_for_tests(),
            )
            .unwrap();
    }
    let daemon = Daemon::start(&db, &socket);
    daemon.unseal();
    let (ca, _) = daemon.cmd(&["ca", "init"]);
    assert_eq!(ca.status.code(), Some(0), "{}", text(&ca.stderr));
    daemon.stop();
    {
        let store = Store::open(&db).unwrap();
        store.unseal(&pass()).unwrap();
        let job = store.store_job_for_tests("ci-job");
        store.store_job_token_rows_for_tests(job);
        match plant {
            Plant::Policies {
                per_mapping,
                distinct,
            } => store.store_planted_policies_for_tests(count, per_mapping, distinct),
            Plant::Mappings => store.store_planted_mappings_for_tests(count),
        }
    }
    let rows = counts(&db);
    if doubt {
        // The stored set no longer fits: no row is proven, every row is in doubt.
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE access_integrity SET generation = generation + 5",
            [],
        )
        .unwrap();
    }
    Scene {
        _dir: dir,
        db,
        socket,
        rows,
    }
}

/// The commands on the planted rows. Returns the largest resident size of the server in
/// kilobytes. `fails` says whether the rows break a rule (they overlap), or are valid and only
/// more than a store holds.
#[allow(clippy::too_many_lines, reason = "one list of commands, top to bottom")]
fn run(count: usize, plant: Plant, fails: bool, label: &str, limit: Duration) -> u64 {
    let mut worst = 0;
    for ending in ["remove the issuer", "remove all in doubt", "reset"] {
        let doubt = ending == "remove all in doubt";
        let w = scene(count, plant, doubt);
        let daemon = Daemon::start(&w.db, &w.socket);
        let peak = Peak::watch(daemon.child.id());
        let mut steps: Vec<(String, Duration, u64)> = Vec::new();
        let mut note = |name: &str, took: Duration| {
            steps.push((name.to_owned(), took, peak.lap()));
        };
        note("unseal", daemon.unseal());

        let (verify, took) = daemon.cmd(&["access", "verify"]);
        note("access verify", took);
        let broken = fails || doubt;
        assert_eq!(
            verify.status.code(),
            Some(i32::from(broken)),
            "{}",
            text(&verify.stdout)
        );
        let shown = text(&verify.stdout);

        if broken {
            // Accepting is refused as before, with the numbers the check printed. The plain
            // check leaves rows out above 200 and prints no fingerprint then: the numbers come
            // from the listing of every row.
            let all = if shown.lines().any(|l| l.starts_with("fingerprint: ")) {
                shown.clone()
            } else {
                assert!(shown.contains("more rows are not shown"), "{shown}");
                let (all, took) = daemon.cmd(&["access", "verify", "--all"]);
                note("access verify --all", took);
                text(&all.stdout)
            };
            let find = |prefix: &str| {
                all.lines()
                    .find_map(|l| l.strip_prefix(prefix))
                    .unwrap_or_else(|| panic!("no `{prefix}` line in {all}"))
                    .trim()
                    .to_owned()
            };
            let (generation, fingerprint) =
                (find("generation in the database: "), find("fingerprint: "));
            let (accepted, took) = daemon.cmd(&[
                "access",
                "accept",
                "--generation",
                &generation,
                "--fingerprint",
                &fingerprint,
            ]);
            note("access accept (refused)", took);
            assert_ne!(
                accepted.status.code(),
                Some(0),
                "{}",
                text(&accepted.stdout)
            );
        }

        let mut gone = false;
        let issuer = issuer_in(&shown);
        match ending {
            "remove the issuer" if broken => {
                // The plan alone: the list, then the question, which nothing answers.
                let (plan, took) = daemon.cmd(&["access", "remove-rows", &issuer]);
                note("remove-rows ISSUER (plan, no answer)", took);
                assert!(
                    text(&plan.stdout).starts_with("These job-token rows will be removed:"),
                    "{} | {}",
                    text(&plan.stdout),
                    text(&plan.stderr)
                );
                let (done, took) = daemon.cmd(&["access", "remove-rows", &issuer, "--yes"]);
                note("remove-rows ISSUER --yes", took);
                assert_eq!(done.status.code(), Some(0), "{}", text(&done.stderr));
                let (verify, took) = daemon.cmd(&["access", "verify"]);
                note("access verify after", took);
                assert_eq!(verify.status.code(), Some(1));
                // Nothing of the rows is listed any more: they were all of the issuer.
                assert!(
                    no_rows_listed(&text(&verify.stdout)),
                    "{}",
                    text(&verify.stdout)
                );
                gone = true;
            }
            "remove the issuer" => {
                // The check has not failed: removing rows is refused.
                let (done, took) = daemon.cmd(&["access", "remove-rows", &issuer, "--yes"]);
                note("remove-rows ISSUER --yes (refused)", took);
                assert_eq!(done.status.code(), Some(1), "{}", text(&done.stdout));
            }
            "remove all in doubt" => {
                let (plan, took) = daemon.cmd(&["access", "remove-rows", "--all-in-doubt"]);
                note("remove-rows --all-in-doubt (plan, no answer)", took);
                assert!(
                    text(&plan.stdout).starts_with("These job-token rows will be removed:"),
                    "{}",
                    text(&plan.stdout)
                );
                let (done, took) =
                    daemon.cmd(&["access", "remove-rows", "--all-in-doubt", "--yes"]);
                note("remove-rows --all-in-doubt --yes", took);
                assert_eq!(done.status.code(), Some(0), "{}", text(&done.stderr));
                let (verify, took) = daemon.cmd(&["access", "verify"]);
                note("access verify after", took);
                assert_eq!(verify.status.code(), Some(1));
                assert!(
                    no_rows_listed(&text(&verify.stdout)),
                    "{}",
                    text(&verify.stdout)
                );
                gone = true;
            }
            _ => {
                let (done, took) = daemon.cmd(&["access", "reset", "--yes"]);
                note("access reset --yes", took);
                assert_eq!(done.status.code(), Some(0), "{}", text(&done.stderr));
                let (verify, took) = daemon.cmd(&["access", "verify"]);
                note("access verify after reset", took);
                assert_eq!(verify.status.code(), Some(0), "{}", text(&verify.stdout));
            }
        }
        let kb = peak.finish();
        println!("{label} / {ending}: peak {} MB", kb / 1024);
        for (name, took, step_peak) in &steps {
            println!(
                "    {name}: {:.2} s, up to {} MB",
                took.as_secs_f64(),
                step_peak / 1024
            );
            assert!(*took < limit, "{label}: {name} took {took:?}");
        }
        worst = worst.max(kb);
        daemon.stop();
        // The file holds none of the rows that were removed, and all of them otherwise.
        let left = counts(&w.db);
        if gone {
            assert_eq!(left, (0, 0, 0), "{label} / {ending}");
        } else if ending != "reset" {
            assert_eq!(left, w.rows, "{label} / {ending}: nothing was removed");
        }
    }
    worst
}

const FIFTY_THOUSAND: usize = 50_000;

#[test]
fn five_thousand_planted_policies_in_one_mapping_finish_every_command() {
    // Past the store's 4000, in a build that is not optimized: each step in well under a minute.
    let kb = run(
        5_000,
        Plant::Policies {
            per_mapping: 0,
            distinct: false,
        },
        true,
        "5,000 policies, one mapping, any ref",
        Duration::from_secs(60),
    );
    assert!(kb < 1024 * 1024, "{kb} KB");
}

#[test]
#[ignore = "measurement: cargo test --release -p serafd --test planted_rows -- --ignored --nocapture"]
fn fifty_thousand_planted_rows_finish_every_command_in_little_memory() {
    let limit = Duration::from_secs(60);
    let mut worst = 0;
    for (label, plant, fails) in [
        (
            "50,000 policies, one mapping, any ref",
            Plant::Policies {
                per_mapping: 0,
                distinct: false,
            },
            true,
        ),
        (
            "50,000 policies, one mapping, different exact refs",
            Plant::Policies {
                per_mapping: 0,
                distinct: true,
            },
            false,
        ),
        (
            "50,000 policies over 2,500 mappings",
            Plant::Policies {
                per_mapping: 20,
                distinct: false,
            },
            true,
        ),
        ("50,000 mappings", Plant::Mappings, false),
    ] {
        worst = worst.max(run(FIFTY_THOUSAND, plant, fails, label, limit));
    }
    println!("worst peak: {} MB", worst / 1024);
    assert!(worst < 256 * 1024, "{} MB", worst / 1024);
}

#[test]
#[ignore = "measurement"]
fn baseline_with_one_policy() {
    run(
        1,
        Plant::Policies {
            per_mapping: 0,
            distinct: false,
        },
        true,
        "1 policy",
        Duration::from_secs(60),
    );
}
