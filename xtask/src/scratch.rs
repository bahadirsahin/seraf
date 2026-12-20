//! Temporary work folders (mode 0700) that are removed when the program ends, and usually when it is
//! killed.
//!
//! Safe Rust cannot install a signal handler without another crate. Instead each folder has a helper
//! process: `xtask __scratch-cleanup`, started in a process group of its own and connected by a pipe.
//! The folder's path goes down the pipe, and so does every program that `run::Cmd` starts for this
//! folder (`Cmd::reporter`). On a normal end, `Drop` removes the folder first.
//!
//! When the main process is killed (a signal to the group, `SIGKILL`, a panic that aborts), the pipe
//! closes. The helper then waits until the reported programs have ended (it never stops them: a
//! program that is still running may be writing into the folder) and removes the folder.
//!
//! What this does not promise:
//! - A program started in the instant between its start and its report is not waited for.
//! - A folder is left behind if the helper itself is killed, or the machine stops.
//! - The helper waits as long as a reported program runs; a recycled process id could make it wait
//!   for an unrelated program.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Every folder this module makes starts with this, and the helper removes nothing else.
pub const PREFIX: &str = "seraf-xtask-";

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A new empty folder in the temporary folder, removed on drop and, if this process is killed, by the
/// helper.
#[derive(Debug)]
pub struct Scratch {
    path: PathBuf,
    helper: Option<(Child, Arc<Mutex<ChildStdin>>)>,
}

impl Scratch {
    /// Make the folder and start `helper_exe __scratch-cleanup` (normally `std::env::current_exe()`).
    ///
    /// # Errors
    /// The folder or the helper could not be made. Without the helper nothing is left behind.
    pub fn create(helper_exe: &Path) -> io::Result<Self> {
        let path = new_dir()?;
        match start_helper(helper_exe, &path) {
            Ok(helper) => Ok(Self {
                path,
                helper: Some(helper),
            }),
            Err(error) => {
                let _ = fs::remove_dir_all(&path);
                Err(error)
            }
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A command that reports its program to this folder's helper, so that after a kill of this process
    /// the helper waits for the program before removing the folder. Use this, not `Cmd::new`, for every
    /// program that may write into the folder.
    #[must_use]
    pub fn cmd(&self, program: impl Into<std::ffi::OsString>) -> crate::run::Cmd {
        let cmd = crate::run::Cmd::new(program);
        match self.reporter() {
            Some(reporter) => cmd.reporter(reporter),
            None => cmd,
        }
    }

    /// For `Cmd::reporter` (prefer `cmd`): lets the helper know about programs started for this folder.
    #[must_use]
    pub fn reporter(&self) -> Option<Reporter> {
        self.helper
            .as_ref()
            .map(|(_, stdin)| Reporter(stdin.clone()))
    }

    /// The process id of the cleanup helper.
    #[must_use]
    pub fn helper_id(&self) -> Option<u32> {
        self.helper.as_ref().map(|(child, _)| child.id())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
        if let Some((mut child, stdin)) = self.helper.take() {
            let _ = Reporter(stdin).line("end");
            let _ = child.wait();
        }
    }
}

/// Make `PREFIX-<pid>-<nanoseconds>-<n>` with mode 0700. `create` fails if the name exists, so a
/// folder (or a link) planted in advance is never used.
fn new_dir() -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    for _ in 0..100 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{PREFIX}{}-{nanos}-{n}", std::process::id()));
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free name for a work folder",
    ))
}

/// Sends the helper what is started and finished (see the module comment).
#[derive(Clone)]
pub struct Reporter(Arc<Mutex<dyn Write + Send>>);

impl Reporter {
    /// A reporter that writes to `writer` (the helper's pipe, or a buffer in a test).
    pub fn new(writer: Arc<Mutex<dyn Write + Send>>) -> Self {
        Self(writer)
    }

    fn line(&self, text: &str) -> io::Result<()> {
        let mut writer = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        writer.write_all(format!("{text}\n").as_bytes())?;
        writer.flush()
    }

    pub fn started(&self, pid: u32) {
        let _ = self.line(&format!("child {pid}"));
    }

    pub fn done(&self, pid: u32) {
        let _ = self.line(&format!("done {pid}"));
    }
}

impl std::fmt::Debug for Reporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reporter")
    }
}

fn start_helper(exe: &Path, path: &Path) -> io::Result<(Child, Arc<Mutex<ChildStdin>>)> {
    let mut child = Command::new(exe)
        .arg(super::SCRATCH_HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err(io::Error::other("helper has no stdin"));
    };
    let line = format!("dir {}\n", path.display());
    if let Err(error) = stdin
        .write_all(line.as_bytes())
        .and_then(|()| stdin.flush())
    {
        drop(stdin);
        let _ = child.wait();
        return Err(error);
    }
    Ok((child, Arc::new(Mutex::new(stdin))))
}

/// How long the helper waits for a reported program: far longer than any build, short enough that a
/// recycled process id or a zombie cannot keep a helper for ever.
const WAIT_LIMIT: Duration = Duration::from_hours(6);

/// The helper. It reads lines until the pipe closes (or `end` arrives): `dir PATH` (a folder to remove),
/// `child PID` and `done PID` (a program the main process started, and its end). Then it waits until
/// every child that was not reported done has ended (it never stops one), and removes each folder
/// that is a work folder (see `is_work_folder`), trying a few times. Anything else is left alone.
///
/// If it cannot tell whether a program is still running, or the program runs longer than
/// `WAIT_LIMIT`, it leaves the folders where they are and ends: a folder left behind does no harm, one
/// removed under a running program does.
pub fn cleanup_helper(input: impl BufRead) {
    cleanup_helper_with(input, WAIT_LIMIT, &Tools::system());
}

/// The programs that tell whether a process exists.
pub struct Tools {
    kill: Vec<PathBuf>,
    ps: Vec<PathBuf>,
}

impl Tools {
    /// `kill` and `ps` by absolute path, so that nothing on a user's `PATH` can stand in for them.
    #[must_use]
    pub fn system() -> Self {
        let both = |name: &str| {
            ["/bin", "/usr/bin"]
                .map(|d| Path::new(d).join(name))
                .to_vec()
        };
        Self {
            kill: both("kill"),
            ps: both("ps"),
        }
    }

    /// No program at all (tests).
    #[must_use]
    pub fn none() -> Self {
        Self {
            kill: Vec::new(),
            ps: Vec::new(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    Alive,
    Gone,
    Unknown,
}

fn cleanup_helper_with(input: impl BufRead, limit: Duration, tools: &Tools) {
    let mut dirs = Vec::new();
    let mut children = BTreeSet::new();
    for line in input.lines() {
        let Ok(line) = line else { break };
        if line == "end" {
            break;
        } else if let Some(path) = line.strip_prefix("dir ") {
            dirs.push(PathBuf::from(path));
        } else if let Some(pid) = line
            .strip_prefix("child ")
            .and_then(|p| p.parse::<u32>().ok())
        {
            children.insert(pid);
        } else if let Some(pid) = line
            .strip_prefix("done ")
            .and_then(|p| p.parse::<u32>().ok())
        {
            children.remove(&pid);
        }
    }
    let deadline = Instant::now() + limit;
    for pid in children {
        loop {
            match process_state(pid, tools) {
                State::Gone => break,
                State::Unknown => return,
                State::Alive if Instant::now() >= deadline => return,
                State::Alive => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }
    for path in dirs {
        if !is_work_folder(&path) {
            continue;
        }
        for _ in 0..5 {
            let _ = fs::remove_dir_all(&path);
            if fs::symlink_metadata(&path).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Is a process with this id running? `kill -0` sends no signal, but it also fails for a process of
/// another user (and for a missing one), so a failure is checked again with `ps -p`.
fn process_state(pid: u32, tools: &Tools) -> State {
    let id = pid.to_string();
    let run = |program: &Path, args: &[&str]| -> Option<bool> {
        if !program.is_file() {
            return None;
        }
        Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()
            .map(|status| status.success())
    };
    let kill = tools.kill.iter().find_map(|p| run(p, &["-0", &id]));
    if kill == Some(true) {
        return State::Alive;
    }
    match tools.ps.iter().find_map(|p| run(p, &["-p", &id])) {
        Some(true) => State::Alive,
        Some(false) => State::Gone,
        None => State::Unknown,
    }
}

/// A real folder (not a link), named with `PREFIX`, directly inside the temporary folder.
fn is_work_folder(path: &Path) -> bool {
    let named = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with(PREFIX) && !n.contains(['/', '\n']));
    let (Some(parent), true) = (path.parent(), named) else {
        return false;
    };
    let same_parent = match (
        fs::canonicalize(parent),
        fs::canonicalize(std::env::temp_dir()),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    same_parent && fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_work_folders_directly_in_the_temp_folder_qualify() {
        let base = std::env::temp_dir();
        assert!(!is_work_folder(&base.join("other-name")));
        assert!(!is_work_folder(&base.join(PREFIX))); // missing: not a folder
        assert!(!is_work_folder(Path::new("/")));
        assert!(!is_work_folder(Path::new("relative")));
        assert!(!is_work_folder(&base.join("..").join(format!("{PREFIX}x"))));
    }

    fn work_folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("{PREFIX}unit-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn input(dir: &Path, pid: u32) -> Vec<u8> {
        format!("dir {}\nchild {pid}\n", dir.display()).into_bytes()
    }

    #[test]
    fn without_kill_and_ps_the_folder_is_left_alone() {
        let dir = work_folder("no-tools");
        // A process id that surely does not exist: with no way to ask, "gone" must not be assumed.
        cleanup_helper_with(
            input(&dir, 2_000_000_000).as_slice(),
            Duration::from_secs(5),
            &Tools::none(),
        );
        assert!(dir.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_process_of_another_user_counts_as_running() {
        // Process 1 belongs to root: `kill -0` is refused for everyone else, `ps -p` still sees it.
        assert_eq!(process_state(1, &Tools::system()), State::Alive);
        assert_eq!(
            process_state(std::process::id(), &Tools::system()),
            State::Alive
        );
        assert_eq!(process_state(2_000_000_000, &Tools::system()), State::Gone);
    }

    #[test]
    fn kill_alone_cannot_tell_a_refused_process_from_a_missing_one() {
        let only_kill = Tools {
            kill: Tools::system().kill,
            ps: Vec::new(),
        };
        assert_eq!(process_state(std::process::id(), &only_kill), State::Alive);
        assert_ne!(process_state(2_000_000_000, &only_kill), State::Gone);
    }

    #[test]
    fn a_program_that_runs_for_ever_ends_the_wait_and_leaves_the_folder() {
        let dir = work_folder("limit");
        let start = Instant::now();
        // This very process stays alive: the helper must give up at the limit and leave the folder.
        cleanup_helper_with(
            input(&dir, std::process::id()).as_slice(),
            Duration::from_millis(400),
            &Tools::system(),
        );
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(dir.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_finished_program_lets_the_folder_go() {
        let dir = work_folder("gone");
        cleanup_helper_with(
            input(&dir, 2_000_000_000).as_slice(),
            Duration::from_secs(5),
            &Tools::system(),
        );
        assert!(!dir.exists());
    }
}
