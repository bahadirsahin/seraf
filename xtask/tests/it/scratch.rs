use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use xtask::scratch::{PREFIX, Scratch};

use crate::XTASK;

fn temp_folder_named(suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{PREFIX}test-{}-{suffix}", std::process::id()))
}

fn wait_gone(path: &Path) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if fs::symlink_metadata(path).is_err() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn helper() -> Command {
    let mut command = Command::new(XTASK);
    command
        .arg("__scratch-cleanup")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

#[test]
fn a_scratch_folder_is_private_empty_marked_and_removed_on_drop() {
    let scratch = Scratch::create(Path::new(XTASK)).unwrap();
    let path = scratch.path().to_path_buf();
    assert!(
        path.file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(PREFIX)
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
    fs::create_dir(path.join("sub")).unwrap();
    fs::write(path.join("sub/file"), "x").unwrap();
    drop(scratch);
    assert!(!path.exists());
}

#[test]
fn two_scratch_folders_never_share_a_name() {
    let a = Scratch::create(Path::new(XTASK)).unwrap();
    let b = Scratch::create(Path::new(XTASK)).unwrap();
    assert_ne!(a.path(), b.path());
}

#[test]
fn no_scratch_folder_without_a_helper() {
    assert!(Scratch::create(Path::new("/nonexistent/helper")).is_err());
}

#[test]
fn the_helper_runs_in_its_own_process_group() {
    // A signal sent to the group of the main process (Ctrl-C) must not reach the helper.
    let scratch = Scratch::create(Path::new(XTASK)).unwrap();
    let pid = scratch.helper_id().unwrap();
    let group = |pid: u32| {
        let out = Command::new("ps")
            .args(["-o", "pgid=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    assert_eq!(
        group(pid),
        pid.to_string(),
        "the helper leads its own group"
    );
    assert_ne!(group(pid), group(std::process::id()));
}

#[test]
fn the_helper_removes_the_folder_when_the_pipe_closes() {
    let dir = temp_folder_named("eof");
    fs::create_dir_all(dir.join("deep/er")).unwrap();
    fs::write(dir.join("deep/er/file"), "x").unwrap();
    let mut child = helper().stdin(Stdio::piped()).spawn().unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "dir {}", dir.display()).unwrap();
        assert!(dir.exists(), "nothing is removed while the pipe is open");
    }
    assert!(child.wait().unwrap().success());
    assert!(!dir.exists());
}

#[test]
fn the_helper_cleans_up_after_the_main_process_is_killed() {
    // The "main process" is a shell that tells the helper about a folder and then waits. SIGKILL gives
    // it no chance to clean up; the pipe closes, and the helper does it.
    let dir = temp_folder_named("kill");
    fs::create_dir_all(&dir).unwrap();
    let mut main = Command::new("/bin/sh")
        .arg("-c")
        .arg("echo \"dir $1\"; exec sleep 600")
        .arg("sh")
        .arg(&dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut helper = helper()
        .stdin(Stdio::from(main.stdout.take().unwrap()))
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert!(dir.exists());
    main.kill().unwrap();
    main.wait().unwrap();
    assert!(wait_gone(&dir), "the helper did not remove the folder");
    assert!(helper.wait().unwrap().success());
}

#[test]
fn the_helper_removes_only_work_folders_directly_in_the_temp_folder() {
    let other_name = std::env::temp_dir().join(format!("other-{}-keep", std::process::id()));
    let elsewhere = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{PREFIX}elsewhere-{}", std::process::id()));
    let link_target = std::env::temp_dir().join(format!("other-{}-linked", std::process::id()));
    let link = temp_folder_named("link");
    let plain_file = temp_folder_named("file");
    let nested_parent = temp_folder_named("parent");
    let nested = nested_parent.join(format!("{PREFIX}nested"));
    for dir in [&other_name, &elsewhere, &link_target, &nested] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(link_target.join("precious"), "x").unwrap();
    symlink(&link_target, &link).unwrap();
    fs::write(&plain_file, "x").unwrap();

    let mut child = helper().stdin(Stdio::piped()).spawn().unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        for path in [
            other_name.as_path(),
            &elsewhere,
            &link,
            &plain_file,
            &nested,
            Path::new("relative"),
            Path::new("/"),
            Path::new(""),
        ] {
            writeln!(stdin, "dir {}", path.display()).unwrap();
        }
        // A path with ".." that ends in a work folder name is not directly in the temp folder either.
        writeln!(
            stdin,
            "dir {}/../{}",
            std::env::temp_dir().display(),
            nested_parent.file_name().unwrap().to_string_lossy()
        )
        .unwrap();
    }
    assert!(child.wait().unwrap().success());

    for kept in [&other_name, &elsewhere, &link_target, &nested] {
        assert!(kept.is_dir(), "{} was removed", kept.display());
    }
    assert!(link_target.join("precious").exists(), "a link was followed");
    assert!(
        fs::symlink_metadata(&link).unwrap().is_symlink(),
        "a link was removed"
    );
    assert!(plain_file.is_file());

    for path in [&other_name, &elsewhere, &link_target, &nested_parent] {
        let _ = fs::remove_dir_all(path);
    }
    let _ = fs::remove_file(&link);
    let _ = fs::remove_file(&plain_file);
}

#[test]
fn the_helper_waits_for_a_program_that_is_still_running_after_the_main_process_was_killed() {
    // The "main process" tells the helper about the folder and about a program it started, and is
    // then killed. The program (a shell) keeps writing into the folder for a while, and at the end
    // records whether the folder was still there. The helper must not delete before it ends.
    let dir = temp_folder_named("child");
    let marker = temp_folder_named("child-result");
    fs::create_dir_all(&dir).unwrap();
    let writer = format!(
        "for i in 1 2 3 4 5 6 7 8; do echo x >> \"{d}/f$i\" || exit 1; sleep 0.25; done; \
         [ -f \"{d}/f8\" ] && echo ok > \"{m}\"",
        d = dir.display(),
        m = marker.display()
    );
    let main_script = format!(
        "echo 'dir {d}'; sh -c \"$1\" >/dev/null 2>&1 & echo \"child $!\"; exec sleep 600",
        d = dir.display()
    );
    let mut main = Command::new("/bin/sh")
        .arg("-c")
        .arg(main_script)
        .arg("sh")
        .arg(&writer)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut helper = helper()
        .stdin(Stdio::from(main.stdout.take().unwrap()))
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(600));
    assert!(dir.join("f1").exists(), "the program has started writing");
    main.kill().unwrap();
    main.wait().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert!(
        dir.exists(),
        "the helper deleted the folder while the program was still running"
    );
    assert!(helper.wait().unwrap().success());
    assert!(
        !dir.exists(),
        "the folder is removed once the program has ended"
    );
    assert_eq!(
        fs::read_to_string(&marker).unwrap_or_default(),
        "ok\n",
        "the program lost its folder"
    );
    let _ = fs::remove_file(&marker);
}

#[test]
fn the_helper_does_not_wait_for_a_program_that_was_reported_done() {
    let dir = temp_folder_named("done");
    fs::create_dir_all(&dir).unwrap();
    let mut child = helper().stdin(Stdio::piped()).spawn().unwrap();
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        // 1 is a live process that is not ours to wait for once it is reported done.
        writeln!(stdin, "dir {}\nchild 1\ndone 1", dir.display()).unwrap();
    }
    assert!(child.wait().unwrap().success());
    assert!(!dir.exists());
}

#[test]
fn a_scratch_drop_does_not_wait_for_nothing() {
    // Dropping tells the helper to finish at once, even though a Reporter clone is still around.
    let scratch = Scratch::create(Path::new(XTASK)).unwrap();
    let reporter = scratch.reporter().unwrap();
    let path = scratch.path().to_path_buf();
    drop(scratch);
    assert!(!path.exists());
    reporter.started(1); // the pipe is closed by now: ignored, no panic
}

/// End to end, with the public API only (the other tests write the helper's lines themselves): a
/// process makes a `Scratch`, runs a program through `scratch.cmd`, and is killed while the program
/// writes into the folder. The test binary runs again as that process.
#[test]
fn a_killed_process_using_the_public_api_leaves_no_folder_and_no_broken_program() {
    if let Some(path_file) = std::env::var_os("XTASK_E2E_PATH_FILE") {
        let marker = std::env::var("XTASK_E2E_MARKER").unwrap();
        let scratch = Scratch::create(Path::new(XTASK)).unwrap();
        fs::write(&path_file, scratch.path().to_string_lossy().as_bytes()).unwrap();
        let script = "for i in 1 2 3 4 5 6 7 8; do echo x >> \"$1/f$i\" || exit 1; sleep 0.25; done; \
                      [ -f \"$1/f8\" ] && echo ok > \"$2\"";
        scratch
            .cmd("/bin/sh")
            .args(["-c", script, "sh"])
            .arg(scratch.path())
            .arg(&marker)
            .run()
            .unwrap();
        return;
    }
    let side = temp_folder_named("e2e-side");
    fs::create_dir_all(&side).unwrap();
    let (path_file, marker) = (side.join("path"), side.join("marker"));
    let mut main = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "scratch::a_killed_process_using_the_public_api_leaves_no_folder_and_no_broken_program",
            "--nocapture",
        ])
        .env("XTASK_E2E_PATH_FILE", &path_file)
        .env("XTASK_E2E_MARKER", &marker)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(10);
    let dir = loop {
        if let Ok(text) = fs::read_to_string(&path_file) {
            let dir = PathBuf::from(text);
            if dir.join("f1").exists() {
                break dir;
            }
        }
        assert!(Instant::now() < end, "the program never started");
        std::thread::sleep(Duration::from_millis(20));
    };
    main.kill().unwrap();
    main.wait().unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert!(
        dir.exists(),
        "the folder was removed under the running program"
    );
    assert!(
        wait_gone(&dir),
        "the folder was not removed after the program ended"
    );
    assert_eq!(
        fs::read_to_string(&marker).unwrap_or_default(),
        "ok\n",
        "the program lost its folder"
    );
    let _ = fs::remove_dir_all(&side);
}
