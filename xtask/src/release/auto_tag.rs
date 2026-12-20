//! The steps of `just release-tag --tag TAG --commit COMMIT` that interactive mode does not have
//! (design 6.2, 6.3): the second look just before anything is made, signing with a time limit, the
//! stricter check of the new tag, and a push that can only send the object that was checked.
//!
//! A local tag is deleted only if this run made it: its object id is read once, right after git said it
//! signed, and the delete is a compare-and-delete with that id. A tag that exists for any other reason
//! is never touched. Nothing on origin is ever deleted or moved.
//!
//! The 60 second limit ends git's whole process group, but only while xtask itself runs: if xtask is
//! killed during signing, git (and a key prompt) can live on. A caller that wraps the command in its own
//! time limit must allow well over 60 seconds.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use super::{git, verify_ssh_tag_in};
use crate::fail::Fail;
use crate::run::Cmd;

/// How long git may take to sign. A key that waits for a passphrase or a touch would wait for ever.
const SIGN_LIMIT: Duration = Duration::from_secs(60);
/// After the first signal, how long the signing process may take to clean up before it is killed.
const GRACE: Duration = Duration::from_secs(3);
const SIGNERS: &str = ".github/allowed_signers";

fn fail(message: impl AsRef<str>) -> Fail {
    Fail::new(1, format!("release-tag: {}", message.as_ref()))
}

/// Git, reading objects as they are (replace refs would show another object under the same id).
fn plain_git(args: &[&str]) -> Cmd {
    git(args).env("GIT_NO_REPLACE_OBJECTS", "1")
}

/// Step 8: the checkout and origin are still as the checks found them. A git that fails counts as a
/// change.
pub(super) fn recheck(tag: &str, sha: &str) -> Result<(), Fail> {
    let tag_ref = format!("refs/tags/{tag}");
    let head = git(&["rev-parse", "HEAD"]).capture();
    let branch = git(&["rev-parse", "--abbrev-ref", "HEAD"]).capture();
    let status = git(&["status", "--porcelain"]).capture();
    let changed = head.as_deref() != Ok(sha)
        || branch.as_deref() != Ok("main")
        || status.as_deref() != Ok("");
    if changed {
        return Err(fail(
            "this checkout changed during the checks. Nothing was done.",
        ));
    }
    // Anything under this name now was not made by this run.
    match git(&["for-each-ref", "--format=%(refname)", &tag_ref]).capture() {
        Ok(found) if found.is_empty() => {}
        Ok(_) => {
            return Err(fail(format!(
                "tag {tag} appeared in this repository during the checks. Nothing was done."
            )));
        }
        Err(_) => {
            return Err(fail(
                "this checkout changed during the checks. Nothing was done.",
            ));
        }
    }
    // Pushing to two addresses (or to none we can read) would make "origin has it" mean little.
    match git(&["remote", "get-url", "--push", "--all", "origin"]).capture() {
        Ok(urls) if urls.lines().count() == 1 => {}
        _ => {
            return Err(fail(
                "origin must have exactly one push address. Nothing was done.",
            ));
        }
    }
    // One question, so that both answers are from the same moment.
    let answer = git(&["ls-remote", "origin", "refs/heads/main", &tag_ref]).capture()?;
    let on_origin = |name: &str| ref_id(&answer, name);
    let main_now = on_origin("refs/heads/main");
    if main_now != Some(sha) {
        return Err(fail(format!(
            "main on origin moved to {} during the checks. Nothing was done.",
            main_now.unwrap_or("nothing")
        )));
    }
    if on_origin(&tag_ref).is_some() {
        return Err(fail(format!(
            "tag {tag} appeared on origin during the checks. Nothing was done."
        )));
    }
    Ok(())
}

/// The id that `git ls-remote` lists for exactly this ref name.
fn ref_id<'a>(answer: &'a str, name: &str) -> Option<&'a str> {
    answer.lines().find_map(|line| {
        let (id, found) = line.split_once('\t')?;
        (found == name).then_some(id)
    })
}

/// Steps 9 to 12: make the tag, check it, push exactly that object, and read origin back.
pub(super) fn create_and_push(tag: &str, sha: &str) -> Result<(), Fail> {
    let tag_ref = format!("refs/tags/{tag}");
    let oid = sign(tag, sha, SIGN_LIMIT)?;
    if !good_new_tag(tag, sha, &oid) {
        // Never pushed, so origin cannot have it.
        return Err(if delete_local_if(&tag_ref, &oid) {
            fail(
                "the new tag is not what was expected or does not verify. It was deleted here and not pushed.",
            )
        } else {
            fail(format!(
                "the new tag is not what was expected or does not verify. It was not pushed, but it could not be deleted here: check {tag_ref}."
            ))
        });
    }
    // `--no-follow-tags`: `push.followTags` must not carry other annotated tags along.
    let pushed = git(&[
        "push",
        "--no-follow-tags",
        "origin",
        &format!("{oid}:{tag_ref}"),
    ])
    .run();
    match (pushed.is_ok(), origin_has(&tag_ref)) {
        (_, Err(())) => Err(fail(format!(
            "the push may have worked, but origin could not be read. Check first: git ls-remote origin {tag_ref}"
        ))),
        // The push said no, but origin has exactly this object: as good as a push that said yes.
        (_, Ok(Some(id))) if id == oid => Ok(()),
        (false, Ok(None)) => Err(if delete_local_if(&tag_ref, &oid) {
            fail(format!(
                "the push failed (see git's message above). {tag} is not on origin and was deleted here. You can run the command again."
            ))
        } else {
            fail(format!(
                "the push failed (see git's message above). {tag} is not on origin, but the local tag could not be deleted: check {tag_ref}."
            ))
        }),
        (false, Ok(Some(_))) => {
            delete_local_if(&tag_ref, &oid);
            Err(wrong_object(tag))
        }
        (true, Ok(Some(_))) => Err(wrong_object(tag)),
        (true, Ok(None)) => Err(fail(format!(
            "the push reported success, but {tag} is not on origin. Check the push address: git remote -v. The local tag was left here."
        ))),
    }
}

fn wrong_object(tag: &str) -> Fail {
    fail(format!(
        "origin has another object for {tag} than the one made here. Do not approve this release."
    ))
}

/// What origin has under this ref name: `Ok(None)` if nothing, `Err` if it could not be read.
fn origin_has(tag_ref: &str) -> Result<Option<String>, ()> {
    let answer = git(&["ls-remote", "origin", tag_ref])
        .capture()
        .map_err(|_| ())?;
    Ok(ref_id(&answer, tag_ref).map(str::to_owned))
}

/// Step 9: `git tag -s -a`, with no stdin and a time limit for the whole process group. Gives the id of
/// the tag object, read at once. Nothing is deleted here: after a failure, a tag under this name is not
/// known to be ours.
fn sign(tag: &str, sha: &str, limit: Duration) -> Result<String, Fail> {
    let vars: Vec<_> = std::env::vars_os().collect();
    let mut command =
        git(&["tag", "-s", "-a", tag, "-m", &format!("seraf {tag}"), sha]).build_from(&vars);
    command.stdin(Stdio::null());
    // Flushed first, so that what was said so far comes before what git says.
    io::Write::flush(&mut io::stdout())?;
    let tag_ref = format!("refs/tags/{tag}");
    let message = match run_limited(&mut command, limit) {
        Ok(Limited::Done(status)) if status.success() => {
            return plain_git(&["rev-parse", "--verify", &tag_ref])
                .capture()
                .map_err(|_| {
                    fail(format!(
                        "signing reported success, but the tag cannot be read: check {tag_ref}. Nothing was pushed."
                    ))
                });
        }
        Ok(Limited::TimedOut) => {
            "signing took longer than 60 seconds and was stopped. The key may be waiting for a passphrase or a touch: load it into ssh-agent, or run 'just release-tag' yourself. No tag was created."
        }
        _ => "git could not sign the tag (see its message above). No tag was created.",
    };
    // "No tag was created" must be true, and a tag we did not see being made is left alone.
    let exists = !matches!(
        plain_git(&["for-each-ref", "--format=%(refname)", &tag_ref])
            .capture()
            .as_deref(),
        Ok("")
    );
    Err(if exists {
        fail(format!(
            "a local tag {tag} exists now that this run did not check or push. It was left alone. Look at it before you run the command again: git show {tag}"
        ))
    } else {
        fail(message)
    })
}

/// How a program that was given a time limit ended.
pub enum Limited {
    Done(ExitStatus),
    TimedOut,
}

/// Run `command` in a process group of its own, and when `limit` has passed, end the whole group: a
/// polite signal first so that git can remove its temporary files, then a kill after `GRACE`, and a
/// last kill for what is left. A program that finished by itself is not touched again.
///
/// # Errors
/// The program could not be started or waited for.
pub fn run_limited(command: &mut Command, limit: Duration) -> io::Result<Limited> {
    let mut child = command.process_group(0).spawn()?;
    let group = child.id();
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Limited::Done(status));
        }
        if started.elapsed() >= limit {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    signal_group(group, "TERM");
    // A stopped process (a prompt that was suspended) would not see TERM until it runs again.
    signal_group(group, "CONT");
    let stopped = Instant::now();
    while stopped.elapsed() < GRACE && child.try_wait()?.is_none() {
        std::thread::sleep(Duration::from_millis(20));
    }
    // Also after the leader has gone: a child that ignored the first signal must not stay.
    signal_group(group, "KILL");
    child.wait()?;
    Ok(Limited::TimedOut)
}

/// `kill -SIGNAL -- -GROUP`, through `sh` (its built-in `kill` takes a group, and there is no signal
/// call in safe Rust). A group that is already gone is not an error.
fn signal_group(group: u32, signal: &str) {
    let _ = Command::new("/bin/sh")
        .args(["-c", "kill -s \"$1\" -- \"-$2\" 2>/dev/null", "sh", signal])
        .arg(group.to_string())
        .stdin(Stdio::null())
        .status();
}

/// Step 10: the object `oid` is the new tag as asked for, and verifies. Only the strict check runs
/// (SSH signature by a listed key, on the object id), and the ref must still hold `oid` at the end.
///
/// `verify_ssh_tag_in` checks the signature and that it is an SSH one, not the name or the commit, and
/// git would read a replace ref in place of the object. So here the object is read as it is
/// (`GIT_NO_REPLACE_OBJECTS`), and its own `object`, `type` and `tag` lines must name the commit, a
/// commit and this tag.
fn good_new_tag(tag: &str, sha: &str, oid: &str) -> bool {
    let tag_ref = format!("refs/tags/{tag}");
    if plain_git(&["cat-file", "-t", oid]).capture().as_deref() != Ok("tag") {
        return false;
    }
    let Ok(text) = plain_git(&["cat-file", "tag", oid]).capture() else {
        return false;
    };
    names_tag_and_commit(&text, tag, sha)
        && verify_ssh_tag_in(oid, SIGNERS, true)
        && plain_git(&["rev-parse", "--verify", &tag_ref])
            .capture()
            .as_deref()
            == Ok(oid)
}

/// The header of a tag object (the lines before the first empty one) has exactly one `object`, one
/// `type` and one `tag` line, naming `sha`, a commit and `tag`.
fn names_tag_and_commit(text: &str, tag: &str, sha: &str) -> bool {
    let header: Vec<&str> = text.split('\n').take_while(|l| !l.is_empty()).collect();
    let once = |key: &str, want: &str| {
        let mut found = header.iter().filter_map(|l| l.strip_prefix(key));
        found.next() == Some(want) && found.next().is_none()
    };
    once("object ", sha) && once("type ", "commit") && once("tag ", tag)
}

/// Delete `refs/tags/TAG` here, if it still points to `oid` (git checks that in the same step). Gives
/// whether it is gone because of this call.
fn delete_local_if(tag_ref: &str, oid: &str) -> bool {
    git(&["update-ref", "-d", tag_ref, oid]).run().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn a_tag_header_must_name_the_tag_and_the_commit() {
        let good =
            format!("object {SHA}\ntype commit\ntag v1.0.0\ntagger T <t@x> 1 +0000\n\nmsg\n");
        assert!(names_tag_and_commit(&good, "v1.0.0", SHA));
        let other = "9".repeat(40);
        for (what, text) in [
            ("commit", good.replace(SHA, &other)),
            ("name", good.replace("tag v1.0.0", "tag v1.0.1")),
            ("type", good.replace("type commit", "type tree")),
            (
                "two objects",
                good.replace("type commit", &format!("object {other}\ntype commit")),
            ),
            (
                "two names",
                good.replace("tag v1.0.0", "tag v1.0.0\ntag v1.0.1"),
            ),
            ("no name", good.replace("tag v1.0.0\n", "")),
            // Only the header counts: the message may say anything, and so cannot make up lines.
            (
                "name in the message",
                good.replace("tag v1.0.0\n", "")
                    .replace("msg", "tag v1.0.0"),
            ),
            ("empty", String::new()),
        ] {
            assert!(!names_tag_and_commit(&text, "v1.0.0", SHA), "{what}");
        }
        // A message line that repeats a key does not count as a second one.
        assert!(names_tag_and_commit(
            &format!("{good}tag v9\nobject x\n"),
            "v1.0.0",
            SHA
        ));
    }

    #[test]
    fn ls_remote_lines_are_matched_by_the_whole_name() {
        let answer = format!("{SHA}\trefs/heads/main\n{SHA}\trefs/heads/other/refs/heads/main\n");
        assert_eq!(ref_id(&answer, "refs/heads/main"), Some(SHA));
        assert_eq!(ref_id(&answer, "refs/heads/mai"), None);
        assert_eq!(ref_id("", "refs/heads/main"), None);
    }

    /// The whole group ends, not only the program: a `sleep` that the shell started must be gone, and
    /// a program that finishes in time is left alone.
    #[test]
    fn the_time_limit_ends_the_whole_process_group() {
        let dir = std::env::temp_dir().join(format!("xtask-limit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("pid");
        let mut hang = Command::new("/bin/sh");
        hang.args(["-c", "sleep 600 & echo $! > \"$1\"; wait", "sh"])
            .arg(&pid_file)
            .stdin(Stdio::null());
        let started = Instant::now();
        let outcome = run_limited(&mut hang, Duration::from_millis(300)).unwrap();
        assert!(matches!(outcome, Limited::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(10));
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let alive = Command::new("/bin/sh")
            .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid.trim()])
            .status()
            .unwrap()
            .success();
        assert!(!alive, "the sleep started by the program is still running");

        // A program that ignores TERM (and its child, which inherits that) is ended by the last KILL.
        let ignoring = dir.join("ignoring-pid");
        let mut stubborn = Command::new("/bin/sh");
        stubborn
            .args([
                "-c",
                "trap '' TERM; sh -c 'trap \"\" TERM; echo $$ > \"$1\"; while :; do sleep 1; done' sh \"$1\" & wait",
                "sh",
            ])
            .arg(&ignoring)
            .stdin(Stdio::null());
        let started = Instant::now();
        let outcome = run_limited(&mut stubborn, Duration::from_millis(500)).unwrap();
        assert!(matches!(outcome, Limited::TimedOut));
        assert!(
            started.elapsed() >= GRACE,
            "KILL came before the grace time"
        );
        let pid = std::fs::read_to_string(&ignoring).unwrap();
        let alive = Command::new("/bin/sh")
            .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh", pid.trim()])
            .status()
            .unwrap()
            .success();
        assert!(!alive, "a program that ignores TERM is still running");

        // A process that stopped itself is woken to see TERM: gone well before the grace time.
        let mut stopped = Command::new("/bin/sh");
        stopped.args(["-c", "kill -STOP $$"]).stdin(Stdio::null());
        let started = Instant::now();
        let outcome = run_limited(&mut stopped, Duration::from_millis(500)).unwrap();
        assert!(matches!(outcome, Limited::TimedOut));
        assert!(
            started.elapsed() < GRACE,
            "a stopped process waited for the KILL: no CONT"
        );

        let mut quick = Command::new("/bin/sh");
        quick.args(["-c", "exit 3"]);
        match run_limited(&mut quick, Duration::from_secs(30)).unwrap() {
            Limited::Done(status) => assert_eq!(status.code(), Some(3)),
            Limited::TimedOut => panic!("a quick program timed out"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
