//! `cargo xtask clippy-linux`: Clippy for Linux in a container, with the same commands as CI (ported
//! from `scripts/clippy-linux.sh`; the comments there say why each step is as it is).
//!
//! - The image (`docker/clippy.Dockerfile`) is built only when the Dockerfile, `rust-toolchain.toml` or
//!   `Cargo.lock` changed. Only that step uses the network.
//! - Clippy runs without a network, and the checkout is mounted read-only.
//! - Without a running Docker the step is skipped, and says so. Everything else that goes wrong fails
//!   the check.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::fail::{Fail, or_empty, say, warn};
use crate::repo::enter_toplevel;
use crate::run::{Cmd, on_path};
use crate::scratch::Scratch;

const DOCKERFILE: &str = "docker/clippy.Dockerfile";
const NAME: &str = "seraf-clippy-linux";
const LABEL: &str = "dev.seraf.image=clippy-linux";

/// What runs inside the container. Docker ignores the tag of an image pinned by digest, so the Rust
/// version is checked again on the Rust that really runs.
const IN_CONTAINER: &str = r#"
        have="$(rustc --version | cut -d" " -f2)"
        [ "$have" = "$WANT_RUST" ] || {
            echo "the image has Rust $have, but rust-toolchain.toml pins $WANT_RUST: fix the digest in docker/clippy.Dockerfile" >&2
            exit 1
        }
        cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
        cargo clippy --workspace --all-targets --locked -- -D warnings"#;

fn fail(message: impl AsRef<str>) -> Fail {
    Fail::new(1, format!("clippy-linux: {}", message.as_ref()))
}

fn skip(reason: &str) {
    warn(&format!("SKIPPED: Clippy for Linux did not run: {reason}"));
}

/// `sed -n EXPRESSION FILE` as the script runs it.
fn sed(expression: &str, file: &str) -> Result<String, Fail> {
    Cmd::new("sed").args(["-n", expression, file]).capture()
}

/// Run it. The arguments are ignored, as the script ignored them.
///
/// # Errors
/// What the script fails with, or the exit code of a program that failed.
pub fn run(_args: &[OsString]) -> Result<(), Fail> {
    let pwd = enter_toplevel();

    if or_empty(Cmd::new("uname").arg("-s").capture()) == "Linux" {
        return say("Clippy for Linux: covered by `just clippy` on this machine");
    }
    if on_path("docker").is_none() {
        skip("Docker is not installed. CI runs this check.");
        return Ok(());
    }
    if Cmd::new("docker").arg("info").quiet().run().is_err() {
        skip(
            "Docker is not running. Start it and run `just clippy-linux`, or let CI run this check.",
        );
        return Ok(());
    }

    let pinned = sed(r#"s/^channel = "\(.*\)"$/\1/p"#, "rust-toolchain.toml")?;
    let image_rust = sed(
        r"s#^FROM [^ ]*/library/rust:\([0-9.]*\)-.*#\1#p",
        DOCKERFILE,
    )?;
    if pinned.is_empty() || pinned != image_rust {
        return Err(fail(format!(
            "rust-toolchain.toml pins Rust '{pinned}' but {DOCKERFILE} has '{image_rust}': update the FROM line of {DOCKERFILE}"
        )));
    }

    let files = Cmd::new("cat")
        .args([DOCKERFILE, "rust-toolchain.toml", "Cargo.lock"])
        .capture_bytes()?;
    let sum = Cmd::new("shasum")
        .args(["-a", "256"])
        .stdin_bytes(files)
        .capture()?;
    let inputs: String = sum.chars().take(16).collect();
    let image = format!("{NAME}:{inputs}");

    if Cmd::new("docker")
        .args(["image", "inspect", &image])
        .quiet()
        .run()
        .is_err()
    {
        build(&image)?;
    }

    Cmd::new("docker")
        .args(["run", "--rm", "--network", "none", "--pull", "never"])
        .args(["--cap-drop", "ALL", "--security-opt", "no-new-privileges"])
        .args(["--env", &format!("WANT_RUST={pinned}")])
        .args(["--volume", &format!("{}:/src:ro", pwd.display())])
        .args([&image, "bash", "-euc", IN_CONTAINER])
        .run()
}

fn build(image: &str) -> Result<(), Fail> {
    say(&format!(
        "Building {image} (only when the Rust version, the crates or the Dockerfile changed)"
    ))?;
    let context = Scratch::create(&std::env::current_exe()?)?;
    let context_dir = context.path().to_string_lossy().into_owned();

    // What cargo needs to resolve the workspace, untracked new files included, ignored ones not.
    let listed = Cmd::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .args(["--deduplicate", "--", "Cargo.toml", "Cargo.lock", "crates"])
        .capture_bytes()?;
    let mut names = Vec::new();
    for name in listed.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        if Path::new(OsStr::from_bytes(name)).is_file() {
            names.extend_from_slice(name);
            names.push(0);
        }
    }
    let archive = context
        .cmd("tar")
        .args(["--null", "-T", "-", "-cf", "-"])
        .stdin_bytes(names)
        .capture_bytes()?;
    context
        .cmd("tar")
        .args(["-xf", "-", "-C", &context_dir])
        .stdin_bytes(archive)
        .run()?;

    let builder = or_empty(Cmd::new("docker").args(["context", "show"]).capture());
    Cmd::new("docker")
        .args(["build", "--builder", &builder, "--file", DOCKERFILE])
        .args(["--label", LABEL, "--tag", image, &context_dir])
        .run()
        .map_err(|_| fail("the image could not be built: see the error above"))?;

    // Keeps this image and the three newest others, which other worktrees may still use.
    let listed = Cmd::new("docker")
        .args(["image", "ls", "--filter", &format!("label={LABEL}")])
        .args(["--format", "{{.Repository}}:{{.Tag}}"])
        .capture()?;
    for old in listed.lines().filter(|line| *line != image).skip(3) {
        let _ = Cmd::new("docker").args(["image", "rm", old]).quiet().run();
    }
    Ok(())
}
