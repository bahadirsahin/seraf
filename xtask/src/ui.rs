//! `cargo xtask ui`: the browser checks of the admin UI (`crates/seraf-web/tests/ui`): axe, keyboard,
//! screenshots. Ported from `scripts/ui.sh`. Called by the `just ui*` recipes and by CI (`ci.yml`, job
//! `ui`), so both run the same commands.
//!
//! - `build`: the image: the `ui_fixture` binary plus the pinned Playwright image and the npm packages
//!   from `package-lock.json` (the only steps with network).
//! - `run`: the checks (extra arguments go to `playwright test`, e.g. `--project=desktop-light -g
//!   login`), with no network but loopback, the repository mounted read-only.
//! - `update`: like `run`, and rewrites the screenshot baselines in `tests/ui/baselines`.
//! - `all`: `build`, then `run`.
//!
//! The baselines are made and compared only in this image, always for linux/amd64.
//! Environment: `SERAF_UI_IMAGE` (default `seraf-ui:local`), `SERAF_UI_OUT` (default `target/ui-out`).

use std::ffi::{OsStr, OsString};
use std::path::Path;

use crate::fail::{Fail, or_empty};
use crate::repo::enter_toplevel;
use crate::run::Cmd;

const DIR: &str = "crates/seraf-web/tests/ui";
const PLATFORM: &str = "linux/amd64";

fn fail(message: impl AsRef<str>) -> Fail {
    Fail::new(1, format!("ui: {}", message.as_ref()))
}

fn sed(expression: &str, file: &str) -> Result<String, Fail> {
    Cmd::new("sed").args(["-n", expression, file]).capture()
}

fn setting(name: &str, default: &str) -> OsString {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.into())
}

/// Run it.
///
/// # Errors
/// What the script fails with, or the exit code of a program that failed.
pub fn run(args: &[OsString]) -> Result<(), Fail> {
    let pwd = enter_toplevel();
    let image = setting("SERAF_UI_IMAGE", "seraf-ui:local");
    let out = setting("SERAF_UI_OUT", "target/ui-out");
    let (command, rest) = args
        .split_first()
        .map_or((OsStr::new(""), &[][..]), |(c, r)| (c.as_os_str(), r));
    match command.to_str() {
        Some("build") => build(&image),
        Some("run") => checks(&pwd, &image, &out, false, rest),
        Some("update") => checks(&pwd, &image, &out, true, rest),
        Some("all") => {
            build(&image)?;
            checks(&pwd, &image, &out, false, &[])
        }
        _ => Err(fail("usage: cargo xtask ui build|run|update|all")),
    }
}

fn build(image: &OsStr) -> Result<(), Fail> {
    // The image tag and the npm version must match, or Playwright cannot find its browsers.
    let want = sed(
        r#"s/.*"@playwright\/test": "\(.*\)".*/\1/p"#,
        &format!("{DIR}/package.json"),
    )?;
    let have = sed(
        r"s#^FROM mcr.microsoft.com/playwright:v\([0-9.]*\)-noble@sha256:.*#\1#p",
        &format!("{DIR}/Dockerfile"),
    )?;
    if want.is_empty() || want != have {
        return Err(fail(format!(
            "package.json pins playwright '{want}' but the Dockerfile image is '{have}'"
        )));
    }
    // The fixture builder must stay on the same pinned image as docker/Dockerfile (both bumped by hand).
    let builder = r"s#^FROM [^ ]*/\(library/rust:[^ ]*\) AS .*#\1#p";
    let rust_ui = sed(builder, &format!("{DIR}/Dockerfile"))?;
    let rust_main = sed(builder, "docker/Dockerfile")?;
    if rust_ui.is_empty() || rust_ui != rust_main {
        return Err(fail(format!(
            "the rust builder in {DIR}/Dockerfile ('{rust_ui}') differs from docker/Dockerfile ('{rust_main}')"
        )));
    }
    Cmd::new("docker")
        .args(["build", "--platform", PLATFORM, "--file"])
        .arg(format!("{DIR}/Dockerfile"))
        .arg("--tag")
        .arg(image)
        .arg(".")
        .run()
}

fn checks(
    pwd: &Path,
    image: &OsStr,
    out: &OsStr,
    update: bool,
    extra: &[OsString],
) -> Result<(), Fail> {
    let pwd = pwd.display();
    let out = out.to_string_lossy();
    Cmd::new("rm").arg("-rf").arg(&*out).run()?;
    Cmd::new("mkdir").arg("-p").arg(&*out).run()?;
    let mode = if update { "rw" } else { "ro" };
    let user = format!(
        "{}:{}",
        or_empty(Cmd::new("id").arg("-u").capture()),
        or_empty(Cmd::new("id").arg("-g").capture())
    );
    // Runs as the calling user with no capabilities; Chromium gets its own 1 GiB of shared memory.
    // The root file system is read-only; /tmp is in memory and is HOME (the fixture's credentials
    // file lives there and goes with the container).
    let mut docker = Cmd::new("docker")
        .args([
            "run",
            "--rm",
            "--init",
            "--platform",
            PLATFORM,
            "--network",
            "none",
        ])
        .args([
            "--user",
            &user,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
        ])
        .args([
            "--shm-size",
            "1g",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "--env",
            "HOME=/tmp",
        ])
        .args(["--volume", &format!("{pwd}/{DIR}:/ui/work:ro")])
        .args([
            "--volume",
            &format!("{pwd}/{DIR}/baselines:/ui/work/baselines:{mode}"),
        ])
        .args(["--volume", &format!("{pwd}/{out}:/out:rw")])
        .arg(image);
    if update {
        docker = docker.arg("--update-snapshots");
    }
    docker.args(extra).run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_that_is_unset_or_empty_has_its_default() {
        // Names no other test sets.
        assert_eq!(setting("SERAF_UI_TEST_UNSET", "x"), "x");
    }
}
