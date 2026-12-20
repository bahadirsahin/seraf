//! `cargo xtask docs-check`: build the docs site and check it (ported from `scripts/docs-check.sh`).
//! Run it from the repository root (`just docs-check` does).
//!
//! 1. `mdbook build` (`book.toml`, `docs/SUMMARY.md`) into `target/book/seraf`;
//! 2. the built site loads nothing from another origin (script, stylesheet, font, image, frame, CSS
//!    `url()`): the site has no tracking and works offline;
//! 3. `lychee --offline` over the built HTML: broken internal links, anchors and images fail. A link
//!    from a page to a repository file that the site does not contain also fails there: write those as
//!    full `https://github.com/bahadirsahin/seraf/...` URLs. The site is in a folder named like its path
//!    on GitHub Pages, so a link that leaves `/seraf/` fails too.
//!
//! Tools: the official mdBook and lychee release binaries, pinned below. `--fetch` downloads them into
//! `.tools/bin` (git-ignored) after checking their SHA-256; without it the command uses `.tools/bin`,
//! then `PATH`, and fails with a hint when a tool is missing or has a different version.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use regex::bytes::{Regex, RegexBuilder};

use crate::fail::{Fail, or_empty, say, warn};
use crate::run::{Cmd, on_path};
use crate::scratch::Scratch;

const MDBOOK_VERSION: &str = "0.5.4";
const LYCHEE_VERSION: &str = "0.24.2";
/// The path of the site on GitHub Pages, and the folder in `target/book` that `book.toml` builds into.
const SITE: &str = "seraf";

/// A download: the archive names and the SHA-256 of both archives.
struct Pinned {
    mdbook_asset: String,
    mdbook_sha: &'static str,
    lychee_asset: &'static str,
    lychee_sha: &'static str,
}

/// The pinned downloads for `uname -s` and `uname -m`: aarch64-apple-darwin and x86_64-unknown-linux-gnu.
fn pinned(os: &str, arch: &str) -> Option<Pinned> {
    match (os, arch) {
        ("Darwin", "arm64") => Some(Pinned {
            mdbook_asset: format!("mdbook-v{MDBOOK_VERSION}-aarch64-apple-darwin.tar.gz"),
            mdbook_sha: "03e8a6d8b13a2971e0b3280affd03b388373c1485e26f73407c3a76b0b1838df",
            lychee_asset: "lychee-aarch64-apple-darwin.tar.gz",
            lychee_sha: "c9d3740ea2d891854d37116c9fba840f37b6e7c89d330e7db84ac333631c4977",
        }),
        ("Linux", "x86_64") => Some(Pinned {
            mdbook_asset: format!("mdbook-v{MDBOOK_VERSION}-x86_64-unknown-linux-gnu.tar.gz"),
            mdbook_sha: "3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7",
            lychee_asset: "lychee-x86_64-unknown-linux-gnu.tar.gz",
            lychee_sha: "1f4e0ef7f6554a6ed33dd7ac144fb2e1bbed98598e7af973042fc5cd43951c9a",
        }),
        _ => None,
    }
}

fn fail(message: impl AsRef<str>) -> Fail {
    Fail::new(1, format!("docs-check: {}", message.as_ref()))
}

/// Run it.
///
/// # Errors
/// What the script fails with, or the exit code of a program that failed.
pub fn run(args: &[OsString]) -> Result<(), Fail> {
    let root = std::env::current_dir()?;
    let tools = root.join(".tools");

    // Other arguments are ignored, as the script ignored them, unless `--fetch` comes first.
    if args.first().is_some_and(|a| a == "--fetch") {
        fetch(&tools)?;
        if args.len() > 1 {
            return Err(fail("usage: cargo xtask docs-check [--fetch]"));
        }
    }

    let mdbook = find_tool("mdbook", &tools)?;
    let lychee = find_tool("lychee", &tools)?;
    let found = Cmd::new(&mdbook).arg("--version").capture()?;
    if found != format!("mdbook v{MDBOOK_VERSION}") {
        return Err(fail(format!(
            "expected mdbook {MDBOOK_VERSION}, found {found}"
        )));
    }
    let found = Cmd::new(&lychee).arg("--version").capture()?;
    if found != format!("lychee {LYCHEE_VERSION}") {
        return Err(fail(format!(
            "expected lychee {LYCHEE_VERSION}, found {found}"
        )));
    }

    let out = root.join("target/book");
    Cmd::new("rm").arg("-rf").arg(&out).run()?;
    Cmd::new(&mdbook).arg("build").run()?;

    // 2. Nothing is loaded from another origin. Links the reader clicks (<a href>) are fine.
    let mut bad = false;
    let listed = or_empty(
        Cmd::new("find")
            .arg(&out)
            .args(["-type", "f", "(", "-name", "*.html", "-o", "-name", "*.css"])
            .args(["-o", "-name", "*.js", ")"])
            .capture_partial(),
    );
    let patterns = [
        r#"<(script|img|iframe|source|video|audio|embed)[^>]*[[:space:]](src|srcset)="(https?:)?//"#,
        r#"<link[^>]*[[:space:]]href="(https?:)?//"#,
        r#"(url\(|@import)[[:space:]]*["']?(https?:)?//"#,
    ]
    .map(pattern);
    for file in listed.lines() {
        if loads_from_elsewhere(file, &patterns)? {
            warn(&format!(
                "docs-check: {file} loads something from another origin"
            ));
            bad = true;
        }
    }
    if bad {
        return Err(Fail::silent(1));
    }

    // 3. Links inside the built site.
    Cmd::new(&lychee)
        .args([
            "--offline",
            "--include-fragments",
            "--no-progress",
            "--root-dir",
        ])
        .arg(&out)
        .arg(out.join(SITE))
        .run()?;
    say("docs-check: ok")
}

fn pattern(text: &str) -> Regex {
    RegexBuilder::new(text)
        .unicode(false)
        .build()
        .unwrap_or_else(|e| unreachable!("bad pattern: {e}"))
}

/// The script's `grep -nE A f || grep -nE B f || grep -nE C f`: the matching lines of the first
/// pattern that matches anything are printed (`LINE:text`), the others are not tried. A file that
/// cannot be read gives grep's message once per pattern and counts as no match.
fn loads_from_elsewhere(file: &str, patterns: &[Regex; 3]) -> Result<bool, Fail> {
    let data = match std::fs::read(file) {
        Ok(data) => data,
        Err(error) => {
            let reason = error.to_string();
            let reason = reason.split(" (os error").next().unwrap_or_default();
            for _ in patterns {
                warn(&format!("grep: {file}: {reason}"));
            }
            return Ok(false);
        }
    };
    let mut lines: Vec<&[u8]> = data.split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    for regex in patterns {
        let mut shown = Vec::new();
        for (number, line) in lines.iter().enumerate() {
            if regex.is_match(line) {
                shown.extend_from_slice(format!("{}:", number + 1).as_bytes());
                shown.extend_from_slice(line);
                shown.push(b'\n');
            }
        }
        if !shown.is_empty() {
            let mut stdout = std::io::stdout();
            stdout.write_all(&shown)?;
            stdout.flush()?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// `.tools/bin/NAME`, else `NAME` on the `PATH`.
fn find_tool(name: &str, tools: &Path) -> Result<PathBuf, Fail> {
    use std::os::unix::fs::PermissionsExt;
    let local = tools.join("bin").join(name);
    if std::fs::metadata(&local).is_ok_and(|m| m.permissions().mode() & 0o111 != 0) {
        return Ok(local);
    }
    on_path(name).ok_or_else(|| {
        fail(format!(
            "{name} is missing: run cargo xtask docs-check --fetch"
        ))
    })
}

/// Download both tools into `.tools/bin`, after checking their SHA-256.
fn fetch(tools: &Path) -> Result<(), Fail> {
    let os = Cmd::new("uname").arg("-s").capture()?;
    let arch = Cmd::new("uname").arg("-m").capture()?;
    let Some(pin) = pinned(&os, &arch) else {
        return Err(fail(format!(
            "no pinned download for {os}-{arch}: install mdbook {MDBOOK_VERSION} and lychee {LYCHEE_VERSION} yourself"
        )));
    };
    let dl = Scratch::create(&std::env::current_exe()?)?;
    let dir = dl.path().to_string_lossy().into_owned();
    let bin = tools.join("bin");
    Cmd::new("mkdir").arg("-p").arg(&bin).run()?;
    let downloads = [
        (
            format!("{dir}/mdbook.tgz"),
            format!(
                "https://github.com/rust-lang/mdBook/releases/download/v{MDBOOK_VERSION}/{}",
                pin.mdbook_asset
            ),
        ),
        (
            format!("{dir}/lychee.tgz"),
            format!(
                "https://github.com/lycheeverse/lychee/releases/download/lychee-v{LYCHEE_VERSION}/{}",
                pin.lychee_asset
            ),
        ),
    ];
    for (file, url) in &downloads {
        dl.cmd("curl")
            .args(["--proto", "=https", "--tlsv1.2", "-fsSL", "-o", file, url])
            .run()?;
    }
    let sums = format!(
        "{}  {dir}/mdbook.tgz\n{}  {dir}/lychee.tgz\n",
        pin.mdbook_sha, pin.lychee_sha
    );
    dl.cmd("shasum")
        .args(["-a", "256", "-c", "-"])
        .stdin_bytes(sums)
        .capture_bytes()
        .map_err(|_| fail("checksum mismatch: nothing was extracted"))?;
    std::fs::create_dir(format!("{dir}/m"))?;
    std::fs::create_dir(format!("{dir}/l"))?;
    dl.cmd("tar")
        .args([
            "-xzf",
            &format!("{dir}/mdbook.tgz"),
            "-C",
            &format!("{dir}/m"),
        ])
        .run()?;
    dl.cmd("tar")
        .args([
            "-xzf",
            &format!("{dir}/lychee.tgz"),
            "-C",
            &format!("{dir}/l"),
        ])
        .run()?;
    Cmd::new("cp")
        .arg(format!("{dir}/m/mdbook"))
        .arg(bin.join("mdbook"))
        .run()?;
    let found = or_empty(
        dl.cmd("find")
            .args([&format!("{dir}/l"), "-type", "f", "-name", "lychee"])
            .args(["-perm", "-u+x"])
            .capture_partial(),
    );
    Cmd::new("cp")
        .arg(found.lines().next().unwrap_or_default())
        .arg(bin.join("lychee"))
        .run()?;
    say(&format!(
        "docs-check: mdbook {MDBOOK_VERSION} and lychee {LYCHEE_VERSION} are in {}",
        bin.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_whole_sha256_values_for_the_two_platforms() {
        for (os, arch) in [("Darwin", "arm64"), ("Linux", "x86_64")] {
            let pin = pinned(os, arch).unwrap();
            for sha in [pin.mdbook_sha, pin.lychee_sha] {
                assert_eq!(sha.len(), 64, "{os}-{arch}");
                assert!(
                    sha.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                );
            }
        }
        for other in [
            ("Darwin", "x86_64"),
            ("Linux", "aarch64"),
            ("Linux", "arm64"),
            ("", ""),
        ] {
            assert!(pinned(other.0, other.1).is_none(), "{other:?}");
        }
    }

    /// The link check only sees what GitHub Pages serves if `book.toml` uses the same folder and path.
    #[test]
    fn the_book_is_built_into_the_folder_that_is_checked() {
        let book = include_str!("../../book.toml");
        for line in [
            format!("build-dir = \"target/book/{SITE}\""),
            format!("site-url = \"/{SITE}/\""),
        ] {
            assert!(book.lines().any(|l| l == line), "{line}");
        }
    }

    #[test]
    fn the_patterns_find_what_the_greps_found() {
        let p = [
            r#"<(script|img|iframe|source|video|audio|embed)[^>]*[[:space:]](src|srcset)="(https?:)?//"#,
            r#"<link[^>]*[[:space:]]href="(https?:)?//"#,
            r#"(url\(|@import)[[:space:]]*["']?(https?:)?//"#,
        ]
        .map(pattern);
        let hit = |i: usize, line: &str| p[i].is_match(line.as_bytes());
        assert!(hit(0, r#"<script src="https://x/y.js"></script>"#));
        assert!(hit(0, r#"<img class=a srcset="//x/y.png 2x">"#));
        assert!(hit(1, r#"<link rel="stylesheet" href="http://x/y.css">"#));
        assert!(hit(2, "a { background: url( 'https://x/y.png') }"));
        assert!(hit(2, r#"@import "//x/y.css";"#));
        // Links to read are fine; so are same-origin references.
        assert!(!hit(0, r#"<a href="https://x/y">x</a>"#));
        assert!(!hit(0, r#"<img src="/y.png">"#));
        assert!(!hit(1, r#"<link rel="stylesheet" href="y.css">"#));
        assert!(!hit(2, "a { background: url(y.png) }"));
        // Known gaps of the script, kept on purpose until a fix is approved (finding 6).
        assert!(!hit(0, "<script src='https://x/y.js'>"));
        assert!(!hit(0, "<script src=https://x/y.js>"));
    }
}
