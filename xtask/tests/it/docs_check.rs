//! `cargo xtask docs-check`, checked against what `scripts/docs-check.sh` did: every `fail` line, every check, both
//! tools' places, and `--fetch` with a fake `curl` (nothing is downloaded).
//!
//! The fakes: `mdbook` and `lychee` are scripts that log their call and answer `--version`; `mdbook
//! build` copies the site that the case set up (`fakes/site`) to `target/book/seraf`. `curl` copies an
//! archive that the case made; `shasum` is the real one, except where a case needs the pinned
//! checksums to pass.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::ported::{Script, Spec, check, logging_fake, write_exec};
use crate::sandbox::Sandbox;

const SCRIPT: Script = Script {
    command: "docs-check",
};

// GNU tar runs gzip for a .tgz.
const TOOLS: &[&str] = &[
    "find", "rm", "cp", "mkdir", "tar", "gzip", "shasum", "chmod", "cat",
];

fn mdbook(marker: &str, version: &str, version_code: i32, build_code: i32, after: &str) -> String {
    format!(
        r#"#!/bin/sh
echo "mdbook $# $* {marker} $PWD" >> "$SANDBOX_CALLS"
case "$1" in
  --version) echo "{version}"; exit {version_code} ;;
  build)
    mkdir -p target/book
    cp -R "$SANDBOX_FAKES/site" target/book/seraf
    {after}
    exit {build_code} ;;
esac
exit 64
"#
    )
}

fn lychee(marker: &str, version: &str, version_code: i32, run_code: i32) -> String {
    format!(
        r#"#!/bin/sh
echo "lychee $# $* {marker} $PWD" >> "$SANDBOX_CALLS"
case "$1" in
  --version) echo "{version}"; exit {version_code} ;;
esac
exit {run_code}
"#
    )
}

fn good_mdbook() -> String {
    mdbook("m", "mdbook v0.5.4", 0, 0, "")
}

fn good_lychee() -> String {
    lychee("l", "lychee 0.24.2", 0, 0)
}

/// Both tools in `.tools/bin`, and a clean site.
fn world(s: &Sandbox) {
    write_exec(&s.work().join(".tools/bin/mdbook"), &good_mdbook());
    write_exec(&s.work().join(".tools/bin/lychee"), &good_lychee());
    site(
        s,
        &[(
            "index.html",
            "<html><a href=\"https://example.com/\">x</a></html>\n",
        )],
    );
}

fn on_path(s: &Sandbox, name: &str, content: &str) {
    write_exec(&s.root().join("bin").join(name), content);
}

fn in_tools(s: &Sandbox, name: &str, content: &str) {
    write_exec(&s.work().join(".tools/bin").join(name), content);
}

/// The site the fake `mdbook build` makes.
fn site(s: &Sandbox, files: &[(&str, &str)]) {
    let dir = s.root().join("fakes/site");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (name, content) in files {
        let path = dir.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}

fn case(name: &str, setup: &dyn Fn(&Sandbox), args: &[&str]) {
    check(
        &SCRIPT,
        &Spec {
            name,
            tools: TOOLS,
            setup,
            args,
            env: &[],
        },
    );
}

#[test]
fn the_tools_in_tools_bin_build_and_check_a_clean_site() {
    case("ok_tools_in_tools_bin", &world, &[]);
}

#[test]
fn the_tools_on_the_path_are_used_when_tools_bin_has_none() {
    case(
        "ok_tools_on_path",
        &|s| {
            world(s);
            fs::remove_dir_all(s.work().join(".tools")).unwrap();
            on_path(s, "mdbook", &good_mdbook());
            on_path(s, "lychee", &good_lychee());
        },
        &[],
    );
}

#[test]
fn tools_bin_wins_over_the_path() {
    case(
        "tools_bin_wins_over_path",
        &|s| {
            world(s);
            on_path(s, "mdbook", &mdbook("path", "mdbook v0.5.4", 0, 0, ""));
            on_path(s, "lychee", &lychee("path", "lychee 0.24.2", 0, 0));
        },
        &[],
    );
}

#[test]
fn a_tool_in_tools_bin_that_cannot_run_is_skipped() {
    case(
        "tools_bin_not_executable",
        &|s| {
            world(s);
            let file = s.work().join(".tools/bin/mdbook");
            fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
            on_path(s, "mdbook", &mdbook("path", "mdbook v0.5.4", 0, 0, ""));
        },
        &[],
    );
}

#[test]
fn a_missing_tool_says_how_to_get_it() {
    case(
        "mdbook_missing",
        &|s| {
            world(s);
            fs::remove_file(s.work().join(".tools/bin/mdbook")).unwrap();
        },
        &[],
    );
    case(
        "lychee_missing",
        &|s| {
            world(s);
            fs::remove_file(s.work().join(".tools/bin/lychee")).unwrap();
        },
        &[],
    );
    case(
        "both_missing",
        &|s| {
            world(s);
            fs::remove_dir_all(s.work().join(".tools")).unwrap();
        },
        &[],
    );
}

#[test]
fn a_tool_of_another_version_is_refused() {
    case(
        "mdbook_wrong_version",
        &|s| {
            world(s);
            in_tools(s, "mdbook", &mdbook("m", "mdbook v0.5.3", 0, 0, ""));
        },
        &[],
    );
    case(
        "lychee_wrong_version",
        &|s| {
            world(s);
            in_tools(s, "lychee", &lychee("l", "lychee 0.24.1", 0, 0));
        },
        &[],
    );
    // The check is of the whole line.
    case(
        "mdbook_version_with_extra_text",
        &|s| {
            world(s);
            in_tools(s, "mdbook", &mdbook("m", "mdbook v0.5.4 (extra)", 0, 0, ""));
        },
        &[],
    );
}

#[test]
fn a_tool_whose_version_fails_ends_the_check_with_its_exit_code() {
    case(
        "mdbook_version_fails",
        &|s| {
            world(s);
            in_tools(s, "mdbook", &mdbook("m", "mdbook v0.5.4", 3, 0, ""));
        },
        &[],
    );
    case(
        "lychee_version_fails",
        &|s| {
            world(s);
            in_tools(s, "lychee", &lychee("l", "lychee 0.24.2", 4, 0));
        },
        &[],
    );
}

#[test]
fn a_failing_build_ends_the_check_with_its_exit_code() {
    case(
        "mdbook_build_fails",
        &|s| {
            world(s);
            in_tools(s, "mdbook", &mdbook("m", "mdbook v0.5.4", 0, 5, ""));
        },
        &[],
    );
}

#[test]
fn the_old_site_is_removed_before_the_build() {
    case(
        "old_site_removed",
        &|s| {
            world(s);
            let old = s.work().join("target/book");
            fs::create_dir_all(&old).unwrap();
            fs::write(old.join("old.html"), "<script src=\"https://x/y.js\">\n").unwrap();
        },
        &[],
    );
}

/// The three greps and the elements they look at: each must fail on its own.
#[test]
fn something_from_another_origin_fails_the_check() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "script",
            "index.html",
            "<script src=\"https://x/y.js\"></script>\n",
        ),
        (
            "script_protocol_relative",
            "index.html",
            "<script src=\"//x/y.js\"></script>\n",
        ),
        (
            "script_http",
            "index.html",
            "<script type=\"module\" src=\"http://x/y.js\"></script>\n",
        ),
        (
            "img",
            "index.html",
            "<p><img alt=a src=\"https://x/y.png\"></p>\n",
        ),
        ("iframe", "index.html", "<iframe src=\"//x/\"></iframe>\n"),
        (
            "source",
            "index.html",
            "<source src=\"https://x/y.webp\">\n",
        ),
        (
            "video",
            "index.html",
            "<video src=\"https://x/y.mp4\"></video>\n",
        ),
        (
            "audio",
            "index.html",
            "<audio src=\"https://x/y.mp3\"></audio>\n",
        ),
        ("embed", "index.html", "<embed src=\"https://x/y.swf\">\n"),
        (
            "srcset",
            "index.html",
            "<img srcset=\"https://x/y.png 2x\">\n",
        ),
        (
            "link_href",
            "index.html",
            "<link rel=\"stylesheet\" href=\"https://x/y.css\">\n",
        ),
        (
            "link_href_protocol_relative",
            "index.html",
            "<link href=\"//x/y.css\" rel=stylesheet>\n",
        ),
        (
            "css_url",
            "css/site.css",
            "a { background: url(https://x/y.png) }\n",
        ),
        (
            "css_url_quoted",
            "css/site.css",
            "a { background: url( \"//x/y.png\") }\n",
        ),
        (
            "css_import",
            "css/site.css",
            "@import \"https://x/y.css\";\n",
        ),
        (
            "css_import_url",
            "css/site.css",
            "@import url('//x/y.css');\n",
        ),
        (
            "js_url",
            "js/site.js",
            "var s = \"x{background:url(https://x/y.png)}\";\n",
        ),
        (
            "html_inline_style",
            "index.html",
            "<div style=\"background:url(//x/y.png)\"></div>\n",
        ),
    ];
    for (name, file, content) in cases {
        case(
            &format!("other_origin_{name}"),
            &|s| {
                world(s);
                site(s, &[(file, content)]);
            },
            &[],
        );
    }
}

#[test]
fn only_the_lines_of_the_first_pattern_that_matches_are_shown() {
    // A script tag (first pattern) and a stylesheet url() (third): the third is not looked for.
    case(
        "other_origin_first_pattern_only",
        &|s| {
            world(s);
            site(
                s,
                &[(
                    "index.html",
                    "ok\n<style>a{background:url(//x/y.png)}</style>\n<script src=\"//x/a.js\"></script>\n<img src=\"https://x/b.png\">\n",
                )],
            );
        },
        &[],
    );
}

#[test]
fn only_the_file_with_something_from_another_origin_is_named() {
    // One bad file among many, in several folders: the order that `find` lists files in depends on
    // the file system, so a case with two bad files could not be kept as an expected file.
    case(
        "other_origin_one_of_several_files",
        &|s| {
            world(s);
            site(
                s,
                &[
                    ("index.html", "<p>fine</p>\n"),
                    ("a/b/page.html", "<img src=\"https://x/2.png\">\n"),
                    ("a/c.css", "a { color: red }\n"),
                    ("z.js", "x = 1\n"),
                    ("clean.html", "<p>fine</p>\n"),
                ],
            );
        },
        &[],
    );
}

#[test]
fn files_listed_before_find_fails_are_still_checked() {
    case(
        "find_fails_halfway",
        &|s| {
            world(s);
            site(
                s,
                &[("index.html", "<script src=\"https://x/y.js\"></script>\n")],
            );
            on_path(
                s,
                "find",
                "#!/bin/sh\necho \"$1/seraf/index.html\"\necho 'find: broke off' >&2\nexit 1\n",
            );
        },
        &[],
    );
}

#[test]
fn a_failing_scan_does_not_reach_lychee() {
    case(
        "other_origin_stops_before_lychee",
        &|s| {
            world(s);
            site(s, &[("index.html", "<script src=\"//x/1.js\"></script>\n")]);
            in_tools(s, "lychee", &lychee("l", "lychee 0.24.2", 0, 9));
        },
        &[],
    );
}

#[test]
fn links_to_click_and_other_files_are_not_looked_at() {
    case(
        "links_and_other_files_are_fine",
        &|s| {
            world(s);
            site(
                s,
                &[
                    (
                        "index.html",
                        "<a href=\"https://example.com/\">x</a>\n<a href=\"//example.com/\">y</a>\n<img src=\"/local.png\">\n<link href=\"style.css\" rel=\"stylesheet\">\n<script src=\"a.js\"></script>\n",
                    ),
                    ("notes.txt", "<script src=\"https://x/y.js\"></script>\n"),
                    ("logo.svg", "<image href=\"https://x/y.png\"/>\n"),
                    ("no-newline.html", "<p>no newline at the end</p>"),
                ],
            );
        },
        &[],
    );
}

/// Findings 6 of the design: the script does not see these; the port must not either, until a fix
/// is approved.
#[test]
fn what_the_script_does_not_see_stays_unseen() {
    case(
        "other_origin_unseen_forms",
        &|s| {
            world(s);
            site(
                s,
                &[(
                    "index.html",
                    "<script src='https://x/a.js'></script>\n<script src=https://x/b.js></script>\n<img srcset=\"a.png 1x, https://x/c.png 2x\">\n<object data=\"https://x/d.swf\"></object>\n<SCRIPT SRC=\"https://x/e.js\"></SCRIPT>\n",
                )],
            );
        },
        &[],
    );
}

#[test]
fn a_file_that_cannot_be_read_is_reported_by_grep_and_passes() {
    case(
        "unreadable_site_file",
        &|s| {
            world(s);
            site(
                s,
                &[("secret.html", "<script src=\"//x/y.js\"></script>\n")],
            );
            in_tools(
                s,
                "mdbook",
                &mdbook(
                    "m",
                    "mdbook v0.5.4",
                    0,
                    0,
                    "chmod 000 target/book/seraf/secret.html",
                ),
            );
        },
        &[],
    );
}

#[test]
fn an_empty_site_is_fine() {
    case(
        "empty_site",
        &|s| {
            world(s);
            site(s, &[]);
        },
        &[],
    );
}

#[test]
fn lychee_fails_the_check_with_its_exit_code() {
    case(
        "lychee_fails",
        &|s| {
            world(s);
            in_tools(s, "lychee", &lychee("l", "lychee 0.24.2", 0, 2));
        },
        &[],
    );
}

#[test]
fn arguments_other_than_fetch_are_ignored() {
    case("unknown_argument", &world, &["--fetsh"]);
    case("two_arguments", &world, &["a", "b"]);
}

// ---- --fetch --------------------------------------------------------------------------------

/// The archives `curl` hands out, and the fakes: `uname`, `curl`.
fn fetch_world(s: &Sandbox, os: &str, arch: &str) {
    site(s, &[("index.html", "<p>x</p>\n")]);
    s.fake(
        "uname",
        &[
            (&["-s"], 0, &format!("{os}\\n")),
            (&["-m"], 0, &format!("{arch}\\n")),
        ],
    );
    for (name, tool) in [
        ("mdbook", mdbook("fetched", "mdbook v0.5.4", 0, 0, "")),
        ("lychee", lychee("fetched", "lychee 0.24.2", 0, 0)),
    ] {
        let from = s.root().join("fakes/archive").join(name);
        write_exec(&from.join(name), &tool);
        archive(s, name, &from, name);
    }
    logging_fake(
        s,
        "curl",
        r#"out=; url=
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift ;; -*) ;; *) url="$1" ;; esac
  shift
done
case "$url" in *mdBook*) a=mdbook ;; *) a=lychee ;; esac
if [ -f "$SANDBOX_FAKES/curl-fails-$a" ]; then exit "$(cat "$SANDBOX_FAKES/curl-fails-$a")"; fi
cp "$SANDBOX_FAKES/$a.tgz" "$out""#,
    );
}

fn archive(s: &Sandbox, name: &str, dir: &Path, member: &str) {
    let tgz = s.root().join("fakes").join(format!("{name}.tgz"));
    let out = s.exec(&[
        "tar",
        "-czf",
        &tgz.to_string_lossy(),
        "-C",
        &dir.to_string_lossy(),
        member,
    ]);
    assert_eq!(out.code, 0, "{}", out.stderr);
}

/// `shasum -c` that says yes: the pinned checksums are of the real archives, which a test cannot make.
fn shasum_says_yes(s: &Sandbox) {
    logging_fake(
        s,
        "shasum",
        r#"while IFS= read -r l; do norm "$l"; echo "shasum stdin [$N]" >> "$SANDBOX_CALLS"; done"#,
    );
}

fn fetch_case(name: &str, os: &str, arch: &str, args: &[&str], more: &dyn Fn(&Sandbox)) {
    case(
        name,
        &|s| {
            fetch_world(s, os, arch);
            more(s);
        },
        args,
    );
}

fn nothing(_: &Sandbox) {}

#[test]
fn fetch_installs_the_pinned_tools_and_goes_on_with_the_check() {
    fetch_case(
        "fetch_ok_darwin_arm64",
        "Darwin",
        "arm64",
        &["--fetch"],
        &|s| {
            shasum_says_yes(s);
        },
    );
    fetch_case(
        "fetch_ok_linux_x86_64",
        "Linux",
        "x86_64",
        &["--fetch"],
        &|s| {
            shasum_says_yes(s);
        },
    );
}

#[test]
fn fetch_replaces_the_tools_that_are_there() {
    fetch_case(
        "fetch_replaces_tools",
        "Linux",
        "x86_64",
        &["--fetch"],
        &|s| {
            shasum_says_yes(s);
            in_tools(s, "mdbook", "old\n");
            in_tools(s, "lychee", "old\n");
        },
    );
}

#[test]
fn fetch_refuses_a_platform_without_a_pinned_download() {
    for (name, os, arch) in [
        ("fetch_unsupported_linux_aarch64", "Linux", "aarch64"),
        ("fetch_unsupported_darwin_x86_64", "Darwin", "x86_64"),
        ("fetch_unsupported_freebsd", "FreeBSD", "amd64"),
    ] {
        fetch_case(name, os, arch, &["--fetch"], &nothing);
    }
}

#[test]
fn fetch_checks_the_checksums_before_it_extracts_anything() {
    // The real shasum: the fake archives do not have the pinned checksums.
    fetch_case(
        "fetch_checksum_mismatch",
        "Linux",
        "x86_64",
        &["--fetch"],
        &nothing,
    );
}

#[test]
fn fetch_stops_at_a_failed_download() {
    fetch_case(
        "fetch_first_download_fails",
        "Linux",
        "x86_64",
        &["--fetch"],
        &|s| {
            fs::write(s.root().join("fakes/curl-fails-mdbook"), "22").unwrap();
        },
    );
    fetch_case(
        "fetch_second_download_fails",
        "Linux",
        "x86_64",
        &["--fetch"],
        &|s| {
            fs::write(s.root().join("fakes/curl-fails-lychee"), "6").unwrap();
        },
    );
}

#[test]
fn fetch_with_another_argument_fetches_first_and_then_says_how_to_call_it() {
    fetch_case(
        "fetch_then_extra_argument",
        "Linux",
        "x86_64",
        &["--fetch", "x"],
        &|s| {
            shasum_says_yes(s);
        },
    );
}

#[test]
fn fetch_needs_an_executable_lychee_in_the_archive() {
    fetch_case(
        "fetch_lychee_not_executable",
        "Linux",
        "x86_64",
        &["--fetch"],
        &|s| {
            shasum_says_yes(s);
            let dir = s.root().join("fakes/archive/lychee2");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("lychee"), "not executable\n").unwrap();
            archive(s, "lychee", &dir, "lychee");
        },
    );
}

#[test]
fn fetch_only_when_it_is_the_first_argument() {
    // `--fetch` second is ignored like any other argument, and nothing is downloaded.
    case("fetch_not_first", &world, &["x", "--fetch"]);
}
