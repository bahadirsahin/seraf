//! `release-changelog` (ADR 0013), on files, against the results the bash script (awk) gave for the same
//! files, saved in `xtask/tests/expected/release-changelog/`.
//!
//! Every message of the script has a case. The cases of the merge itself are about each rule of the
//! awk program: what is a heading, an entry, a blank line, and what is not.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use crate::XTASK;
use crate::parity::{Case, Observed};
use crate::ported::{Script, check_case};
use crate::sandbox::Sandbox;

const SCRIPT: Script = Script {
    command: "release-changelog",
};

/// Run the case, check it against `xtask/tests/expected/release-changelog/NAME.txt`, give back what it did.
fn check_ported(name: &str, case: &Case) -> Observed {
    check_case(&SCRIPT, name, case)
}

const TOOLS: &[&str] = &[];

/// Run it on a `CHANGELOG.md` with `text` (none when `None`) and check the result.
fn case(name: &str, text: Option<&str>, args: &[&str]) {
    let write = |s: &Sandbox| {
        if let Some(text) = text {
            fs::write(s.work().join("CHANGELOG.md"), text).unwrap();
            fs::set_permissions(
                s.work().join("CHANGELOG.md"),
                fs::Permissions::from_mode(0o640),
            )
            .unwrap();
        }
    };
    let mut rust = vec![XTASK, "release-changelog"];
    rust.extend(args);
    let case = Case {
        tools: TOOLS,
        files: &[],
        setup: &write,
        stdin: "",
        a: &[],
        b: &rust,
    };
    check_ported(name, &case);
}

/// The merged text a good case must give, as a second, independent check of the expected file.
fn merged(text: &str, version: &str) -> Result<String, String> {
    xtask::release::changelog::merge(text.as_bytes(), version)
        .map(|b| String::from_utf8(b).unwrap())
}

const TWO_CRATES: &str = "\
# Changelog

All notable changes.

## [0.6.0] - 2026-02-01

### Added

- *(cli)* a new thing ([#12](https://example.invalid/pull/12))
- *(core)* a core thing ([#9](https://example.invalid/pull/9))

### Fixed

- *(cli)* a bug ([#10](https://example.invalid/pull/10))

## [0.6.0] - 2026-02-02

### Fixed

- *(web)* another bug ([#11](https://example.invalid/pull/11))
- *(cli)* a bug ([#10](https://example.invalid/pull/10))

### Added

- *(core)* a core thing ([#9](https://example.invalid/pull/9))
- *(web)* newest ([#13](https://example.invalid/pull/13))

## [0.5.0] - 2026-01-01

### Added

- old ([#1](https://example.invalid/pull/1))
";

#[test]
fn the_sections_of_the_crates_become_one() {
    case("merge", Some(TWO_CRATES), &["0.6.0"]);
    let want = "\
# Changelog

All notable changes.

## [0.6.0] - 2026-02-01

### Added

- *(web)* newest ([#13](https://example.invalid/pull/13))
- *(cli)* a new thing ([#12](https://example.invalid/pull/12))
- *(core)* a core thing ([#9](https://example.invalid/pull/9))

### Fixed

- *(web)* another bug ([#11](https://example.invalid/pull/11))
- *(cli)* a bug ([#10](https://example.invalid/pull/10))

## [0.5.0] - 2026-01-01

### Added

- old ([#1](https://example.invalid/pull/1))
";
    assert_eq!(merged(TWO_CRATES, "0.6.0"), Ok(want.to_owned()));
}

#[test]
fn one_section_and_a_section_at_the_end_of_the_file() {
    case(
        "last-section",
        Some("# C\n\n## [1.0.0]\n\n### Added\n\n- a (#2)\n- b (#3)\n"),
        &["1.0.0"],
    );
    // No newline at the end: the output has one.
    case("no-final-newline", Some("## [1.0.0]\n- a (#2)"), &["1.0.0"]);
    assert_eq!(
        merged("## [1.0.0]\n- a (#2)", "1.0.0"),
        Ok("## [1.0.0]\n\n### Other\n\n- a (#2)\n\n".to_owned())
    );
}

#[test]
fn what_is_in_a_section_and_where_it_goes() {
    // Entries before any group go to "### Other", which later entries and a real "### Other" share.
    case(
        "other-group",
        Some(
            "## [1.0.0]\n- first (#1)\n### Fixed\n- fixed (#2)\n### Other\n- literal other (#3)\n",
        ),
        &["1.0.0"],
    );
    // A group with no entries disappears; an entry is dropped only inside its own group.
    case(
        "empty-group-and-duplicates",
        Some(
            "## [1.0.0]\n### Empty\n### Added\n- a (#1)\n- a (#1)\n## [1.0.0]\n### Fixed\n- a (#1)\n### Added\n- a (#1)\n- b (#2)\n",
        ),
        &["1.0.0"],
    );
    // The first heading is kept as it is, the others (with other dates) go.
    case(
        "first-heading-wins",
        Some("## [1.0.0] - 2026-01-01\n- a (#1)\n## [1.0.0] - 2027-02-02\n- b (#2)\n"),
        &["1.0.0"],
    );
    // A heading line that continues after the version in the same way.
    case(
        "heading-with-text",
        Some("## [1.0.0]x\n- a (#1)\n"),
        &["1.0.0"],
    );
    // Only a heading of this version is a section; a longer version is another section.
    case(
        "longer-version",
        Some("## [1.0.0]\n- a (#1)\n## [1.0.00]\n- b (#2)\n"),
        &["1.0.0"],
    );
    case(
        "dot-is-a-dot",
        Some("## [1x0x0]\n- a (#1)\n## [1.0.0]\n- b (#2)\n"),
        &["1.0.0"],
    );
    // Text before and after the sections stays; so does anything between the sections of other versions.
    case(
        "text-around",
        Some(
            "top\n\n- a list outside (#7)\n## [0.9.0]\n- x (#5)\n## [1.0.0]\n- a (#1)\n## [0.8.0]\n### Added\n- y\n\nbottom\n",
        ),
        &["1.0.0"],
    );
}

#[test]
fn blank_lines_in_a_section_are_dropped_and_other_lines_are_refused() {
    case(
        "blank-lines",
        Some("## [1.0.0]\n\n   \n\t\n\r\n### Added\n\n- a (#1)\n\n\n"),
        &["1.0.0"],
    );
    case(
        "crlf",
        Some("## [1.0.0]\r\n### Added\r\n- a (#1)\r\n- b (#2)\r\n"),
        &["1.0.0"],
    );
    for (name, line) in [
        ("plain-text", "some text"),
        ("indented-continuation", "  more of the entry"),
        ("star-bullet", "* entry"),
        ("dash-without-space", "-entry"),
        ("heading-without-space", "###"),
        ("heading-level-four", "#### Details"),
        ("bracket-heading-level-three", "### [1.0.0]"),
        ("with-a-backslash", "a \\ b \u{e9}"),
    ] {
        case(
            &format!("unexpected-{name}"),
            Some(&format!(
                "## [1.0.0]\n### Added\n- a (#1)\n{line}\n## [0.9.0]\n"
            )),
            &["1.0.0"],
        );
    }
    // The same line outside the sections is just text.
    case(
        "plain-text-outside",
        Some("some text\n## [1.0.0]\n- a (#1)\n## [0.9.0]\nsome text\n"),
        &["1.0.0"],
    );
}

#[test]
fn entries_are_sorted_by_pull_request_number_newest_first() {
    let log = "## [1.0.0]\n### Added\n\
- none\n\
- two (#2)\n\
- ten (#10)\n\
- nine (#9)\n\
- also none\n\
- last number counts (#3) and (#30)\n\
- a hash alone # and #x are no number (#4)\n\
- same as nine (#9) second\n\
- zero padded (#007)\n\
- huge (#99999999999999999999999)\n";
    case("sort", Some(log), &["1.0.0"]);
    let out = merged(log, "1.0.0").unwrap();
    let entries: Vec<&str> = out.lines().filter(|l| l.starts_with("- ")).collect();
    assert_eq!(
        entries,
        [
            "- huge (#99999999999999999999999)",
            "- last number counts (#3) and (#30)",
            "- ten (#10)",
            "- nine (#9)",
            "- same as nine (#9) second",
            "- zero padded (#007)",
            "- a hash alone # and #x are no number (#4)",
            "- two (#2)",
            "- none",
            "- also none",
        ]
    );
}

#[test]
fn what_is_wrong_with_the_file() {
    // No section for the version, a section with no entries, and a second section after other text.
    case(
        "no-section",
        Some("# C\n## [0.9.0]\n- a (#1)\n"),
        &["1.0.0"],
    );
    case("empty-file", Some(""), &["1.0.0"]);
    case(
        "no-entries-at-the-end",
        Some("## [1.0.0]\n### Added\n\n"),
        &["1.0.0"],
    );
    case(
        "no-entries-before-another-section",
        Some("## [1.0.0]\n### Added\n## [0.9.0]\n- a (#1)\n"),
        &["1.0.0"],
    );
    case("no-entries-only-heading", Some("## [1.0.0]\n"), &["1.0.0"]);
    case(
        "second-section",
        Some("## [1.0.0]\n- a (#1)\n## [0.9.0]\n- b (#2)\n## [1.0.0]\n- c (#3)\n"),
        &["1.0.0"],
    );
    // The file is left as it was in each of these (the compared files show that).
}

#[test]
fn the_command_line_and_the_file() {
    case("no-argument", Some("## [1.0.0]\n- a (#1)\n"), &[]);
    case(
        "two-arguments",
        Some("## [1.0.0]\n- a (#1)\n"),
        &["1.0.0", "x"],
    );
    case("empty-version", Some("## [1.0.0]\n- a (#1)\n"), &[""]);
    case("no-file", None, &["1.0.0"]);
    // A folder is not a file.
    let folder = |s: &Sandbox| fs::create_dir(s.work().join("CHANGELOG.md")).unwrap();
    let case_ = Case {
        tools: TOOLS,
        files: &[],
        setup: &folder,
        stdin: "",
        a: &[],
        b: &[XTASK, "release-changelog", "1.0.0"],
    };
    check_ported("folder", &case_);
}
