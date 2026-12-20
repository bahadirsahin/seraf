//! Guards that keep the repository in the shape the xtask design relies on.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use xtask::run::Cmd;
use xtask::text::is_commit_id;

use crate::repo_root;

// ---- .cargo/config.toml holds only [alias] ------------------------------------------------------

/// The one line the alias must be, exactly.
const ALIAS_LINE: &str = r#"xtask = "run --quiet --locked --manifest-path xtask/Cargo.toml --target-dir target/xtask --""#;

/// `Ok` if `text` is a cargo config that has nothing but `[alias]` and the one `xtask` alias line
/// (comments and blank lines aside).
///
/// `scripts/release-macos.sh` builds in this checkout, and `reproduce` builds old tags in worktrees
/// inside it: cargo reads this file in both. Anything but this alias could change how the product is
/// built, and a second alias could shadow a command.
fn only_the_alias(text: &str) -> Result<(), String> {
    let lines: Vec<(usize, &str)> = text
        .lines()
        .enumerate()
        .map(|(n, l)| (n + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .collect();
    match lines.as_slice() {
        [(_, "[alias]"), (_, line)] if *line == ALIAS_LINE => Ok(()),
        [] => Err("the config is empty: the alias 'xtask' is missing".to_owned()),
        [(n, first), ..] if *first != "[alias]" => {
            Err(format!("line {n}: expected [alias] first, found {first}"))
        }
        [_, (n, line), ..] if *line != ALIAS_LINE => Err(format!(
            "line {n}: expected exactly {ALIAS_LINE}, found {line}"
        )),
        [_, _, (n, line), ..] => Err(format!(
            "line {n}: nothing but the one alias is allowed, found {line}"
        )),
        _ => Err("the alias 'xtask' is missing".to_owned()),
    }
}

/// `.cargo/` holds `config.toml` and nothing else: cargo also reads `.cargo/config` (no extension),
/// and when both exist the file without the extension wins.
fn only_config_toml(names: &[String]) -> Result<(), String> {
    match names {
        [one] if one == "config.toml" => Ok(()),
        _ => Err(format!(
            ".cargo/ must hold only config.toml, found: {}",
            names.join(", ")
        )),
    }
}

#[test]
fn cargo_config_has_only_the_alias() {
    let text = fs::read_to_string(repo_root().join(".cargo/config.toml")).unwrap();
    assert_eq!(only_the_alias(&text), Ok(()));
    let mut names: Vec<String> = fs::read_dir(repo_root().join(".cargo"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(only_config_toml(&names), Ok(()));
    // Also not one level up: `reproduce` builds old tags in worktrees below this checkout, and cargo
    // reads every .cargo/ above them.
    assert!(!repo_root().join(".cargo/config").exists());
}

#[test]
fn the_alias_check_rejects_anything_else() {
    let ok = format!("# c\n[alias]\n{ALIAS_LINE}\n");
    assert_eq!(only_the_alias(&ok), Ok(()));
    assert_eq!(
        only_the_alias(&format!("[alias]\n  {ALIAS_LINE}  \n\n# end\n")),
        Ok(())
    );
    let bad_value = r#"xtask = "run --manifest-path evil/Cargo.toml --""#;
    for (bad, why) in [
        (
            format!("[build]\nrustflags = []\n[alias]\n{ALIAS_LINE}\n"),
            "line 1",
        ),
        (
            format!("[alias]\n{ALIAS_LINE}\n[env]\nA = \"1\"\n"),
            "line 3",
        ),
        (format!("[alias]\n{ALIAS_LINE}\n[[bin]]\n"), "line 3"),
        (format!("[alias]\n{ALIAS_LINE}\nother = \"r\"\n"), "line 3"),
        (format!("[alias]\n{ALIAS_LINE}\n{ALIAS_LINE}\n"), "line 3"),
        (format!("[alias]\nb = \"build\"\n{ALIAS_LINE}\n"), "line 2"),
        (
            format!("[alias]\n{ALIAS_LINE}\nxtask = \"run\"\n"),
            "line 3",
        ),
        (format!("[alias]\n{bad_value}\n"), "line 2"),
        ("[alias]\nxtask = \"r\"\n".to_owned(), "line 2"),
        (format!("[alias.xtask]\n{ALIAS_LINE}\n"), "line 1"),
        (format!("[ alias ]\n{ALIAS_LINE}\n"), "line 1"),
        (
            format!("build.target-dir = \"x\"\n[alias]\n{ALIAS_LINE}\n"),
            "line 1",
        ),
        ("[alias]\n".to_owned(), "missing"),
        (String::new(), "empty"),
    ] {
        let err = only_the_alias(&bad).expect_err(&bad);
        assert!(err.contains(why), "{bad:?}: {err}");
    }
}

#[test]
fn only_config_toml_is_allowed_in_the_cargo_folder() {
    let names = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(only_config_toml(&names(&["config.toml"])), Ok(()));
    for bad in [
        &["config", "config.toml"][..],
        &["config.toml", "credentials.toml"],
        &["config"],
        &[],
    ] {
        assert!(only_config_toml(&names(bad)).is_err(), "{bad:?}");
    }
}

// ---- the bash files `reproduce` takes from every tag (design 3.2) --------------------------------

/// `reproduce` runs from the current checkout but calls these files of the tag it rebuilds, and reads
/// `BUILDKIT_IMAGE` from the tag's `image.sh`. They are an interface and stay in bash. If one is ever
/// ported, `reproduce` must choose by which file the tag has; ADR 0031 says so.
const REPRODUCE_FILES: [&str; 6] = [
    "scripts/release-package.sh",
    "scripts/release-render.sh",
    "scripts/run.sh.in",
    "scripts/release-index.sh",
    "scripts/release-macos.sh",
    "scripts/image.sh",
];

#[test]
fn the_bash_files_reproduce_needs_exist() {
    for file in REPRODUCE_FILES {
        let path = repo_root().join(file);
        let meta =
            fs::metadata(&path).unwrap_or_else(|e| panic!("{file} is needed by `reproduce`: {e}"));
        assert!(meta.is_file(), "{file}");
        if std::path::Path::new(file)
            .extension()
            .is_some_and(|e| e == "sh")
        {
            assert!(
                meta.permissions().mode() & 0o100 != 0,
                "{file} is not executable"
            );
        }
    }
}

#[test]
fn reproduce_still_calls_them() {
    let text = fs::read_to_string(repo_root().join("scripts/reproduce.sh")).unwrap();
    for file in REPRODUCE_FILES.iter().filter(|f| !f.ends_with("run.sh.in")) {
        let name = file.trim_start_matches("scripts/");
        assert!(
            text.contains(name),
            "scripts/reproduce.sh no longer mentions {name}: update this guard and ADR 0031"
        );
    }
    // run.sh.in is read by the tag's release-render.sh, which `reproduce` calls.
    let render = fs::read_to_string(repo_root().join("scripts/release-render.sh")).unwrap();
    assert!(
        render.contains("run.sh.in"),
        "scripts/release-render.sh no longer reads run.sh.in: update this guard and ADR 0031"
    );
}

// ---- xtask/ported-from.txt (design 7.5) ----------------------------------------------------------

const PORTED_FROM: &str = "xtask/ported-from.txt";

/// Parse `<blob id>  <path>` lines (blank lines and `#` comments are skipped).
fn parse_ported_from(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut entries: Vec<(String, String)> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || {
            format!(
                "{PORTED_FROM} line {}: expected '<40 hex blob id>  <path>'",
                n + 1
            )
        };
        let (blob, path) = line.split_once("  ").ok_or_else(bad)?;
        let path_ok = !path.is_empty()
            && !path.starts_with('/')
            && !path
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
            && !path.contains(char::is_whitespace);
        if !is_commit_id(blob) || !path_ok {
            return Err(bad());
        }
        if entries.iter().any(|(_, p)| p == path) {
            return Err(format!(
                "{PORTED_FROM} line {}: {path} is listed twice",
                n + 1
            ));
        }
        entries.push((blob.to_owned(), path.to_owned()));
    }
    Ok(entries)
}

/// One message per listed script that no longer matches the tree. `blob_of` gives the git blob id of
/// the file in the working tree, or `None` when it does not exist.
fn check_ported_from(text: &str, blob_of: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let entries = match parse_ported_from(text) {
        Ok(entries) => entries,
        Err(message) => return vec![message],
    };
    let mut problems = Vec::new();
    for (blob, path) in entries {
        match blob_of(&path) {
            Some(now) if now == blob => {}
            Some(_) => problems.push(format!(
                "{path} changed since it was ported: port the change, then update {PORTED_FROM}"
            )),
            None => problems.push(format!(
                "{path} is listed in {PORTED_FROM} but does not exist: remove the line when the script is deleted"
            )),
        }
    }
    problems
}

#[test]
fn ported_scripts_have_not_changed() {
    let text = fs::read_to_string(repo_root().join(PORTED_FROM)).unwrap();
    let problems = check_ported_from(&text, |path| {
        repo_root().join(path).is_file().then(|| {
            Cmd::new("git")
                .args(["hash-object", "--", path])
                .current_dir(repo_root())
                .capture()
                .unwrap_or_else(|e| panic!("git hash-object {path}: {e}"))
        })
    });
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn ported_from_checker_on_made_up_data() {
    let a = "a".repeat(40);
    let b = "b".repeat(40);
    let tree = |path: &str| match path {
        "scripts/one.sh" => Some(a.clone()),
        "scripts/two.sh" => Some(b.clone()),
        _ => None,
    };
    // Empty, comments only, and matching lines are fine.
    assert_eq!(check_ported_from("", tree), Vec::<String>::new());
    assert_eq!(
        check_ported_from("# nothing yet\n\n", tree),
        Vec::<String>::new()
    );
    let ok = format!("# header\n{a}  scripts/one.sh\n\n{b}  scripts/two.sh\n");
    assert_eq!(check_ported_from(&ok, tree), Vec::<String>::new());

    // A changed script is reported by name, with the instruction.
    let changed = format!("{a}  scripts/one.sh\n{a}  scripts/two.sh\n");
    assert_eq!(
        check_ported_from(&changed, tree),
        [
            "scripts/two.sh changed since it was ported: port the change, then update xtask/ported-from.txt"
        ]
    );
    // A deleted script that is still listed.
    let gone = format!("{a}  scripts/gone.sh\n");
    let problems = check_ported_from(&gone, tree);
    assert_eq!(problems.len(), 1);
    assert!(
        problems[0]
            .starts_with("scripts/gone.sh is listed in xtask/ported-from.txt but does not exist")
    );
    // Several problems are all reported.
    let both = format!("{b}  scripts/one.sh\n{a}  scripts/gone.sh\n");
    assert_eq!(check_ported_from(&both, tree).len(), 2);
}

#[test]
fn ported_from_rejects_malformed_lines() {
    let a = "a".repeat(40);
    for bad in [
        format!("{a} scripts/one.sh\n"),           // one space
        format!("{a}\tscripts/one.sh\n"),          // tab
        format!("{}  scripts/one.sh\n", &a[..39]), // short id
        format!("{}  scripts/one.sh\n", "A".repeat(40)),
        format!("{a}  \n"),
        format!("{a}  /etc/passwd\n"),
        format!("{a}  ../x.sh\n"),
        format!("{a}  scripts//x.sh\n"),
        format!("{a}  scripts/a b.sh\n"),
        "scripts/one.sh\n".to_owned(),
        format!("{a}  scripts/one.sh\n{a}  scripts/one.sh\n"), // twice
    ] {
        let problems = check_ported_from(&bad, |_| Some(a.clone()));
        assert_eq!(problems.len(), 1, "{bad:?}: {problems:?}");
        assert!(
            problems[0].starts_with("xtask/ported-from.txt line "),
            "{bad:?}: {problems:?}"
        );
    }
}
