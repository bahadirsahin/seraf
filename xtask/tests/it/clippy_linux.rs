//! `cargo xtask clippy-linux`, checked against what `scripts/clippy-linux.sh` did, with a fake `docker` that logs its
//! calls and answers from files (`fakes/docker-NAME` is the exit code of the call, `fakes/docker-NAME.out`
//! what it prints), so that no image is built, listed, removed or run for real.
//!
//! `build` also writes what its context folder holds to `context.txt` in the sandbox.

use std::fs;
use std::os::unix::fs::symlink;

use crate::ported::{Script, Spec, check, logging_fake};
use crate::sandbox::Sandbox;

const SCRIPT: Script = Script {
    command: "clippy-linux",
};

const TOOLS: &[&str] = &[
    "git", "sed", "cat", "shasum", "tar", "find", "sort", "readlink",
];

const DOCKER: &str = r#"code() { if [ -f "$SANDBOX_FAKES/docker-$1" ]; then cat "$SANDBOX_FAKES/docker-$1"; else echo "$2"; fi; }
out() { if [ -f "$SANDBOX_FAKES/docker-$1.out" ]; then cat "$SANDBOX_FAKES/docker-$1.out"; fi; }
case "$1" in
  info) exit "$(code info 0)" ;;
  context) out context; exit "$(code context 0)" ;;
  image)
    case "$2" in
      inspect) exit "$(code inspect 0)" ;;
      ls) out ls; exit "$(code ls 0)" ;;
      rm) exit "$(code rm 0)" ;;
    esac ;;
  build)
    for last; do :; done
    {
      (cd "$last" && find . | sort)
      (cd "$last" && find . -type l | sort | while IFS= read -r l; do echo "$l -> $(readlink "$l")"; done)
      (cd "$last" && find . -type f | sort | while IFS= read -r f; do [ -f "$f" ] || continue; echo "$f: $(cat "$f")"; done)
    } > "$SANDBOX_FAKES/../context.txt"
    exit "$(code build 0)" ;;
  run) exit "$(code run 0)" ;;
esac
exit 99"#;

/// The files the script reads, a repository around them, and the fakes `uname` and `docker`.
fn world(s: &Sandbox) {
    s.init_repo();
    s.fake("uname", &[(&["-s"], 0, "Darwin\\n")]);
    logging_fake(s, "docker", DOCKER);
    let work = s.work();
    fs::write(
        work.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.100.1\"\ncomponents = [\"clippy\"]\n",
    )
    .unwrap();
    fs::create_dir_all(work.join("docker")).unwrap();
    fs::write(
        work.join("docker/clippy.Dockerfile"),
        "# clippy\nFROM mirror.gcr.io/library/rust:1.100.1-trixie@sha256:abc AS toolchain\nRUN true\n",
    )
    .unwrap();
    fs::write(work.join("Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(work.join("Cargo.lock"), "# lock\n").unwrap();
    fs::create_dir_all(work.join("crates/a/src")).unwrap();
    fs::write(work.join("crates/a/Cargo.toml"), "[package]\n").unwrap();
    fs::write(work.join("crates/a/src/lib.rs"), "// lib\n").unwrap();
}

fn code(s: &Sandbox, name: &str, value: &str) {
    fs::write(s.root().join("fakes").join(format!("docker-{name}")), value).unwrap();
}

fn out(s: &Sandbox, name: &str, text: &str) {
    fs::write(
        s.root().join("fakes").join(format!("docker-{name}.out")),
        text,
    )
    .unwrap();
}

/// The tag the script gives the image: 16 hex digits of the SHA-256 of the three files.
fn image_tag(s: &Sandbox) -> String {
    let mut all = Vec::new();
    for file in [
        "docker/clippy.Dockerfile",
        "rust-toolchain.toml",
        "Cargo.lock",
    ] {
        all.extend(fs::read(s.work().join(file)).unwrap());
    }
    let o = std::process::Command::new("shasum")
        .args(["-a", "256"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(&all).unwrap();
            child.wait_with_output().unwrap()
        })
        .unwrap();
    format!(
        "seraf-clippy-linux:{}",
        &String::from_utf8(o.stdout).unwrap()[..16]
    )
}

fn case(name: &str, args: &[&str], setup: &dyn Fn(&Sandbox)) {
    check(
        &SCRIPT,
        &Spec {
            name,
            tools: TOOLS,
            setup: &|s| {
                world(s);
                setup(s);
            },
            args,
            env: &[],
        },
    );
}

fn nothing(_: &Sandbox) {}

#[test]
fn on_linux_plain_clippy_covers_it() {
    case("linux_host", &[], &|s| {
        s.fake("uname", &[(&["-s"], 0, "Linux\\n")]);
    });
}

#[test]
fn without_docker_the_step_is_skipped_and_says_so() {
    case("docker_not_installed", &[], &|s| {
        fs::remove_file(s.root().join("bin/docker")).unwrap();
    });
    case("docker_not_running", &[], &|s| code(s, "info", "1"));
}

#[test]
fn the_rust_version_of_the_dockerfile_must_be_the_pinned_one() {
    case("rust_version_differs", &[], &|s| {
        fs::write(
            s.work().join("docker/clippy.Dockerfile"),
            "FROM mirror.gcr.io/library/rust:1.99.0-trixie@sha256:abc AS toolchain\n",
        )
        .unwrap();
    });
    case("no_channel_line", &[], &|s| {
        fs::write(
            s.work().join("rust-toolchain.toml"),
            "[toolchain]\nprofile = \"minimal\"\n",
        )
        .unwrap();
    });
    case("no_from_line", &[], &|s| {
        fs::write(
            s.work().join("docker/clippy.Dockerfile"),
            "FROM scratch AS toolchain\n",
        )
        .unwrap();
    });
    case("both_empty", &[], &|s| {
        fs::write(s.work().join("rust-toolchain.toml"), "").unwrap();
        fs::write(s.work().join("docker/clippy.Dockerfile"), "").unwrap();
    });
}

/// sed and cat of the host word a missing file in their own ways; the test only needs the failure.
#[test]
fn a_file_that_is_missing_ends_the_check_with_the_tools_exit_code() {
    let sed = "[ -f \"$3\" ] || { echo \"sed: $3: No such file\" >&2; exit 2; }\nexec /usr/bin/sed \"$@\"";
    case("toolchain_file_missing", &[], &|s| {
        logging_fake(s, "sed", sed);
        fs::remove_file(s.work().join("rust-toolchain.toml")).unwrap();
    });
    case("dockerfile_missing", &[], &|s| {
        logging_fake(s, "sed", sed);
        fs::remove_file(s.work().join("docker/clippy.Dockerfile")).unwrap();
    });
    case("cargo_lock_missing", &[], &|s| {
        fs::remove_file(s.work().join("Cargo.lock")).unwrap();
    });
}

#[test]
fn an_image_that_exists_is_run_without_a_build() {
    case("image_exists", &[], &nothing);
    // Arguments are ignored.
    case("image_exists_with_arguments", &["--fix", "x"], &nothing);
}

#[test]
fn the_exit_code_of_the_container_is_the_exit_code_of_the_check() {
    case("run_fails", &[], &|s| code(s, "run", "101"));
    case("run_exit_one", &[], &|s| code(s, "run", "1"));
}

#[test]
fn a_missing_image_is_built_from_the_files_cargo_needs() {
    case("image_missing_builds", &[], &|s| {
        code(s, "inspect", "1");
        let work = s.work();
        // Tracked, and not committed; untracked but not ignored; ignored; tracked but deleted; a
        // link to a file, a link to nothing, a link to a folder; names with a space and a newline;
        // files outside the three paths.
        fs::write(work.join(".gitignore"), "ignored.rs\ntarget/\n").unwrap();
        s.git(&[
            "add",
            "-f",
            "Cargo.toml",
            "Cargo.lock",
            "crates",
            ".gitignore",
        ]);
        fs::write(work.join("crates/a/untracked.rs"), "// new\n").unwrap();
        fs::write(work.join("crates/a/ignored.rs"), "// ignored\n").unwrap();
        fs::write(work.join("crates/a/gone.rs"), "// gone\n").unwrap();
        s.git(&["add", "crates/a/gone.rs"]);
        fs::remove_file(work.join("crates/a/gone.rs")).unwrap();
        symlink("src/lib.rs", work.join("crates/a/link.rs")).unwrap();
        symlink("nothing.rs", work.join("crates/a/broken.rs")).unwrap();
        symlink("src", work.join("crates/a/folder-link")).unwrap();
        fs::write(work.join("crates/a/with space.rs"), "// space\n").unwrap();
        fs::write(work.join("crates/a/with\nnewline.rs"), "// newline\n").unwrap();
        fs::write(work.join("crates/a/-dash.rs"), "// dash\n").unwrap();
        fs::write(work.join("outside.rs"), "// outside\n").unwrap();
        fs::create_dir_all(work.join("docs")).unwrap();
        fs::write(work.join("docs/a.md"), "# a\n").unwrap();
        fs::write(work.join("Cargo.toml.orig"), "x\n").unwrap();
    });
}

#[test]
fn only_the_three_newest_other_images_are_kept() {
    let others = |s: &Sandbox, n: usize, with_current: bool| {
        let mut list: Vec<String> = (1..=n)
            .map(|i| format!("seraf-clippy-linux:old{i}"))
            .collect();
        if with_current {
            list.insert(list.len().min(1), image_tag(s));
        }
        out(s, "ls", &(list.join("\n") + "\n"));
    };
    case("build_removes_all_but_three_others", &[], &|s| {
        code(s, "inspect", "1");
        others(s, 7, true);
    });
    case("build_with_three_others_removes_nothing", &[], &|s| {
        code(s, "inspect", "1");
        others(s, 3, true);
    });
    case("build_with_no_others", &[], &|s| {
        code(s, "inspect", "1");
        others(s, 0, true);
    });
    case("build_without_a_list", &[], &|s| {
        code(s, "inspect", "1");
    });
    case("build_a_failing_remove_is_ignored", &[], &|s| {
        code(s, "inspect", "1");
        code(s, "rm", "1");
        others(s, 5, false);
    });
}

#[test]
fn a_failing_build_says_so() {
    case("build_fails", &[], &|s| {
        code(s, "inspect", "1");
        code(s, "build", "3");
    });
}

#[test]
fn a_failing_list_of_images_ends_the_check_with_its_exit_code() {
    case("list_fails_after_build", &[], &|s| {
        code(s, "inspect", "1");
        code(s, "ls", "7");
        out(s, "ls", "seraf-clippy-linux:old1\n");
    });
}

#[test]
fn a_builder_that_cannot_be_named_is_passed_as_nothing() {
    case("context_show_fails", &[], &|s| {
        code(s, "inspect", "1");
        code(s, "context", "1");
    });
    case("context_show_names_a_builder", &[], &|s| {
        code(s, "inspect", "1");
        out(s, "context", "colima\n");
    });
}

#[test]
fn the_check_is_not_confused_by_what_it_finds_around_it() {
    // The container script and the tag come from the files, not from the folder's name or state.
    case("image_exists_dirty_tree", &[], &|s| {
        fs::write(s.work().join("crates/a/dirty.rs"), "x\n").unwrap();
    });
}
