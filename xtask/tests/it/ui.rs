//! `cargo xtask ui`, checked against what `scripts/ui.sh` did, with a fake `docker` (it logs its calls and exits with the
//! code in `fakes/docker-build` or `fakes/docker-run`, else 0) and a fake `id`. The real browser image
//! is never started.

use std::fs;

use crate::ported::{Script, Spec, check, logging_fake};
use crate::sandbox::Sandbox;

const SCRIPT: Script = Script { command: "ui" };

const TOOLS: &[&str] = &["git", "sed", "rm", "mkdir", "cat"];

const DIR: &str = "crates/seraf-web/tests/ui";

const DOCKER: &str = r#"f="$SANDBOX_FAKES/docker-$1"
if [ -f "$f" ]; then exit "$(cat "$f")"; fi
exit 0"#;

/// A repository with the files the script reads, and the fakes.
fn world(s: &Sandbox) {
    s.init_repo();
    s.fake("id", &[(&["-u"], 0, "501\\n"), (&["-g"], 0, "20\\n")]);
    logging_fake(s, "docker", DOCKER);
    let work = s.work();
    fs::create_dir_all(work.join(DIR).join("baselines")).unwrap();
    fs::write(work.join(DIR).join("baselines/a.png"), "png\n").unwrap();
    fs::write(
        work.join(DIR).join("package.json"),
        "{\n  \"devDependencies\": {\n    \"@playwright/test\": \"1.55.0\"\n  }\n}\n",
    )
    .unwrap();
    fs::write(
        work.join(DIR).join("Dockerfile"),
        ui_dockerfile("1.55.0", "1.100.1"),
    )
    .unwrap();
    fs::create_dir_all(work.join("docker")).unwrap();
    fs::write(work.join("docker/Dockerfile"), main_dockerfile("1.100.1")).unwrap();
}

fn ui_dockerfile(playwright: &str, rust: &str) -> String {
    format!(
        "FROM mirror.gcr.io/library/rust:{rust}-trixie@sha256:abc AS fixture\nRUN build\nFROM mcr.microsoft.com/playwright:v{playwright}-noble@sha256:def\nCOPY x /x\n"
    )
}

fn main_dockerfile(rust: &str) -> String {
    format!("FROM mirror.gcr.io/library/rust:{rust}-trixie@sha256:abc AS builder\nRUN build\n")
}

fn exit_code(s: &Sandbox, sub: &str, value: &str) {
    fs::write(s.root().join("fakes").join(format!("docker-{sub}")), value).unwrap();
}

fn case(name: &str, args: &[&str], env: &[&str], setup: &dyn Fn(&Sandbox)) {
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
            env,
        },
    );
}

fn nothing(_: &Sandbox) {}

// sed of the host words a missing file in its own way; the test only needs the failure.
const SED: &str =
    "[ -f \"$3\" ] || { echo \"sed: $3: No such file\" >&2; exit 2; }\nexec /usr/bin/sed \"$@\"";

#[test]
fn build_builds_the_image() {
    case("build_ok", &["build"], &[], &nothing);
    // Extra arguments are ignored by `build`.
    case(
        "build_extra_arguments",
        &["build", "a", "--b"],
        &[],
        &nothing,
    );
}

#[test]
fn build_refuses_playwright_and_image_of_different_versions() {
    case("playwright_versions_differ", &["build"], &[], &|s| {
        fs::write(
            s.work().join(DIR).join("Dockerfile"),
            ui_dockerfile("1.54.0", "1.100.1"),
        )
        .unwrap();
    });
    case("no_playwright_in_package_json", &["build"], &[], &|s| {
        fs::write(s.work().join(DIR).join("package.json"), "{}\n").unwrap();
    });
    case("no_playwright_image_in_dockerfile", &["build"], &[], &|s| {
        fs::write(s.work().join(DIR).join("Dockerfile"), "FROM scratch\n").unwrap();
    });
    case("playwright_both_empty", &["build"], &[], &|s| {
        fs::write(s.work().join(DIR).join("package.json"), "{}\n").unwrap();
        fs::write(s.work().join(DIR).join("Dockerfile"), "FROM scratch AS x\n").unwrap();
    });
}

#[test]
fn build_refuses_a_rust_builder_that_differs_from_the_main_one() {
    case("rust_builders_differ", &["build"], &[], &|s| {
        fs::write(
            s.work().join(DIR).join("Dockerfile"),
            ui_dockerfile("1.55.0", "1.99.0"),
        )
        .unwrap();
    });
    case(
        "rust_builder_missing_in_ui_dockerfile",
        &["build"],
        &[],
        &|s| {
            fs::write(
                s.work().join(DIR).join("Dockerfile"),
                "FROM mcr.microsoft.com/playwright:v1.55.0-noble@sha256:def\n",
            )
            .unwrap();
        },
    );
    case(
        "rust_builder_missing_in_main_dockerfile",
        &["build"],
        &[],
        &|s| {
            fs::write(
                s.work().join("docker/Dockerfile"),
                "FROM scratch AS builder\n",
            )
            .unwrap();
        },
    );
    case("rust_builder_missing_in_both", &["build"], &[], &|s| {
        fs::write(
            s.work().join(DIR).join("Dockerfile"),
            "FROM mcr.microsoft.com/playwright:v1.55.0-noble@sha256:def\n",
        )
        .unwrap();
        fs::write(
            s.work().join("docker/Dockerfile"),
            "FROM scratch AS builder\n",
        )
        .unwrap();
    });
}

#[test]
fn a_file_that_is_missing_ends_the_command_with_the_tools_exit_code() {
    case("package_json_missing", &["build"], &[], &|s| {
        logging_fake(s, "sed", SED);
        fs::remove_file(s.work().join(DIR).join("package.json")).unwrap();
    });
    case("ui_dockerfile_missing", &["build"], &[], &|s| {
        logging_fake(s, "sed", SED);
        fs::remove_file(s.work().join(DIR).join("Dockerfile")).unwrap();
    });
    case("main_dockerfile_missing", &["build"], &[], &|s| {
        logging_fake(s, "sed", SED);
        fs::remove_file(s.work().join("docker/Dockerfile")).unwrap();
    });
}

#[test]
fn a_failing_build_ends_the_command_with_its_exit_code() {
    case("build_fails", &["build"], &[], &|s| {
        exit_code(s, "build", "17");
    });
}

#[test]
fn run_starts_the_checks_with_nothing_but_loopback() {
    case("run_ok", &["run"], &[], &nothing);
    case(
        "run_with_arguments",
        &["run", "--project=desktop-light", "-g", "login page"],
        &[],
        &nothing,
    );
    case("run_fails", &["run"], &[], &|s| exit_code(s, "run", "3"));
}

#[test]
fn the_output_folder_is_made_new_each_time() {
    case("run_replaces_the_output_folder", &["run"], &[], &|s| {
        fs::create_dir_all(s.work().join("target/ui-out/sub")).unwrap();
        fs::write(s.work().join("target/ui-out/old.png"), "old\n").unwrap();
        fs::write(s.work().join("target/ui-out/sub/old.txt"), "old\n").unwrap();
    });
    case(
        "run_output_folder_from_the_environment",
        &["run"],
        &["SERAF_UI_OUT=out dir/x"],
        &|s| {
            fs::create_dir_all(s.work().join("out dir/x")).unwrap();
            fs::write(s.work().join("out dir/x/old.png"), "old\n").unwrap();
        },
    );
    case(
        "run_absolute_output_folder",
        &["run"],
        &["SERAF_UI_OUT={work}/abs-out"],
        &nothing,
    );
}

#[test]
fn the_image_and_the_output_folder_can_be_chosen_and_empty_means_the_default() {
    case(
        "run_image_from_the_environment",
        &["run"],
        &["SERAF_UI_IMAGE=my/ui:test"],
        &nothing,
    );
    case(
        "build_image_from_the_environment",
        &["build"],
        &["SERAF_UI_IMAGE=my/ui:test"],
        &nothing,
    );
    case(
        "run_empty_settings_are_the_defaults",
        &["run"],
        &["SERAF_UI_IMAGE=", "SERAF_UI_OUT="],
        &nothing,
    );
}

#[test]
fn update_rewrites_the_baselines() {
    case("update_ok", &["update"], &[], &nothing);
    case(
        "update_with_arguments",
        &["update", "-g", "login"],
        &[],
        &nothing,
    );
    case("update_fails", &["update"], &[], &|s| {
        exit_code(s, "run", "9");
    });
}

#[test]
fn all_builds_and_then_runs() {
    case("all_ok", &["all"], &[], &nothing);
    // Arguments are ignored by `all`.
    case(
        "all_arguments_ignored",
        &["all", "--project=mobile"],
        &[],
        &nothing,
    );
    case("all_build_fails_and_nothing_runs", &["all"], &[], &|s| {
        exit_code(s, "build", "4");
    });
    case("all_run_fails", &["all"], &[], &|s| {
        exit_code(s, "run", "5");
    });
    case(
        "all_versions_differ_and_nothing_runs",
        &["all"],
        &[],
        &|s| {
            fs::write(
                s.work().join(DIR).join("Dockerfile"),
                ui_dockerfile("1.54.0", "1.100.1"),
            )
            .unwrap();
        },
    );
}

#[test]
fn anything_else_says_how_to_call_it() {
    case("usage_no_arguments", &[], &[], &nothing);
    case("usage_unknown_command", &["frobnicate"], &[], &nothing);
    case("usage_empty_command", &[""], &[], &nothing);
    case("usage_flag", &["--help"], &[], &nothing);
    case("usage_wrong_case", &["Build"], &[], &nothing);
}

#[test]
fn a_user_that_cannot_be_named_is_passed_as_a_colon() {
    case("run_id_fails", &["run"], &[], &|s| {
        s.fake("id", &[(&["-u"], 1, ""), (&["-g"], 1, "")]);
    });
}
