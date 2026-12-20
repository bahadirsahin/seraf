# 31. Maintainer tools in Rust

- Status: Accepted
- Date: 2026-12-20

## Context

The maintainer scripts in `scripts/` are bash. Some are long (`release-watch.sh` and `reproduce.sh` have about 800 lines each) and hard to test. Rust makes them testable and easier to review. But some of these scripts decide, make, sign or publish the release bytes, and compiled code brings its own dependencies into those jobs. Without a written rule, a later change could compile repository code in `publish` and call it a clean-up.

## Decision

### Layout

- The tools live in `xtask/`, their own workspace with their own `Cargo.lock`, like `fuzz/`. The product lock file, the Docker build context, the SBOMs and the changelog do not change.
- They run as `cargo xtask <name>` (an alias in `.cargo/config.toml`, which holds aliases only). `just` recipes call them.
- Few crates: `serde_json`, `sha2` and `regex`. Any other crate needs a new decision.
- No `unsafe` code.
- CI runs clippy and the tests for `xtask/` in a job of their own, on Linux and macOS. `cargo deny` checks its crates in the `deny` job.

### What is never compiled

- `release.yml` compiles and runs no code from `xtask/`, in any job. Its `publish` job compiles nothing at all.
- No job that makes, approves, signs or publishes release bytes, or that holds a write token or any secret other than the read-only `GITHUB_TOKEN`, compiles or runs xtask.
- `release-watch.yml` builds xtask in one step **without** `GH_TOKEN`, then runs the built program in the next step with it.
- A bad exit code from the build must not look like a result: `reproduce` and `release-watch` end with 2 ("could not be checked") if the build fails, because 1 already means "differs" or "problem".

### What stays bash

- `reproduce` runs the code of the current checkout, but calls these files **of the tag** it checks: `release-package.sh`, `release-render.sh` (with `run.sh.in`), `release-index.sh`, `release-macos.sh`, and it reads `BUILDKIT_IMAGE` from `image.sh`. All released tags have them. These files are an interface and stay bash. A tag's xtask is never compiled or run. If one of them is ported later, `reproduce` must choose by which file the tag has.
- Ten scripts stay bash: `check-commit-msg`, `release-lib`, `release-meta`, `release-index`, `release-package`, `release-sbom`, `release-render`, `release-notes`, `release-macos` and `image`. Each one decides what is signed, makes the signed bytes, runs in `publish`, must work before anything is compiled, or is part of the interface above.
- The tests of `run.sh` stay bash too (`release-selftest.sh`, run in `assemble`). `run.sh` is bash, and its tests use shell stubs for `curl`, `sudo`, `id` and `stat`.
- shellcheck runs on every pull request, for every script that stays.

## Consequences

- Two languages for good: about 690 lines of bash stay.
- Outsiders who run `just reproduce` or `just release-watch` need a Rust toolchain.
- A faulty xtask crate can still run on the maintainer's machine and in the jobs that run xtask. It could also read the read-only `GITHUB_TOKEN` that the built `release-watch` gets, and make `release-watch` or `reproduce` report a wrong result. In CI it cannot change release bytes or reach the signing identity or the registry token. On the maintainer's machine it runs next to the SSH key and the GitHub login; `release-prep` already compiles the whole workspace there, so that part is not new.
- Porting one of the ten needs a new ADR.
