# Contributing to Seraf

Thanks for your interest! Seraf is in early development, so please **open an issue before a larger change** to agree on the approach first.

## Setup

1. Install [rustup](https://rustup.rs). The toolchain version is pinned in `rust-toolchain.toml` and installed automatically.
2. Install the tools: `just`, `prek`, `typos`, `cargo-deny`, `cargo-nextest`, `cargo-machete`, `gitleaks`, `actionlint`, `zizmor`, `hadolint`, `trivy`, and Docker (running)
   (on macOS: `brew install just prek typos-cli cargo-deny cargo-nextest gitleaks actionlint zizmor hadolint trivy` and `cargo install --locked cargo-machete`).
3. Run `just setup` to install the git hooks.
4. Run `just check` before pushing. It runs the same checks as CI.

## Branches

`main` is always releasable. Work on a short-lived branch named by type, for example
`feat/runner-enrollment`, `fix/totp-replay`, `docs/ssh-tunnel`, `ci/release-workflow`.

## Commits and pull requests

- Every change goes through a pull request; pull requests are **squash-merged**.
- The **pull request title becomes the commit message on `main`**, so it must follow [Conventional Commits](https://www.conventionalcommits.org):
  `type(scope): summary`, for example `feat(cli): add run --only flag` or `fix(ui): reject reused TOTP codes`.
  - Types: `feat`, `fix`, `docs`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `security`, `revert`.
  - Scopes (optional): `server`, `cli`, `core`, `store`, `proto`, `ui`, `deps`, `ci`, `container`, `release`.
  - Mark breaking changes with `!`: `feat(proto)!: rename scope field`.
- Versions and the changelog are generated from these titles, so choose the type carefully: `feat` bumps the minor version, `fix` the patch version.
- Commits must be **signed** (SSH or GPG) so GitHub shows them as *Verified*.
- Fill in the pull request template, including the security impact.

## Code

- No `unsafe` code (`#![forbid(unsafe_code)]` workspace-wide); exceptions need an ADR.
- Never log, print or put secret values in error messages, panics or `Debug` output.
- New behavior needs tests. Security-relevant code needs tests for the failure cases too.
- New dependencies must pass `cargo deny` (licenses, advisories, sources). Prefer well-maintained crates; mention new dependencies in the pull request.
- Significant design decisions get an ADR in `docs/adr/`.

## Maintenance: UI check images

Dependabot does not watch the two images in `crates/seraf-web/tests/ui/Dockerfile`. Bump them by hand:

- **Playwright image** (`mcr.microsoft.com/playwright`): its tag must equal the `@playwright/test` version in `crates/seraf-web/tests/ui/package.json`. When Dependabot bumps the npm group, update the image tag and digest in the same pull request, then regenerate the screenshot baselines with `just ui-update` and check them with `just ui`.
- **Rust builder image**: keep it on the same tag and digest as `docker/Dockerfile` (bumped by hand, see `docs/container.md`); `cargo xtask ui build` fails if they differ.

## Security issues

Never report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [Apache-2.0 license](LICENSE).
