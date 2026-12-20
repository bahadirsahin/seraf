# 13. Release tags are created locally and signed

- Status: Accepted (amended by [ADR 0030](0030-who-creates-release-tags.md))
- Date: 2026-12-15

## Context

Pushing a `v*` tag starts the release pipeline, which builds, signs and publishes Seraf (ADR 0011). So whoever can create a release tag can start a release. The tag ruleset allows only repository admins to create `v*` tags.

`release-plz` can automate releases fully from GitHub Actions, but that needs a GitHub App:
- pull requests opened with the built-in `GITHUB_TOKEN` don't trigger CI, so the required checks would never run;
- the built-in token can't bypass the tag ruleset.

The app's private key would become another long-lived secret able to create release tags. Tags created through the GitHub API are also not signed.

## Decision

Prepare releases locally and have the maintainer sign the tag:

1. `just release-prep` runs `release-plz update` locally on a `release/vX.Y.Z` branch. It bumps the workspace version and updates `CHANGELOG.md` (git-cliff), derived from the Conventional Commits on `main`. The change then goes through the normal pull request flow: CI, review, squash merge.
2. `just release-tag` creates an SSH-signed annotated tag `vX.Y.Z` on the merged release commit and pushes it.
3. The tag triggers the release workflow, which waits for the maintainer's approval in the `release` environment before anything is published.

No GitHub App is used. "Allow GitHub Actions to create pull requests" stays off.

## Consequences

- A release candidate needs the maintainer's approval on GitHub. A session may create the signed tag on the maintainer's machine (ADR 0030). A final version also needs the maintainer's yes before the tag.
- Release tags are signed and verifiable (`git tag -v vX.Y.Z`).
- No extra secret to store or rotate.
- Each release needs two local commands instead of being fully automatic. That's acceptable at this project's release pace.
- Releases depend on the maintainer's machine having `release-plz` and the signing key.
