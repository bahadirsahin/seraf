# Releases

This page has three parts. Part 1 is for operators: how to check a release and install it. Part 2 is for maintainers: how to cut a release. Part 3 is for anyone who wants to rebuild a release and compare it. The design is in [ADR 0021](adr/0021-release-and-supply-chain.md) (it amends [ADR 0011](adr/0011-distribution-and-signing.md)).

In the examples, replace `X.Y.Z` with the version you want (for a pre-release, `X.Y.Z-rc.N`). The commands work the same in any CI system or on a workstation.

# Part 1. For operators

## 1. What a release contains

A release has one image and a set of files on the GitHub release page.

**Image:** `docker.io/bahadirsahin/serafd` (primary) and `ghcr.io/bahadirsahin/serafd`. Both hold the same multi-arch image (amd64, arm64) with the same digest. Tags are `X.Y.Z` and `X.Y`. A pre-release only gets `X.Y.Z-rc.N`. There is no `latest` tag.

**Files:**

| File | What it is |
|---|---|
| `seraf-X.Y.Z-x86_64-linux.tar.gz`, `seraf-X.Y.Z-aarch64-linux.tar.gz` | The `seraf` CLI for Linux (static) |
| `seraf-X.Y.Z-aarch64-macos.tar.gz`, `seraf-X.Y.Z-x86_64-macos.tar.gz` | The `seraf` CLI for macOS |
| `serafd-X.Y.Z-x86_64-linux.tar.gz`, `serafd-X.Y.Z-aarch64-linux.tar.gz` | The server binary (the same file as `/serafd` in the image) |
| `<archive name>.cdx.json` | One CycloneDX SBOM for each archive above |
| `serafd-X.Y.Z-image-amd64.cdx.json`, `serafd-X.Y.Z-image-arm64.cdx.json` | One SBOM for each image platform. The SBOMs list components only (no vulnerability data). They are not reproducible: each one carries a timestamp and a random serial number, so two runs give different files |
| `run.sh` | Script to verify and deploy the image and install the CLI |
| `SHA256SUMS` | SHA-256 of every file above |
| `SHA256SUMS.sigstore.json` | The Sigstore signature bundle for `SHA256SUMS` |

Each archive holds one directory `<program>-X.Y.Z-<arch>-<os>/` with the binary and `LICENSE`. The `seraf` archives also hold `README.md`.

The release notes list the image references with their digest.

## 2. Install cosign

You need cosign 3 or newer. Download it from the [cosign releases](https://github.com/sigstore/cosign/releases) and check its SHA-256 against the checksum file of that release. Do not install it with a script you did not read.

## 3. Verify `SHA256SUMS`

Everything else is checked against `SHA256SUMS`, so check it first. Download `SHA256SUMS`, `SHA256SUMS.sigstore.json` and `run.sh` from the release page of the version you want. Then run:

```bash
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/bahadirsahin/seraf/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push
```

It must print `Verified OK`. The identity names the exact version, so an older signed release cannot be swapped in. If it fails, stop and do not use any file of the release.

`just release-watch --version X.Y.Z` (section 15) also checks that the signing certificate names the GitHub environment `release`.

Now check the files you downloaded. This checks only the lines for those files:

```bash
grep ' run.sh$' SHA256SUMS | sha256sum -c -
grep ' seraf-X.Y.Z-x86_64-linux.tar.gz$' SHA256SUMS | sha256sum -c -
```

On macOS, use `shasum -a 256 -c -` instead of `sha256sum -c -`.

## 4. Use `run.sh`

`run.sh` is not an installer you pipe into a shell. Download it, verify it as in section 3, read it, then run it. It is rendered for one release: the version, commit, image digest and CLI archive hashes are fixed inside it.

```bash
bash run.sh verify
bash run.sh deploy --server-name ci.example.org
bash run.sh install-cli --dest /usr/local/bin
```

`install-cli` writes to `/usr/local/bin` by default, which usually needs root. Run it with `sudo`, or give `--dest` (or `SERAF_DEST`) a directory you own, such as `$HOME/.local/bin`, which must exist; it needs nothing else from root.

| Command | What it does |
|---|---|
| `verify` | Checks the image signature (cosign), pulls the image by digest, checks its labels, downloads all four `seraf` archives and checks their hashes. Changes nothing on the host except the pulled image. |
| `deploy [--server-name NAME]... [--ui [--ui-user USER]...]` | Does the checks of `verify` for the image, then replaces the container with the flags from [container](container.md). The old container keeps running if a check fails. Needs at least one server name (see below). Then run `docker exec -it serafd /serafd unseal`. `--ui` also serves the admin UI on a Unix socket (Linux host; sets up the host, see [container](container.md#admin-ui-socket)). `--ui-user USER` names a host account that may open it (repeatable; default: the account running the script). |
| `install-cli [--dest DIR]` | Downloads the `seraf` archive for this host, checks its SHA-256 against the baked value, installs `seraf` and checks `seraf --version`. |
| `version` | Prints the version, commit and image digest of this script. |

It needs `docker` (for `verify` and `deploy`), `curl`, and cosign 3 or newer. There is no flag to skip a check.

Settings are optional environment variables. They cannot change the image digest, the signer, the issuer or the hashes.

| Variable | Default | Meaning |
|---|---|---|
| `SERAF_REGISTRY` | `docker.io` | `docker.io` or `ghcr.io` |
| `SERAF_CONTAINER_NAME` | `serafd` | Container name |
| `SERAF_VOLUME` | `serafd-data` | Volume for `/data` |
| `SERAF_PORT` | `8443` | Host port |
| `SERAF_BIND` | all addresses | IPv4 address to publish on, for example `127.0.0.1` |
| `SERAF_SERVER_NAMES` | none | Comma-separated server names for `deploy`; merged with `--server-name NAME` (repeatable, also `--server-name=NAME`), duplicates dropped |
| `SERAF_UI` | `0` | `1` is the same as `--ui` for `deploy` |
| `SERAF_UI_USERS` | none | Comma-separated host accounts for `deploy --ui`; merged with `--ui-user USER` |
| `SERAF_ENROLL_LIMIT` | the server's default, 10 | Most enrollments a minute over all machines, 1 to 600 (`serve --enroll-limit`). From v0.5.0 |
| `SERAF_ENROLL_LIMIT_PER_SOURCE` | the server's default, 3 | Most enrollments a minute from one source address (an IPv4 address or an IPv6 /56), 1 to 60 (`serve --enroll-limit-per-source`). From v0.5.0 |
| `SERAF_DEST` | `/usr/local/bin` | Install directory for `install-cli` (same as `--dest`) |

Example: `SERAF_REGISTRY=ghcr.io SERAF_BIND=127.0.0.1 SERAF_SERVER_NAMES=ci.example.org,10.0.0.7 bash run.sh deploy`.

`deploy` refuses to start without a server name. Runners check the server certificate against the name they connect to, so list every DNS name and IP address your runners use. Each name must be a DNS name (letters, digits and `-`, labels of at most 63 characters, no wildcard, no trailing dot) or an IPv4/IPv6 address (no brackets, no zone id); anything else is refused before anything changes. They are passed to `serafd serve --server-name NAME`.

Set the enrollment limits on every later `deploy` too: without them the new container uses the server's defaults. run.sh says so when the old container had its own.

### Upgrading and rolling back

A new image can migrate the database when it opens it, and migrations only go forward: an older image cannot open a database that a newer one has migrated. So take a backup first, while the old container still runs (see [operations.md](operations.md), section 9):

```sh
umask 077
docker exec serafd /serafd backup > seraf-before-upgrade.db
bash run.sh deploy --server-name ci.example.org
docker exec -it serafd /serafd unseal
```

Keep that file until you are sure about the new version. Check `docker exec serafd /serafd status` and the log after the upgrade.

To roll back, restore the backup into a new volume with the **old** image (the restore does not migrate, so the older image reads it), then start the old image on that volume:

```sh
docker volume create serafd-data-rollback
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 --ulimit core=0 \
  -v serafd-data-rollback:/data "$OLD_IMAGE" restore < seraf-before-upgrade.db
SERAF_VOLUME=serafd-data-rollback bash old-run.sh deploy --server-name ci.example.org
```

Set `SERAF_VOLUME=serafd-data-rollback` on every later `deploy` as well (or move the data back to `serafd-data`): without it `run.sh` uses `serafd-data` and starts an empty server there.

`$OLD_IMAGE` is the old image by digest, and `old-run.sh` is the `run.sh` of the old release. Unseal with the passphrase valid when the backup was taken, then review and accept the access data as the restore asks (operations.md, section 9). Anything changed after the backup is lost: tokens, identities, rules, UI users and variables. The newer volume stays untouched until you remove it.

## 5. Verify the image yourself

`run.sh` does this for you. To do it by hand, use the image digest from the release notes (or from `bash run.sh version`):

```bash
cosign verify docker.io/bahadirsahin/serafd@sha256:<digest> \
  --certificate-identity https://github.com/bahadirsahin/seraf/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-trigger push
```

Use the digest, never a tag, when you pull and run.

An anchored regular expression for the identity is also possible, but it only proves that the image came from this repository, not which version. A user of the `X.Y` tag therefore gets no protection against an older release. Pin a digest, or verify the exact version's identity.

## 6. Optional: GitHub attestations

The workflow also publishes build provenance and SBOM attestations: the image provenance for both registries, the per-platform image SBOMs under both the Docker Hub and the GHCR name, and one SBOM per archive. If you use the GitHub CLI (it needs a GitHub login), you can check them. Always pass the signer workflow, the tag and the release commit:

```bash
gh attestation verify run.sh \
  --repo bahadirsahin/seraf \
  --signer-workflow bahadirsahin/seraf/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z \
  --source-digest <release commit, 40 hex characters>
```

For the image, use `oci://docker.io/bahadirsahin/serafd@sha256:<digest>` instead of `run.sh`. cosign stays the main check, because it needs no GitHub login.

## 7. macOS: one-time Gatekeeper step

The macOS binaries are ad-hoc signed. They are not notarized by Apple. If you downloaded the archive with a browser, macOS marks the binary as quarantined. After you verified the archive (section 3), remove the mark once:

```bash
tar -xzf seraf-X.Y.Z-aarch64-macos.tar.gz
xattr -d com.apple.quarantine ./seraf-X.Y.Z-aarch64-macos/seraf
```

`run.sh install-cli` downloads with `curl`, which does not set the mark.

The signature is ad-hoc and uses the hardened runtime (`codesign --options runtime`). The release build checks the `flags=` field of `codesign -d --verbose=2` and fails without `runtime`. To look at it yourself (it shows `flags=0x10002(adhoc,runtime)`):

```bash
codesign -d --verbose=2 ./seraf-X.Y.Z-aarch64-macos/seraf 2>&1 | grep -o 'flags=[^ ]*'
```

The line shows `adhoc,runtime`. An ad-hoc signature proves nothing about who built the file; verify the archive as in section 3.

# Part 2. For maintainers

## 8. One-time setup

These settings are already in place for this repository. The list records what they are, so you can check them or set them up again.

1. **GitHub `release` environment** (Settings, Environments, `release`):
   - environment secret `DOCKERHUB_TOKEN`: a Docker Hub personal access token with **Read & Write** permissions (not Delete), expiring after 1 year;
   - environment variable `DOCKERHUB_USERNAME` = `bahadirsahin`;
   - deployment branches and tags: only tags matching `v*`;
   - required reviewers: on. **Every tag run waits for you:** approve the `publish` job's `release` deployment in the Actions UI (step 4 below). Nothing is pushed, signed or released before that.
2. **Immutable releases** are on, so a published release can no longer change.
3. Keep a calendar reminder to rotate the Docker Hub token before it expires (see section 13).
4. **`.github/allowed_signers`** is on `main`. It holds the maintainer's SSH signing public key. The workflow refuses a tag if the file is missing or empty, or the tag is not signed by a key in it. Set up Git for SSH signing:

   ```bash
   git config gpg.format ssh
   git config user.signingkey ~/.ssh/id_ed25519.pub
   ```

5. **Local tools.** Install `release-plz` 0.5.0 exactly (`cargo install --locked release-plz@0.5.0`; `just release-prep` checks the version; also needs `git`, `gh` logged in, and `cargo`) and cosign. `release-plz.toml` keeps it local: it writes the root `CHANGELOG.md` and publishes nothing. Every crate writes into that changelog, and `cargo xtask release-changelog` merges the per-crate sections into one. Changes outside the crates (`docker/`, `scripts/`, `.github/`) are not picked up: add their entries by hand in the release pull request.
6. **GHCR package.** GHCR packages start private. After the first release, make the package public and re-run the `verify` job.

## 9. Cutting a release

| Step | Command or action |
|---|---|
| 1. Prepare | `just release-prep` (or `just release-prep X.Y.Z`; the version is required for `X.Y.Z-rc.N`) |
| 2. Pull request | Push the `release/vX.Y.Z` branch and open the PR with the commands the script prints. Squash-merge it when CI is green. |
| 3. Tag | On `main`, after CI is green: `just release-tag` |
| 4. Approve | In the Actions run, open the summary of the `assemble` job. Check the commit, the image index digest and `SHA256SUMS`. Then approve the `release` deployment of the `publish` job. |
| 5. Verify | The `verify` job checks the finished release as an anonymous operator. Read its result. |
| 6. Version tests | After a final release, add its checksums to `crates/seraf/tests/versions.txt` and its version to `crates/seraf/tests/versions.rs`. From then on, every pull request is also tested against it. |

What the scripts do:

- `just release-prep` checks a clean tree, branch `main` equal to `origin/main`, and a green "CI OK" on that commit. It runs `release-plz` on a new branch (the version comes from the Conventional Commits, or from the version you give), updates `Cargo.toml`, `Cargo.lock` and `CHANGELOG.md`, runs `cargo check`, and commits. It does not push.
- `just release-tag` (interactive) checks `main`, the clean tree, the release commit `chore(release): vX.Y.Z`, the version and changelog, that the tag does not exist yet, "CI OK", and that your SSH key is in `.github/allowed_signers`. It prints the `git tag -s` and `git push` commands, and runs them only after you type the tag. `just release-tag --print-only` prints and exits 0 without tagging.
- `just release-tag --tag vX.Y.Z-rc.N --commit COMMIT` (automatic) runs the same checks, and the tag and commit you name must be the ones found. After a second look at the checkout and `origin` it runs the commands at once, with a 60-second limit for signing. A final version also needs `--final`, by rule only after the maintainer said yes, which the tool cannot check. The `release` environment still needs the maintainer's approval in either mode.

### Release candidates and the first final release

`release-plz` 0.5.0 finds the last release from tags of the form `vX.Y.Z` only; it does not see
pre-release tags (`vX.Y.Z-rc.N`). So `just release-prep` refuses, and the release is prepared by
hand, when the newest tag is a pre-release (every rc after the first, and the final after rcs), or
when release-plz writes no new changelog section. To prepare it by hand, with the same checks:

1. On `main`, clean and equal to `origin/main`, with "CI OK" green on that commit:
   `git switch -c release/vVERSION`.
2. Set `version` under `[workspace.package]` in `Cargo.toml`, then `cargo update --workspace` and
   `cargo check --workspace --locked`. The fuzz harness has its own `Cargo.lock` that lists our
   crates with their version: run `cargo update --workspace --manifest-path fuzz/Cargo.toml` and
   check with `git diff fuzz/Cargo.lock` that only the versions of our own crates (`seraf-*`,
   `serafd`) changed, then `cargo metadata --locked --manifest-path fuzz/Cargo.toml >/dev/null`.
   Commit `fuzz/Cargo.lock` with the release. (`just release-prep` does this when `fuzz/` exists.)
3. Add a `## [VERSION](https://github.com/OWNER/REPO/releases/tag/vVERSION) - YYYY-MM-DD` section
   above the previous one in `CHANGELOG.md`, with the `feat`/`fix` pull requests since the last tag
   (`git log vLAST..HEAD`) under Added, Fixed and Other, in the same format. Keep older sections
   as they are. For a final release after rcs, list everything since the previous final release
   (or since the start), so the final's notes stand alone.
4. Commit with the subject `chore(release): vVERSION` (`just release-tag` checks it), push and open
   the pull request as usual.

If `just release-prep` stopped after creating the release branch, go back with
`git switch --discard-changes main && git branch -D release/vVERSION` (or `release/next`) first; this drops what release-plz changed.

Before you approve, check that the Docker Hub token has not expired.

What the workflow does on a tag:

1. `meta` stops the run unless the tag is annotated and signed by an allowed key, points at the commit that triggered the run, the commit is on `main`, "CI OK" passed, the version matches `Cargo.toml`, and `CHANGELOG.md` has a section for it.
2. `lint`, `deny`, `image` (amd64 and arm64), `cli-macos` and `assemble` build, scan and package everything. They can only read the repository and hold no secret.
3. `publish` is the only job with the `release` environment. After your approval it checks that the bundle equals what you saw, pushes the image to both registries, signs it, signs `SHA256SUMS`, and makes the attestations.
4. `github-release` creates the release as a draft, uploads the files, compares the uploaded hashes, and publishes it.
5. `verify` downloads the release without credentials and checks it.

## 10. Pre-releases

Cut `vX.Y.Z-rc.N` before `vX.Y.Z`, because a dry run cannot test signing or publishing. The first release is `v0.1.0-rc.1`, then `v0.1.0`.

```bash
just release-prep 0.1.0-rc.1
```

A pre-release is marked as a pre-release on GitHub and its image only gets the tag `X.Y.Z-rc.N` (no `X.Y`). The tag filter of the workflow accepts only `vX.Y.Z` and `vX.Y.Z-rc.N`.

## 11. Dry runs

`workflow_dispatch` (run it by hand from the Actions tab) and pull requests that change release files (`release.yml`, `.github/allowed_signers`, `scripts/release*.sh`, `scripts/run.sh.in`, `scripts/image.sh`, `docker/**`, `Cargo.lock`) run a dry run.

| A dry run does | A dry run does not |
|---|---|
| Check the version, run `shellcheck` and `cargo deny` | Check the tag, its signature or "CI OK" |
| Build the image and all binaries, scan, package, write SBOMs | Use the `release` environment, the Docker Hub token or an OIDC token |
| Render `run.sh` and test it offline | Push an image, sign, attest or create a release |
| Write the job summary (files are kept for 1 day) | Test the publish steps |

## 12. When a release is broken

Never re-tag, move a tag or edit a published release. Ship the next patch version (`vX.Y.Z+1`) with the fix and say in the changelog what was wrong. If the `verify` job fails after publication, treat it as an alarm and do the same.

If the failure is before approval, nothing was published. Fix the cause on `main`. A tag that already exists on `origin` cannot be reused; `just release-tag` refuses it. Use the next version.

## 13. Docker Hub token: rotation and leak

**Rotate** once a year, or at any doubt: generate a new token (Read & Write, no Delete, 1 year), replace the `DOCKERHUB_TOKEN` environment secret, revoke the old token, set the next reminder.

**If it leaks:** revoke it on Docker Hub first, then create and store a new one.

| A leaked token can | A leaked token cannot |
|---|---|
| Push unsigned or fake images to Docker Hub | Make an image pass verification (the signature needs the GitHub workflow identity) |
| Delete signatures on Docker Hub | Change an `X.Y.Z` tag that is immutable |

Operators who verify with cosign and pull by digest are not affected by an unsigned image. Look at the Docker Hub activity log for pushes you did not make.

## 14. SLSA

The GitHub artifact attestations reach **SLSA Build Level 2**. Level 3 needs the build in a reusable workflow; that is later work. macOS binaries are not promised to be reproducible (see section 16).

## 15. How releases are watched

A release is checked when it is built. After that, nobody looks at it again unless something checks. `scripts/release-watch.sh` does that once a day, and anyone can run it too.

**What it checks.** It only reads. It changes nothing on GitHub, in a registry or in your clone.

| Check | What must be true |
|---|---|
| Tags and releases | Every `v*` tag has a published release and every release has a tag. There is at least one release. Every version that has a section in `CHANGELOG.md` has a tag or a release (the version now in `Cargo.toml` may still be in preparation: that gives a note). Names are `vX.Y.Z` or `vX.Y.Z-rc.N`. The pre-release flag matches `-rc.`. The release is immutable. |
| Tags | Each tag is annotated and carries an SSH signature from a key in `.github/allowed_signers` of `main` (not of the tag). OpenPGP and X.509 signatures are not accepted. Its commit is on `main`, and `Cargo.toml` at that commit has the same version. |
| Files | `SHA256SUMS` verifies with the exact release identity (section 3). `run.sh` and every other asset match it and the digests GitHub reports. No file is on the release without being in `SHA256SUMS`, and the other way round. The image digest is read from the text of `run.sh`; the script is never run. |
| Signing certificate | The certificate that signed `SHA256SUMS` names the GitHub environment `release`, exactly once (extension `1.3.6.1.4.1.57264.1.23`, read from the certificate itself). This is one more check that the signature came from the release job. It is made only after the signature verifies. The bundle must have exactly the form the release job writes; otherwise it is a problem. |
| Signing run | The run named in the signing certificate is `release.yml`, started by a push, on the tag's commit. It succeeded and has an approval for the `release` environment. |
| Registries | On Docker Hub and GHCR the tags are exactly: `X.Y.Z` and `X.Y.Z-rc.N` for each release, at that release's image digest, and `X.Y` for each minor that has a final release, at its newest final release (by number, so `0.10` is newer than `0.9`). Docker Hub has no other tag. GHCR also holds `sha256-<digest>` tags that GitHub attestations create. They are allowed only for the image digest of a known release, and only if the tag is an image index that lists nothing but Sigstore bundles. Their content is not verified. Any other tag, such as `latest` or `0`, is a problem. |
| Image signatures | `cosign verify` passes for every release image in both registries, with the exact identity, issuer, repository, push trigger, tag commit and ref that `run.sh` uses. |

**Daily run.** The workflow `.github/workflows/release-watch.yml` runs every day on `main`, and by hand from the Actions tab. It has read access only. The result is in the job summary. If a release is being published at that moment (first attempt, publish job started less than 3 hours ago), the check is skipped and the job ends green with a notice, because the tags and the release are half moved until the run ends. The next day's run checks again.

**What an alarm means.** The job fails and GitHub emails you. Nothing else is raised: there is no issue and no other alert. A line that starts with `PROBLEM` means that something is not as it was signed or published. Do not retry first. Look at the line, then at the release and the registry, and treat it as in section 12: a published release is never changed, so the answer is the next patch version, and a registry change you did not make is a reason to rotate the Docker Hub token (section 13). A line that starts with `NOT CHECKED` means a check could not run (network, a rate limit, a missing tool). That also fails the job, because a check that did not run must not look like a pass. Run it again later. A tag without a release can also be left by a release run that failed after the tag was pushed.

**Run it yourself.**

```bash
just release-watch                     # all releases
just release-watch --version X.Y.Z     # files, signing run and images of one release (tags and registries are still all checked by name)
```

Run it from a checkout of `main`, so that `.github/allowed_signers` and `CHANGELOG.md` are the trusted copies. It needs `gh` (logged in, read access is enough), `cosign` 3, `curl`, `jq`, `git`, `ssh-keygen` and `openssl`. The exit code is 0 if all is well, 1 if there is a problem, and 2 if something could not be checked. Run it yourself from time to time, because the daily run cannot report that it did not start (see the limits).

**The limits.**

- It does not search the Sigstore transparency log. So it cannot notice a signature made with our release identity over a file that no release lists. A full search is too large, and the log cannot be searched by our identity. Someone who could sign in the name of the release workflow, and who left no tag, release or registry tag, would not be seen.
- A workflow that never starts fails nothing. GitHub disables scheduled workflows after 60 days without activity in the repository, and an account takeover could disable this one on purpose. That is why you should run `just release-watch` yourself now and then.
- A skipped check (a release is being published) ends green with a notice.
- The approval of a signing run can be checked only as long as GitHub keeps the run (90 days at most for a public repository). For an older release, whose certificate is more than 85 days old, a missing run gives a note and is never counted as `ok`. For a younger one it is a problem. An approvals answer that exists but holds no approval is a problem at any age.
- A release's title and notes can still be edited after publication, and they are not checked.
- Only `run.sh`, `SHA256SUMS` and its bundle are downloaded. The other files are compared through the digest GitHub reports.
- In the registries only the image signatures are checked, not the provenance attestations.

# Part 3. Reproduce a release

## 16. Reproduce a release

You can rebuild a release from its source and compare the result with what was published. This checks that the published files came from the tagged source. The comparison trusts the signed tag, your own checkout (its scripts and `.github/allowed_signers`), the pinned base images and BuildKit (pulled by digest), and the crates in `Cargo.lock` (checked by their checksums). It does not trust the outputs of the release workflow.

**Status.** v0.4.1 for `linux/amd64` and `linux/arm64` was rebuilt on GitHub's runners on 2026-12-20, and the platform manifests and both binaries matched. The macOS programs have not been compared yet, and no claim is made that every build is reproducible. The build is designed for it (pinned tools, `SOURCE_DATE_EPOCH`, offline compile, no cache). Until more comparisons are green, treat a difference as a finding to investigate, not as proof of an attack, and not as proof of a clean build either.

### Requirements

- A checkout of this repository on a current `main`, with its full history (not a shallow clone). The script checks the tag signature with `.github/allowed_signers` from this checkout, never from the tag, and checks that the tagged commit is on `main`.
- Docker with buildx and a running daemon, `git`, `curl`, `jq`, `tar`, and cosign 3 or newer (section 2).
- Network access to GitHub and to the registry. Disk space for a full build without cache, and time: it compiles everything from source.
- The default is the architecture of your Docker host. An arm64 Mac with Docker builds `linux/arm64` natively. Another architecture runs emulated: it is slow, so it is not the reference.

### Command

```bash
just reproduce X.Y.Z                      # the host's architecture
just reproduce X.Y.Z --arch both          # amd64 and arm64
just reproduce X.Y.Z --arch arm64 --with-macos   # also the macOS binaries (on a Mac)
```

`just reproduce` runs `scripts/reproduce.sh`. It keeps its files under `target/reproduce/vX.Y.Z/` (set `SERAF_REPRODUCE_DIR` to use another absolute path). While it runs it also adds a git worktree and two private refs (`refs/reproduce/...`) to your repository; it removes them at the end, also after a failure, and touches nothing else in `.git`. It deletes the work directory of an earlier run only if that directory holds the marker file `.seraf-reproduce-workdir`; otherwise it stops and asks you to move the directory. `SERAF_REGISTRY` selects `docker.io` (default) or `ghcr.io`, as for `run.sh`.

The exit status:

| Status | Meaning |
|---|---|
| 0 | Every compared item matches. |
| 1 | At least one compared item differs. |
| 2 | Something could not be checked (a tool is missing, a download or build failed, a file is not in `SHA256SUMS`). This is never a match. |

### What it does

1. Fetches the tag and `main`, verifies the tag, and checks that its commit is on `main`. Only an SSH signature by a key in `.github/allowed_signers` passes: PGP and X.509 signatures are refused. Nothing from the tag runs before this passes.
2. Checks out a clean copy of the tagged commit.
3. Downloads `SHA256SUMS` and its bundle, verifies them with cosign and the exact identity of that tag's release workflow (the command in section 3), then checks `run.sh` and every archive it uses against `SHA256SUMS`.
4. Reads the image index digest from `run.sh` by parsing it (the script is never run), fetches that index from the registry by digest and checks its hash. The platform manifest digests come from that index.
5. Checks the published index and `run.sh` themselves (see the table below), rebuilds with a new builder and no cache, then compares.

Archive members are checked by type as well as by name: only regular files and the one directory are accepted. After unpacking, a link or special file makes the item fail before anything is hashed.

Which scripts run. The image build is driven by `scripts/image.sh reproduce` of your current checkout, with the tagged source tree and its `docker/Dockerfile` as the build context. This is on purpose: older tags have no `reproduce` mode. Packaging, the image index, rendering `run.sh` and the macOS build use the scripts of the tag, because those made the published files. So code from the tag runs during the build, after its signature was verified. If the tag pinned another BuildKit than your checkout, the script says so, because that can change the result.

### What is compared

| Item | How |
|---|---|
| Platform manifest digest (`linux/amd64`, `linux/arm64`) | The rebuilt OCI archive against the manifest digest in the published index. |
| `serafd` and `seraf` binaries | SHA-256 of the rebuilt file against the file inside the published archive. |
| The Linux archives | On Linux with GNU tar: the bytes. Elsewhere (macOS): the members only, that is names, types, contents and the full modes (including setuid, setgid and sticky bits). Owners, times and the compressed bytes are not compared there. |
| Published index form | Always: the canonical index JSON is built from the two published manifest digests and sizes, and must equal the published index byte for byte. |
| Published `run.sh` render | Always: `run.sh` is rendered with the tag's script from the published index digest and the four published `seraf` archives (each checked against `SHA256SUMS`), and must equal the published `run.sh` byte for byte. |
| Image index digest (rebuilt) | Only with `--arch both`: the index is built again from the two rebuilt manifests. |
| `run.sh` (rebuilt) | Only with `--arch both` on Linux: rendered again from the rebuilt index digest and archives and the published macOS archives, then compared as bytes. |
| Published files | Every archive that is used must match `SHA256SUMS`. One that does not is reported as a difference. |
| macOS binaries | Only with `--with-macos`, see below. |

Not compared, and listed as `SKIP` in the table: the SBOMs (each carries a timestamp and a random serial number), the signatures and attestations (the signature of `SHA256SUMS` is verified, not rebuilt), and the macOS archives (they are checked against `SHA256SUMS` and used to render `run.sh` again, not rebuilt). A `SKIP` is not a match.

### macOS limits

`--with-macos` needs a Mac and builds with the tag's `scripts/release-macos.sh`. It installs `cargo-auditable` and two rustup targets, and the checkout path and the cargo home must have no white space (set `SERAF_REPRODUCE_DIR` if your checkout path has some). The result depends on the Xcode version. Releases built after the change that fixes it select one Xcode and record the version in the job summary of the `cli-macos` job. Select the same one with `DEVELOPER_DIR` before you run the command. A macOS difference with another Xcode is expected and is not an alarm by itself. The ad-hoc signature identifier is `seraf` in releases built after that change; earlier macOS binaries used the file name, so they do not match. macOS reproduction is best effort in 0.x (ADR 0021).

### Older releases

Releases published before the reproducibility inputs were added can differ in the macOS binaries (the signature identifier and the C file paths). Linux items should match if the inputs did not change since then. Expect differences where the tag and your checkout differ, for example in BuildKit.

### CI

- `scheduled.yml` builds `main` twice for each architecture on separate runners with fresh builders and compares the platform manifest digest and the binaries. A difference fails the job. This is not part of "CI OK".
- The workflow "Reproduce a release" (run by hand from `main`, with a version; it checks out the full history) runs `scripts/reproduce.sh` for both architectures on native runners. It has read-only access and no secrets. It is also not part of "CI OK". Because each architecture runs on its own runner, the rebuilt index digest and the rebuilt `run.sh` are not compared there (the published index and `run.sh` are still checked); use `--arch both` locally for those.

### If an item differs

The script keeps the published and the rebuilt files and prints their places. Compare a pair with `diffoscope PUBLISHED REBUILT` (install it, or run it in a container you trust). Possible harmless causes are a different tool on the packaging side, a different BuildKit, or a first comparison that finds an input that was not fixed. But a release that does not rebuild from its tag could also be a compromised build. Do not post it in public. Report it privately, as [SECURITY.md](https://github.com/bahadirsahin/seraf/blob/main/SECURITY.md) describes.
