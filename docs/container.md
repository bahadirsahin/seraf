# The serafd container image

This page describes the `serafd` image: what is in it, how to run it, how to build it, and what CI checks. The design is in [ADR 0004](adr/0004-single-container-with-embedded-sqlite.md) and [ADR 0014](adr/0014-container-image-build.md).

> No image is published yet. The first release (M3) adds the signed image and the `run.sh` script that verifies it with cosign.

## 1. What is in the image

| Path | Owner | Mode | Purpose |
|---|---|---|---|
| `/serafd` | root:root | 0555 | The server binary (static, musl) |
| `/data` | 65532:65532 | 0700 | The database; mount a volume here |
| `/usr/share/doc/serafd/LICENSE` | root:root | 0444 | The Apache-2.0 license |

The base is `gcr.io/distroless/static-debian13:nonroot`. It provides CA certificates, time zone data, and `/etc/passwd` with the `nonroot` user (UID 65532). There is no shell and no package manager.

## 2. Image configuration

- `USER 65532:65532`.
- `ENTRYPOINT ["/serafd"]` and `CMD ["serve"]`.
- `EXPOSE 8443` only. The admin UI has no TCP port at all: it listens on a Unix socket that the host mounts and reaches through an SSH tunnel (see "Admin UI socket" below and [ADR 0020](adr/0020-admin-ui-and-operator-authentication.md)). So `docker run -P` can never publish it.
- No `VOLUME` instruction. If you forget `-v`, `/data` is read-only and the server fails to start. Without this, Docker would create an anonymous volume that is lost at the next upgrade.
- Health check: `["/serafd", "health"]`, in exec form because there is no shell. Interval 30 s, timeout 5 s, start period 30 s, 3 retries. `serafd health` exits 0 whenever the daemon answers, in any seal state, so a sealed container stays healthy and can be unsealed. Use `serafd status` to check for unsealed (exit 4 when sealed or uninitialized). The image runs `serafd serve`; `init`, `unseal`, `seal`, `status` and `health` are run with `docker exec -it`. See [operations](operations.md) for the commands and exit codes.
- OCI labels: title, description, source, licenses, version, revision and created.

## 3. Running it

```bash
docker run -d \
  --name serafd \
  --restart unless-stopped \
  --stop-timeout 30 \
  --read-only \
  --user 65532:65532 \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --tmpfs /run:rw,noexec,nosuid,size=1m,mode=0700,uid=65532,gid=65532 \
  --tmpfs /tmp:rw,noexec,nosuid,size=8m,mode=0700,uid=65532,gid=65532 \
  --pids-limit 256 \
  --memory 256m --memory-swap 256m \
  --ulimit core=0 \
  -p 8443:8443 \
  -v serafd-data:/data \
  "$IMAGE" serve --server-name ci.example.org --server-name 10.0.0.7
```

Runners check the server certificate against the name they connect to, so pass every DNS name and IP address they use as `--server-name NAME` (repeatable; a DNS name or an IP address). The image's default command is `serve`; adding the flags means writing `serve` out. `bash run.sh deploy` takes the same names from `--server-name` or `SERAF_SERVER_NAMES=name1,name2` (see [release](release.md)).

| Flag | Why |
|---|---|
| `--restart unless-stopped` | Comes back after a reboot or crash (sealed) |
| `--stop-timeout 30` | Gives serafd up to 30 seconds to finish and seal on `docker stop`; Docker's default is 10 |
| `--read-only` | The root filesystem cannot be changed |
| `--tmpfs /run`, `--tmpfs /tmp` | The only writable places besides `/data`; `noexec,nosuid` |
| `--user 65532:65532` | Runs as non-root |
| `--cap-drop ALL` | No Linux capabilities |
| `--security-opt no-new-privileges:true` | No privilege escalation |
| `--pids-limit 256` | Stops fork bombs |
| `--memory` equal to `--memory-swap` | Memory limit and no swap, so secrets never reach disk |
| `--ulimit core=0` | Defense in depth against core dumps with secrets. Not a guarantee: when the host pipes core dumps to a helper (apport, systemd-coredump) the kernel ignores this limit, so serafd also marks itself non-dumpable (`PR_SET_DUMPABLE`) once it holds keys |
| `-p 8443:8443` | The runner API |
| `-v serafd-data:/data` | Named volume for the database, kept when the container is re-created |

If you use a bind mount instead of a named volume, the directory must be owned by `65532:65532` with mode `0700`.

Never use `--privileged`, never mount the Docker socket, and never use `--user 0`.

Unseal the server and manage admin users from inside the container (ADR 0005, ADR 0006). This works without a shell:

```bash
docker exec -it serafd /serafd unseal
```

Port 8443 accepts connections only while the store is unsealed, so a sealed container refuses runners until you unseal it. After the first unseal, create identities, rules and tokens as described in [operations](operations.md), then enroll each runner as described in [runners](runners.md).

### Backup and restore

The image needs no change for backup or restore: `/data` already belongs to uid 65532 with mode 0700, and a new named volume copies that ownership. The steps are in [operations](operations.md#9-backups). What is specific to the container:

- `serafd backup` writes to standard output by default (`docker exec serafd /serafd backup > file`), because the image has no shell or tools to list or delete files in the container.
- For `--dir`, mount a host directory with `--mount type=bind,source=DIR,target=/backup`, not `-v`: `-v` creates a missing source as `root:root`. The directory must be owned by `65532:65532` with mode `0700`.
- A backup stages a copy on `/data` first, so keep free space there about equal to the size of the database. `/tmp` is a small tmpfs and is not used.
- `status` and `health` wait for a moment while the copy is made.
- `serafd restore` runs in a one-off container with `--network none`, reads the file from standard input, and writes only into an empty volume. Use a new volume and keep the old one until you are sure.

### Admin UI socket

The admin UI is part of the image and is closed unless `serve` is given `--ui`. An image or build without the `ui` feature refuses `serve --ui` with exit code 2 and says so. The UI listens on a Unix socket in a directory that the **host creates**; serafd never does, because a directory inside the container's `/run` tmpfs could not be reached from the host.

Use `run.sh deploy --ui` (see [release](release.md)). It sets up the host and starts the container with the UI on:

```bash
bash run.sh deploy --server-name ci.example.org --ui --ui-user alice --ui-user bob
```

- `--ui-user USER` (repeatable) names the host accounts whose ssh sessions may open the UI. The default is the account that runs the script (`$SUDO_USER` if set). `root` alone is refused. You can also set `SERAF_UI=1` and `SERAF_UI_USERS=alice,bob`. `--ui` works on the first deploy; the UI shows a "sealed" page until you unseal.
- **On the host**, after the image checks and before the old container is replaced, run.sh runs these commands. It prints each one first and uses `sudo` only when it is not root:
  - `groupadd --system serafd-ui`, if the group is missing;
  - `usermod -aG serafd-ui USER` for each user who is not yet a member. A new membership applies at the user's **next login**: they must log out and ssh in again;
  - `install -d -m 2710 -o 65532 -g serafd-ui /run/serafd-ui`, if the directory is missing;
  - it writes `/etc/tmpfiles.d/serafd-ui.conf` with the line below, so systemd recreates the directory at every boot (the host's `/run` is a tmpfs):

    ```text
    d /run/serafd-ui 2710 65532 serafd-ui -
    ```

- **No `systemd-tmpfiles`?** run.sh does not write the file. It prints a warning and the command to run at boot (`install -d -m 2710 -o 65532 -g serafd-ui /run/serafd-ui`). Without it, after a reboot serafd cannot start its UI.
- **Refuse, don't fix.** If `/run/serafd-ui` already exists with another owner, group or mode (expected `65532:serafd-ui:2710`), or is a symlink or not a directory, run.sh stops and prints the fix command. If `/etc/tmpfiles.d/serafd-ui.conf` exists with other content, or is a symlink, it stops too. It never changes an existing directory or file. The old container keeps running.
- **The container** gets one more mount, `--mount type=bind,source=/run/serafd-ui,target=/run/serafd-ui`, and `serve ... --ui --ui-allow-uid UID` for the numeric uid of each `--ui-user`. All hardening flags stay. run.sh waits for `admin UI listening` in the log; if serafd stops or does not report it, deploy fails and prints the last log lines.
- **A redeploy without `--ui` turns the UI off.** run.sh says so when the old container had it on. Add `--ui` (or `SERAF_UI=1`) to every later deploy.
- **Next steps.** run.sh prints them: `seraf ui --host USER@server` from your machine, and, if there is no admin account yet, after init and unseal:

```bash
docker exec -it serafd /serafd user add NAME --role admin
```

By hand, this is what run.sh does. First the group, membership, directory and tmpfiles.d line above, then:

```bash
docker run -d --name serafd ... \
  --mount type=bind,source=/run/serafd-ui,target=/run/serafd-ui \
  "$IMAGE" serve --server-name ci.example.org --ui --ui-allow-uid 1000
```

- **Create the directory first.** With `--mount type=bind`, Docker refuses to start when the directory is missing. Do not use `-v` here: it creates a missing source as `root:root` with mode 0755, which serafd refuses at every restart.
- **What serafd checks at start**, on the directory itself (a symlink is refused): a real directory, owned by serafd's user (65532), with the setgid bit, no group write and nothing for others. Mode `2710` is intended; run.sh requires exactly `2710`. If a check fails, serafd exits 1 and prints the command to run on the host (for example `chmod 2710 /run/serafd-ui`).
- **The socket** is `/run/serafd-ui/ui.sock` (`--ui-socket PATH` changes it), mode `0660`, and gets the directory's group through the setgid bit. serafd reads each peer's uid with `SO_PEERCRED`. `--ui-allow-uid UID` (repeatable) additionally closes every connection from another uid before reading a byte; use it if the group is wider than the people who should connect.
- **User namespaces.** With remapping (rootless Docker or `userns-remap`) every peer shows the overflow uid, so `--ui-allow-uid` is refused and the uid binding of sessions has no effect.
- **sshd** for the tunnel accounts, in `sshd_config`:

  ```
  Match Group serafd-ui
      AllowStreamLocalForwarding local
      AllowTcpForwarding no
      PermitTTY no
      X11Forwarding no
      AllowAgentForwarding no
      ForceCommand /usr/sbin/nologin
  ```

- Open it with `seraf ui --host <tunnel account>@<host>`. See [operations](operations.md#13-the-admin-ui).
- Sealing the store, or stopping the container, ends every UI session. While the store is sealed the UI shows a page with the command to run: `docker exec -it serafd /serafd unseal`.
- The UI runs on its own thread inside the same process, so the memory limit still covers it.
- Unsealing needs 128 MiB for a second or two, and a password check 64 MiB. They never run at the same time. If the container is stopped for lack of memory, raise `--memory` and `--memory-swap` together and start it again.

## 4. Building locally

Requirements: Docker running, and `brew install hadolint trivy`.

```bash
just image-lint    # hadolint on docker/Dockerfile
just image         # build for the host architecture
just image-check   # build, smoke test and scan (what CI runs)
```

To build the other architecture, set `SERAF_IMAGE_PLATFORM`:

```bash
SERAF_IMAGE_PLATFORM=linux/amd64 just image-check
```

This works but is emulated and slow.

Build with `scripts/image.sh`, not a bare `docker build`. The script pins BuildKit, sets `SOURCE_DATE_EPOCH` and the labels, and runs the `verify` stage.

| Variable | Meaning |
|---|---|
| `SERAF_IMAGE` | Image name and tag to build |
| `SERAF_IMAGE_PLATFORM` | Target platform, for example `linux/amd64` |
| `SOURCE_DATE_EPOCH` | Timestamp for the build; defaults to the commit time |

The image is also written as a tarball to `target/image/`.

## 5. How it is built and what CI checks

- **Offline compile.** Dependencies are fetched once with `cargo fetch --locked`. Compilation runs with no network.
- **cargo-auditable.** The binary carries its crate list, so scanners can read it.
- **`verify` stage.** A Dockerfile stage checks the final image: owners and modes, no shell, no setuid or setgid files, a static binary, the auditable data, and that `serafd --version` starts with `serafd `.
- **Smoke test.** Checks the image configuration, then runs the image with the hardening flags above and no network, and confirms there is no shell.
- **trivy.** Scans the image tarball (see section 6).
- **Pinned BuildKit.** One BuildKit version, set in `scripts/image.sh`, for every build.
- **Reproducibility.** The inputs are fixed (pinned bases, `SOURCE_DATE_EPOCH`, `rewrite-timestamp`; CI and release builders start with no cache). Locally the cargo cache mounts persist inside the `serafd-buildkit-*` builder and `--no-cache` does not clear them; a reproduction check must use a fresh builder. That cache is shared by every checkout and worktree, and cargo trusts outputs newer than their sources, so each compile step first sets the sources' mtimes to now; without that, an older checkout could reuse crates compiled from another tree (`scripts/image.sh` refuses a Dockerfile compile step that skips it). v0.4.1 for `linux/amd64` and `linux/arm64` was rebuilt on GitHub's runners on 2026-12-20, and the platform manifests and both binaries matched. The macOS programs have not been compared yet, and no claim is made that every build is reproducible. `scripts/image.sh reproduce` is the build part of `release` without the checks. `scheduled.yml` builds `main` twice for each architecture every week and compares the results, and `just reproduce X.Y.Z` rebuilds a published release (see [release](release.md), section 16).

CI jobs: "Dockerfile lint (hadolint)", "Container image (ubuntu-26.04)" and "Container image (ubuntu-26.04-arm)". All are part of CI OK.

## 6. Vulnerability policy

- trivy fails the build on HIGH and CRITICAL findings that have a fix (`--ignore-unfixed`).
- `cargo deny` covers crate advisories, including unfixed ones.
- Exceptions go only in `.trivyignore.yaml`, each with a `statement` and an `expired_at` date, and only after a security review.

## 7. Updating pins

- **Base images:** Dependabot (docker ecosystem, `/docker`).
- **Rust builder:** change it together with `rust-toolchain.toml`, in the same pull request. The build fails if they differ.
- **BuildKit:** pinned in `scripts/image.sh` (`mirror.gcr.io/moby/buildkit`).
- **cargo-deny:** official release binary, pinned with a SHA-256 (from the release's `.sha256` file) in the `deny` jobs of `ci.yml`, `scheduled.yml` and (once it exists) `release.yml`. Dependabot does not bump it: change the version and checksum in all three together.
- **hadolint and trivy:** pinned in `.github/workflows/ci.yml` with a SHA-256. Take the checksum from the release's checksums file. For trivy, also run `cosign verify-blob` on the checksums file with its Sigstore bundle.
- **cargo-auditable:** an `ARG` in the Dockerfile.
- **Docker Hub 429 errors:** CI does not pull from Docker Hub. The builder and BuildKit images come from `mirror.gcr.io` (Google's pull-through cache of Docker Hub) with the same digests.

## 8. Bumping the builder images

Dependabot's docker ecosystem cannot bump `mirror.gcr.io/library/rust`: the mirror has no tag listing. Do it by hand:

1. Find the new tag and its index digest on Docker Hub (`docker buildx imagetools inspect docker.io/library/rust:<tag>`).
2. Check that the mirror serves the same digest: `docker buildx imagetools inspect mirror.gcr.io/library/rust:<tag>@sha256:<digest>`.
3. Update `FROM` in `docker/Dockerfile` (with `rust-toolchain.toml`) and, for BuildKit, `BUILDKIT_IMAGE` in `scripts/image.sh`. Keep the tag and the digest.
4. The Rust image is pinned in more than one file (today `docker/Dockerfile`, `docker/clippy.Dockerfile` and the UI test fixture `crates/seraf-web/tests/ui/Dockerfile`). Find every pin and update them all in one change, then check that the old digest is gone:

   ```bash
   git grep -n 'library/rust:'
   git grep -n '<old digest>'   # must print nothing
   ```
