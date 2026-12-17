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
- `EXPOSE 8443` only. Port 9443 (admin UI) is not exposed, so `docker run -P` can never publish it.
  Publishing it on the host's loopback (`-p 127.0.0.1:9443:9443`) is **not** enough on its own: inside the container serafd would have to listen on `0.0.0.0`, so other containers on the same Docker network could reach the UI without the SSH tunnel that ADR 0007 requires. How the UI is reached (for example a Unix socket forwarded with `ssh -L`, or a dedicated network with inter-container traffic disabled) is decided before the UI lands.
- No `VOLUME` instruction. If you forget `-v`, `/data` is read-only and the server fails to start. Without this, Docker would create an anonymous volume that is lost at the next upgrade.
- Health check: `["/serafd", "health"]`, in exec form because there is no shell. Interval 30 s, timeout 5 s, start period 30 s, 3 retries. `serafd health` exits 0 whenever the daemon answers, in any seal state, so a sealed container stays healthy and can be unsealed. Use `serafd status` to check for unsealed (exit 4 when sealed or uninitialized). The image runs `serafd serve`; `init`, `unseal`, `seal`, `status` and `health` are run with `docker exec -it`. See [operations](operations.md) for the commands and exit codes.
- OCI labels: title, description, source, licenses, version, revision and created.

## 3. Running it

```bash
docker run -d \
  --name serafd \
  --restart unless-stopped \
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
- **Reproducibility.** The inputs are fixed (pinned bases, `SOURCE_DATE_EPOCH`, `rewrite-timestamp`; CI and release builders start with no cache). Locally the cargo cache mounts persist inside the `serafd-buildkit-*` builder and `--no-cache` does not clear them; a reproduction check must use a fresh builder. Bit-for-bit reproduction is not verified yet.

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
