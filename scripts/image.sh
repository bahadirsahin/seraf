#!/usr/bin/env bash
# Build, smoke-test and scan the serafd image for one platform (default: the Docker host's arch).
# Called by the `just image*` recipes and by CI (ci.yml, job "image"), so both run the same commands.
#   build  Dockerfile target "verify" (checks on the image files), then target "serafd",
#          saved to target/image/ and loaded as $SERAF_IMAGE
#   smoke  check the image config; run it with the hardening flags; make sure there's no shell
#   scan   trivy: fail on HIGH/CRITICAL vulnerabilities that have a fix
#   check  build, smoke, scan (what CI runs)
#   release  (ADR 0021; needs SERAF_IMAGE_PLATFORM=linux/amd64 or linux/arm64) fresh builder, targets
#          "verify" and "verify-cli", then writes target/release/<arch>/{bin/serafd,bin/seraf,
#          serafd-image.oci.tar}; smoke-tests and scans that exact archive
#   reproduce  only the build part of `release` (same platform rule, same fresh builder, same
#          outputs), without the smoke test, the scan and the image load. Used by scripts/reproduce.sh,
#          so a new advisory cannot fail a reproduction.
# Env: SERAF_IMAGE (default serafd:dev), SERAF_IMAGE_PLATFORM (default linux/<host arch>),
#      SOURCE_DATE_EPOCH (default: commit time of HEAD),
#      SERAF_SOURCE_DIR and SERAF_RELEASE_OUT, read in `reproduce` mode ONLY (every other mode ignores
#      them): SERAF_SOURCE_DIR (default: this repository's top level; scripts/reproduce.sh sets it to a
#      clean checkout of a release tag, which then supplies the build context, docker/Dockerfile,
#      the version and the revision) and SERAF_RELEASE_OUT (default target/release; the <arch>
#      directory goes below it).
# Must work with macOS's bash 3.2 (no empty "${a[@]}" under set -u). Never pipe into grep -q/head.
set -euo pipefail

# BuildKit for every build, pinned by multi-arch index digest. Update both lines together.
BUILDKIT_IMAGE="mirror.gcr.io/moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
BUILDER="serafd-buildkit-v0.35.2"

fail() { echo "image.sh: $*" >&2; exit 1; }
source_dir="" release_out="target/release"
if [ "${1:-}" = reproduce ]; then
    source_dir="${SERAF_SOURCE_DIR:-}"
    release_out="${SERAF_RELEASE_OUT:-target/release}"
fi
if [ -n "$source_dir" ]; then
    [ -f "$source_dir/Cargo.toml" ] && [ -f "$source_dir/docker/Dockerfile" ] \
        || fail "SERAF_SOURCE_DIR '$source_dir' is not a source tree"
    cd "$source_dir"
else
    cd "$(git rev-parse --show-toplevel)"
fi

image="${SERAF_IMAGE:-serafd:dev}"
platform="${SERAF_IMAGE_PLATFORM:-linux/$(docker version --format '{{.Server.Arch}}')}"
tarball="target/image/serafd-${platform//\//-}.tar"
version="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)"
[ -n "$version" ] || fail "no [workspace.package] version in Cargo.toml"
revision="$(git rev-parse HEAD)"
if [ -n "$(git status --porcelain -- Cargo.toml Cargo.lock rust-toolchain.toml LICENSE crates proto docker .dockerignore)" ]; then
    revision="$revision-dirty"
fi
sde="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
created="$(date -u -r "$sde" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$sde" +%Y-%m-%dT%H:%M:%SZ)"

# The cargo target cache is shared by every checkout, so each RUN that mounts it (or runs cargo
# build) must first set the sources' mtimes to now (docker/Dockerfile explains why).
check_fresh_sources() {
    local bad
    bad="$(awk -v touch='find . -path ./target -prune -o -type f -exec touch -c {} +;' '
        /^[[:space:]]*#/ { next }
        { line = $0; sub(/\\$/, "", line); ins = ins " " line }
        !/\\$/ {
            if (index(ins, "id=serafd-target-") || match(ins, /cargo[^;]* b(uild)?[[:space:]]/)) {
                t = index(ins, touch); c = match(ins, /cargo[[:space:]]/)
                if (t == 0 || (c && c < t)) print NR
            }
            ins = ""
        }
    ' docker/Dockerfile | tr '\n' ' ')"
    [ -z "$bad" ] || fail "docker/Dockerfile: the step(s) ending on line(s) ${bad% } must first touch the sources (see the comment above the build step)"
}

build() {
    check_fresh_sources
    if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
        docker buildx create --name "$BUILDER" --driver docker-container \
            --driver-opt "image=$BUILDKIT_IMAGE" --bootstrap >/dev/null
    fi
    local args=(--builder "$BUILDER" --file docker/Dockerfile --platform "$platform"
        --provenance=false --sbom=false
        --build-arg "SOURCE_DATE_EPOCH=$sde" --build-arg "VERSION=$version"
        --build-arg "REVISION=$revision" --build-arg "CREATED=$created")
    docker buildx build "${args[@]}" --target verify --output type=cacheonly .
    mkdir -p target/image
    docker buildx build "${args[@]}" --target serafd \
        --output "type=docker,name=$image,dest=$tarball,oci-mediatypes=true,rewrite-timestamp=true" .
    docker load --input "$tarball" >/dev/null
    echo "built $image ($platform): $(docker image inspect --format '{{.Id}}' "$image")"
}

smoke() {
    expect() { [ "$2" = "$3" ] || fail "smoke: $1: expected '$3', got '$2'"; }
    inspect() { docker image inspect --format "$1" "$image"; }
    expect user        "$(inspect '{{.Config.User}}')"                 '65532:65532'
    expect entrypoint  "$(inspect '{{json .Config.Entrypoint}}')"      '["/serafd"]'
    expect cmd         "$(inspect '{{json .Config.Cmd}}')"             '["serve"]'
    expect ports       "$(inspect '{{json .Config.ExposedPorts}}')"    '{"8443/tcp":{}}'
    expect volumes     "$(inspect '{{json .Config.Volumes}}')"         'null'
    expect healthcheck "$(inspect '{{with .Config.Healthcheck}}{{json .Test}}{{end}}')" '["CMD","/serafd","health"]'
    expect platform    "$(inspect '{{.Os}}/{{.Architecture}}')"        "$platform"
    expect revision    "$(inspect '{{index .Config.Labels "org.opencontainers.image.revision"}}')" "$revision"
    expect version     "$(inspect '{{index .Config.Labels "org.opencontainers.image.version"}}')"  "$version"
    expect created     "$(inspect '{{index .Config.Labels "org.opencontainers.image.created"}}')"  "$created"

    # The hardening flags from docs/container.md (run.sh minus ports and volume).
    local hardened=(--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true
        --tmpfs "/run:rw,noexec,nosuid,size=1m,mode=0700,uid=65532,gid=65532"
        --tmpfs "/tmp:rw,noexec,nosuid,size=8m,mode=0700,uid=65532,gid=65532"
        --pids-limit 256 --memory 256m --memory-swap 256m --ulimit core=0)
    local out
    out="$(docker run "${hardened[@]}" "$image" --version)"
    [[ "$out" == "serafd $version"* ]] || fail "smoke: --version printed '$out'"
    out="$(docker run "${hardened[@]}" --user 65532:65532 "$image" --version)"
    [[ "$out" == "serafd $version"* ]] || fail "smoke: --version as 65532 printed '$out'"

    # The ui feature must be compiled in. `serve --help` lists --ui in every build, so run
    # `serve --ui`: it must fail (no writable /data here), but never with the "built without
    # the admin UI" message.
    local ui_rc=0 ui_err
    ui_err="$(docker run "${hardened[@]}" "$image" serve --ui 2>&1 >/dev/null)" || ui_rc=$?
    [ "$ui_rc" -ne 0 ] || fail "smoke: 'serve --ui' unexpectedly exited 0"
    [[ "$ui_err" != *"built without the admin UI"* ]] || fail "smoke: image was built without the ui feature"

    local rc=0   # no shell: docker run exits 127 when the command can't be found
    docker run --rm --network none --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1 || rc=$?
    [ "$rc" -eq 127 ] || fail "smoke: expected exit 127 for /bin/sh, got $rc"
    echo "smoke test passed: $image"
}

scan() {
    [ -f "$tarball" ] || fail "no $tarball; run 'scripts/image.sh build' first"
    local ignore=()
    if [ -f .trivyignore.yaml ]; then ignore=(--ignorefile .trivyignore.yaml); fi
    trivy --version
    trivy image --input "$tarball" --scanners vuln,secret --severity HIGH,CRITICAL \
        --ignore-unfixed --exit-code 1 --disable-telemetry --skip-version-check \
        --no-progress --timeout 10m ${ignore[@]+"${ignore[@]}"}
}

# The build part of `release`, shared with `reproduce`: a fresh builder, the checks of the Dockerfile
# stages, then bin/serafd, bin/seraf and the OCI archive under $out. Sets $arch, $out, $image, $tarball.
release_build() {
    case "$platform" in linux/amd64 | linux/arm64) ;; *) fail "$1: set SERAF_IMAGE_PLATFORM to linux/amd64 or linux/arm64" ;; esac
    arch="${platform#linux/}"
    out="$release_out/$arch"
    image="serafd:release-$arch"
    tarball="$out/serafd-image.oci.tar"
    check_fresh_sources
    rm -rf "$out"
    mkdir -p "$out/bin"
    # A fresh builder per run: no cargo or layer cache from earlier builds.
    local rb="serafd-release-$arch-$$"
    docker buildx create --name "$rb" --driver docker-container \
        --driver-opt "image=$BUILDKIT_IMAGE" --bootstrap >/dev/null
    trap 'docker buildx rm --force "'"$rb"'" >/dev/null 2>&1 || true' EXIT
    local args=(--builder "$rb" --file docker/Dockerfile --platform "$platform"
        --provenance=false --sbom=false
        --build-arg "SOURCE_DATE_EPOCH=$sde" --build-arg "VERSION=$version"
        --build-arg "REVISION=$revision" --build-arg "CREATED=$created")
    docker buildx build "${args[@]}" --target verify --output type=cacheonly .
    docker buildx build "${args[@]}" --target verify-cli --output type=cacheonly .
    docker buildx build "${args[@]}" --target binaries --output "type=local,dest=$out/bin" .
    docker buildx build "${args[@]}" --target serafd \
        --output "type=oci,name=$image,dest=$tarball,rewrite-timestamp=true" .
}

release() {
    local arch out
    release_build release
    local id
    id="$(docker load --quiet --input "$tarball" | sed -n 's/^Loaded image\( ID\)\{0,1\}: //p' | tail -n 1)"
    [ -n "$id" ] || fail "release: docker load printed no image"
    docker tag "$id" "$image"
    smoke
    # trivy reads an OCI image layout only as a directory, so scan an unpacked copy of the archive.
    local layout="$out/oci-layout" ignore=()
    rm -rf "$layout"
    mkdir "$layout"
    tar -xf "$tarball" -C "$layout"
    if [ -f .trivyignore.yaml ]; then ignore=(--ignorefile .trivyignore.yaml); fi
    trivy --version
    trivy image --input "$layout" --scanners vuln,secret --severity HIGH,CRITICAL \
        --ignore-unfixed --exit-code 1 --disable-telemetry --skip-version-check \
        --no-progress --timeout 10m ${ignore[@]+"${ignore[@]}"}
    rm -rf "$layout"
    # The serafd in the release archive must be byte-identical to /serafd in the image.
    local cid
    cid="$(docker create "$image")"
    docker cp "$cid:/serafd" "$out/serafd.from-image"
    docker rm "$cid" >/dev/null
    cmp "$out/serafd.from-image" "$out/bin/serafd" || fail "release: /serafd in the image differs from bin/serafd"
    rm "$out/serafd.from-image"
}

# Only the build: the same bytes as `release` would produce, nothing that depends on today's
# advisories or on the Docker daemon's image store.
reproduce() {
    local arch out
    release_build reproduce
    echo "reproduced build for $platform: $tarball and $out/bin"
}

case "${1:-}" in
    build) build ;;
    smoke) smoke ;;
    scan) scan ;;
    check) build; smoke; scan ;;
    release) release ;;
    reproduce) reproduce ;;
    *) echo "usage: $0 build|smoke|scan|check|release|reproduce" >&2; exit 2 ;;
esac
