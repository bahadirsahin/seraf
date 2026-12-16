# Proposal: UI accessibility, keyboard and visual checks in CI

Status: proposal, for approval. No download has been made. Versions below are indicative; a lookup (`/latest-versions`) fixes the exact numbers and digests at the time of the implementing PR, and they are then pinned as described.

## Recommendation

**Playwright for Node, run inside a container image pinned by digest, with `@axe-core/playwright`.** Install with `npm ci --ignore-scripts` from a lockfile with integrity hashes. CI only.

Why: it has screenshot comparison, a keyboard API, colour-scheme emulation and axe integration in one maintained tool. The pinned image carries the browser, so no browser is downloaded at run time, and the same image fixes the fonts.

Alternative (no Node): a headless Chromium container plus a small Rust harness (a dev-only crate such as `chromiumoxide`), with a vendored `axe.min.js` checked by SHA-256 like `htmx.min.js`. It avoids npm but needs us to write the screenshot diff, the tab-order recorder and the harness, and it adds a dev-only async dependency tree to `Cargo.lock` and `cargo deny`. Not recommended unless "no npm at all" is a hard rule.

## Pinned tools

| What | Version (indicative) | Pinned by |
|---|---|---|
| Container image `mcr.microsoft.com/playwright` | `v1.5x-noble` | `@sha256:` digest, written in the Dockerfile `FROM` and the workflow |
| `@playwright/test`, `playwright`, `playwright-core` | the same `1.5x.y` as the image tag (they must match) | exact version in `package.json`, `integrity` (sha512) in `package-lock.json` |
| `@axe-core/playwright` | `4.1x.y` | same |
| `axe-core` (its dependency) | `4.1x.y` | same, in the lockfile |
| GitHub Actions (`actions/checkout`, `actions/upload-artifact`) | current | full commit SHA, like the other workflows |

Rules:
- `package.json` has exact versions (no `^` or `~`). `npm ci --ignore-scripts` fails if the lockfile and `package.json` disagree, and checks every tarball against its sha512.
- `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1`: the browser comes from the image only.
- The image tag and the Playwright version are tied by a check in the workflow (it reads the version from the lockfile and compares it with the `FROM` line).
- Dependabot (npm and docker ecosystems, directory `crates/seraf-web/tests/ui`) opens version PRs; a bump needs the baselines regenerated in the same PR.
- `npm audit --audit-level=high` runs in the job (online, as CI is). Lifecycle scripts are never run.

## Downloads (all CI only; none in the Rust build or the release image)

| What | Source | Approx. size |
|---|---|---|
| Playwright image (Node, Chromium, fonts; the Firefox and WebKit parts are not used) | `mcr.microsoft.com/playwright`, by digest | about 0.8 GB pull, about 2 GB on disk |
| `@playwright/test` and `playwright` | `https://registry.npmjs.org/` | under 1 MB packed together |
| `playwright-core` | `https://registry.npmjs.org/playwright-core/` | about 3 MB packed, 10 MB unpacked |
| `@axe-core/playwright` | `https://registry.npmjs.org/@axe-core/playwright/` | under 100 KB |
| `axe-core` | `https://registry.npmjs.org/axe-core/` | about 0.6 MB packed, 3 MB unpacked |
| `actions/checkout`, `actions/upload-artifact` | github.com, by SHA | small |

No other network access. Sizes are estimates to be confirmed at implementation.

## How the job runs

1. Build the fixture server on the runner: `cargo build -p seraf-web --example ui_fixture --features test-util` (a new example; in-memory stores, a manual clock, users and variables made at start-up with random test credentials, 127.0.0.1 only, never a real store).
2. `npm ci --ignore-scripts` in `crates/seraf-web/tests/ui` (the only step that needs the npm registry).
3. Start the container from the pinned digest with `--network none`, the repo mounted read-only and the report directory writable. Inside it: start the fixture, run `playwright test`.
4. Upload the HTML report, the traces and the diff images as an artifact on failure.
5. Permissions: `contents: read` only; no secrets; the job is a separate workflow job with a path filter on `crates/seraf-web/**`, so Rust-only changes do not run it. A `just ui` recipe runs the same container command locally (needs Docker), and `just ui-update` regenerates baselines. `just check` is unchanged, and the README of this directory says that the UI job is not part of it.

## Checks

- **axe:** for every screen in `screens.json` and both colour schemes (`colorScheme: 'light' | 'dark'`), run `new AxeBuilder({ page }).withTags([...])`, fail on any violation not in `allowlist.json`. Colour contrast is checked in both schemes, so the tokens are verified, not only the markup.
- **Keyboard:** per screen, press Tab repeatedly and record role and name of each focus stop; compare with the stored sequence; check the first stop is the skip link; check the focused element's computed outline matches `--focus-width` and `--focus` and that its box is inside the viewport; press Tab until focus leaves the document (no trap) and Shift+Tab back. For error screens, submit the bad form and check the summary and each link.
- **Visual:** `toHaveScreenshot()` per screen, scheme and viewport (1280x800 and 375x812), full page, `maxDiffPixelRatio` 0.001.

## Deterministic screenshots

- One image digest. Baselines are made and compared only inside it, never on a developer's Mac.
- Fonts: the page uses `system-ui` and a monospace stack, which resolve through fontconfig. The Dockerfile adds a `fonts.conf` that maps `system-ui`, `sans-serif` and `monospace` to fixed families that ship in the pinned image (Liberation Sans and Liberation Mono) and nothing else, so a different default cannot appear. If the families differ between image versions, the digest bump regenerates the baselines in the same PR.
- `deviceScaleFactor: 1`, fixed viewports, `animations: 'disabled'`, `caret: 'hide'`, `reducedMotion: 'reduce'`, `locale: 'en-US'`, `timezoneId: 'UTC'`.
- Time: the fixture's manual clock gives fixed dates in the tables and the audit log; session ids, CSRF tokens and TOTP keys never reach a screenshot (the setup key and codes are masked by a Playwright `mask` locator).
- Baselines: PNG files under `baselines/`, about 40 to 60 KB each, roughly 100 files, so a few MB; plain git, no LFS. They change only in a PR that says why.

## Open questions for the user

1. Playwright (recommended) or the no-Node Rust harness?
2. Are about 2 GB of image on the CI runner and a Dependabot npm directory acceptable?
3. Baselines in the repo (as asked), reviewed as images in the PR, or an artifact-only baseline?
4. Should the UI job be required for merge, or advisory at first?
