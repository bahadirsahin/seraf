# UI quality checks

Browser checks of the admin UI, run in CI and with `just ui`: axe-core, keyboard checks and screenshot baselines. They are **CI-only tooling**: nothing here is built by cargo (apart from the `ui_fixture` example, which needs the `test-util` feature), `just check` does not run them, and the release image does not contain them.

## What is checked

Every screen in `specs/screens.ts` (signed out, first sign-in, variables, account, audit and the refusals, with error and confirmation states) is checked in four projects: 1280x800 and 375x812, each in the light and the dark colour scheme.

1. **Screenshot** against `baselines/<screen>-<project>.png` (`toHaveScreenshot`, `maxDiffPixelRatio` 0.001, full page). Keys, QR codes, recovery codes and the audit log are masked, because they change from run to run.
2. **axe-core** with the tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa` and `best-practice`: zero violations. Switching a rule off needs an entry in `ALLOWLIST` in `specs/a11y.ts` with the reason; it is empty, and the aim is to fix the UI instead.
3. **Keyboard** (desktop projects): the skip link is first; Tab visits every focusable element once, in document order (no positive `tabindex`); Shift+Tab reverses it; focus moves on from the last element (no trap); every stop shows the focus ring of the tokens (`--focus`, at least 2px) inside the window; on screens with an error summary, each link moves focus to its field.

## Behaviour of the value field

`specs/value-field.spec.ts` (project `behaviour`, desktop and light only: the viewport changes nothing there) drives the form of ADR 0026 the way a person does: the format choice, the secured box that hides when the focus leaves it, Load from file, Choose file and its size checks, a pasted line break, a submit while a file is still being read, the form after a refusal, and saving each format and reading it back. `fixtures/value-checks.json` holds texts (with `{BEGIN X}` and `{END X}` in place of key headers, so that no key header is in the repository) with their line and byte counts and warnings, file names with their shell words, and sizes with their KiB text. `src/valuefield.rs` checks the server's rules against the same file, and this spec checks the script. The variables the spec saves have names of their own and are deleted again, so that the screens never see them. A screen can set `noKeyboard` when it shows a state that changes on Tab (the secured box hides when the focus leaves it); the spec walks the keys there instead.

## How it runs

```
just ui          # build the image, then run the checks
just ui-update   # rewrite the baselines (then look at the images before you commit them)
```

Both call `scripts/ui.sh`, the same script CI runs (job `ui`, part of `CI OK`).

- `Dockerfile` builds one image for `linux/amd64`:
  - the `ui_fixture` example (a static musl binary, built with the same pinned Rust image as `docker/Dockerfile`);
  - the Playwright image, pinned by digest, which has the browser and the fonts;
  - the npm packages from `package-lock.json` (`npm ci --ignore-scripts`, sha512 integrity of every tarball, `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1`);
  - `fonts.conf`, which maps `system-ui`, `sans-serif` and `monospace` to Liberation Sans and Liberation Mono.
- The checks run with `--network none` (loopback only), a read-only root file system and this directory mounted read-only; only `target/ui-out` (report, traces, diff images) is writable. Baselines are writable only in `ui-update`.
- `ui_fixture` serves the real UI router on 127.0.0.1 with in-memory stores, a manual clock and a few seeded variables. A control port makes users, moves the clock and seals the store, because the UI has no user management. The credentials are random per run and live in the fixture's memory and one file in the container's `/tmp`.
- One worker: the fixture has one clock, and TOTP codes and rate limits depend on it.

## Baselines

Baselines are made and compared only in this image, always as `linux/amd64` (on an Apple-silicon Mac Docker runs it emulated), never on the host. A change to the UI, the tokens, the image digest or the Playwright version needs `just ui-update` and the new images in the same pull request.

## Updating the pins

Playwright's version, the image tag and the digest move together: `package.json` (exact versions), `package-lock.json`, the `FROM mcr.microsoft.com/playwright:v<version>-noble@sha256:...` line in the `Dockerfile`. `scripts/ui.sh build` fails if the version and the tag differ. Dependabot watches this directory (npm) and the image.

## Layout

```
Dockerfile            the image
fonts.conf            fixed fonts
package.json          exact versions
package-lock.json     integrity hashes
playwright.config.ts  projects: viewport and colour scheme; the fixture as web server
specs/lib.ts          control port, TOTP, sign-in helpers
specs/setup.spec.ts   makes one onboarded user per role
specs/screens.ts      the screens
specs/screens.spec.ts the three checks per screen
specs/vf.ts           helpers for Multiline and File values (fake keys and files built at run time)
specs/value-field.spec.ts  how the value field behaves (project "behaviour", run once, deletes what it saves)
fixtures/value-checks.json  texts, file names and sizes shared with the Rust test in src/valuefield.rs
specs/a11y.ts         axe and its allowlist
specs/keyboard.ts     keyboard checks
baselines/            PNG baselines
```
