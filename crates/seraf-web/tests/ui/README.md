# UI quality checks (planned, part 2)

Status: **plan only**. Nothing here runs yet, and nothing in this directory is built by cargo. The concrete tools, pins and downloads are in [PROPOSAL.md](PROPOSAL.md); it needs approval before any `package.json`, lockfile, Dockerfile or workflow is added.

## What will be checked

CI will drive the admin UI in headless Chromium and check every screen, in the light and the dark colour scheme:

1. **Accessibility:** axe-core, with the tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa`, `wcag22aa` and `best-practice`. Zero violations. An exception needs an entry in `allowlist.json` with the rule, the screen and the reason.
2. **Keyboard:**
   - tab order: the sequence of focused elements (role and accessible name) matches a recorded list per screen, and the skip link is first;
   - visible focus: every focused element has a focus ring (outline width and colour from the tokens) that is not clipped;
   - no trap: tabbing forward and backward always leaves the page content, and a dialog-free UI never holds focus;
   - error pages: after a refused form, the error summary is announced (`role="alert"`) and each of its links moves focus to its field.
3. **Visual regression:** a screenshot of every screen, scheme and viewport compared with a baseline PNG stored in this repository.

## Screens

Sign-in, recovery sign-in, setup (password, two-factor, recovery codes with and without codes), variables (global, repository, environment, empty, viewer), variable edit (new, existing, with errors), delete confirm (with error), account (plain, with each form's errors, with the password-changed panel), new recovery codes, audit, runners, sealed, not found, forbidden.

The list is a table in `screens.json` (path, role, set-up steps, state), so a new page is one added row.

## Layout (when implemented)

```
tests/ui/
  README.md            this file
  PROPOSAL.md          tools, versions, pins, downloads
  package.json         devDependencies, exact versions (CI only)
  package-lock.json    integrity hashes
  playwright.config.ts viewports, schemes, determinism settings
  screens.json         the screens
  allowlist.json       reviewed axe exceptions
  specs/               a11y.spec.ts, keyboard.spec.ts, visual.spec.ts
  baselines/           PNG baselines, one per screen, scheme and viewport
  Dockerfile           the pinned image plus the font configuration
```

## Rules

- CI only. The Rust build, `just check` and the release image never see these files.
- The fixture server is a test-util binary of this crate with in-memory stores, a manual clock and test credentials made at start-up. It listens on 127.0.0.1 only.
- Baselines are made only inside the pinned image (`just ui-update`), and are reviewed like code.
