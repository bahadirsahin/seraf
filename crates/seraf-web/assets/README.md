# Vendored assets

- `htmx.min.js`: htmx 2.0.11, from <https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz> (`dist/htmx.min.js`).
  - License: 0BSD.
  - SHA-256: `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`.
  - Verified against the npm sha512 integrity value at vendoring time. The file is not modified.
- `tokens.css`: the design tokens (colours for light and dark, space, type, radii, borders, focus ring). The only file with raw colour and size values. A test checks that `seraf.css` uses only tokens that exist and holds no hex colour or `px`/`em` size.
- `seraf.css`, `favicon.svg` and the logos: ported from the approved UI mockups; `seraf.css` uses the tokens only.

The CSRF token is sent through `hx-headers` on `<body>` (and on the `<main>` of a fragment that rotates the token), not through a script: htmx lets the nearer element win, so a rotated token is never overwritten by a stale one.
