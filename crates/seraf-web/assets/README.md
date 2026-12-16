# Vendored assets

- `htmx.min.js`: htmx 2.0.11, from <https://registry.npmjs.org/htmx.org/-/htmx.org-2.0.11.tgz> (`dist/htmx.min.js`).
  - License: 0BSD.
  - SHA-256: `d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717`.
  - Verified against the npm sha512 integrity value at vendoring time. The file is not modified.
- `csrf.js`: local script that reads `<meta name="csrf-token">` and sets the `X-CSRF-Token` header on htmx requests.
- `seraf.css`, `favicon.svg` and the logos: ported from the approved UI mockups.
