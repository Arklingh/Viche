# Onest (self-hosted)

The UI typeface. Served same-origin because the app's CSP is `font-src 'self'`:
a Google Fonts `<link>` would simply be refused.

| | |
|---|---|
| Package | `@fontsource-variable/onest` 5.3.2 (pinned exactly in the repo-root `package.json`) |
| Files | `onest-latin-wght-normal.woff2`, `onest-cyrillic-wght-normal.woff2`, copied verbatim from the package's `files/` |
| Weights | variable, 100–900 |
| License | SIL Open Font License 1.1, see `OFL.txt` |

The `@font-face` rules (with the package's `unicode-range` for each subset)
are in `styles/app.css`.

To refresh after bumping the version:

```bash
npm ci
cp node_modules/@fontsource-variable/onest/files/onest-{latin,cyrillic}-wght-normal.woff2 \
   crates/viche-frontend/public/fonts/onest/
```
