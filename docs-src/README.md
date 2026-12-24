# suzi docs site sources

The published GitHub Pages site lives in `../docs/` and is generated from this folder with `marked`.

## Edit a page

1. Edit `index.md`, `install.md`, `http-files.md`, `cli.md`, `configuration.md`, `agents.md`, `ui.md`, `versions.md`, or `contributing.md`.
2. Edit `../docs/REFERENCE.md` for reference-level contract changes. `reference.html` is generated from it.
3. Run the build:

```bash
npm --prefix docs-src ci
npm --prefix docs-src run build
```

(or `npm --prefix docs-src install` once before the first build).

4. Preview locally:

```bash
npm --prefix docs-src run preview
# http://localhost:8080
```

## Add a page

Add a markdown file here, add an entry to `navGroups` and `pageMeta` in `build.mjs`, then rebuild. Keep one `<h1>` per page and put the page description in `pageMeta`.

The build also writes `../docs/llms.txt` from `navGroups` and `pageMeta`, and copies each guide's Markdown into `../docs/` for it to link. Commit those too.

Generated `docs/*.html` files are committed so GitHub Pages can serve them directly without a build step. Do not edit `docs/*.html` by hand; edit the source and rebuild. Shared assets live in `docs/assets/` (`docs.css`, `docs.js`, `favicon.svg`).
