# suzi docs site sources

The published GitHub Pages site lives in `../docs/` and is generated from this folder with `marked`.

## Edit a page

1. Edit the page's Markdown file in this folder.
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

Add a Markdown file here and an entry to `groups` in `build.mjs`, then rebuild. Keep one `# ` heading per page. The entry sets the title, the description, and the place in the sidebar, the previous/next links, and `llms.txt`.

There are two ways in. `quickstart.md` starts the guides for people. `for-agents.md` is the one page an agent needs: keep it under 1,500 words and in line with `src/skill/skill.md`. `agents.md` is for people who set up an agent.

## Move or rename a heading

Every published address must keep working. `published-anchors.txt` lists the anchors of the v2.3.0 site, and the build fails when one is missing. Add the old anchor to `moved.json`:

- moved to another page: `"cli.html": { "flags": "run.html#flags" }`. The old page needs a link to the new place; the old anchor lands on it, and `docs.js` follows it.
- renamed on the same page: `"cli.html": { "cli": "#commands" }`.

After a release, add new anchors that people may link to.

## Files

| File | Purpose |
| --- | --- |
| `build.mjs` | Page list, Markdown rendering, search index, `llms.txt` |
| `layout.mjs` | Page template, theme and Product Hunt welcome script |
| `highlight.mjs` | Build-time syntax colouring for `.http`, shell, TOML, and JSON |
| `check.mjs` | Checks links, anchors, and published addresses; runs at the end of the build, or alone with `npm run check` |
| `../docs/assets/docs.css`, `docs.js` | Styles and behavior, edited by hand |

## What is generated

The build writes `../docs/*.html`, a Markdown copy of each page, `../docs/llms.txt`, and `../docs/assets/search.json`. Commit them: GitHub Pages serves `docs/` without a build step. Do not edit them by hand; `../docs/REFERENCE.md` is the only source there.

The welcome banner for Product Hunt visitors shows when the address has `ref=producthunt` or `utm_source=producthunt`, or when the visitor came from producthunt.com. Try it at `http://localhost:8080/?ref=producthunt`; to see it again after closing it, delete `suzi-docs-hunt-dismissed` from local storage.

## Demo video

`demo/scene.html` is the script of the demo video, and `demo/render.mjs` draws it frame by frame. It needs a Chromium browser and `ffmpeg`:

```bash
node docs-src/demo/render.mjs /path/to/chrome docs/demo.mp4
node docs-src/demo/render.mjs /path/to/chrome /tmp/frame 10 58    # single moments, as PNG files
```

Copy command output in the scene from real runs, show no version number, and update the posters, the transcript, and the length in `index.md` and the main `README.md` afterwards.
