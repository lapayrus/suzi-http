// Builds the documentation site: docs-src/*.md and docs/REFERENCE.md -> docs/. See README.md.
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Marked } from 'marked';
import { highlight } from './highlight.mjs';
import { renderPage, repoUrl } from './layout.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const outDir = path.resolve(here, '../docs');
const siteUrl = 'https://lapayrus.github.io/suzi-http/';
const version = '2.3.0';

// The sidebar, the previous/next links, and llms.txt all follow this order.
// `title` is the short name in links; `heading` replaces it in the browser title.
const groups = [
  {
    label: 'Start',
    pages: [
      {
        key: 'index',
        title: 'Home',
        heading: 'suzi: HTTP requests as code',
        description:
          'suzi is a single-binary HTTP client for .http files committed to your repository. Secrets stay named and redacted; run locally, in CI, or from coding agents.',
      },
      {
        key: 'install',
        title: 'Install',
        description: 'Install prebuilt suzi binaries for Linux, macOS, or Windows, verify checksums, build from source, and set up shell completions.',
      },
      {
        key: 'quickstart',
        title: 'Quickstart',
        description: 'Write a .http request, store a secret, run it, and connect a coding agent.',
      },
      {
        key: 'overview',
        title: 'How suzi works',
        description: 'Why suzi exists, how a run works, what it can do, and how it compares with Postman and Bruno.',
      },
    ],
  },
  {
    label: 'Guides',
    pages: [
      {
        key: 'http-files',
        title: '.http files',
        description: 'Write .http request files with variables, directives, retries, polling, GraphQL, file and multipart bodies, streaming, and downloads.',
      },
      {
        key: 'assertions',
        title: 'Assertions and captures',
        description: 'Check status, JSON, headers, body, duration, schemas, and snapshots, and capture values for later requests.',
      },
      {
        key: 'auth',
        title: 'Authentication and sessions',
        description: 'Basic auth, OAuth 2 grants and browser login, cookies, and sessions that persist between runs.',
      },
      {
        key: 'run',
        title: 'Run requests',
        description: 'suzi run: selection, every flag, JSON output, data-driven runs, and requests from stdin.',
      },
      {
        key: 'secrets',
        title: 'Secrets and redaction',
        description: 'Where secrets are stored, what suzi redacts, how responses are scanned, and the threat model with its limits.',
      },
      {
        key: 'configuration',
        title: 'Configuration',
        description: 'Configure suzi.toml, environments, env files, transport, custom CA bundles, and mutual TLS.',
      },
      {
        key: 'fixtures',
        title: 'Record and replay',
        description: 'Record responses as fixtures, replay them offline, serve them with suzi mock, and what fixtures hide.',
      },
      {
        key: 'checks',
        title: 'Check files and coverage',
        description: 'suzi check, suzi coverage, OpenAPI response checks, and suzi schema.',
      },
      {
        key: 'import-export',
        title: 'Import and export',
        description: 'Import OpenAPI, Postman, HAR, and curl into .http files, and export a request as curl.',
      },
      {
        key: 'ui',
        title: 'Local UI',
        description: 'Run the loopback-only suzi browser UI and use its local JSON API with redacted results and environment selection.',
      },
    ],
  },
  {
    label: 'Agents',
    pages: [
      {
        key: 'for-agents',
        title: 'For agents',
        description: 'The short page for a coding agent that uses suzi: setup, common CLI and MCP path, exit codes, JSON output, and safety rules.',
      },
      {
        key: 'agents',
        title: 'Set up coding agents',
        description: 'For people: install the suzi skill and MCP server into Claude Code, Codex, OpenCode, omp, Pi, Cursor, Gemini CLI, Copilot, Cline, and Devin.',
      },
    ],
  },
  {
    label: 'Look up',
    pages: [
      {
        key: 'cli',
        title: 'Commands',
        description: 'Every suzi command, exit codes, and structured errors.',
      },
      {
        key: 'reference',
        title: 'Reference',
        description:
          'Full suzi reference for CLI, config, .http file format, transport, OAuth, fixtures, secrets and redaction, MCP server, and UI API.',
      },
    ],
  },
  {
    label: 'Project',
    pages: [
      {
        key: 'versions',
        title: 'Versions',
        description: 'suzi release history, versioning policy, supported platforms, release assets, and upgrade notes.',
      },
      {
        key: 'contributing',
        title: 'Contributing',
        description: 'Develop suzi locally, run format/clippy/tests, understand the project layout, and update the docs or reference.',
      },
    ],
  },
];
for (const group of groups) for (const page of group.pages) page.file = `${page.key}.html`;
const pages = groups.flatMap((group) => group.pages);
const markdownFile = (key) => (key === 'reference' ? 'REFERENCE.md' : `${key}.md`);

// Old anchors, by page: { "cli.html": { "flags": "run.html#flags" } }.
const moved = JSON.parse(await fs.readFile(path.join(here, 'moved.json'), 'utf8'));

const slugify = (value) =>
  value
    .toLowerCase()
    .trim()
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .replace(/\s+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '') || 'section';

const renderMarkdown = (markdown) => {
  const slugCounts = new Map();
  const headings = [];
  const marked = new Marked({
    gfm: true,
    renderer: {
      heading({ tokens, text, depth }) {
        const html = this.parser.parseInline(tokens);
        const base = slugify(text.replace(/<[^>]*>/g, '').replace(/[`*_~]/g, ''));
        const count = slugCounts.get(base) || 0;
        slugCounts.set(base, count + 1);
        const id = count ? `${base}-${count}` : base;
        headings.push({ id, html, depth });
        return `<h${depth} id="${id}">${html}</h${depth}>\n`;
      },
      code({ text, lang }) {
        const language = lang?.split(/\s/)[0];
        return `<pre><code${language ? ` class="language-${language}"` : ''}>${highlight(text, language)}\n</code></pre>\n`;
      },
      table(token) {
        const row = (cells, tag) => `<tr>${cells.map((cell) => `<${tag}>${this.parser.parseInline(cell.tokens)}</${tag}>`).join('')}</tr>`;
        const body = token.rows.map((cells) => row(cells, 'td')).join('\n');
        return `<div class="table-wrap${token.header.length === 2 ? ' pairs' : ''}"><table>\n<thead>${row(token.header, 'th')}</thead>\n<tbody>\n${body}\n</tbody>\n</table></div>\n`;
      },
    },
  });
  return { html: marked.parse(markdown), headings };
};

// Keeps old anchors working. One that moved to another page lands on the link to its new place
// (docs.js then follows it); one that was renamed lands on the new heading.
const addMovedAnchors = (html, file) => {
  for (const [id, target] of Object.entries(moved[file] || {})) {
    const [from, to] = target.startsWith('#')
      ? [` id="${target.slice(1)}">`, ` id="${target.slice(1)}"><span id="${id}"></span>`]
      : [`<a href="${target}"`, `<a id="${id}" data-moved href="${target}"`];
    if (!html.includes(from)) throw new Error(`moved.json: ${file} needs a link or heading for ${target}`);
    html = html.replace(from, to);
  }
  return html;
};

// "On this page": h2 and h3, or only h2 when that would be too long to scan.
const contentsOf = (headings) => {
  const entries = headings.filter(({ depth }) => depth === 2 || depth === 3);
  return entries.length > 24 ? entries.filter(({ depth }) => depth === 2) : entries;
};

const plainText = (html) =>
  html
    .replace(/<\/?(?:a|code|em|span|strong)\b[^>]*>/g, '')
    .replace(/<[^>]*>/g, ' ')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&amp;', '&')
    .replace(/\s+/g, ' ')
    .trim();

// One search entry per heading: [url, page title, heading, text].
const searchEntries = (page, html) =>
  html
    .split(/(?=<h[1-6] id=")/)
    .map((part) => part.match(/^<h[1-6] id="([^"]+)">(.*?)<\/h[1-6]>(.*)$/s))
    .filter(Boolean)
    .map(([, id, heading, body], i) => [i ? `${page.file}#${id}` : page.file, page.title, plainText(heading), plainText(body)]);

// The published Markdown: links go to the Markdown pages, and layout-only HTML lines are dropped.
const toPublishedMarkdown = (markdown) =>
  markdown
    .replace(/\]\(([a-z-]+)\.html(#[^)]*)?\)/g, (_, key, hash = '') => `](${markdownFile(key)}${hash})`)
    .replace(/^<\/?(?:div|figure|video|source|details)\b.*>\n/gm, '')
    .replace(/^<(figcaption|summary)>(.*)<\/\1>$/gm, '$2')
    .replace(/^<a href="([^"]+)">(.*)<\/a>$/gm, '[$2]($1)\n')
    .replace(/\n{3,}/g, '\n\n')
    .trimStart();

const renderLlmsTxt = () => {
  const link = ({ key, title, description }) => `- [${title}](${siteUrl}${markdownFile(key)}): ${description}`;
  const [agentGroup] = groups.filter(({ label }) => label === 'Agents');
  const sections = [agentGroup, ...groups.filter((group) => group !== agentGroup)].map(
    ({ label, pages: entries }) => `## ${label}\n\n${entries.map(link).join('\n')}`,
  );
  return `# suzi

> suzi is a command-line and MCP client for HTTP requests kept in .http files. It looks up secrets on the local machine and prints *** in their place.

Welcome. Suryapal Rao makes suzi, and the source is at ${repoUrl} under the MIT license. Start with [For agents](${siteUrl}for-agents.md): setup, the common path, exit codes, JSON output, and safety rules. These pages describe v${version}; \`suzi skill --stdout\` prints the skill for the installed version.

${sections.join('\n\n')}
`;
};

const search = [];
for (const [index, page] of pages.entries()) {
  const isReference = page.key === 'reference';
  let markdown = await fs.readFile(isReference ? path.join(outDir, 'REFERENCE.md') : path.join(here, `${page.key}.md`), 'utf8');
  if (isReference) markdown = markdown.replaceAll('](../README.md)', `](${repoUrl}/blob/master/README.md)`);

  const { html, headings } = renderMarkdown(markdown);
  const output = renderPage({
    page,
    groups,
    group: groups.find((group) => group.pages.includes(page)),
    previous: pages[index - 1],
    next: pages[index + 1],
    content: addMovedAnchors(html, page.file),
    headings: contentsOf(headings),
    markdownFile: markdownFile(page.key),
    version,
  });
  await fs.writeFile(path.join(outDir, page.file), output);
  if (!isReference) await fs.writeFile(path.join(outDir, markdownFile(page.key)), toPublishedMarkdown(markdown));
  search.push(...searchEntries(page, html));
  console.log(`built docs/${page.file} (${output.length} bytes)`);
}

await fs.writeFile(path.join(outDir, 'llms.txt'), renderLlmsTxt());
await fs.writeFile(path.join(outDir, 'assets/search.json'), `[\n${search.map((entry) => JSON.stringify(entry)).join(',\n')}\n]\n`);
console.log('built docs/llms.txt and docs/assets/search.json');
