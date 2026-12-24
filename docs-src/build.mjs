import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Marked } from 'marked';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const outDir = path.join(root, 'docs');
const repoUrl = 'https://github.com/lapayrus/suzi-http';
const siteUrl = 'https://lapayrus.github.io/suzi-http/';
const version = '2.3.0';

const navGroups = [
  {
    label: 'Guide',
    pages: [
      { key: 'index', file: 'index.html', title: 'Overview' },
      { key: 'install', file: 'install.html', title: 'Install' },
      { key: 'http-files', file: 'http-files.html', title: '.http files' },
      { key: 'cli', file: 'cli.html', title: 'CLI' },
      { key: 'configuration', file: 'configuration.html', title: 'Configuration' },
    ],
  },
  {
    label: 'Agents & UI',
    pages: [
      { key: 'agents', file: 'agents.html', title: 'Coding agents' },
      { key: 'ui', file: 'ui.html', title: 'Local UI' },
    ],
  },
  {
    label: 'Project',
    pages: [
      { key: 'versions', file: 'versions.html', title: 'Versions' },
      { key: 'contributing', file: 'contributing.html', title: 'Contributing' },
      { key: 'reference', file: 'reference.html', title: 'Reference' },
    ],
  },
];

const pageMeta = {
  index: {
    title: 'suzi — HTTP requests as code',
    description:
      'suzi is a single-binary HTTP client for .http files committed to your repository. Secrets stay named and redacted; run locally, in CI, or from coding agents.',
  },
  install: {
    title: 'Install',
    description: 'Install prebuilt suzi binaries for Linux, macOS, or Windows, verify checksums, build from source, and set up shell completions.',
  },
  'http-files': {
    title: '.http files',
    description: 'Write .http request files with variables, assertions, captures, OAuth, GraphQL, multipart uploads, downloads, retries, and cookies.',
  },
  cli: {
    title: 'CLI',
    description: 'suzi command-line reference: run, list, check, init, doctor, coverage, import, export, mock, secret, session, skill, install, mcp, ui, output formats, and exit codes.',
  },
  configuration: {
    title: 'Configuration',
    description: 'Configure suzi.toml, environments, env files, secret backends, sessions, redaction, transport, TLS, and fixtures.',
  },
  agents: {
    title: 'Coding agents',
    description: 'Install the suzi skill and MCP server into Claude Code, Codex, OpenCode, omp, Pi, Cursor, Gemini CLI, Copilot, Cline, and Devin.',
  },
  ui: {
    title: 'Local UI',
    description: 'Run the loopback-only suzi browser UI and use its local JSON API with redacted results and environment selection.',
  },
  versions: {
    title: 'Versions',
    description: 'suzi release history, versioning policy, supported platforms, release assets, and upgrade notes.',
  },
  contributing: {
    title: 'Contributing',
    description: 'Develop suzi locally, run format/clippy/tests, understand the project layout, and update the docs or reference.',
  },
  reference: {
    title: 'Reference',
    description:
      'Full suzi reference for CLI, config, .http file format, transport, OAuth, fixtures, secrets and redaction, MCP server, and UI API.',
  },
};

const escapeHtml = (value) =>
  String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');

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
  const marked = new Marked({
    gfm: true,
    renderer: {
      heading(token) {
        const inner = this.parser.parseInline(token.tokens);
        const plain = token.text.replace(/<[^>]*>/g, '').replace(/[`*_~]/g, '');
        const base = slugify(plain);
        const count = slugCounts.get(base) || 0;
        slugCounts.set(base, count + 1);
        const id = count ? `${base}-${count}` : base;
        return `<h${token.depth} id="${id}">${inner}</h${token.depth}>\n`;
      },
    },
  });
  return marked.parse(markdown);
};

const renderNav = (currentKey) => {
  const groups = navGroups.map((group) => {
    const items = group.pages
      .map((page) => {
        const current = page.key === currentKey ? ' aria-current="page"' : '';
        return `<li><a class="nav-link" href="${page.file}"${current}>${escapeHtml(page.title)}</a></li>`;
      })
      .join('\n');
    return `<div class="nav-group">\n<p class="nav-label">${escapeHtml(group.label)}</p>\n<ul>\n${items}\n</ul>\n</div>`;
  });
  return `<aside class="sidebar">
<nav aria-label="Documentation">
${groups.join('\n')}
</nav>
</aside>`;
};

const renderLayout = (key, content) => {
  const meta = pageMeta[key];
  const pageTitle = key === 'index' ? meta.title : `${meta.title} — suzi docs`;
  const current = key === 'index' ? 'home' : key;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(pageTitle)}</title>
<meta name="description" content="${escapeHtml(meta.description)}">
<link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
<script>(function(){try{var t=localStorage.getItem('suzi-docs-theme');if(t==='dark'||t==='light'){document.querySelector('meta[name="color-scheme"]').content=t;}}catch(e){}})();</script>
<link rel="stylesheet" href="assets/docs.css">
<script src="assets/docs.js" defer></script>
</head>
<body data-page="${current}">
<a class="skip-link" href="#main">Skip to content</a>
<header class="site-header">
<div class="header-inner">
<a class="brand" href="index.html" aria-label="suzi documentation home"><span class="brand-mark" aria-hidden="true">&gt;_</span><span>suzi</span><span class="brand-suffix">docs</span></a>
<div class="header-actions">
<a class="version-pill" href="versions.html">v${version}</a>
<a class="header-link docs-link" href="reference.html">Reference</a>
<a class="header-link" href="${repoUrl}">GitHub</a>
<button id="theme-toggle" class="theme-toggle" type="button" aria-label="Switch color theme"><span aria-hidden="true">◐</span> Theme</button>
</div>
</div>
</header>
<div class="layout">
${renderNav(key)}
<main id="main">
${content}
</main>
</div>
<footer class="site-footer">
<p>suzi v${version} · MIT licensed · <a href="${repoUrl}">Source</a> · <a href="${repoUrl}/releases">Releases</a> · <a href="${repoUrl}/issues">Issues</a></p>
<p>HTTP requests as code. Secrets stay secrets.</p>
</footer>
</body>
</html>
`;
};

// docs-src/ is not published, so each guide's Markdown is copied into docs/ for llms.txt to link.
const markdownFile = (key) => (key === 'reference' ? 'REFERENCE.md' : `${key}.md`);

const renderLlmsTxt = () => {
  const sections = navGroups.map((group) => {
    const links = group.pages.map(
      (page) => `- [${page.title}](${siteUrl}${markdownFile(page.key)}): ${pageMeta[page.key].description}`,
    );
    return `## ${group.label}\n\n${links.join('\n')}`;
  });
  return `# suzi\n\n> ${pageMeta.index.description}\n\n${sections.join('\n\n')}\n`;
};

const sources = [
  ...navGroups.flatMap((group) => group.pages).filter((page) => page.key !== 'reference'),
  { key: 'reference', file: 'reference.html', title: 'Reference', source: path.join(root, 'docs/REFERENCE.md') },
];

for (const page of sources) {
  const sourcePath = page.source || path.join(here, `${page.key}.md`);
  let markdown = await fs.readFile(sourcePath, 'utf8');
  if (page.key === 'reference') {
    markdown = markdown.replaceAll('](../README.md)', `](${repoUrl}/blob/master/README.md)`);
  }
  const content = renderMarkdown(markdown).replaceAll(
    'href="../README.md"',
    `href="${repoUrl}/blob/master/README.md"`,
  );
  const html = renderLayout(page.key, content);
  await fs.writeFile(path.join(outDir, page.file), html, 'utf8');
  console.log(`built docs/${page.file} (${html.length} bytes)`);
  if (page.key !== 'reference') {
    await fs.writeFile(path.join(outDir, markdownFile(page.key)), markdown, 'utf8');
  }
}

await fs.writeFile(path.join(outDir, 'llms.txt'), renderLlmsTxt(), 'utf8');
console.log('built docs/llms.txt');
