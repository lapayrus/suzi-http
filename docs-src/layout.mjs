import { escapeHtml } from './highlight.mjs';

export const repoUrl = 'https://github.com/lapayrus/suzi-http';

const icon = (paths) =>
  `<svg viewBox="0 0 20 20" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true">${paths}</svg>`;
const icons = {
  menu: icon('<path d="M3 6h14M3 10h14M3 14h14"/>'),
  search: icon('<circle cx="9" cy="9" r="5"/><path d="m13 13 4 4"/>'),
  theme: icon('<circle cx="10" cy="10" r="6.5"/><path d="M10 3.5v13a6.5 6.5 0 0 0 0-13z" fill="currentColor"/>'),
  close: icon('<path d="m5 5 10 10M15 5 5 15"/>'),
};

// Runs before the first paint, so neither the theme nor the Product Hunt welcome changes the page later.
const headScript = `(function(d){
var get=function(k){try{return localStorage.getItem(k)}catch(e){return null}};
var theme=get('suzi-docs-theme');
if(theme==='dark'||theme==='light')d.querySelector('meta[name="color-scheme"]').content=theme;
d.documentElement.classList.add('js');
var q=new URLSearchParams(location.search),from='';
try{from=new URL(d.referrer).hostname}catch(e){}
var hunt=q.get('ref')==='producthunt'||q.get('utm_source')==='producthunt'||/(^|\\.)producthunt\\.com$/.test(from);
if(hunt&&!get('suzi-docs-hunt-dismissed'))d.documentElement.classList.add('from-hunt');
})(document)`;

const huntWelcome = `<aside class="hunt" id="hunt" aria-label="Welcome from the maker">
<p>Welcome, hunters. I'm Suryapal Rao, and I built suzi so coding agents can test APIs without seeing your secrets. <a href="${repoUrl}">See the source on GitHub</a></p>
<button type="button" id="hunt-dismiss" class="icon-button" aria-label="Dismiss welcome message">${icons.close}</button>
</aside>`;

const renderNav = (groups, currentKey) =>
  groups
    .map(({ label, pages }) => {
      const items = pages.map(({ key, file, title }) => {
        const current = key === currentKey ? ' aria-current="page"' : '';
        return `<li><a href="${file}"${current}>${escapeHtml(title)}</a></li>`;
      });
      return `<p class="nav-label">${escapeHtml(label)}</p>\n<ul>\n${items.join('\n')}\n</ul>`;
    })
    .join('\n');

const renderContents = (headings) =>
  headings.map(({ id, html, depth }) => `<li class="depth-${depth}"><a href="#${id}">${html}</a></li>`).join('\n');

const renderPager = (previous, next) => {
  const link = (page, rel, label) =>
    page ? `<a rel="${rel}" href="${page.file}"><span>${label}</span> ${escapeHtml(page.title)}</a>` : '';
  return `<nav class="pager" aria-label="Previous and next page">\n${link(previous, 'prev', 'Previous')}\n${link(next, 'next', 'Next')}\n</nav>`;
};

export const renderPage = ({ page, groups, group, previous, next, content, headings, markdownFile, version }) => {
  const isHome = page.key === 'index';
  const hasContents = !isHome && headings.length > 1;
  const headerLink = (href, label, className = '') => {
    const current = href === page.file ? ' aria-current="page"' : '';
    return `<a href="${href}"${className && ` class="${className}"`}${current}>${label}</a>`;
  };

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(isHome ? page.heading : `${page.heading || page.title} - suzi docs`)}</title>
<meta name="description" content="${escapeHtml(page.description)}">
<link rel="icon" href="assets/favicon.svg" type="image/svg+xml">
<link rel="alternate" type="text/markdown" href="${markdownFile}" title="This page as Markdown">
<script>${headScript}</script>
<link rel="stylesheet" href="assets/docs.css">
<script src="assets/docs.js" defer></script>
</head>
<body class="${isHome ? 'home' : 'doc'}">
<a class="skip-link" href="#main">Skip to content</a>
${huntWelcome}
<header class="site-header">
<div class="header-inner">
<button type="button" class="icon-button menu-button" popovertarget="sidebar" aria-label="Menu">${icons.menu}</button>
<a class="brand" href="index.html">suzi</a>
<a class="version" href="versions.html">v${version}</a>
<nav class="header-nav" aria-label="Main">
${headerLink('quickstart.html', 'Developers', 'wide')}
${headerLink('for-agents.html', 'Agents')}
${headerLink('reference.html', 'Reference', 'wide')}
${headerLink(repoUrl, 'GitHub', 'wide')}
</nav>
<button type="button" id="search-open" class="search-button needs-js" aria-label="Search" aria-keyshortcuts="/">${icons.search}<span>Search</span><kbd>/</kbd></button>
<button type="button" id="theme-toggle" class="icon-button needs-js" aria-label="Switch colour theme">${icons.theme}</button>
</div>
</header>
<div class="layout">
<nav id="sidebar" class="sidebar" popover aria-label="Documentation">
${renderNav(groups, page.key)}
<p class="nav-extra"><a href="${repoUrl}">GitHub</a></p>
</nav>
<main id="main" tabindex="-1">
${
  isHome
    ? ''
    : `<p class="page-meta"><span>${escapeHtml(group.label)}</span><a href="${markdownFile}">Markdown</a>${
        hasContents ? '<button type="button" class="contents-button" popovertarget="contents">On this page</button>' : ''
      }</p>\n`
}${content}${isHome ? '' : renderPager(previous, next)}
</main>
${
  hasContents
    ? `<nav id="contents" class="contents" popover aria-labelledby="contents-label">
<p id="contents-label" class="nav-label">On this page</p>
<ul>
${renderContents(headings)}
</ul>
</nav>`
    : ''
}
</div>
<footer class="site-footer">
<p>suzi v${version}, MIT licensed, made by Suryapal Rao.</p>
<p><a href="${repoUrl}">Source</a> <a href="${repoUrl}/releases">Releases</a> <a href="${repoUrl}/issues">Issues</a> <a href="${markdownFile}">This page as Markdown</a> <a href="llms.txt">llms.txt</a></p>
</footer>
<dialog id="search" class="search" aria-label="Search the documentation">
<form method="dialog" role="search">
<input id="search-input" type="search" placeholder="Search the docs" aria-label="Search the docs" autocomplete="off" spellcheck="false">
<button class="search-close" aria-label="Close search">Esc</button>
</form>
<p id="search-status" role="status"></p>
<ol id="search-results"></ol>
</dialog>
</body>
</html>
`;
};
