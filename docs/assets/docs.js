(() => {
  'use strict';

  const $ = (selector) => document.querySelector(selector);
  // Storage can be unavailable in hardened browser modes.
  const store = (key, value) => {
    try {
      if (value === null) localStorage.removeItem(key);
      else localStorage.setItem(key, value);
    } catch {}
  };

  // An old link to a section that now lives on another page.
  const followMoved = () => {
    const target = document.getElementById(location.hash.slice(1));
    if (target?.hasAttribute('data-moved')) location.replace(target.href);
  };
  followMoved();
  addEventListener('hashchange', followMoved);

  // Theme: follows the system until the reader picks the other one.
  const scheme = $('meta[name="color-scheme"]');
  const systemDark = matchMedia('(prefers-color-scheme: dark)');
  const systemTheme = () => (systemDark.matches ? 'dark' : 'light');
  const currentTheme = () => (scheme.content === 'light dark' ? systemTheme() : scheme.content);
  const themeButton = $('#theme-toggle');
  const labelTheme = () => {
    themeButton.title = `Switch to ${currentTheme() === 'dark' ? 'light' : 'dark'} theme`;
    themeButton.setAttribute('aria-label', themeButton.title);
  };
  themeButton.addEventListener('click', () => {
    const next = currentTheme() === 'dark' ? 'light' : 'dark';
    const followsSystem = next === systemTheme();
    scheme.content = followsSystem ? 'light dark' : next;
    store('suzi-docs-theme', followsSystem ? null : next);
    labelTheme();
  });
  systemDark.addEventListener('change', labelTheme);
  labelTheme();

  $('#hunt-dismiss').addEventListener('click', () => {
    store('suzi-docs-hunt-dismissed', '1');
    document.documentElement.classList.remove('from-hunt');
    $('#main').focus({ preventScroll: true });
  });

  // Copy buttons, except on sample output
  for (const pre of document.querySelectorAll('main pre:not(:has(> .language-text))')) {
    const box = document.createElement('div');
    box.className = 'code';
    pre.replaceWith(box);
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'copy';
    button.textContent = 'Copy';
    button.setAttribute('aria-label', 'Copy code');
    button.setAttribute('aria-live', 'polite');
    button.addEventListener('click', async () => {
      let result = 'Copied';
      try {
        await navigator.clipboard.writeText(pre.textContent.trimEnd());
      } catch {
        result = 'Copy failed';
      }
      button.textContent = result;
      button.setAttribute('aria-label', result);
      button.classList.add('done');
      setTimeout(() => {
        button.textContent = 'Copy';
        button.setAttribute('aria-label', 'Copy code');
        button.classList.remove('done');
      }, 1500);
    });
    box.append(pre, button);
  }

  // Only blocks that really scroll sideways need to be reachable by keyboard.
  const scrollers = document.querySelectorAll('main pre, .table-wrap');
  const markScrollers = () => {
    for (const element of scrollers) {
      const scrolls = element.scrollWidth > element.clientWidth;
      element.toggleAttribute('tabindex', scrolls);
      if (scrolls) {
        element.tabIndex = 0;
        element.setAttribute('role', 'region');
        element.setAttribute('aria-label', element.matches('pre') ? 'Code' : 'Table');
      } else {
        element.removeAttribute('role');
        element.removeAttribute('aria-label');
      }
    }
  };
  markScrollers();
  addEventListener('resize', markScrollers);

  // On this page: mark the section being read, and close the panel after a choice.
  const contents = $('#contents');
  if (contents) {
    const links = new Map([...contents.querySelectorAll('a')].map((link) => [link.hash.slice(1), link]));
    const headings = [...links.keys()].map((id) => document.getElementById(id));
    const markSection = () => {
      const limit = innerHeight / 4;
      const current = headings.findLast((heading) => heading.getBoundingClientRect().top < limit);
      for (const [id, link] of links) {
        if (id === current?.id) link.setAttribute('aria-current', 'location');
        else link.removeAttribute('aria-current');
      }
    };
    let queued = false;
    addEventListener('scroll', () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => {
        queued = false;
        markSection();
      });
    }, { passive: true });
    markSection();
    contents.addEventListener('click', (event) => {
      if (event.target.closest('a') && contents.matches(':popover-open')) contents.hidePopover();
    });
  }
  $('.sidebar a[aria-current]')?.scrollIntoView({ block: 'nearest' });

  // Search: the index is fetched when the dialog first opens.
  const dialog = $('#search');
  const input = $('#search-input');
  const status = $('#search-status');
  const list = $('#search-results');
  let index;

  const loadIndex = async () => {
    if (index) return;
    status.textContent = 'Loading...';
    try {
      const response = await fetch('assets/search.json');
      if (!response.ok) throw new Error(response.status);
      index = (await response.json()).map(([url, page, heading, text]) => ({ url, page, heading, text, find: `${page} ${heading} ${text}`.toLowerCase() }));
      search();
    } catch {
      status.textContent = 'The search index did not load.';
    }
  };

  const score = (entry, words) => {
    const heading = entry.heading.toLowerCase();
    let points = entry.url.startsWith('reference.') ? 0 : 4;
    for (const word of words) {
      if (heading === word) points += 20;
      if (heading.includes(word)) points += 12;
      if (entry.page.toLowerCase().includes(word)) points += 5;
      points += Math.min(entry.find.split(word).length - 1, 6);
    }
    return points;
  };

  // The text around the rarest word, with every match marked.
  const snippet = (text, words) => {
    const lower = text.toLowerCase();
    const count = (word) => lower.split(word).length - 1;
    const [rarest] = words.filter(count).sort((a, b) => count(a) - count(b));
    const start = rarest ? Math.max(0, lower.indexOf(rarest) - 50) : 0;
    const part = text.slice(start, start + 170);
    const pattern = new RegExp(`(${words.map((word) => word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`, 'gi');
    return [start ? '...' : '', ...part.split(pattern).map((piece, i) => {
      if (i % 2 === 0) return piece;
      const mark = document.createElement('mark');
      mark.textContent = piece;
      return mark;
    }), start + 170 < text.length ? '...' : ''];
  };

  const search = () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    list.replaceChildren();
    status.textContent = '';
    if (!index || !words.length) return;
    const found = index.filter((entry) => words.every((word) => entry.find.includes(word)));
    found.sort((a, b) => score(b, words) - score(a, words));
    status.textContent = found.length ? `${found.length} ${found.length === 1 ? 'result' : 'results'}` : 'No results';
    list.append(...found.slice(0, 20).map((entry) => {
      const item = document.createElement('li');
      const link = document.createElement('a');
      const title = document.createElement('strong');
      link.href = entry.url;
      title.textContent = entry.heading === entry.page ? entry.page : `${entry.page}: ${entry.heading}`;
      link.append(title, ...snippet(entry.text, words));
      item.append(link);
      return item;
    }));
  };

  const openSearch = () => {
    if (dialog.open) return;
    dialog.showModal();
    input.select();
    loadIndex();
  };

  $('#search-open').addEventListener('click', openSearch);
  input.addEventListener('input', search);
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog || event.target.closest('#search-results a')) dialog.close();
  });
  dialog.addEventListener('keydown', (event) => {
    const links = [...list.querySelectorAll('a')];
    if (event.key === 'Enter' && event.target === input) {
      event.preventDefault();
      links[0]?.click();
    } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      const next = links.indexOf(document.activeElement) + (event.key === 'ArrowDown' ? 1 : -1);
      (next < 0 ? input : links[Math.min(next, links.length - 1)])?.focus();
    }
  });
  addEventListener('keydown', (event) => {
    const typing = event.target.closest?.('input, textarea, select, [contenteditable]');
    if ((event.key === '/' && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) || (event.key === 'k' && (event.ctrlKey || event.metaKey))) {
      event.preventDefault();
      openSearch();
    }
  });
})();
