(() => {
  'use strict';

  const root = document.documentElement;
  const meta = document.querySelector('meta[name="color-scheme"]');
  const toggle = document.getElementById('theme-toggle');
  const storageKey = 'suzi-docs-theme';
  const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');

  const getStored = () => {
    try {
      const value = localStorage.getItem(storageKey);
      return value === 'light' || value === 'dark' ? value : null;
    } catch {
      return null;
    }
  };

  const systemMode = () => (darkQuery.matches ? 'dark' : 'light');

  const syncToggle = () => {
    if (!toggle || !meta) return;
    const isDark = meta.content === 'dark';
    toggle.setAttribute('aria-label', isDark ? 'Switch to light theme' : 'Switch to dark theme');
    toggle.title = isDark ? 'Switch to light theme' : 'Switch to dark theme';
    toggle.replaceChildren();
    const icon = document.createElement('span');
    icon.setAttribute('aria-hidden', 'true');
    icon.textContent = isDark ? '☀' : '☾';
    toggle.append(icon, ' ', isDark ? 'Light' : 'Dark');
  };

  const applyMode = (mode) => {
    if (!meta) return;
    meta.content = mode;
    syncToggle();
  };

  const setMode = (mode) => {
    applyMode(mode);
    try {
      if (mode === systemMode()) {
        localStorage.removeItem(storageKey);
      } else {
        localStorage.setItem(storageKey, mode);
      }
    } catch {
      /* Storage can be unavailable in hardened browser modes. */
    }
  };

  if (meta && toggle) {
    const stored = getStored();
    applyMode(stored || systemMode());

    toggle.addEventListener('click', () => {
      setMode(meta.content === 'dark' ? 'light' : 'dark');
    });

    darkQuery.addEventListener('change', () => {
      if (!getStored()) applyMode(systemMode());
    });
  }

  const nearestHeading = (node) => {
    let current = node;
    while (current) {
      let sibling = current.previousElementSibling;
      while (sibling) {
        if (/^H[2-4]$/.test(sibling.tagName)) {
          return sibling.textContent.trim();
        }
        sibling = sibling.previousElementSibling;
      }
      current = current.parentElement;
    }
    return '';
  };

  const copyText = async (text) => {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    area.remove();
    if (!ok) throw new Error('copy failed');
  };

  document.querySelectorAll('main pre').forEach((pre) => {
    const code = pre.querySelector('code');
    if (!code || !code.textContent.trim()) return;

    const heading = nearestHeading(pre);
    const label = heading ? `${heading} — code example` : 'Code example';

    pre.tabIndex = 0;
    pre.setAttribute('role', 'region');
    pre.setAttribute('aria-label', label);

    const wrap = document.createElement('div');
    wrap.className = 'code-wrap has-copy';

    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'copy-button';
    button.textContent = 'Copy';
    button.setAttribute('aria-label', `Copy ${heading || 'code example'}`);

    const status = document.createElement('span');
    status.className = 'copy-status';
    status.setAttribute('role', 'status');
    status.setAttribute('aria-live', 'polite');

    let timer;
    const flash = (message, state) => {
      window.clearTimeout(timer);
      status.textContent = message;
      status.classList.add('is-visible');
      button.textContent = state === 'ok' ? 'Copied' : 'Failed';
      button.dataset.copied = state === 'ok' ? '' : '';
      if (state !== 'ok') button.dataset.failed = '';
      timer = window.setTimeout(() => {
        status.classList.remove('is-visible');
        button.textContent = 'Copy';
        delete button.dataset.copied;
        delete button.dataset.failed;
      }, 2000);
    };

    button.addEventListener('click', async () => {
      const text = code.textContent.replace(/\n$/, '');
      try {
        await copyText(text);
        flash('Copied', 'ok');
      } catch {
        flash('Copy failed', 'error');
      }
    });

    pre.parentNode.insertBefore(wrap, pre);
    wrap.append(button, status, pre);
  });

  document.querySelectorAll('main table').forEach((table) => {
    const heading = nearestHeading(table);
    const wrap = document.createElement('div');
    wrap.className = 'table-wrap';
    wrap.tabIndex = 0;
    wrap.setAttribute('role', 'region');
    wrap.setAttribute('aria-label', heading ? `${heading} — table` : 'Documentation table');
    table.parentNode.insertBefore(wrap, table);
    wrap.appendChild(table);
  });

  if (root.dataset.page === 'home') {
    const video = document.querySelector('main video');
    if (video) {
      video.setAttribute('controls', '');
    }
  }
})();
