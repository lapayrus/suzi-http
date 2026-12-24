// Checks the built site: links and anchors work, and no published address has disappeared.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const docs = path.resolve(here, '../docs');
const siteUrl = 'https://lapayrus.github.io/suzi-http/';
const problems = [];

const pages = new Map();
for (const file of fs.readdirSync(docs).filter((name) => name.endsWith('.html'))) {
  const html = fs.readFileSync(path.join(docs, file), 'utf8');
  const ids = [...html.matchAll(/ id="([^"]+)"/g)].map((match) => match[1]);
  for (const id of new Set(ids.filter((id, i) => ids.indexOf(id) !== i))) problems.push(`${file}: duplicate id "${id}"`);
  pages.set(file, { html, ids: new Set(ids), moved: new Set([...html.matchAll(/ id="([^"]+)" data-moved/g)].map((match) => match[1])) });
}

for (const [file, { html }] of pages) {
  for (const [, raw] of html.matchAll(/ (?:href|src|poster)="([^"]+)"/g)) {
    const link = raw.startsWith(siteUrl) ? raw.slice(siteUrl.length) || 'index.html' : raw;
    if (/^[a-z]+:/.test(link)) continue;
    const [target, hash] = link.split('#');
    const page = pages.get(target || file);
    if (target && !fs.existsSync(path.join(docs, target))) problems.push(`${file}: missing file ${raw}`);
    else if (hash && page && !page.ids.has(hash)) problems.push(`${file}: missing anchor ${raw}`);
    else if (hash && page?.moved.has(hash)) problems.push(`${file}: ${raw} has moved, link to its new place`);
  }
}

const published = fs.readFileSync(path.join(here, 'published-anchors.txt'), 'utf8').trim().split('\n');
for (const address of published) {
  const [file, id] = address.split('#');
  if (!pages.get(file)?.ids.has(id)) problems.push(`published address is gone: ${address} (add it to moved.json)`);
}

if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`checked ${pages.size} pages and ${published.length} published anchors`);
