// Checks every internal link and anchor in the built site (dist/). Run after `npm run build`:
//   npm run check:links
// Exits 1 if any link points at a page, file or #anchor that doesn't exist.
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = resolve(dirname(fileURLToPath(import.meta.url)), '../dist');
if (!existsSync(dist)) {
  console.error('dist/ not found: run npm run build first.');
  process.exit(2);
}

const pages = [];
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (name.endsWith('.html')) pages.push(p);
  }
};
walk(dist);

const idsCache = new Map();
const idsOf = (file) => {
  if (!idsCache.has(file)) {
    const html = readFileSync(file, 'utf8');
    idsCache.set(file, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
  }
  return idsCache.get(file);
};

// A URL path to the file that serves it, the way a static host does.
const fileFor = (urlPath) => {
  const p = decodeURIComponent(urlPath);
  const direct = join(dist, p);
  if (existsSync(direct) && statSync(direct).isFile()) return direct;
  const index = join(dist, p, 'index.html');
  if (existsSync(index)) return index;
  const html = join(dist, p.replace(/\/$/, '') + '.html');
  if (existsSync(html)) return html;
  return null;
};

// Paths that public/_redirects sends elsewhere (keylo.dev/download/<os> → the release file) count as
// found: the host answers them with a redirect.
const redirectsFile = join(dist, '_redirects');
const redirected = new Set(
  existsSync(redirectsFile)
    ? readFileSync(redirectsFile, 'utf8').split('\n').map((l) => l.trim().split(/\s+/)[0]).filter((p) => p && !p.startsWith('#'))
    : [],
);
// Paths the Worker answers itself (worker/index.js; wrangler.jsonc run_worker_first).
const workerPaths = new Set(['/api/stats']);

let checked = 0;
const broken = [];
for (const page of pages) {
  const html = readFileSync(page, 'utf8');
  const pageUrl = '/' + relative(dist, page).replaceAll('\\', '/').replace(/index\.html$/, '');
  for (const m of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
    const raw = m[1].replaceAll('&amp;', '&');
    if (/^(https?:|mailto:|data:|javascript:|\/\/)/.test(raw)) continue;
    checked++;
    const url = new URL(raw, 'https://keylo.dev' + pageUrl);
    if (redirected.has(url.pathname) || workerPaths.has(url.pathname)) continue;
    const target = url.pathname === pageUrl && raw.startsWith('#') ? page : fileFor(url.pathname);
    if (!target) {
      broken.push(`${pageUrl}: ${raw} (no such page or file)`);
      continue;
    }
    const hash = decodeURIComponent(url.hash.slice(1));
    if (hash && hash !== '_top' && target.endsWith('.html') && !idsOf(target).has(hash)) {
      broken.push(`${pageUrl}: ${raw} (no #${hash} on that page)`);
    }
  }
}

console.log(`Checked ${checked} internal links on ${pages.length} pages.`);
if (broken.length) {
  console.error(`${broken.length} broken:\n  ` + broken.join('\n  '));
  process.exit(1);
}
console.log('All internal links resolve.');
