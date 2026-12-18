// keylo.dev's Worker. Everything else on the site is static files; this runs only for the paths
// wrangler.jsonc lists under run_worker_first:
//
//   /download/<name>  Counts the download, then redirects to the release file, exactly as
//                     public/_redirects says (that file stays the one list of download links).
//                     The count holds the link's name, the country and the region (state or
//                     province) Cloudflare places the request in, the time, and where it started:
//                     the keylo.dev page, the other site that sent the visitor (its name only) and
//                     a ?ref= tag (src/scripts/download-source.js), the kind of system and browser,
//                     the main language, and whether it came from a cloud or data center network.
//                     No IP address, no full user agent, no cookie, nothing that tells two visitors
//                     apart.
//   /api/checkin      The desktop app says it's in use, at most once a day (keylo_core::updates::
//                     checkin): its version and system. Counted with the country and region, and
//                     the time; no IP address, no ID. Nothing comes back but 204.
//   /api/stats        The numbers the /stats page shows, as JSON: GitHub's download counts for
//                     every release plus the downloads and check-ins counted above.
//
// Settings (Cloudflare dashboard → Workers → keylo → Settings → Variables and Secrets):
//   CF_ACCOUNT_ID       the account id, for the Analytics Engine SQL API
//   CF_ANALYTICS_TOKEN  an API token with Account Analytics: Read (secret)
//   GITHUB_TOKEN        optional, read-only; raises GitHub's API limit (secret)
// Without the first two, /api/stats still returns GitHub's numbers; the site's and the apps' parts
// say which setting is missing, and the answer isn't cached.
// These are the Worker's own settings; the ones under Settings → Build reach only the build.
//
// When GitHub or Analytics Engine doesn't answer, the last numbers that loaded are served instead,
// marked `stale` with when they're from (`asOf`).

import redirectsText from '../public/_redirects';

const REPO = 'tulde23/keylo';
const DATASET = 'keylo_downloads';
const CHECKINS = 'keylo_checkins';
const DAYS = 90;
const CACHE_SECONDS = 3600;
/** How long numbers that loaded are kept, to show when GitHub or Cloudflare doesn't answer. */
const KEEP_SECONDS = 30 * 24 * 3600;
/** How long a visitor's browser keeps an answer with something missing. */
const RETRY_SECONDS = 60;

/** `/download/<name>` → target, read from public/_redirects at build time. */
const REDIRECTS = new Map(
  redirectsText
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'))
    .map((line) => line.split(/\s+/))
    .filter(([from, to]) => from && to && from.startsWith('/download'))
    .map(([from, to, status]) => [from.replace(/\/+$/, ''), { to, status: Number(status) || 302 }]),
);

// Crawlers and link previews follow download links too; they aren't people downloading Keylo.
// curl and wget stay counted: scripts and servers install the command line that way.
const BOT = /bot|crawl|spider|slurp|preview|facebookexternalhit|embedly|whatsapp|telegram|discord|monitor|uptime|lighthouse|headless/i;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '');

    if (path.startsWith('/download')) {
      return download(request, env, path);
    }
    if (path === '/api/stats') {
      return stats(request, env, ctx);
    }
    if (path === '/api/checkin') {
      return checkin(request, env);
    }
    return env.ASSETS.fetch(request);
  },
};

function download(request, env, path) {
  const target = REDIRECTS.get(path);
  if (!target) {
    return env.ASSETS.fetch(request);
  }
  const counted = request.method === 'GET' && !BOT.test(request.headers.get('user-agent') ?? '');
  if (counted && env.DOWNLOADS) {
    const cf = request.cf ?? {};
    const name = path.slice('/download/'.length) || 'releases-page';
    // Not awaited: Analytics Engine writes in the background and never delays the redirect.
    const d = downloadDetail(request);
    env.DOWNLOADS.writeDataPoint({
      indexes: [name],
      // blob10 (network) is never empty, so it also marks downloads counted with these details.
      blobs: [name, String(cf.country ?? ''), String(cf.region ?? ''), d.page, d.from, d.ref, d.system, d.browser, d.language, d.network],
      doubles: [1],
    });
  }
  return new Response(null, {
    status: target.status,
    headers: { Location: target.to, 'Cache-Control': 'no-store' },
  });
}

// Cloud and hosting networks, by the name Cloudflare gives the request's network. A download from
// one is most likely a script, a CI job or a server, not a person at a browser.
const CLOUD = /amazon|aws|google cloud|google llc|microsoft|azure|digitalocean|hetzner|ovh|linode|akamai|oracle|alibaba|tencent|vultr|contabo|scaleway|github|fastly|cloudflare|leaseweb|hostinger|ionos/i;

/** The details counted with a download, from the request only. */
export function downloadDetail(request) {
  const url = new URL(request.url);
  const ua = request.headers.get('user-agent') ?? '';
  let page = '';
  try {
    const referer = new URL(request.headers.get('referer') ?? '');
    if (referer.hostname === url.hostname) {
      page = referer.pathname.replace(/[^A-Za-z0-9/_.-]/g, '').slice(0, 60) || '/';
    }
  } catch {
    // No page: a direct link, a script, or a browser that doesn't say.
  }
  const from = (url.searchParams.get('from') ?? '').toLowerCase().replace(/^www\./, '');
  const ref = (url.searchParams.get('ref') ?? '').toLowerCase();
  const lang = (request.headers.get('accept-language') ?? '').split(',')[0].trim();
  const language = /^[a-z]{2,3}(-[A-Za-z]{2})?$/i.test(lang) ? lang.replace(/^([a-z]+)(-[a-z]+)?$/i, (_, l, r = '') => l.toLowerCase() + r.toUpperCase()) : '';
  return {
    page,
    from: /^[a-z0-9.-]{1,60}$/.test(from) ? from : '',
    ref: /^[a-z0-9_-]{1,32}$/.test(ref) ? ref : '',
    ...systemAndBrowser(ua),
    language,
    network: CLOUD.test(String(request.cf?.asOrganization ?? '')) ? 'cloud' : 'other',
  };
}

/** The kind of system and browser, from the user agent. Only these names are kept. */
export function systemAndBrowser(ua) {
  if (/^(curl|wget|powershell|go-http-client|python|node|winget|chocolatey|homebrew)/i.test(ua) || /WindowsPowerShell/i.test(ua)) {
    const tool = /PowerShell/i.test(ua) ? 'powershell' : (ua.match(/^[A-Za-z-]+/)?.[0] ?? 'other').toLowerCase();
    return { system: 'Command line', browser: tool };
  }
  const system = /Android/i.test(ua) ? 'Android'
    : /iPhone|iPad|iPod/i.test(ua) ? 'iOS'
    : /CrOS/i.test(ua) ? 'ChromeOS'
    : /Windows/i.test(ua) ? 'Windows'
    : /Mac OS X|Macintosh/i.test(ua) ? 'macOS'
    : /Linux|X11/i.test(ua) ? 'Linux'
    : 'Other';
  const browser = /Edg\//.test(ua) ? 'Edge'
    : /OPR\/|Opera/.test(ua) ? 'Opera'
    : /SamsungBrowser/.test(ua) ? 'Samsung Internet'
    : /Firefox\/|FxiOS/.test(ua) ? 'Firefox'
    : /Chrome\/|CriOS/.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) ? 'Safari'
    : 'Other';
  return { system, browser };
}

/** A release version, like 2.5.143 or 2.6.0-beta.1. */
const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}(-[0-9A-Za-z.]{1,20})?$/;
/** keylo_core::updates::checkin_platform(). */
const PLATFORM = /^(windows|macos|linux|other)-(x86_64|aarch64|x86|arm)$/;

export function checkinFields(url) {
  const version = url.searchParams.get('version') ?? '';
  const platform = url.searchParams.get('platform') ?? '';
  return VERSION.test(version) && PLATFORM.test(platform) ? { version, platform } : null;
}

function checkin(request, env) {
  if (request.method !== 'GET') {
    return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET' } });
  }
  const fields = checkinFields(new URL(request.url));
  if (!fields) {
    return new Response('Bad request', { status: 400 });
  }
  if (env.CHECKINS && !BOT.test(request.headers.get('user-agent') ?? '')) {
    const cf = request.cf ?? {};
    env.CHECKINS.writeDataPoint({
      indexes: [fields.platform],
      blobs: [fields.version, fields.platform, String(cf.country ?? ''), String(cf.region ?? '')],
      doubles: [1],
    });
  }
  return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } });
}

async function stats(request, env, ctx) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
  }
  const cache = caches.default;
  const key = new Request(new URL('/api/stats', request.url).toString());
  const hit = await cache.match(key);
  if (hit) {
    return hit;
  }

  const [github, site, apps] = await Promise.all([
    orLast('github', request, ctx, () => githubStats(env)),
    orLast('site', request, ctx, () => siteStats(env)),
    orLast('apps', request, ctx, () => appStats(env)),
  ]);
  const whole = [github, site, apps].every((part) => !part?.error && !part?.stale);
  const body = JSON.stringify({ updated: new Date().toISOString(), days: DAYS, github, site, apps });
  const response = new Response(body, {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': `public, max-age=${whole ? CACHE_SECONDS : RETRY_SECONDS}`,
      'Access-Control-Allow-Origin': '*',
    },
  });
  // Don't keep an answer with something missing or old for an hour.
  if (whole) {
    ctx.waitUntil(cache.put(key, response.clone()));
  }
  return response;
}

/**
 * One half of the numbers, or the last ones that loaded when it fails. They're kept in Cloudflare's
 * cache, one per data center, so a place that has never loaded them still gets the error.
 */
async function orLast(part, request, ctx, load) {
  const key = new Request(new URL(`/api/stats/last/${part}`, request.url).toString());
  try {
    const numbers = await load();
    if (numbers) {
      const kept = JSON.stringify({ ...numbers, asOf: new Date().toISOString() });
      ctx.waitUntil(caches.default.put(key, new Response(kept, { headers: { 'Cache-Control': `public, max-age=${KEEP_SECONDS}` } })));
    }
    return numbers;
  } catch (error) {
    const reason = String(error?.message ?? error);
    const last = await caches.default.match(key);
    return last ? { ...(await last.json()), stale: true, reason } : { error: reason };
  }
}

// ---- GitHub: every release's files and their download counts --------------------------------

/**
 * What a release file is, from its name. `null` for files nobody installs (signatures, checksums)
 * and for latest.json, which the desktop apps read once a day to check for updates.
 */
export function classify(name) {
  const n = name.toLowerCase();
  if (n === 'latest.json' || n.endsWith('.sig') || n.startsWith('sha256sums')) {
    return null;
  }
  const os = /windows|\.exe$|\.msi$/.test(n) ? 'Windows'
    : /macos|\.dmg$|darwin/.test(n) ? 'macOS'
    : /linux|\.deb$|\.rpm$|\.appimage$/.test(n) ? 'Linux'
    : null;
  if (/browser-(chrome|firefox|edge|safari)/.test(n)) {
    return { product: 'Browser extension', os: n.includes('firefox') ? 'Firefox' : 'Chrome, Edge, Brave' };
  }
  if (n.startsWith('keylo-cli')) {
    return os ? { product: 'Command line', os } : null;
  }
  if (n.startsWith('keylo')) {
    return os ? { product: 'Desktop app', os } : null;
  }
  return null;
}

/**
 * Downloads GitHub counts for every release file that no person started: something outside the
 * project fetches each new file once (signatures, SHA256SUMS.txt and latest.json included), so a
 * file nobody installed still shows 1. Taken off each file's count.
 */
const AUTOMATED_PER_FILE = 1;

/** A file's GitHub download count, less the automated fetch. */
export function realDownloads(count) {
  return Math.max(0, (count ?? 0) - AUTOMATED_PER_FILE);
}

async function githubStats(env) {
  const headers = { 'User-Agent': 'keylo.dev-stats', Accept: 'application/vnd.github+json' };
  if (env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${env.GITHUB_TOKEN}`;
  }
  const releases = [];
  for (let page = 1; page <= 10; page++) {
    const res = await fetch(`https://api.github.com/repos/${REPO}/releases?per_page=100&page=${page}`, { headers });
    if (!res.ok) {
      throw new Error(`GitHub answered ${res.status}${env.GITHUB_TOKEN ? '' : ' (GITHUB_TOKEN is not set)'}`);
    }
    const batch = await res.json();
    releases.push(...batch);
    if (batch.length < 100) {
      break;
    }
  }

  const out = [];
  for (const release of releases) {
    if (release.draft) {
      continue;
    }
    const downloads = {};
    let updateChecks = 0;
    let updates = 0;
    // A file with a .sig beside it is what the desktop app's updater downloads: an update, not
    // a new install.
    const signed = new Set((release.assets ?? []).filter((a) => a.name.endsWith('.sig')).map((a) => a.name.slice(0, -4)));
    for (const asset of release.assets ?? []) {
      if (asset.name === 'latest.json') {
        updateChecks += realDownloads(asset.download_count);
        continue;
      }
      if (signed.has(asset.name)) {
        updates += realDownloads(asset.download_count);
        continue;
      }
      const kind = classify(asset.name);
      if (!kind) {
        continue;
      }
      const label = `${kind.product}|${kind.os}`;
      downloads[label] = (downloads[label] ?? 0) + realDownloads(asset.download_count);
    }
    out.push({
      version: String(release.tag_name).replace(/^v/, ''),
      date: release.published_at,
      prerelease: Boolean(release.prerelease),
      downloads,
      updates,
      updateChecks,
    });
  }
  return { releases: out };
}

// ---- The site's own counts (Analytics Engine) ------------------------------------------------

/** Throws, naming the settings that are missing (never their values). */
function needAnalytics(env) {
  const missing = ['CF_ACCOUNT_ID', 'CF_ANALYTICS_TOKEN'].filter((name) => !env[name]);
  if (missing.length) {
    throw new Error(`${missing.join(' and ')} ${missing.length > 1 ? "aren't" : "isn't"} set in the Worker's Variables and Secrets`);
  }
}

async function siteStats(env) {
  needAnalytics(env);
  const since = `timestamp > NOW() - INTERVAL '${DAYS}' DAY`;
  // Only downloads counted with the details (blob10 is set on every one of those).
  const detailed = `${since} AND blob10 != ''`;
  const by = (cols, as, extra = '') =>
    sql(env, `SELECT ${cols}, SUM(_sample_interval) AS n FROM ${DATASET} WHERE ${detailed}${extra} GROUP BY ${as} ORDER BY n DESC LIMIT 30`);
  const [links, countries, regions, days, sources, tags, pages, systems, languages, networks] = await Promise.all([
    sql(env, `SELECT blob1 AS name, SUM(_sample_interval) AS n FROM ${DATASET} WHERE ${since} GROUP BY name ORDER BY n DESC`),
    sql(env, `SELECT blob2 AS country, SUM(_sample_interval) AS n FROM ${DATASET} WHERE ${since} GROUP BY country ORDER BY n DESC LIMIT 50`),
    sql(env, `SELECT blob2 AS country, blob3 AS region, SUM(_sample_interval) AS n FROM ${DATASET} WHERE ${since} AND blob3 != '' GROUP BY country, region ORDER BY n DESC LIMIT 50`),
    sql(env, `SELECT toStartOfInterval(timestamp, INTERVAL '1' DAY) AS day, SUM(_sample_interval) AS n FROM ${DATASET} WHERE ${since} GROUP BY day ORDER BY day`),
    by('blob5 AS source', 'source'),
    by('blob6 AS tag', 'tag', " AND blob6 != ''"),
    by('blob4 AS page', 'page'),
    by('blob7 AS system, blob8 AS browser', 'system, browser'),
    by('blob9 AS language', 'language'),
    by('blob10 AS network', 'network'),
  ]);
  const num = (rows) => rows.map((row) => ({ ...row, n: Number(row.n) }));
  return {
    links: num(links),
    countries: num(countries).filter((row) => row.country),
    regions: num(regions),
    days: num(days).map((row) => ({ day: String(row.day).slice(0, 10), n: row.n })),
    sources: num(sources),
    tags: num(tags),
    pages: num(pages),
    systems: num(systems),
    languages: num(languages),
    networks: num(networks),
  };
}

/** The desktop apps in use: check-ins per day, version, system, country and region. */
async function appStats(env) {
  needAnalytics(env);
  const since = `timestamp > NOW() - INTERVAL '${DAYS}' DAY`;
  const n = 'SUM(_sample_interval) AS n';
  const [days, versions, platforms, countries, regions] = await Promise.all([
    sql(env, `SELECT toStartOfInterval(timestamp, INTERVAL '1' DAY) AS day, ${n} FROM ${CHECKINS} WHERE ${since} GROUP BY day ORDER BY day`),
    sql(env, `SELECT blob1 AS version, ${n} FROM ${CHECKINS} WHERE timestamp > NOW() - INTERVAL '7' DAY GROUP BY version ORDER BY n DESC LIMIT 30`),
    sql(env, `SELECT blob2 AS platform, ${n} FROM ${CHECKINS} WHERE timestamp > NOW() - INTERVAL '7' DAY GROUP BY platform ORDER BY n DESC`),
    sql(env, `SELECT blob3 AS country, ${n} FROM ${CHECKINS} WHERE timestamp > NOW() - INTERVAL '7' DAY GROUP BY country ORDER BY n DESC LIMIT 50`),
    sql(env, `SELECT blob3 AS country, blob4 AS region, ${n} FROM ${CHECKINS} WHERE timestamp > NOW() - INTERVAL '7' DAY AND blob4 != '' GROUP BY country, region ORDER BY n DESC LIMIT 50`),
  ]);
  const num = (rows) => rows.map((row) => ({ ...row, n: Number(row.n) }));
  return {
    days: num(days).map((row) => ({ day: String(row.day).slice(0, 10), n: row.n })),
    versions: num(versions),
    platforms: num(platforms),
    countries: num(countries).filter((row) => row.country),
    regions: num(regions),
  };
}

async function sql(env, query) {
  const res = await fetch(`https://api.cloudflare.com/client/v4/accounts/${env.CF_ACCOUNT_ID}/analytics_engine/sql`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${env.CF_ANALYTICS_TOKEN}` },
    body: `${query} FORMAT JSON`,
  });
  if (!res.ok) {
    const text = await res.text();
    // The table appears with the first download counted; until then there's simply nothing.
    if (/unknown table|does not exist/i.test(text)) {
      return [];
    }
    throw new Error(`Analytics Engine answered ${res.status}`);
  }
  return (await res.json()).data ?? [];
}
