// Where a download started, for keylo.dev/stats. On every page (inline, from astro.config.mjs and
// index.astro). For this browser tab only (sessionStorage, no cookie), it remembers the other site
// that sent the visitor here (its name only, like reddit.com) and a ?ref= tag on the first page,
// like keylo.dev/?ref=reddit. A click on a download link adds them to that link, so the Worker can
// count them with the download (site/worker/index.js). Nothing else is kept or sent.
(() => {
  try {
    const store = sessionStorage;
    const ref = new URLSearchParams(location.search).get('ref');
    if (ref && /^[A-Za-z0-9_-]{1,32}$/.test(ref)) store.setItem('keylo-ref', ref.toLowerCase());
    if (document.referrer && !store.getItem('keylo-from')) {
      const host = new URL(document.referrer).hostname.replace(/^www\./, '');
      if (host && host !== location.hostname) store.setItem('keylo-from', host);
    }
    document.addEventListener('click', (event) => {
      const link = event.target instanceof Element ? event.target.closest('a[href]') : null;
      if (!link) return;
      const url = new URL(link.href, location.href);
      if (url.origin !== location.origin || !url.pathname.startsWith('/download/')) return;
      const from = store.getItem('keylo-from');
      const tag = store.getItem('keylo-ref');
      if (from) url.searchParams.set('from', from);
      if (tag) url.searchParams.set('ref', tag);
      link.href = url.href;
    }, true);
  } catch {
    // Storage turned off: downloads are still counted, without where they came from.
  }
})();
