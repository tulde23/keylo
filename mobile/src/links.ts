/**
 * keylo:// links: where they go. The desktop's QR code (keylo://sync/join?…), app shortcuts and
 * assistants or the Shortcuts app (keylo://search?q=github, keylo://new, keylo://check,
 * keylo://autofill). A link only opens a screen, behind the unlock; it never carries a secret out.
 */
import { syncCodeFromText } from 'keylo-rn';

import type { Routes } from './navigation';

export type LinkTarget = { [K in keyof Routes]: { screen: K; params: Routes[K] } }[keyof Routes];

function query(url: string): URLSearchParams {
  const q = url.indexOf('?');
  return new URLSearchParams(q >= 0 ? url.slice(q + 1) : '');
}

/** The screen a keylo:// link opens; undefined for anything else. */
export function linkTarget(url: string | null | undefined): LinkTarget | undefined {
  if (!url) return undefined;
  const m = /^keylo:\/\/([^?#]*)/i.exec(url.trim());
  if (!m) return undefined;
  const route = m[1].replace(/\/+$/, '').toLowerCase();
  const p = query(url);
  switch (route) {
    case 'sync/join':
      try {
        return { screen: 'Sync', params: { code: syncCodeFromText(url) } };
      } catch {
        return { screen: 'Sync', params: undefined };
      }
    case 'search':
    case 'open':
      return { screen: 'List', params: { query: (p.get('q') ?? p.get('name') ?? '').slice(0, 200) || undefined } };
    case 'new':
    case 'add':
      return { screen: 'Edit', params: { folder: p.get('folder')?.slice(0, 200) || undefined } };
    case 'check':
      return { screen: 'Health', params: undefined };
    case 'backup':
      return { screen: 'Backup', params: undefined };
    case 'autofill':
    case 'settings':
      return { screen: 'Settings', params: undefined };
    default:
      return undefined;
  }
}
