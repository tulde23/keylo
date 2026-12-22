/**
 * Whether the store has a newer Keylo: when the person asks (Settings → Feedback & about), and,
 * unless they turned it off, at most once a day after Keylo opens (a banner above the list says
 * so). The store installs updates; this only says whether there is one and opens it.
 *
 * - iPhone and iPad: Apple's public lookup for Keylo's App Store listing. It sends nothing about
 *   the person or their vault; Apple sees the request like any download.
 * - Android: Google Play's in-app updates, through the Play Store app on the phone (keylo-autofill's
 *   updateInfo and startUpdate).
 */
import * as Application from 'expo-application';
import { File, Paths } from 'expo-file-system';
import { Linking, Platform } from 'react-native';

import KeyloAutofill from '../modules/keylo-autofill';
import { STORE_PAGE } from './feedback';

export type UpdateCheck =
  | { kind: 'current' }
  /** `key` names the version, for "Not now": the store's version name, or Play's version code. */
  | { kind: 'available'; key: string; version?: string; notes?: string; url?: string }
  /** The store doesn't list this Keylo (not released there yet, or installed another way). */
  | { kind: 'unlisted' }
  | { kind: 'failed'; message: string };

const BUNDLE_ID = 'dev.keylo.app';

/** Whether version `a` is newer than `b`, comparing dot-separated numbers ("1.10" > "1.9"). */
export function isNewer(a: string, b: string): boolean {
  const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d > 0;
  }
  return false;
}

async function checkAppStore(): Promise<UpdateCheck> {
  // The time keeps Apple's cache from answering with yesterday's listing.
  const res = await fetch(`https://itunes.apple.com/lookup?bundleId=${BUNDLE_ID}&t=${Date.now()}`, {
    headers: { 'Cache-Control': 'no-cache' },
  });
  if (!res.ok) return { kind: 'failed', message: `The App Store answered ${res.status}.` };
  const body = (await res.json()) as { results?: { version?: string; releaseNotes?: string; trackViewUrl?: string }[] };
  const listing = body.results?.[0];
  if (!listing?.version) return { kind: 'unlisted' };
  const installed = Application.nativeApplicationVersion ?? '0';
  return isNewer(listing.version, installed)
    ? { kind: 'available', key: listing.version, version: listing.version, notes: listing.releaseNotes?.trim() || undefined, url: listing.trackViewUrl }
    : { kind: 'current' };
}

async function checkPlay(): Promise<UpdateCheck> {
  const info = await KeyloAutofill?.updateInfo?.();
  if (!info) return { kind: 'unlisted' };
  return info.available ? { kind: 'available', key: String(info.versionCode) } : { kind: 'current' };
}

export async function checkForUpdate(): Promise<UpdateCheck> {
  try {
    return Platform.OS === 'ios' ? await checkAppStore() : await checkPlay();
  } catch (e) {
    return { kind: 'failed', message: e instanceof Error ? e.message : String(e) };
  }
}

/**
 * Gets the update: Google Play's own update screen on Android (its store page when that can't
 * start), the App Store page on iPhone and iPad.
 */
export async function installUpdate(found: Extract<UpdateCheck, { kind: 'available' }>): Promise<void> {
  if (Platform.OS === 'android' && (await KeyloAutofill?.startUpdate?.().catch(() => false))) return;
  const url = found.url ?? STORE_PAGE;
  if (url) await Linking.openURL(url);
}

// The daily check ---------------------------------------------------------------------------------

type Available = Extract<UpdateCheck, { kind: 'available' }>;

interface AutoState {
  /** Off when the person turned the daily check off. */
  auto?: boolean;
  /** When the last daily check ran, and what it found. */
  last?: number;
  found?: Available;
  /** The build that ran it: after an update, the next start checks again. */
  build?: string;
  /** The update the person chose "Not now" for: no banner until a newer one. */
  dismissed?: string;
}

const DAY = 24 * 60 * 60 * 1000;

function stateFile(): File {
  return new File(Paths.document, 'update-check.json');
}

function readState(): AutoState {
  try {
    const f = stateFile();
    if (f.exists) return JSON.parse(f.textSync()) as AutoState;
  } catch {
    // Start over.
  }
  return {};
}

function writeState(s: AutoState): void {
  try {
    const f = stateFile();
    if (!f.exists) f.create();
    f.write(JSON.stringify(s));
  } catch {
    // Not worth bothering anyone about.
  }
}

export function autoCheckOn(): boolean {
  return readState().auto !== false;
}

export function setAutoCheck(on: boolean): void {
  writeState({ ...readState(), auto: on });
}

/**
 * The daily check: asks the store at most once a day (between, it remembers what it found) and
 * returns an update to show, unless the person said "Not now" to it or turned the check off.
 * Never in a debug build, whose version the store would always call old.
 */
export async function dailyUpdate(): Promise<Available | null> {
  if (__DEV__) return null;
  let s = readState();
  if (s.auto === false) return null;
  const now = Date.now();
  const build = `${Application.nativeApplicationVersion} (${Application.nativeBuildVersion})`;
  if (s.last === undefined || now - s.last >= DAY || now < s.last || s.build !== build) {
    const r = await checkForUpdate();
    // A failed check tries again next time Keylo opens, not a day later.
    if (r.kind === 'failed') return null;
    s = { ...readState(), last: now, build, found: r.kind === 'available' ? r : undefined };
    writeState(s);
  }
  const found = s.found;
  return found && found.key !== s.dismissed ? found : null;
}

/** "Not now" on the banner: no banner for this update again. */
export function dismissUpdate(found: Available): void {
  writeState({ ...readState(), dismissed: found.key });
}
