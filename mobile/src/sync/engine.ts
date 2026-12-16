/**
 * Phone sync: where the folder is, connecting the Rust core to it, and running each sync against a
 * fresh snapshot of it (see folder.ts). One sync at a time.
 *
 * Background syncing (useBackgroundSync): only while Keylo is unlocked and on screen. When it's
 * unlocked or comes back to the screen, and then every 30 seconds while another device's file or
 * something here changed (at least every 5 minutes). While the mass-deletion guard holds a sync
 * back, it waits for you (Settings → Sync).
 */
import { useEffect, useRef } from 'react';
import { AppState, Platform } from 'react-native';
import type { SyncReport, SyncStatus } from 'keylo-rn';

import KeyloKeys from '../../modules/keylo-keys';
import { refreshAutofillIndex } from '../autofill/autofillIndex';
import { getVault } from '../keylo';
import { DriveFolder, DriveError, type DriveLocation } from './drive';
import { FilesFolder, type FilesLocation } from './files';
import { SnapshotFolder } from './folder';

/** A folder on the phone itself: debug builds only, for testing sync without a cloud account. */
export interface PhoneFolderLocation {
  kind: 'phone-folder';
  path: string;
  name: string;
}

export type SyncLocation = DriveLocation | FilesLocation | PhoneFolderLocation;

export function readLocation(): SyncLocation | undefined {
  const raw = getVault().syncLocation();
  if (!raw) return undefined;
  try {
    return JSON.parse(raw) as SyncLocation;
  } catch {
    return undefined;
  }
}

function saveLocation(loc: SyncLocation): void {
  getVault().setSyncLocation(JSON.stringify(loc));
}

export function locationLabel(loc: SyncLocation): string {
  switch (loc.kind) {
    case 'google-drive':
      return `Google Drive › ${loc.name}`;
    case 'files':
      return `${Platform.OS === 'ios' ? 'Files' : 'Folder'} › ${loc.name}`;
    case 'phone-folder':
      return `This device › ${loc.name}`;
  }
}

/** The debug-only test folder: next to Keylo's data folder, so `adb shell run-as` can fill it. */
export function phoneTestFolder(): PhoneFolderLocation {
  const data = KeyloKeys.dataDir();
  return { kind: 'phone-folder', path: data.replace(/[/\\][^/\\]+$/, '/sync-test'), name: 'sync-test' };
}

// --- connection

let snapshot: SnapshotFolder | undefined;
let filesFolder: FilesFolder | undefined;
let connectedTo = '';

/** Points the Rust core at `loc` (no I/O yet). */
function connect(loc: SyncLocation): void {
  const key = JSON.stringify(loc);
  if (key === connectedTo && getVault().syncConnected()) return;
  const vault = getVault();
  snapshot = undefined;
  filesFolder = undefined;
  if (loc.kind === 'phone-folder') {
    vault.syncUsePath(loc.path);
  } else {
    const cloud =
      loc.kind === 'google-drive'
        ? new DriveFolder(loc)
        : (filesFolder = new FilesFolder(loc, (fresh) => {
            saveLocation(fresh);
            connectedTo = JSON.stringify(fresh);
          }));
    snapshot = new SnapshotFolder(cloud);
    vault.syncUseFolder(snapshot);
  }
  connectedTo = key;
}

// --- one sync at a time

let queue: Promise<unknown> = Promise.resolve();

function serialized<T>(f: () => Promise<T>): Promise<T> {
  const run = queue.then(f, f);
  queue = run.catch(() => {});
  return run;
}

/** The other devices' files when last looked at, to tell whether one changed. */
let lastStamp = '';
let lastSyncAt = 0;
let lastRevision = -1;
/** A problem reaching the folder (offline, signed out): the Rust core never saw it. */
let reachProblem: { message: string; signIn: boolean } | undefined;

function ownFile(): string | undefined {
  const id = getVault().syncStatus()?.deviceId;
  return id ? `${id}.keylo-sync` : undefined;
}

/** Runs `action` (a Rust sync call) against a fresh snapshot of the folder, then writes back its changes. */
function withFolder<T>(loc: SyncLocation, action: (stamp: string) => T | undefined): Promise<T | undefined> {
  return serialized(async () => {
    connect(loc);
    let stamp = '';
    try {
      if (filesFolder) await filesFolder.open();
      if (snapshot) stamp = await snapshot.refresh(ownFile());
      reachProblem = undefined;
    } catch (e) {
      reachProblem = { message: (e as Error)?.message ?? String(e), signIn: e instanceof DriveError && e.code === 'E_DRIVE_SIGN_IN' };
      throw e;
    }
    try {
      return action(stamp);
    } finally {
      if (snapshot) {
        try {
          await snapshot.flush();
        } catch (e) {
          reachProblem = { message: `Couldn't write to the sync folder: ${(e as Error)?.message ?? e}`, signIn: e instanceof DriveError && e.code === 'E_DRIVE_SIGN_IN' };
        }
      }
    }
  });
}

// --- listeners (the Sync screen, the lists)

type Listener = (report: SyncReport | undefined) => void;
const listeners = new Set<Listener>();

export function onSynced(l: Listener): () => void {
  listeners.add(l);
  return () => listeners.delete(l);
}

function announce(report: SyncReport | undefined): void {
  // Logins that just arrived (or changed on another device) are suggested under forms at once:
  // the autofill index (Android) and iOS's suggestions are rewritten after every sync that brought
  // something, from the button or the background sync alike, not only when the app comes back.
  if (report && (report.received > 0 || report.conflicts.length > 0)) refreshAutofillIndex();
  for (const l of listeners) l(report);
}

function requireLocation(): SyncLocation {
  const loc = readLocation();
  if (!loc) throw new Error('Choose the sync folder again in Settings → Sync.');
  return loc;
}

// --- the API the screens use

export interface PhoneSyncState {
  status: SyncStatus | undefined;
  location: SyncLocation | undefined;
  problem: { message: string; signIn: boolean } | undefined;
}

export function syncState(): PhoneSyncState {
  const status = getVault().syncStatus();
  const location = readLocation();
  // While the folder hasn't been read this run, the core reports it as not connected: not a problem.
  const problem = reachProblem ?? (status?.problem && getVault().syncConnected() ? { message: status.problem, signIn: false } : undefined);
  return { status, location, problem };
}

/**
 * Joins the vault in `loc` with the code (or its link), as a new device; remembers `loc` when it
 * works. The phone then waits (`report.waiting`) until a device that already syncs approves it;
 * the background sync picks up the vault key once it has.
 */
export async function join(loc: SyncLocation, code: string, deviceName: string): Promise<SyncReport> {
  connectedTo = '';
  const report = await withFolder(loc, () => getVault().syncJoin(code, deviceName));
  saveLocation(loc);
  markSynced();
  announce(report);
  return report!;
}

/**
 * Starts a new sync vault in `loc` (a folder without one), with this device as its first device;
 * remembers `loc` when it works. Other devices then join with a code from `joinCode`.
 */
export async function create(loc: SyncLocation, deviceName: string): Promise<SyncReport> {
  connectedTo = '';
  const report = await withFolder(loc, () => getVault().syncCreate(deviceName));
  saveLocation(loc);
  markSynced();
  announce(report);
  return report!;
}

/**
 * A one-time code for one more device, good for a day (the screen has confirmed it's you). Writes
 * the folder: the invite goes in this device's file there, so the joining device can find it.
 */
export async function joinCode(): Promise<string> {
  const code = await withFolder(requireLocation(), () => getVault().syncJoinCode());
  return code!;
}

function markSynced(): void {
  lastSyncAt = Date.now();
}

/** Syncs now (from a button, or the background sync). */
export async function syncNow(): Promise<SyncReport> {
  try {
    const report = await withFolder(requireLocation(), (stamp) => {
      lastStamp = stamp;
      return getVault().syncNow();
    });
    markSynced();
    announce(report);
    return report!;
  } catch (e) {
    markSynced();
    announce(undefined);
    throw e;
  }
}

export async function pendingDeletions() {
  return withFolder(requireLocation(), () => getVault().syncPendingDeletions());
}

/** Publishes exactly `count` reviewed deletions (the screen has confirmed it's you). */
export async function deleteMissing(count: number): Promise<SyncReport> {
  const report = await withFolder(requireLocation(), () => getVault().syncDeleteMissing(count));
  markSynced();
  announce(report);
  return report!;
}

/** Brings back what's missing here from the folder, then syncs. */
export async function restoreMissing(): Promise<number> {
  const n = await withFolder(requireLocation(), () => getVault().syncRestoreMissing());
  announce(undefined);
  try {
    await syncNow();
  } catch {
    // The result is in the status.
  }
  return n ?? 0;
}

/**
 * Approves a device asking to join (the screen has confirmed it's you), then syncs. Writes the
 * folder: the list of devices in this phone's file, and the new device's key.
 */
export async function approve(deviceId: string): Promise<SyncReport> {
  const report = await withFolder(requireLocation(), () => getVault().syncApprove(deviceId));
  markSynced();
  announce(report);
  return report!;
}

/**
 * Removes a device, or turns down one asking to join (the screen has confirmed it's you), then
 * syncs. Writes a new vault key to the folder and deletes the device's file there; the write-back
 * after the call sends both, the deletion included.
 */
export async function removeDevice(deviceId: string): Promise<SyncReport> {
  const report = await withFolder(requireLocation(), () => getVault().syncRemove(deviceId));
  markSynced();
  announce(report);
  return report!;
}

/** Stops syncing on this device (removing its file from the folder when it can). */
export async function leave(): Promise<void> {
  const loc = readLocation();
  if (loc) {
    try {
      await withFolder(loc, () => getVault().syncLeave());
    } catch {
      // The folder can't be reached: leave anyway (its file stays there until a device forgets it).
      getVault().syncLeave();
    }
  } else {
    getVault().syncLeave();
  }
  snapshot = undefined;
  filesFolder = undefined;
  connectedTo = '';
  reachProblem = undefined;
  lastStamp = '';
  announce(undefined);
}

/** After a new sign-in or folder choice: forget the old connection. */
export function reconnect(loc?: SyncLocation): void {
  if (loc) saveLocation(loc);
  connectedTo = '';
  reachProblem = undefined;
}

// --- background

const EVERY_MS = 30_000;
const AT_LEAST_EVERY_MS = 5 * 60_000;

/** One background check: syncs when something changed (or `force`). Quiet on failure (the status shows it). */
async function tick(force: boolean, revision: number): Promise<void> {
  const st = getVault().syncStatus();
  const loc = readLocation();
  if (!st || !loc || !getVault().status().unlocked) return;
  const blocked = st.last && !st.last.ok && st.last.pendingDeletions != null;
  if (blocked && !force) return;
  try {
    const report = await withFolder(loc, (stamp) => {
      const due = force || stamp !== lastStamp || revision !== lastRevision || Date.now() - lastSyncAt >= AT_LEAST_EVERY_MS;
      if (!due) return undefined;
      lastStamp = stamp;
      lastRevision = revision;
      return getVault().syncNow();
    });
    if (report) {
      markSynced();
      announce(report);
    }
  } catch {
    markSynced();
    announce(undefined);
  }
}

/**
 * Looks at the folder now, and syncs only if another device's file changed. For the Sync screen
 * while it waits on another device (one joining with a code, or the approval of this one), so
 * that shows up within seconds instead of at the next background check.
 */
export function checkFolder(): Promise<void> {
  return tick(false, lastRevision);
}

/**
 * Syncs in the background while `unlocked` and on screen: at once, on returning to the screen, and
 * every 30 seconds while something changed. `revision` changes whenever secrets change here.
 */
export function useBackgroundSync(unlocked: boolean, revision: number): void {
  const rev = useRef(revision);
  rev.current = revision;
  useEffect(() => {
    if (!unlocked) return;
    let active = AppState.currentState === 'active';
    if (active) void tick(true, rev.current);
    const timer = setInterval(() => {
      if (active) void tick(false, rev.current);
    }, EVERY_MS);
    const sub = AppState.addEventListener('change', (s) => {
      const was = active;
      active = s === 'active';
      if (active && !was) void tick(true, rev.current);
    });
    return () => {
      clearInterval(timer);
      sub.remove();
    };
  }, [unlocked]);
}
