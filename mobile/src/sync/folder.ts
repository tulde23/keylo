/**
 * The sync folder as the Rust core sees it (keylo-ffi's SyncFolder), backed by a snapshot.
 *
 * Rust calls a SyncFolder synchronously, but a cloud drive answers asynchronously. So before each
 * sync the app refreshes a snapshot of the folder (listing it, and downloading only the files whose
 * version changed since last time), Rust syncs against the snapshot, and the app then writes back
 * what Rust wrote: this device's own device file, normally; after removing a device, also the vault
 * file (its new key) and the removed device's file, deleted. All the trust data (the list of
 * approved devices, requests to join, keys sent to devices) lives in these files. Every provider (Google Drive on
 * Android, a Files folder on iOS, later OneDrive or Dropbox) only has to implement CloudFolder.
 */
import { SyncFolderError, type SyncFileInfo, type SyncFolder } from 'keylo-rn';

/** A file a CloudFolder lists. */
export interface CloudFile {
  name: string;
  /** Changes whenever the file's content does (a revision, a modification time). */
  version: string;
  size: number;
}

/** A sync folder somewhere: the few things sync needs. Paths are relative, `/`-separated, one folder deep at most. */
export interface CloudFolder {
  /** Where it is, for people: "Google Drive › Keylo". */
  readonly label: string;
  /** Files directly in `dir` ("" for the folder itself); `undefined` when `dir` isn't there. */
  list(dir: string): Promise<CloudFile[] | undefined>;
  read(path: string): Promise<ArrayBuffer | undefined>;
  /** Replaces a file whole; resolves to its new version. */
  write(path: string, data: ArrayBuffer): Promise<string>;
  /** Removes a file (a cloud drive may move it to its bin). */
  remove(path: string): Promise<void>;
  createDir(dir: string): Promise<void>;
}

const VAULT_FILE = 'keylo-sync.json';
const DEVICES = 'devices';

function failed(message: string): Error {
  return new SyncFolderError.Failed({ message });
}

/** How many months of the other devices' activity the phone downloads. */
const ACTIVITY_MONTHS = 3;

/** The oldest month ("YYYY-MM") of other devices' activity to download. */
export function activitySince(now: Date): string {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - (ACTIVITY_MONTHS - 1), 1));
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

export class SnapshotFolder implements SyncFolder {
  private files = new Map<string, { data: ArrayBuffer; version: string }>();
  private dirs = new Set<string>();
  /** What Rust wrote or deleted since the last flush (null: deleted). */
  private pending = new Map<string, ArrayBuffer | null>();
  private newDirs = new Set<string>();
  private stamp = '';

  constructor(readonly cloud: CloudFolder) {}

  /**
   * Reads the folder's current state: lists it and downloads the vault file and every device file
   * that changed. Resolves to a stamp of the other devices' files (changes when one does).
   */
  async refresh(ownFile?: string): Promise<string> {
    const root = await this.cloud.list('');
    if (!root) throw new Error(`Keylo can't find the sync folder (${this.cloud.label}).`);
    const devices = await this.cloud.list(DEVICES);
    const wanted = new Map<string, CloudFile>();
    for (const f of root) if (f.name === VAULT_FILE) wanted.set(f.name, f);
    // Activity files (`{device}.{YYYY-MM}.keylo-activity`): this phone's own, so a sync adds to them
    // rather than starting them again, and the other devices' from the last few months, for the
    // Activity screen's All devices (older months would cost a download after every restart).
    // None of them count in the stamp: a device's activity alone doesn't start a sync.
    const ownActivity = ownFile ? `${ownFile.replace(/\.keylo-sync$/, '')}.` : undefined;
    const since = activitySince(new Date());
    const activity = new Set<string>();
    if (devices) {
      this.dirs.add(DEVICES);
      for (const f of devices) {
        if (f.name.endsWith('.keylo-sync')) wanted.set(`${DEVICES}/${f.name}`, f);
        else if (f.name.endsWith('.keylo-activity')) {
          const own = !!ownActivity && f.name.startsWith(ownActivity);
          const month = f.name.slice(0, -'.keylo-activity'.length).split('.').pop() ?? '';
          if (!own && month < since) continue;
          wanted.set(`${DEVICES}/${f.name}`, f);
          activity.add(`${DEVICES}/${f.name}`);
        }
      }
    } else {
      this.dirs.delete(DEVICES);
    }
    for (const path of [...this.files.keys()]) if (!wanted.has(path)) this.files.delete(path);
    for (const [path, f] of wanted) {
      if (this.files.get(path)?.version === f.version) continue;
      const data = await this.cloud.read(path);
      if (data) this.files.set(path, { data, version: f.version });
      else this.files.delete(path);
    }
    this.pending.clear();
    this.newDirs.clear();
    this.stamp = [...wanted.entries()]
      .filter(([p]) => p !== VAULT_FILE && p !== `${DEVICES}/${ownFile}` && !activity.has(p))
      .map(([p, f]) => `${p}@${f.version}`)
      .sort()
      .join('|');
    return this.stamp;
  }

  /** Writes back what the last sync wrote, oldest first. */
  async flush(): Promise<void> {
    for (const dir of this.newDirs) await this.cloud.createDir(dir);
    this.newDirs.clear();
    for (const [path, data] of [...this.pending]) {
      if (data) {
        const version = await this.cloud.write(path, data);
        this.files.set(path, { data, version });
      } else {
        await this.cloud.remove(path);
      }
      this.pending.delete(path);
    }
  }

  // --- SyncFolder, for Rust (synchronous, from the snapshot)

  location(): string {
    return this.cloud.label;
  }

  list(dir: string): Array<SyncFileInfo> {
    if (dir && !this.dirs.has(dir)) throw failed(`Couldn't read the sync folder ${this.cloud.label}/${dir}: it isn't there.`);
    const out: SyncFileInfo[] = [];
    for (const [path, f] of this.files) {
      const slash = path.lastIndexOf('/');
      const parent = slash < 0 ? '' : path.slice(0, slash);
      if (parent === dir) out.push({ name: path.slice(slash + 1), version: f.version, size: BigInt(f.data.byteLength) });
    }
    return out;
  }

  read(path: string): ArrayBuffer | undefined {
    return this.files.get(path)?.data;
  }

  write(path: string, data: ArrayBuffer): void {
    const slash = path.lastIndexOf('/');
    if (slash > 0) {
      const dir = path.slice(0, slash);
      if (!this.dirs.has(dir)) this.createDir(dir);
    }
    this.files.set(path, { data, version: 'pending' });
    this.pending.set(path, data);
  }

  delete_(path: string): boolean {
    const had = this.files.delete(path);
    if (had) this.pending.set(path, null);
    return had;
  }

  createDir(dir: string): void {
    if (!this.dirs.has(dir)) {
      this.dirs.add(dir);
      this.newDirs.add(dir);
    }
  }
}
