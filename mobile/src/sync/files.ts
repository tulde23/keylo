/**
 * A sync folder picked in the iOS Files app: iCloud Drive, or Google Drive's (or any other) File
 * Provider. The native module (modules/keylo-sync) keeps a security-scoped bookmark to it and reads
 * and writes with file coordination, downloading files iCloud evicted first.
 */
import KeyloSync from '../../modules/keylo-sync';
import type { CloudFile, CloudFolder } from './folder';

export interface FilesLocation {
  kind: 'files';
  /** Security-scoped bookmark, base64. */
  bookmark: string;
  name: string;
}

/** How long a sync waits for iCloud to download evicted files. */
const DOWNLOAD_WAIT_SECONDS = 8;

function toBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

function fromBase64(b64: string): ArrayBuffer {
  const s = atob(b64);
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return bytes.buffer;
}

/** Shows the Files folder picker. */
export async function pickFilesFolder(): Promise<FilesLocation> {
  const picked = await KeyloSync.pickFolder!();
  return { kind: 'files', bookmark: picked.bookmark, name: picked.name };
}

export class FilesFolder implements CloudFolder {
  readonly label: string;

  constructor(
    private loc: FilesLocation,
    /** Called with a refreshed bookmark when iOS says the saved one is stale. */
    private onBookmark?: (loc: FilesLocation) => void,
  ) {
    this.label = `Files › ${loc.name}`;
  }

  /** Re-resolves the bookmark (once per sync), saving a fresh one when it went stale. */
  async open(): Promise<void> {
    const r = await KeyloSync.resolveFolder!(this.loc.bookmark);
    if (r.bookmark !== this.loc.bookmark) {
      this.loc = { ...this.loc, bookmark: r.bookmark };
      this.onBookmark?.(this.loc);
    }
  }

  async list(dir: string): Promise<CloudFile[] | undefined> {
    try {
      return await KeyloSync.list!(this.loc.bookmark, dir, DOWNLOAD_WAIT_SECONDS);
    } catch (e) {
      if (dir) return undefined; // the devices folder isn't there yet
      throw e;
    }
  }

  async read(path: string): Promise<ArrayBuffer | undefined> {
    const b64 = await KeyloSync.read!(this.loc.bookmark, path);
    return b64 == null ? undefined : fromBase64(b64);
  }

  async write(path: string, data: ArrayBuffer): Promise<string> {
    await KeyloSync.write!(this.loc.bookmark, path, toBase64(data));
    return `written-${Date.now()}`;
  }

  async remove(path: string): Promise<void> {
    await KeyloSync.remove!(this.loc.bookmark, path);
  }

  async createDir(dir: string): Promise<void> {
    await KeyloSync.createDir!(this.loc.bookmark, dir);
  }
}
