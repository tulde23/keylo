/**
 * Google Drive through its REST API (v3), for the Android app: the sync folder the desktop writes
 * through Google Drive for desktop, read and written here as Drive files.
 *
 * The access token comes from Google Identity's AuthorizationClient (modules/keylo-sync) each time
 * it's needed, and stays in memory. Only the folder's id and name are saved.
 *
 * Scope: https://www.googleapis.com/auth/drive. The narrower drive.file scope only reaches files
 * this app created (or was handed one at a time by a picker); the sync folder's files are created by
 * Keylo on your computers, so Keylo here couldn't even see them.
 */
import KeyloSync from '../../modules/keylo-sync';
import { DRIVE_NOT_CONFIGURED, driveConfigured } from './config';
import type { CloudFile, CloudFolder } from './folder';

const API = 'https://www.googleapis.com/drive/v3';
const UPLOAD = 'https://www.googleapis.com/upload/drive/v3';
const FOLDER_TYPE = 'application/vnd.google-apps.folder';
const ALL_DRIVES = 'supportsAllDrives=true&includeItemsFromAllDrives=true';
const FILE_FIELDS = 'id,name,mimeType,size,version,modifiedTime';

/** A Drive failure with a code the screen can act on. */
export class DriveError extends Error {
  constructor(
    readonly code: 'E_DRIVE_SIGN_IN' | 'E_DRIVE_NOT_CONFIGURED' | 'E_DRIVE_CANCELED' | 'E_DRIVE_OFFLINE' | 'E_DRIVE_FAILED',
    message: string,
  ) {
    super(message);
  }
}

/** Where the sync folder is in Drive. */
export interface DriveLocation {
  kind: 'google-drive';
  folderId: string;
  name: string;
  /** The shared drive it's in, if it's in one. */
  driveId?: string;
}

/** A Drive access token. `interactive`: may show Google's account chooser and consent screen. */
export async function driveToken(interactive: boolean): Promise<string> {
  if (!driveConfigured()) throw new DriveError('E_DRIVE_NOT_CONFIGURED', DRIVE_NOT_CONFIGURED);
  if (!KeyloSync.authorizeDrive) throw new DriveError('E_DRIVE_FAILED', 'Google Drive is only on Android here.');
  try {
    return await KeyloSync.authorizeDrive(interactive);
  } catch (e) {
    const code = ((e as { code?: string }).code ?? 'E_DRIVE_FAILED') as DriveError['code'];
    const raw = (e as Error)?.message ?? String(e);
    const message = code === 'E_DRIVE_NOT_CONFIGURED' ? `${DRIVE_NOT_CONFIGURED}\n\n(${raw})` : raw;
    throw new DriveError(code, message);
  }
}

interface DriveItem {
  id: string;
  name: string;
  mimeType: string;
  size?: string;
  version?: string;
  modifiedTime?: string;
}

function quote(s: string): string {
  return `'${s.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

/** An XMLHttpRequest (React Native's fetch can't send or receive raw bytes reliably). */
function xhr(method: string, url: string, token: string, opts: { body?: Uint8Array | string; contentType?: string; binary?: boolean } = {}): Promise<{ status: number; body: ArrayBuffer | string }> {
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest();
    x.open(method, url);
    x.setRequestHeader('Authorization', `Bearer ${token}`);
    if (opts.contentType) x.setRequestHeader('Content-Type', opts.contentType);
    x.responseType = opts.binary ? 'arraybuffer' : 'text';
    x.onload = () => resolve({ status: x.status, body: x.response });
    x.onerror = () => reject(new DriveError('E_DRIVE_OFFLINE', "Couldn't reach Google Drive. Check the connection."));
    x.ontimeout = x.onerror;
    x.timeout = 60_000;
    x.send((opts.body ?? null) as never);
  });
}

function ascii(s: string): Uint8Array {
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xff;
  return out;
}

/** The Drive API with a token from AuthorizationClient (asked again once if Drive refuses it). */
export class DriveApi {
  private token?: string;

  constructor(private interactive = false) {}

  private async call(method: string, url: string, opts: { body?: Uint8Array | string; contentType?: string; binary?: boolean } = {}) {
    for (let attempt = 0; ; attempt++) {
      this.token ??= await driveToken(this.interactive);
      const r = await xhr(method, url, this.token, opts);
      if (r.status === 401 && attempt === 0) {
        this.token = undefined;
        continue;
      }
      if (r.status === 401 || r.status === 403) {
        const detail = typeof r.body === 'string' ? r.body : '';
        if (/insufficient|scope/i.test(detail) || r.status === 401) {
          throw new DriveError('E_DRIVE_SIGN_IN', 'Keylo needs access to Google Drive again. Tap Reconnect in Settings → Sync.');
        }
      }
      return r;
    }
  }

  private async json<T>(method: string, url: string, body?: unknown): Promise<T> {
    const r = await this.call(method, url, body === undefined ? {} : { body: JSON.stringify(body), contentType: 'application/json; charset=UTF-8' });
    if (r.status < 200 || r.status >= 300) throw driveFailure(r.status, r.body);
    return JSON.parse(r.body as string) as T;
  }

  /** A file or folder's metadata; undefined when it's gone (or in the bin). */
  async item(id: string): Promise<(DriveItem & { trashed?: boolean }) | undefined> {
    const r = await this.call('GET', `${API}/files/${encodeURIComponent(id)}?fields=${FILE_FIELDS},trashed&supportsAllDrives=true`);
    if (r.status === 404) return undefined;
    if (r.status !== 200) throw driveFailure(r.status, r.body);
    const item = JSON.parse(r.body as string) as DriveItem & { trashed?: boolean };
    return item.trashed ? undefined : item;
  }

  /** What's directly in a folder (`what`: only folders, or only files, or a named item). */
  async children(parent: string, driveId: string | undefined, what: { folders?: boolean; files?: boolean; name?: string }): Promise<DriveItem[]> {
    const q = [`${quote(parent)} in parents`, 'trashed=false'];
    if (what.folders) q.push(`mimeType=${quote(FOLDER_TYPE)}`);
    if (what.files) q.push(`mimeType!=${quote(FOLDER_TYPE)}`);
    if (what.name !== undefined) q.push(`name=${quote(what.name)}`);
    const corpora = driveId ? `&corpora=drive&driveId=${encodeURIComponent(driveId)}` : '';
    const out: DriveItem[] = [];
    let page: string | undefined;
    do {
      const url = `${API}/files?q=${encodeURIComponent(q.join(' and '))}&fields=nextPageToken,files(${FILE_FIELDS})&pageSize=1000&orderBy=name&${ALL_DRIVES}${corpora}${page ? `&pageToken=${encodeURIComponent(page)}` : ''}`;
      const r = await this.json<{ files: DriveItem[]; nextPageToken?: string }>('GET', url);
      out.push(...r.files);
      page = r.nextPageToken;
    } while (page);
    return out;
  }

  async sharedDrives(): Promise<{ id: string; name: string }[]> {
    const out: { id: string; name: string }[] = [];
    let page: string | undefined;
    do {
      const r = await this.json<{ drives?: { id: string; name: string }[]; nextPageToken?: string }>(
        'GET',
        `${API}/drives?pageSize=100&fields=nextPageToken,drives(id,name)${page ? `&pageToken=${encodeURIComponent(page)}` : ''}`,
      );
      out.push(...(r.drives ?? []));
      page = r.nextPageToken;
    } while (page);
    return out;
  }

  async download(id: string): Promise<ArrayBuffer> {
    const r = await this.call('GET', `${API}/files/${encodeURIComponent(id)}?alt=media&supportsAllDrives=true`, { binary: true });
    if (r.status !== 200) throw driveFailure(r.status, '');
    return r.body as ArrayBuffer;
  }

  /** Creates (no `id`) or replaces a file's content, with a multipart upload. */
  async upload(id: string | undefined, metadata: Record<string, unknown>, data: ArrayBuffer): Promise<DriveItem> {
    const boundary = `keylo${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;
    const head = ascii(
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`,
    );
    const tail = ascii(`\r\n--${boundary}--\r\n`);
    const body = new Uint8Array(head.length + data.byteLength + tail.length);
    body.set(head, 0);
    body.set(new Uint8Array(data), head.length);
    body.set(tail, head.length + data.byteLength);
    const url = id
      ? `${UPLOAD}/files/${encodeURIComponent(id)}?uploadType=multipart&supportsAllDrives=true&fields=${FILE_FIELDS}`
      : `${UPLOAD}/files?uploadType=multipart&supportsAllDrives=true&fields=${FILE_FIELDS}`;
    const r = await this.call(id ? 'PATCH' : 'POST', url, { body, contentType: `multipart/related; boundary=${boundary}` });
    if (r.status !== 200) throw driveFailure(r.status, r.body);
    return JSON.parse(r.body as string) as DriveItem;
  }

  async makeFolder(parent: string, name: string): Promise<DriveItem> {
    return this.json<DriveItem>('POST', `${API}/files?supportsAllDrives=true&fields=${FILE_FIELDS}`, { name, mimeType: FOLDER_TYPE, parents: [parent] });
  }

  /** Moves a file to Drive's bin (recoverable; works where deleting outright needs more rights). */
  async trash(id: string): Promise<void> {
    await this.json('PATCH', `${API}/files/${encodeURIComponent(id)}?supportsAllDrives=true&fields=id`, { trashed: true });
  }
}

function driveFailure(status: number, body: unknown): DriveError {
  let reason = '';
  try {
    reason = (JSON.parse(body as string) as { error?: { message?: string } }).error?.message ?? '';
  } catch {
    // Not JSON.
  }
  if (status === 404) return new DriveError('E_DRIVE_FAILED', "Google Drive says the sync folder (or a file in it) isn't there any more.");
  if (status === 403 && /rate|quota/i.test(reason)) return new DriveError('E_DRIVE_FAILED', 'Google Drive is busy. Keylo will try again shortly.');
  return new DriveError('E_DRIVE_FAILED', `Google Drive refused (${status})${reason ? `: ${reason}` : ''}.`);
}

/** A sync folder in Google Drive. */
export class DriveFolder implements CloudFolder {
  readonly label: string;
  private ids = new Map<string, string>();

  constructor(
    private loc: DriveLocation,
    private api = new DriveApi(),
  ) {
    this.label = `Google Drive › ${loc.name}`;
  }

  private async dirId(dir: string, create: boolean): Promise<string | undefined> {
    if (!dir) return this.loc.folderId;
    const known = this.ids.get(`${dir}/`);
    if (known) return known;
    const found = (await this.api.children(this.loc.folderId, this.loc.driveId, { folders: true, name: dir }))[0];
    const id = found?.id ?? (create ? (await this.api.makeFolder(this.loc.folderId, dir)).id : undefined);
    if (id) this.ids.set(`${dir}/`, id);
    return id;
  }

  async list(dir: string): Promise<CloudFile[] | undefined> {
    if (!dir && !(await this.api.item(this.loc.folderId))) return undefined;
    const parent = await this.dirId(dir, false);
    if (!parent) return undefined;
    const items = await this.api.children(parent, this.loc.driveId, { files: true });
    // Drive allows two files with one name (two uploads racing): use the newest.
    items.sort((a, b) => (a.modifiedTime ?? '').localeCompare(b.modifiedTime ?? ''));
    const byName = new Map<string, DriveItem>();
    for (const item of items) byName.set(item.name, item);
    const out: CloudFile[] = [];
    for (const item of byName.values()) {
      this.ids.set(dir ? `${dir}/${item.name}` : item.name, item.id);
      out.push({ name: item.name, version: `${item.version ?? ''}:${item.modifiedTime ?? ''}`, size: Number(item.size ?? 0) });
    }
    return out;
  }

  private async fileId(path: string): Promise<string | undefined> {
    const known = this.ids.get(path);
    if (known) return known;
    const slash = path.lastIndexOf('/');
    const parent = await this.dirId(slash < 0 ? '' : path.slice(0, slash), false);
    if (!parent) return undefined;
    const found = (await this.api.children(parent, this.loc.driveId, { files: true, name: path.slice(slash + 1) })).pop();
    if (found) this.ids.set(path, found.id);
    return found?.id;
  }

  async read(path: string): Promise<ArrayBuffer | undefined> {
    const id = await this.fileId(path);
    return id ? this.api.download(id) : undefined;
  }

  async write(path: string, data: ArrayBuffer): Promise<string> {
    const slash = path.lastIndexOf('/');
    const name = path.slice(slash + 1);
    const id = await this.fileId(path);
    let item: DriveItem;
    if (id) {
      item = await this.api.upload(id, {}, data);
    } else {
      const parent = await this.dirId(slash < 0 ? '' : path.slice(0, slash), true);
      item = await this.api.upload(undefined, { name, parents: [parent] }, data);
      this.ids.set(path, item.id);
    }
    return `${item.version ?? ''}:${item.modifiedTime ?? ''}`;
  }

  async remove(path: string): Promise<void> {
    const id = await this.fileId(path);
    if (id) await this.api.trash(id);
    this.ids.delete(path);
  }

  async createDir(dir: string): Promise<void> {
    await this.dirId(dir, true);
  }
}

/** One level of the folder browser. */
export interface DriveListing {
  folders: { id: string; name: string }[];
  /** This folder holds a Keylo sync vault (keylo-sync.json). */
  isSyncFolder: boolean;
}

/** What's in a Drive folder, for choosing the sync folder. */
export async function browseDrive(api: DriveApi, folderId: string, driveId?: string): Promise<DriveListing> {
  const [folders, vault] = await Promise.all([
    api.children(folderId, driveId, { folders: true }),
    api.children(folderId, driveId, { files: true, name: 'keylo-sync.json' }),
  ]);
  return { folders: folders.map((f) => ({ id: f.id, name: f.name })), isSyncFolder: vault.length > 0 };
}
