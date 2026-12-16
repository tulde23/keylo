/**
 * Icon pictures made on the phone, as on the desktop (app/src/iconImages.ts): a picture from the
 * phone's photos, the picture at an image address, or a website's own icon. Each is resized to fit
 * 128×128 (enlarged at most 2×, never cropped unless the person cropped it) and saved as a PNG; the
 * vault keeps it as an icon named "img…" that syncs to the other devices.
 *
 * The two downloads go through the Rust core (https only, public addresses only, small limits), only
 * when the person asks for them.
 */
import { File, Paths } from 'expo-file-system';
import { ImageManipulator, SaveFormat } from 'expo-image-manipulator';
import * as ImagePicker from 'expo-image-picker';
import { fetchIconImage, siteIcon } from 'keylo-rn';

import { forget } from './files';
import { getVault } from './keylo';

const SIDE = 128;

/** Resizes the picture at `uri` (w×h) to fit SIDE, as a PNG, and saves it as an icon. Returns its name. */
async function save(uri: string, width: number, height: number): Promise<string> {
  const big = Math.max(width, height, 1);
  const target = Math.min(SIDE, big * 2);
  const ctx = ImageManipulator.manipulate(uri);
  if (big !== target) ctx.resize(width >= height ? { width: target } : { height: target });
  const image = await ctx.renderAsync();
  const png = await image.saveAsync({ format: SaveFormat.PNG, base64: true });
  forget(png.uri);
  if (!png.base64) throw new Error("That picture couldn't be read.");
  return getVault().saveIconImage(png.base64);
}

/** A picture from the phone's photos, cropped square by the person. Undefined if they cancel. */
export async function iconFromPhotos(): Promise<string | undefined> {
  const r = await ImagePicker.launchImageLibraryAsync({ mediaTypes: ['images'], allowsEditing: true, aspect: [1, 1], quality: 1, exif: false });
  if (r.canceled || !r.assets?.length) return undefined;
  const a = r.assets[0];
  try {
    return await save(a.uri, a.width, a.height);
  } finally {
    forget(a.uri);
  }
}

/** A downloaded picture (a data: URL from the core) saved as an icon. */
async function fromDataUrl(dataUrl: string): Promise<string> {
  const comma = dataUrl.indexOf(',');
  const ext = /^data:image\/([a-z+.-]+)/i.exec(dataUrl)?.[1]?.replace('x-icon', 'ico').replace('vnd.microsoft.icon', 'ico') ?? 'img';
  const bytes = Uint8Array.from(atob(dataUrl.slice(comma + 1)), (c) => c.charCodeAt(0));
  const file = new File(Paths.cache, `icon-${Date.now()}.${ext}`);
  file.write(bytes);
  try {
    const probe = await ImageManipulator.manipulate(file.uri).renderAsync();
    return await save(file.uri, probe.width, probe.height);
  } catch (e) {
    throw new Error(e instanceof Error && /couldn't|isn't|PNG/.test(e.message) ? e.message : "That picture couldn't be read. Try another.");
  } finally {
    forget(file.uri);
  }
}

/** The picture at an image address (https). */
export async function iconFromAddress(url: string): Promise<string> {
  return fromDataUrl(await fetchIconImage(url));
}

/** A website's own icon. Keylo contacts the site once, now. */
export async function iconFromSite(site: string): Promise<string> {
  return fromDataUrl(await siteIcon(site));
}

/** A website's host, for "Use the website's icon": "https://github.com/login" is "github.com". */
export function hostOf(address: string): string | undefined {
  const a = address.trim();
  if (!a) return undefined;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(a) ? a : `https://${a}`);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.hostname || undefined : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A folder's websites, for "Use the website's icon": the sites of the secrets in it and under it,
 * the most used first, then the hosts in its rules for agents, as the desktop offers.
 */
export function folderSites(folder: string, ruleHosts: string[] = []): string[] {
  const f = folder.toLowerCase();
  const counts = new Map<string, number>();
  try {
    for (const l of getVault().autofillIndex().logins) {
      const n = l.name.toLowerCase();
      if (!n.startsWith(`${f}/`)) continue;
      for (const h of l.hosts) counts.set(h, (counts.get(h) ?? 0) + 1);
    }
  } catch {
    // Locked or unreadable: just the rule hosts.
  }
  const fromSecrets = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([h]) => h);
  const fromRules = ruleHosts.map((r) => hostOf(r.split(/\s+/)[0].replace(/^\*\./, ''))).filter((h): h is string => !!h);
  return [...new Set([...fromSecrets, ...fromRules])].slice(0, 6);
}
