/**
 * Files in and out of Keylo: a file the person picks (a backup, a CSV export) and a file Keylo makes for
 * them to keep (a backup), saved to a folder they pick on the phone or handed to the share sheet.
 */
import * as DocumentPicker from 'expo-document-picker';
import { Directory, File, Paths } from 'expo-file-system';
import * as Sharing from 'expo-sharing';
import { Platform } from 'react-native';

/** A file:// URI as the plain path the Rust core opens. */
export function pathOf(uri: string): string {
  return decodeURIComponent(uri.replace(/^file:\/\//, ''));
}

/** A file the person picks, copied into Keylo's cache (so the core can read it); undefined if they cancel. */
export async function pickFile(types: string[] = ['*/*']): Promise<{ path: string; name: string; uri: string } | undefined> {
  const r = await DocumentPicker.getDocumentAsync({ type: types, copyToCacheDirectory: true, multiple: false });
  if (r.canceled || !r.assets?.length) return undefined;
  const a = r.assets[0];
  return { path: pathOf(a.uri), name: a.name, uri: a.uri };
}

/** A new file in the cache, for Keylo to write before sharing it. */
export function cacheFile(name: string): { path: string; uri: string } {
  const f = new File(Paths.cache, name);
  if (f.exists) f.delete();
  return { path: pathOf(f.uri), uri: f.uri };
}

/** Removes a cached copy (a picked CSV holds passwords in the clear). */
export function forget(uri: string | undefined): void {
  if (!uri) return;
  try {
    const f = new File(uri);
    if (f.exists) f.delete();
  } catch {
    // Already gone, or not ours to remove.
  }
}

/** What saving to the phone is called here: iOS keeps files in its Files app. */
export const SAVE_TO_PHONE = Platform.OS === 'ios' ? 'Save to Files' : 'Save to this phone';

/**
 * Saves a copy of a file Keylo made into a folder the person picks on the phone (Android's folder
 * picker; on iOS, a folder in Files). The bytes are copied as they are. False if they cancel.
 */
export async function saveFile(uri: string, name: string, mimeType = 'application/octet-stream'): Promise<boolean> {
  let folder: Directory;
  try {
    folder = await Directory.pickDirectoryAsync();
  } catch (e) {
    if (/cancel/i.test(String((e as Error)?.message ?? e))) return false;
    throw e;
  }
  const out = folder.createFile(name, mimeType);
  out.write(new File(uri).bytesSync());
  return true;
}

/** Opens the share sheet for a file: save it to Files, Drive, a USB stick or another app. */
export async function shareFile(uri: string, title: string): Promise<void> {
  if (!(await Sharing.isAvailableAsync())) throw new Error("This device can't share files.");
  await Sharing.shareAsync(uri, { dialogTitle: title, mimeType: 'application/octet-stream', UTI: 'public.data' });
}
