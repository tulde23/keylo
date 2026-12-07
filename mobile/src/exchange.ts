/**
 * Moving between password managers on the phone, with no file in between (FIDO Credential Exchange).
 * Android: Keylo lists itself as an app others can bring logins in from, and asks Android for another
 * app's logins. iOS 26+: another app's export sheet hands Keylo its logins, and Keylo sends its own
 * through iOS's sheet. Either way the data is CXF JSON, read and written by keylo-ffi.
 */
import { Platform } from 'react-native';

import KeyloAutofill from '../modules/keylo-autofill';
import { getVault } from './keylo';

/** iOS 26 or later, where iOS moves logins between apps. */
export const iosExchange = Platform.OS === 'ios' && parseInt(String(Platform.Version), 10) >= 26;

/** Whether Keylo can ask for another app's logins here (Android; on iOS the other app starts it). */
export const canImportFromApp = Platform.OS === 'android' && !!KeyloAutofill?.importFromApp;

/** Whether Keylo can send its logins to another app from here (iOS 26; on Android the other app asks). */
export const canExportToApp = iosExchange && !!KeyloAutofill?.exportToApp;

let registered = false;

/** Android: lists Keylo among the apps others can bring logins in from. Once per run, while unlocked. */
export function registerExport(): void {
  if (registered || Platform.OS !== 'android' || !KeyloAutofill?.registerExport) return;
  registered = true;
  KeyloAutofill.registerExport().catch(() => {
    registered = false;
  });
}

/** "120 logins, 3 passkeys and 5 notes". */
export function exportSummary(e: { logins: number; passkeys: number; notes: number }): string {
  const part = (n: number, one: string, many: string) => (n === 0 ? undefined : `${n} ${n === 1 ? one : many}`);
  const parts = [part(e.logins, 'login', 'logins'), part(e.passkeys, 'passkey', 'passkeys'), part(e.notes, 'note', 'notes')].filter(Boolean) as string[];
  if (parts.length === 0) return 'nothing';
  return parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}

/** Why some secrets stay behind: only logins, passkeys and notes move between apps. */
export function leftOutText(n: number): string | undefined {
  if (n === 0) return undefined;
  return `${n === 1 ? '1 other secret stays' : `${n} other secrets stay`} in Keylo: only logins, passkeys and notes move between apps.`;
}

/**
 * iOS 26: sends Keylo's logins to the app the person picks in iOS's sheet. Resolves to what was
 * sent, or undefined when they cancel.
 */
export async function exportToApp(): Promise<{ logins: number; passkeys: number; notes: number; leftOut: number } | undefined> {
  if (!KeyloAutofill?.exportToApp) return undefined;
  const e = getVault().exchangeExport();
  const sent = await KeyloAutofill.exportToApp(e.json);
  return sent ? { logins: e.logins, passkeys: e.passkeys, notes: e.notes, leftOut: e.leftOut } : undefined;
}
