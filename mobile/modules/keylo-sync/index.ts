import { requireNativeModule } from 'expo-modules-core';

/** A file in the sync folder, as the iOS module lists it. */
export interface NativeFolderFile {
  name: string;
  version: string;
  size: number;
}

export interface PickedFolder {
  /** A security-scoped bookmark to the folder, base64. */
  bookmark: string;
  name: string;
}

/**
 * Keylo's sync folder, natively. Android: an access token for Google Drive (Google Identity's
 * AuthorizationClient). iOS: a folder picked in the Files app, reached through a security-scoped
 * bookmark with coordinated reads and writes. Byte strings are base64.
 */
interface KeyloSyncNative {
  // Android
  /** A Drive access token. `interactive`: may show Google's sign-in and consent. Errors: E_DRIVE_SIGN_IN, E_DRIVE_NOT_CONFIGURED, E_DRIVE_CANCELED, E_DRIVE_OFFLINE, E_DRIVE_FAILED. */
  authorizeDrive?(interactive: boolean): Promise<string>;

  // iOS
  pickFolder?(): Promise<PickedFolder>;
  resolveFolder?(bookmark: string): Promise<PickedFolder>;
  list?(bookmark: string, dir: string, waitSeconds: number): Promise<NativeFolderFile[]>;
  read?(bookmark: string, path: string): Promise<string | null>;
  write?(bookmark: string, path: string, base64: string): Promise<void>;
  remove?(bookmark: string, path: string): Promise<boolean>;
  createDir?(bookmark: string, dir: string): Promise<void>;
}

export default requireNativeModule<KeyloSyncNative>('KeyloSync');
