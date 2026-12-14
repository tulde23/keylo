import { requireNativeModule } from 'expo-modules-core';

/**
 * Keylo's native side: the phone's hardware key (Android Keystore / iOS Secure Enclave or Keychain)
 * and a clipboard that keeps copied values local and short-lived. Byte strings are base64.
 */
interface KeyloKeysNative {
  /** "android-keystore", "ios-secure-enclave" or "ios-keychain". */
  kind(): string;
  /** Keylo's private data folder (out of backups). */
  dataDir(): string;
  /** Whether the phone has a screen lock / passcode (the key needs one). */
  isDeviceSecure(): boolean;
  /** Encrypts with the hardware key, making it the first time. Throws E_KEY_UNAVAILABLE / E_KEY_FAILED. */
  wrap(plainBase64: string): string;
  /** Decrypts with the hardware key. Needs a recent authentication. */
  unwrap(wrappedBase64: string): string;
  /**
   * iOS only: asks for Face ID / Touch ID / the passcode and keeps the session for the unwrap.
   * `biometricsOnly`: Face ID or Touch ID only (null: as the key is guarded).
   */
  authenticate?(reason: string, biometricsOnly: boolean | null): Promise<boolean>;
  /** iOS only: drops the authenticated session. */
  endSession?(): void;
  /** Whether the key opens only with a biometric, not the passcode / screen lock. Optional: an older native build lacks it. */
  biometricsOnly?(): boolean;
  /**
   * Starts changing that: makes a new key guarded the new way, which `wrap` uses (and `unwrap` falls
   * back to) until `commitKey` or `abortKey`. Call right after a biometrics-only authenticate.
   */
  prepareKey?(biometricsOnly: boolean): boolean;
  /** The vault's keys are wrapped under the new key: use it, delete the old one. */
  commitKey?(): boolean;
  /** The change failed: delete the new key, keep the old one. */
  abortKey?(): boolean;
  /**
   * Deletes the key in use (and any pending one) so the next wrap makes a fresh key: only when a new
   * vault replaces one whose key is gone (an invalidated Android key otherwise blocks it). Optional:
   * an older native build lacks it.
   */
  resetKey?(): boolean;
  /** Copies a secret: sensitive / local-only, cleared after `seconds` if unchanged. */
  copySecret(text: string, seconds: number): boolean;
  /** Clears the clipboard if it still holds Keylo's last copy. */
  clearClipboardIfOurs(): boolean;
  /**
   * Keylo went to the background: fire onLockDue after `seconds`, even if the app is never reopened
   * (Android: a timer and an alarm; iOS: background time, and at the latest just before iOS
   * suspends the app). Optional: an older native build lacks it.
   */
  scheduleLock?(seconds: number): boolean;
  /** Back in front: cancel the scheduled lock. */
  cancelLock?(): boolean;
  addListener?(event: 'onLockDue', listener: () => void): { remove(): void };
}

export default requireNativeModule<KeyloKeysNative>('KeyloKeys');
