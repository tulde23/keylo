/**
 * Keylo's Rust core (keylo-ffi, through uniffi-bindgen-react-native) wired to this device's hardware
 * key (modules/keylo-keys). One vault per app run.
 */
import * as LocalAuthentication from 'expo-local-authentication';
import { AppState, Linking, Platform } from 'react-native';
import { KeyError, KeyloError, KeyloError_Tags, Vault, VaultProblem, type PlatformKeys } from 'keylo-rn';

import KeyloKeys from '../modules/keylo-keys';
import { deviceWords, preloadDeviceWords } from './deviceWords';

// --- base64 <-> ArrayBuffer (Hermes has atob/btoa)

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

/** A native error as the KeyError Rust expects. */
function keyError(e: unknown): Error {
  const code = (e as { code?: string })?.code;
  const message = nativeReason(e);
  if (code === 'E_KEY_CANCELED') return new KeyError.Canceled();
  if (code === 'E_KEY_UNAVAILABLE') return new KeyError.Unavailable({ message });
  return new KeyError.Failed({ message });
}

/** The hardware key, as keylo-ffi's PlatformKeys. Called by Rust, synchronously, while unlocking. */
class HardwareKeys implements PlatformKeys {
  kind(): string {
    return KeyloKeys.kind();
  }
  wrap(plain: ArrayBuffer): ArrayBuffer {
    try {
      return fromBase64(KeyloKeys.wrap(toBase64(plain)));
    } catch (e) {
      throw keyError(e);
    }
  }
  unwrap(wrapped: ArrayBuffer): ArrayBuffer {
    try {
      return fromBase64(KeyloKeys.unwrap(toBase64(wrapped)));
    } catch (e) {
      throw keyError(e);
    }
  }
}

let vault: Vault | undefined;

/** The vault (opened locked on first use). */
export function getVault(): Vault {
  if (!vault) vault = new Vault(KeyloKeys.dataDir(), new HardwareKeys());
  return vault;
}

/** `needsScreenLock`: the phone has no screen lock / passcode, which the key needs; offer the way to set one. */
export type AuthResult = { ok: true } | { ok: false; canceled: boolean; message: string; needsScreenLock?: boolean };

/** Whether the phone has the screen lock (Android) or passcode (iOS) Keylo's key needs. */
export function hasScreenLock(): boolean {
  return KeyloKeys.isDeviceSecure();
}

/**
 * Where to set one, in words: the system's Settings, not Keylo's (which is behind the lock). Names
 * the device (iPhone, iPad, phone, tablet) and, on iOS, the settings screen its biometrics put the
 * passcode on (Face ID & Passcode, Touch ID & Passcode).
 */
export function screenLockHelp(): string {
  const w = deviceWords();
  return Platform.OS === 'ios'
    ? `Keylo keeps its key behind your ${w.device}'s passcode. Set one in the Settings app → ${w.passcodeSettings}, then come back.`
    : `Keylo keeps its key behind your ${w.device}'s screen lock. Set a PIN, pattern or password in Android's Settings, then come back.`;
}
// Read the biometric kind early, so the words above are right by the time they're shown.
void preloadDeviceWords().catch(() => {});

/** @deprecated The words as they were when Keylo started; use screenLockHelp(), which knows the device's biometrics. */
export const SCREEN_LOCK_HELP = screenLockHelp();

/**
 * Opens the system screen to set a screen lock (Android; true when it opened). iOS offers no
 * public link to its passcode settings, so it has no button: screenLockHelp() says where.
 */
export async function openScreenLockSettings(): Promise<boolean> {
  if (Platform.OS !== 'android') return false;
  for (const action of ['android.app.action.SET_NEW_PASSWORD', 'android.settings.SECURITY_SETTINGS', 'android.settings.SETTINGS']) {
    try {
      await Linking.sendIntent(action);
      return true;
    } catch {
      // Not on this device (some makers rename their screens): try the next, more general one.
    }
  }
  return false;
}

/** Whether Keylo's key opens only with a fingerprint or face (Settings → Require biometrics). */
export function biometricsOnly(): boolean {
  return KeyloKeys.biometricsOnly?.() ?? false;
}

/**
 * Asks the person (fingerprint / face / screen lock), which is what lets the hardware key work for
 * the next few seconds. Android: BiometricPrompt, strong biometrics or the device credential. iOS:
 * LocalAuthentication in the native module, whose session the unwrap then uses. With Require
 * biometrics on (or `strict`), a fingerprint or face only: no passcode or screen lock.
 */
export async function authenticate(reason: string, strict?: boolean): Promise<AuthResult> {
  if (!hasScreenLock()) {
    return { ok: false, canceled: false, message: screenLockHelp(), needsScreenLock: true };
  }
  const onlyBiometrics = strict ?? biometricsOnly();
  if (Platform.OS === 'ios') {
    try {
      await KeyloKeys.authenticate!(reason, strict ?? null);
      return { ok: true };
    } catch (e) {
      const canceled = (e as { code?: string }).code === 'E_KEY_CANCELED';
      return { ok: false, canceled, message: (e as Error).message };
    }
  }
  const ask = () =>
    androidPrompt(() =>
      LocalAuthentication.authenticateAsync({
        promptMessage: reason,
        // Android's prompt doesn't name the app (iOS's does): say it's Keylo asking, unless the reason does.
        promptSubtitle: /keylo/i.test(reason) ? undefined : 'Keylo',
        cancelLabel: 'Cancel',
        biometricsSecurityLevel: 'strong',
        disableDeviceFallback: onlyBiometrics,
      }),
    );
  let r = await ask();
  // "app_cancel" right away: Android still counts an earlier prompt as open (one that never showed).
  // Clear it and ask once more.
  if (!r.success && r.error === 'app_cancel') {
    await clearStuckPrompt();
    r = await ask();
  }
  if (r.success) return { ok: true };
  const canceled = r.error === 'user_cancel' || r.error === 'system_cancel' || r.error === 'app_cancel';
  return { ok: false, canceled, message: r.warning ?? describeAuthError(r.error, onlyBiometrics) };
}

/**
 * Android's fingerprint / screen lock prompt can't show while Keylo isn't in front (when it was asked
 * for from the background, or Android closed and rebuilt Keylo's screen meanwhile). It then never
 * answers, and a button waiting on it would spin for good. So: a prompt asked for that hasn't
 * answered by the time Keylo has been away and come back is cancelled (it answers "canceled" and the
 * person can try again), and a new prompt first clears one that's still open.
 */
type Pending = { wentAway: boolean };
let pending: Pending | undefined;
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** How long a prompt that was really shown gets to answer after Keylo is back in front. */
const ANSWER_GRACE_MS = 800;

async function clearStuckPrompt(): Promise<void> {
  try {
    await LocalAuthentication.cancelAuthenticate();
  } catch {
    // Nothing was open.
  }
  // Android won't show a new prompt while the old one is still going away.
  await pause(300);
}

async function androidPrompt(run: () => Promise<LocalAuthentication.LocalAuthenticationResult>): Promise<LocalAuthentication.LocalAuthenticationResult> {
  if (pending) await clearStuckPrompt();
  const mine: Pending = { wentAway: AppState.currentState !== 'active' };
  pending = mine;
  try {
    return await run();
  } finally {
    if (pending === mine) pending = undefined;
  }
}

if (Platform.OS === 'android') {
  AppState.addEventListener('change', (state) => {
    const p = pending;
    if (!p) return;
    if (state !== 'active') {
      p.wentAway = true;
    } else if (p.wentAway) {
      setTimeout(() => {
        if (pending === p) void LocalAuthentication.cancelAuthenticate().catch(() => undefined);
      }, ANSWER_GRACE_MS);
    }
  });
}

/** Resolves when Keylo is in front (Android can't show its prompt otherwise). */
export function whenActive(): Promise<void> {
  if (AppState.currentState === 'active') return Promise.resolve();
  return new Promise((resolve) => {
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'active') {
        sub.remove();
        resolve();
      }
    });
  });
}

function describeAuthError(code: string, onlyBiometrics: boolean): string {
  switch (code) {
    case 'not_enrolled':
      return onlyBiometrics ? noBiometrics() : screenLockHelp();
    case 'passcode_not_set':
      return screenLockHelp();
    case 'lockout':
      return 'Too many attempts. Try again later.';
    default:
      return "Couldn't confirm it's you.";
  }
}

const noBiometrics = (): string =>
  Platform.OS === 'ios'
    ? `Set up ${deviceWords().biometric} in the Settings app first.`
    : `Add a fingerprint or face in Android’s Settings first. It has to be one your ${deviceWords().device} counts as strong.`;

/**
 * Whether Require biometrics can be turned on: a fingerprint or face is set up, of the strong kind
 * Android's key needs (Android 11 or later). Undefined when it can; else why not, in words.
 */
export async function biometricsProblem(): Promise<string | undefined> {
  if (Platform.OS === 'android' && Number(Platform.Version) < 30) return 'Requiring biometrics needs Android 11 or later.';
  if (!KeyloKeys.prepareKey) return 'Update Keylo to use this.';
  const [hardware, level] = await Promise.all([LocalAuthentication.hasHardwareAsync(), LocalAuthentication.getEnrolledLevelAsync()]);
  if (!hardware) return Platform.OS === 'ios' ? 'This device has no Face ID or Touch ID.' : `This ${deviceWords().device} has no fingerprint or face unlock.`;
  // iOS reports Face ID / Touch ID as "biometric" (BIOMETRIC_WEAK's value); both are strong there.
  const enough = Platform.OS === 'ios' ? LocalAuthentication.SecurityLevel.BIOMETRIC_WEAK : LocalAuthentication.SecurityLevel.BIOMETRIC_STRONG;
  if (level < enough) return noBiometrics();
  return undefined;
}

/**
 * Turns Require biometrics on or off. Asks for a fingerprint or face (whichever way it's going, both
 * the old and the new key accept that), makes a new hardware key guarded the new way, wraps Keylo's
 * keys again under it, and only then deletes the old key. On any failure the old key stays as it was.
 */
export async function setRequireBiometrics(on: boolean): Promise<AuthResult> {
  if (on) {
    const problem = await biometricsProblem();
    if (problem) return { ok: false, canceled: false, message: problem };
  }
  const auth = await authenticate(on ? 'Require your fingerprint or face for Keylo' : 'Let your passcode open Keylo too', true);
  if (!auth.ok) return auth;
  let prepared = false;
  try {
    KeyloKeys.prepareKey!(on);
    prepared = true;
    getVault().reprotectKey();
    KeyloKeys.commitKey!();
    return { ok: true };
  } catch (e) {
    if (prepared) KeyloKeys.abortKey?.();
    const message = KeyloError.instanceOf(e) ? errorText(e) : nativeReason(e);
    return { ok: false, canceled: false, message };
  } finally {
    KeyloKeys.endSession?.();
  }
}

/** Authenticates, then unlocks (making the vault the first time). */
let unlockedAt = 0;

/** When the vault was last unlocked in this app run, by the app or by the autofill fill screen. */
export function lastUnlockAt(): number {
  return unlockedAt;
}

/** When Keylo was last in use: left the screen, filled a form, or unlocked. Its lock time counts from here. */
let usedAt = 0;

export function markUsed(): void {
  usedAt = Date.now();
}

export function lastUsedAt(): number {
  return Math.max(usedAt, unlockedAt);
}

export async function unlockVault(reason: string): Promise<AuthResult> {
  const auth = await authenticate(reason);
  if (!auth.ok) return auth;
  try {
    getVault().unlock();
    unlockedAt = Date.now();
    return { ok: true };
  } catch (e) {
    return { ok: false, canceled: false, message: errorText(e) };
  } finally {
    KeyloKeys.endSession?.();
  }
}

/**
 * Starts a new vault in place of a missing or damaged one. The old file is kept aside (never
 * deleted), and a phone that synced is marked so its next sync brings everything back. When the
 * phone's key is gone or invalidated, that key is deleted first, so the new vault gets a fresh one.
 * Returns where the old file was kept. The next unlock makes the new vault.
 */
export function startNewVault(problem: VaultProblem | undefined): string | undefined {
  if (problem === VaultProblem.KeyMissing) KeyloKeys.resetKey?.();
  return getVault().startNewVault() ?? undefined;
}

export function lockVault(): void {
  getVault().lock();
  KeyloKeys.endSession?.();
}

/** Words for any error from the vault. */
/**
 * The reason a native call gave, without Expo's wrapping: on iOS a sync function's error reads
 * "FunctionCallException: Calling the 'wrap' function has failed (at …) → Caused by: KeyUnavailableException: <reason> (at …)".
 */
function nativeReason(e: unknown): string {
  const raw = (e as Error)?.message ?? String(e);
  const caused = raw.split('Caused by: ').pop() ?? raw;
  return caused.replace(/^\w+Exception: /, '').replace(/ \(at [^)]*\)\s*$/, '').trim() || raw;
}

export function errorText(e: unknown): string {
  if (KeyloError.instanceOf(e)) {
    const err = e as KeyloError;
    if (err.tag === KeyloError_Tags.Locked) return 'Keylo is locked.';
    return (err as unknown as { inner: { message: string } }).inner.message;
  }
  return (e as Error)?.message ?? String(e);
}

/**
 * Words for a failed "Choose an app" import, or undefined to say nothing. Backing out of Android's
 * app list (or the other app) comes back as a cancellation or an "unknown" error with no reason:
 * both are a change of mind, not a fault. Everything else is a plain sentence, never the exception.
 */
export function importFromAppErrorText(e: unknown): string | undefined {
  const raw = String((e as Error)?.message ?? e);
  if (/Cancel|UnknownError/i.test(raw)) return undefined;
  if (raw.includes('NoExportOption')) {
    return 'No app on this device can share its passwords with Keylo yet. Export them to a file from your old password manager, then choose the file below.';
  }
  return "Keylo couldn't bring in the logins from that app. Try again, or export them to a file and choose the file below.";
}

export function isLockedError(e: unknown): boolean {
  return KeyloError.instanceOf(e) && (e as KeyloError).tag === KeyloError_Tags.Locked;
}

/** Keylo went to the background: lock after `seconds` even if it's never reopened (`onDue` locks). */
export function scheduleBackgroundLock(seconds: number): void {
  KeyloKeys.scheduleLock?.(seconds);
}

export function cancelBackgroundLock(): void {
  KeyloKeys.cancelLock?.();
}

/** Calls `onDue` when a lock scheduled with scheduleBackgroundLock is due. */
export function onBackgroundLockDue(onDue: () => void): () => void {
  const sub = KeyloKeys.addListener?.('onLockDue', onDue);
  return () => sub?.remove();
}

/** Copies a value marked sensitive / local-only; cleared after `seconds` if it's still Keylo's. */
let clearDueAt = 0;

export function copySecret(text: string, seconds: number): void {
  KeyloKeys.copySecret(text, seconds);
  clearDueAt = seconds > 0 ? Date.now() + seconds * 1000 : 0;
}

/** For when the app returns: clear Keylo's copy if its timer ran out while in the background. */
export function clearClipboardIfDue(): void {
  if (clearDueAt && Date.now() >= clearDueAt) {
    KeyloKeys.clearClipboardIfOurs();
    clearDueAt = 0;
  }
}

const vaultListeners = new Set<() => void>();

/**
 * Something outside the app's screens changed the vault: the fill screen saved or updated a login.
 * It shares this JS runtime with the app, so the app's lists hear it and reload.
 */
export function vaultChangedElsewhere(): void {
  for (const l of vaultListeners) l();
}

export function onVaultChangedElsewhere(listener: () => void): () => void {
  vaultListeners.add(listener);
  return () => {
    vaultListeners.delete(listener);
  };
}
