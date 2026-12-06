import { requireOptionalNativeModule } from 'expo-modules-core';

/** What Keylo's fill screen was opened for (Android). */
export interface AutofillRequest {
  /** "fill": pick a login for a form; "save": keep the login the person just used. */
  mode: 'fill' | 'save';
  /** The app asking (a browser, for a website). */
  packageName: string;
  /** The website, when it's a browser. */
  webDomain?: string | null;
  /** The app's name, for people. */
  appLabel: string;
  hasUsername: boolean;
  hasPassword: boolean;
  /** "save": what the person typed. */
  username?: string | null;
  password?: string | null;
}

/**
 * Autofill on Android: Keylo as the phone's autofill service (modules/keylo-autofill/android). On
 * iOS the module isn't there (AutoFill there is a separate extension), so this is null.
 */
interface KeyloAutofillNative {
  isSupported(): boolean;
  isEnabled(): boolean;
  openSettings(): boolean;
  request(): AutofillRequest | null;
  fill(title: string, username: string | null, password: string | null): boolean;
  done(): boolean;
  cancel(): boolean;
}

export default requireOptionalNativeModule<KeyloAutofillNative>('KeyloAutofill');
