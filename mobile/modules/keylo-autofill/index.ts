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
 * Autofill: on Android, Keylo as the phone's autofill service (modules/keylo-autofill/android); on
 * iOS, whether Keylo is turned on in AutoFill & Passwords (the filling there is the KeyloAutofill
 * extension, mobile/targets/autofill, so request/fill/done/cancel do nothing). Null in a build
 * without the module.
 */
interface KeyloAutofillNative {
  isSupported(): boolean;
  isEnabled(): boolean;
  /** False when there's no screen to open (iOS 16): say where the setting is instead. */
  openSettings(): boolean;
  request(): AutofillRequest | null;
  fill(title: string, username: string | null, password: string | null): boolean;
  done(): boolean;
  cancel(): boolean;
}

export default requireOptionalNativeModule<KeyloAutofillNative>('KeyloAutofill');
