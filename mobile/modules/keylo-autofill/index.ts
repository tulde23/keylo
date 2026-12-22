import { requireOptionalNativeModule } from 'expo-modules-core';

/** What Keylo's fill screen was opened for (Android). */
export interface AutofillRequest {
  /**
   * "fill": pick a login for a form; "save": keep the login the person just used; "card": pick a
   * card for a payment form. Passkeys (Android
   * 14+): "passkey-create" makes one for a sign-up, "passkey-get" signs in with `name`. "export":
   * another password manager (`appLabel`) asks to bring in Keylo's logins. "profile": pick a Web
   * profile for a contact or address form in an app Keylo can't vouch for. "code": fill a one-time
   * code field (a sign-in's second step) with a login's current code.
   */
  mode: 'fill' | 'save' | 'card' | 'passkey-create' | 'passkey-get' | 'export' | 'profile' | 'code';
  /** The app asking (a browser, for a website). */
  packageName: string;
  /** The website: only from a browser Keylo verified (on Android's trusted list, with its certificate). */
  webDomain?: string | null;
  /** The page's scheme ("http" or "https") as the browser reported it; null when unknown. */
  webScheme?: string | null;
  /**
   * "save": the address to save the login under: "http://host" for an http page (a router on your
   * network), else the host (saved as https). Android never gives the page's port.
   */
  pageAddress?: string | null;
  /** An app (not a verified browser): the SHA-256 of its signing certificate, base64url. */
  appCert?: string | null;
  /** The app's name, for people. */
  appLabel: string;
  hasUsername: boolean;
  hasPassword: boolean;
  /** "save": what the person typed. */
  username?: string | null;
  password?: string | null;
  /** "fill" and "code": the login the person tapped in the suggestions under the form, to fill without a list. */
  name?: string | null;
  /** Passkeys: the website's request, WebAuthn options as JSON. */
  passkeyRequest?: string | null;
  /** Passkeys: "https://site" from a trusted browser, or the app's "android:apk-key-hash:…". */
  origin?: string | null;
  /** Passkeys from a browser: its client data hash, base64url. */
  clientDataHash?: string | null;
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
  /** Android: ends the autofill session on Keylo's screen without saving (no "save password?" offer). */
  cancelSession?(): boolean;
  /** False when there's no screen to open (iOS 16): say where the setting is instead. */
  openSettings(): boolean;
  /**
   * Android: Chrome's own autofill setting. Chrome (135+) fills with its own password manager until
   * "Autofill using another service" is chosen in Chrome, whatever service Android has. "off" when an
   * installed Chrome has it off; null without a Chrome that can say. Not on iOS.
   */
  chromeAutofill?(): 'on' | 'off' | null;
  /** Android: opens Chrome's autofill settings. False if it can't. */
  openChromeAutofill?(): boolean;
  request(): AutofillRequest | null;
  /**
   * Android: the index of logins the suggestions name while Keylo is locked (Vault.autofillIndex as
   * JSON, no passwords), kept encrypted with a device key. Ignored when showsMatches() is false.
   */
  setIndex(json: string): boolean;
  clearIndex(): boolean;
  /** Android: the passkeys the system offers while Keylo is locked (Vault.passkeyEntries as JSON). */
  setPasskeys(json: string): boolean;
  clearPasskeys(): boolean;
  /** Whether the suggestions under a form name the matching logins (Android; off on iOS). */
  showsMatches(): boolean;
  setShowsMatches(show: boolean): boolean;
  fill(title: string, username: string | null, password: string | null): boolean;
  /** "code": fills the one-time code field with `code` and closes. */
  fillCode?(title: string, code: string): boolean;
  /** "profile": the Web profiles to choose from (from the autofill index; names, not values). */
  profiles?(): { name: string; title: string; detail: string }[];
  /** "profile": fills the form with the profile `name` and closes. */
  fillProfile?(name: string): boolean;
  /** Fills a payment form: the expiry as "MM" and "YYYY", written to suit each field. */
  fillCard(title: string, number: string, name: string | null, month: string | null, year: string | null, code: string | null): boolean;
  done(): boolean;
  /** Passkeys: the reply to a sign-up or sign-in, as WebAuthn JSON; or why it failed. */
  passkeyCreated(responseJson: string): boolean;
  passkeySigned(responseJson: string): boolean;
  passkeyFailed(message: string): boolean;
  cancel(): boolean;
  /** "export": hands the other app Keylo's logins (Vault.exchangeExport's CXF JSON) and closes. */
  exportSend?(json: string): boolean;
  /**
   * Moving between password managers. Android: lists Keylo as an app others can bring logins in
   * from (false where the phone can't). iOS 26+: nothing to register.
   */
  registerExport?(): Promise<boolean>;
  /**
   * Brings in logins from another password manager as CXF JSON (Android: the person picks the
   * app; iOS 26: from the token iOS handed Keylo). Null when canceled.
   */
  importFromApp?(): Promise<string | null>;
  /** iOS 26+: whether another app handed Keylo logins to bring in (it opened Keylo to do so). */
  hasPendingImport?(): boolean;
  addListener?(event: 'onImportRequest', listener: () => void): { remove(): void };
  /** iOS 26+: sends Keylo's logins (CXF JSON) to a password manager the person picks. False when canceled. */
  exportToApp?(json: string): Promise<boolean>;
  /**
   * Android: whether Google Play has a newer Keylo, asked through the Play Store app. Null when
   * Play can't say (Keylo wasn't installed from Play, or the phone has no Play Store).
   */
  updateInfo?(): Promise<{ available: boolean; versionCode: number } | null>;
  /** Android: opens Google Play's update screen for Keylo. False when it can't. */
  startUpdate?(): Promise<boolean>;
}

export default requireOptionalNativeModule<KeyloAutofillNative>('KeyloAutofill');
