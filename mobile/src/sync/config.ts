/**
 * Google Drive sign-in for this build (Android).
 *
 * There's no client secret in the app, and the app never sends this ID: Google recognises the app
 * by its package name (dev.keylo.app) and signing certificate's SHA-1, which must match an Android
 * OAuth client in the Google Cloud project that has the Drive API enabled. Put that Android client's
 * ID here once it exists: it records which client this build is registered with, and while it's the
 * placeholder the app says plainly that Google Drive isn't set up in this build instead of failing
 * at Google's sign-in.
 */
export const GOOGLE_ANDROID_CLIENT_ID = '986188634583-vmdomivnoe46f07lof9scfmtjk3sus04.apps.googleusercontent.com';

/** Whether Google Drive sign-in is set up in this build. */
export function driveConfigured(): boolean {
  return !GOOGLE_ANDROID_CLIENT_ID.startsWith('YOUR_') && GOOGLE_ANDROID_CLIENT_ID.endsWith('.apps.googleusercontent.com');
}

export const DRIVE_NOT_CONFIGURED =
  "Google Drive sign-in isn't set up in this build of Keylo yet (it needs the app's Google Cloud OAuth client). Sync still works on your computers; on this device it will work once a build with Google Drive set up is installed.";
