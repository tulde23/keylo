/**
 * Words that depend on the device: "phone" or "tablet" (iPhone, iPad), and the way it unlocks
 * (Face ID, Touch ID, fingerprint, face), so copy never says "a touch" on a Face ID iPhone or "phone"
 * on a tablet. The biometric kind is read once from the system and cached; until it's known, the
 * words cover both ("Face ID or Touch ID").
 */
import * as LocalAuthentication from 'expo-local-authentication';
import { useEffect, useState } from 'react';
import { Dimensions, Platform } from 'react-native';

import type { IconName } from './ui';

export type Biometry = 'face' | 'finger' | 'both' | 'none' | 'unknown';

let known: Biometry = 'unknown';
let loading: Promise<Biometry> | undefined;

function loadBiometry(): Promise<Biometry> {
  loading ??= (async () => {
    try {
      const types = await LocalAuthentication.supportedAuthenticationTypesAsync();
      const face = types.includes(LocalAuthentication.AuthenticationType.FACIAL_RECOGNITION);
      const finger = types.includes(LocalAuthentication.AuthenticationType.FINGERPRINT);
      known = face && finger ? 'both' : face ? 'face' : finger ? 'finger' : 'none';
    } catch {
      known = 'unknown';
    }
    return known;
  })();
  return loading;
}

const isTablet = (): boolean => {
  if (Platform.OS === 'ios') return !!Platform.isPad;
  const { width, height } = Dimensions.get('screen');
  return Math.min(width, height) >= 600;
};

export interface DeviceWords {
  /** "phone" or "tablet"; "iPhone" or "iPad" on iOS. */
  device: string;
  /** How biometric unlock is named: "Face ID", "Touch ID", "your fingerprint", "your face"… */
  biometric: string;
  /** "passcode" on iOS, "screen lock" on Android. */
  lock: string;
  /** "Face ID or your passcode", "your fingerprint or screen lock"… */
  unlock: string;
  /** Where to set a passcode, on iOS: "Face ID & Passcode", "Touch ID & Passcode" or "Passcode". */
  passcodeSettings: string;
  /** The icon for unlocking: a face, a fingerprint or a lock. */
  icon: IconName;
}

export function deviceWords(b: Biometry = known): DeviceWords {
  const ios = Platform.OS === 'ios';
  const tablet = isTablet();
  const device = ios ? (tablet ? 'iPad' : 'iPhone') : tablet ? 'tablet' : 'phone';
  const biometric = ios
    ? b === 'face' ? 'Face ID' : b === 'finger' ? 'Touch ID' : 'Face ID or Touch ID'
    : b === 'face' ? 'your face' : b === 'finger' ? 'your fingerprint' : 'your fingerprint or face';
  const lock = ios ? 'passcode' : 'screen lock';
  const unlock = b === 'none' ? `your ${lock}` : `${biometric} or ${ios ? 'your passcode' : 'screen lock'}`;
  const passcodeSettings = !ios ? 'Security' : b === 'face' ? 'Face ID & Passcode' : b === 'finger' ? 'Touch ID & Passcode' : 'Face ID & Passcode (or Touch ID & Passcode)';
  const icon: IconName = b === 'face' ? 'scanFace' : b === 'none' ? 'lock' : ios && b !== 'finger' ? 'lock' : 'fingerprint';
  return { device, biometric, lock, unlock, passcodeSettings, icon };
}

/** The device's words, updated once the biometric kind is known. */
export function useDeviceWords(): DeviceWords {
  const [b, setB] = useState<Biometry>(known);
  useEffect(() => {
    if (known !== 'unknown') return;
    let live = true;
    void loadBiometry().then((v) => live && setB(v));
    return () => {
      live = false;
    };
  }, []);
  return deviceWords(b);
}

/** Starts reading the biometric kind early, so the first screen already has the right words. */
export function preloadDeviceWords(): Promise<DeviceWords> {
  return loadBiometry().then((b) => deviceWords(b));
}

/** Where Keylo is turned on for AutoFill in iOS's Settings app, by iOS version (it moved in iOS 18). */
export function iosAutofillPath(): string {
  const major = parseInt(String(Platform.Version), 10);
  return major >= 18 ? 'General → AutoFill & Passwords' : 'Passwords → Password Options';
}
