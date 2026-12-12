import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AppState, Platform, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

import { KeyloMark, SPLASH_MARK_SIZE } from '../brand/KeyloMark';
import { useIntro } from '../brand/Intro';
import { biometricsOnly, getVault, hasScreenLock, openScreenLockSettings, SCREEN_LOCK_HELP, unlockVault, whenActive } from '../keylo';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button } from '../ui';

/** The cold-start intro's mark lifts and shrinks onto this one: 0.55 of its 120 pt. */
const MARK_SIZE = SPLASH_MARK_SIZE * 0.55;

const PROTECTION: Record<string, string> = {
  'android-keystore': "Its key is held in this device's secure hardware (Android Keystore).",
  'ios-secure-enclave': "Its key is held in this device's Secure Enclave.",
  'ios-keychain': "Its key is held in this device's Keychain, behind your passcode.",
};

export default function LockScreen() {
  const t = useTheme();
  const session = useSession();
  const [status] = useState(() => getVault().status());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  // No screen lock: say so up front, with the way to set one, and look again on coming back.
  const [locked, setLocked] = useState(hasScreenLock);
  const tried = useRef(false);
  // Android can only show its prompt while Keylo is in front: this screen may appear while Keylo is in
  // the background (it locked on the way out), or before Android has brought it back after closing it.
  const [active, setActive] = useState(AppState.currentState === 'active');
  // The latest unlock attempt: an earlier one that answers late doesn't change the screen.
  const attempt = useRef(0);
  const intro = useIntro();
  const mark = useRef<View>(null);

  useEffect(() => {
    const sub = AppState.addEventListener('change', (s) => {
      setActive(s === 'active');
      if (s === 'active') {
        const now = hasScreenLock();
        setLocked(now);
        if (now) setError(undefined);
      }
    });
    // In case it changed before the listener was in place.
    setActive(AppState.currentState === 'active');
    return () => sub.remove();
  }, []);

  // A tap while it spins asks again: the prompt it waits for may never have shown.
  const unlock = useCallback(async () => {
    const mine = ++attempt.current;
    setBusy(true);
    setError(undefined);
    await whenActive();
    const r = await unlockVault(status.exists ? 'Unlock Keylo' : 'Set up Keylo on this device');
    if (r.ok) {
      setBusy(false);
      session.markUnlocked(!status.exists);
      return;
    }
    if (mine !== attempt.current) return;
    setBusy(false);
    if (r.needsScreenLock) setLocked(false);
    else if (!r.canceled) setError(r.message);
  }, [session, status.exists]);

  // An existing vault asks at once, as a password manager should: as soon as the cold-start intro
  // has finished or been skipped, never during it, and only once Keylo is in front.
  useEffect(() => {
    if (status.exists && locked && intro.done && active && !tried.current) {
      tried.current = true;
      void unlock();
    }
  }, [status.exists, locked, intro.done, active, unlock]);

  // Tell the intro where this mark is, so its lift lands on it.
  const { setLandingMark } = intro;
  const onMarkLayout = useCallback(() => {
    mark.current?.measureInWindow((x, y, width, height) => setLandingMark({ x, y, width, height }));
  }, [setLandingMark]);
  useEffect(() => () => setLandingMark(undefined), [setLandingMark]);

  const how = biometricsOnly()
    ? Platform.OS === 'ios' ? 'Face ID or Touch ID' : 'your fingerprint or face'
    : Platform.OS === 'ios' ? 'Face ID or your passcode' : 'your fingerprint or screen lock';
  return (
    <SafeAreaView style={[styles.root, { backgroundColor: t.bg }]}>
      <View style={styles.center}>
        <View ref={mark} style={styles.logo} onLayout={onMarkLayout} accessibilityElementsHidden importantForAccessibility="no-hide-descendants">
          <KeyloMark size={MARK_SIZE} />
        </View>
        <Text style={[styles.title, { color: t.text }]}>Keylo</Text>
        <Text style={[styles.body, { color: t.muted }]}>
          {status.exists
            ? `Locked. Unlock with ${how}.`
            : `Keep your passwords, keys and one-time codes on this device, unlocked with ${how}.`}
        </Text>
        {!locked && (
          <Text style={[styles.error, { color: t.danger }]} accessibilityLiveRegion="polite">
            {SCREEN_LOCK_HELP}
          </Text>
        )}
        {locked && !!error && (
          <Text style={[styles.error, { color: t.danger }]} accessibilityLiveRegion="polite">
            {error}
          </Text>
        )}
      </View>
      <View style={styles.bottom}>
        {!locked && Platform.OS === 'android' ? (
          <Button testID="screen-lock" title="Set a screen lock" icon="lock" onPress={() => void openScreenLockSettings()} />
        ) : (
          <Button testID="unlock" title={status.exists ? 'Unlock' : 'Create my vault'} icon="fingerprint" onPress={unlock} busy={busy} retryWhileBusy />
        )}
        <Text style={[styles.note, { color: t.muted }]}>{PROTECTION[status.protection] ?? ''}</Text>
      </View>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, paddingHorizontal: 24 },
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 12 },
  logo: { width: MARK_SIZE, height: MARK_SIZE, marginBottom: 8 },
  title: { fontSize: 32, fontWeight: '700' },
  body: { fontSize: 16, textAlign: 'center', lineHeight: 22, maxWidth: 320 },
  error: { fontSize: 15, textAlign: 'center', marginTop: 8, maxWidth: 320 },
  // On an iPad, the button keeps a phone-like width instead of stretching across the screen.
  bottom: { paddingBottom: 16, gap: 12, width: '100%', maxWidth: 480, alignSelf: 'center' },
  note: { fontSize: 13, textAlign: 'center' },
});
