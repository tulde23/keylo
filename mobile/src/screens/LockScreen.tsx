import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Platform, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

import { KeyloMark, SPLASH_MARK_SIZE } from '../brand/KeyloMark';
import { useIntro } from '../brand/Intro';
import { getVault, unlockVault } from '../keylo';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button } from '../ui';

/** The cold-start intro's mark lifts and shrinks onto this one: 0.55 of its 120 pt. */
const MARK_SIZE = SPLASH_MARK_SIZE * 0.55;

const PROTECTION: Record<string, string> = {
  'android-keystore': "Its key is held in this phone's secure hardware (Android Keystore).",
  'ios-secure-enclave': "Its key is held in this iPhone's Secure Enclave.",
  'ios-keychain': "Its key is held in this device's Keychain, behind your passcode.",
};

export default function LockScreen() {
  const t = useTheme();
  const session = useSession();
  const [status] = useState(() => getVault().status());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const tried = useRef(false);
  const intro = useIntro();
  const mark = useRef<View>(null);

  const unlock = useCallback(async () => {
    setBusy(true);
    setError(undefined);
    const r = await unlockVault(status.exists ? 'Unlock Keylo' : 'Set up Keylo on this phone');
    setBusy(false);
    if (r.ok) session.markUnlocked();
    else if (!r.canceled) setError(r.message);
  }, [session, status.exists]);

  // An existing vault asks at once, as a password manager should: as soon as the cold-start intro
  // has finished or been skipped, never during it.
  useEffect(() => {
    if (status.exists && intro.done && !tried.current) {
      tried.current = true;
      void unlock();
    }
  }, [status.exists, intro.done, unlock]);

  // Tell the intro where this mark is, so its lift lands on it.
  const { setLandingMark } = intro;
  const onMarkLayout = useCallback(() => {
    mark.current?.measureInWindow((x, y, width, height) => setLandingMark({ x, y, width, height }));
  }, [setLandingMark]);
  useEffect(() => () => setLandingMark(undefined), [setLandingMark]);

  const how = Platform.OS === 'ios' ? 'Face ID or your passcode' : 'your fingerprint or screen lock';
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
            : `Keep your passwords, keys and one-time codes on this phone, unlocked with ${how}.`}
        </Text>
        {!!error && (
          <Text style={[styles.error, { color: t.danger }]} accessibilityLiveRegion="polite">
            {error}
          </Text>
        )}
      </View>
      <View style={styles.bottom}>
        <Button testID="unlock" title={status.exists ? 'Unlock' : 'Create my vault'} icon="fingerprint" onPress={unlock} busy={busy} />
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
  bottom: { paddingBottom: 16, gap: 12 },
  note: { fontSize: 13, textAlign: 'center' },
});
