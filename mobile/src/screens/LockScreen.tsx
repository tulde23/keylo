import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AppState, Linking, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { VaultProblem, type VaultStatus } from 'keylo-rn';
import { SafeAreaView } from 'react-native-safe-area-context';

import { KeyloMark, SPLASH_MARK_SIZE } from '../brand/KeyloMark';
import { useIntro } from '../brand/Intro';
import { showAlert } from '../Dialog';
import { biometricsOnly, errorText, getVault, hasScreenLock, openScreenLockSettings, screenLockHelp, startNewVault, unlockVault, whenActive } from '../keylo';
import { takeLockedByHand, useSession } from '../session';
import { useDeviceWords } from '../deviceWords';
import { useTheme } from '../theme';
import { Button } from '../ui';

/** The cold-start intro's mark lifts and shrinks onto this one: 0.55 of its 120 pt. */
const MARK_SIZE = SPLASH_MARK_SIZE * 0.55;

const PROTECTION: Record<string, string> = {
  'android-keystore': "Its key is held in this device's security chip.",
  'ios-secure-enclave': "Its key is held in this device's security chip.",
  'ios-keychain': 'Its key is held on this device, behind your passcode.',
};

/** What happened, in plain words, for each way a vault can be lost. */
const PROBLEM: Record<VaultProblem, { title: string; body: string }> = {
  [VaultProblem.Missing]: {
    title: 'Your vault is missing',
    body: "Keylo's vault on this device is gone. It was here before, so Keylo won't quietly start an empty one in its place.",
  },
  [VaultProblem.Damaged]: {
    title: 'Your vault is damaged',
    body: "Keylo's vault on this device is damaged and can't be opened. Keylo won't replace it on its own.",
  },
  [VaultProblem.Untrusted]: {
    title: "Your vault isn't trusted",
    body: "Keylo's vault on this device was changed outside Keylo, so Keylo won't open it.",
  },
  [VaultProblem.KeyMissing]: {
    title: "This device's key is gone",
    body: Platform.OS === 'ios'
      ? "The key that opens Keylo's vault is gone from this device. This happens when the passcode is turned off, or with Require biometrics on, when Face ID or Touch ID changes."
      : "The key that opens Keylo's vault no longer works. This happens when the screen lock is removed, or with Require biometrics on, when a fingerprint or face is added.",
  },
};

const TROUBLESHOOTING = 'https://keylo.dev/docs/reference/troubleshooting/#when-the-vault-cant-open';

type Recovery = 'sync' | 'backup' | 'new';

export default function LockScreen() {
  const t = useTheme();
  const session = useSession();
  const [status, setStatus] = useState<VaultStatus>(() => getVault().status());
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  // No screen lock: say so up front, with the way to set one, and look again on coming back.
  const [locked, setLocked] = useState(hasScreenLock);
  const tried = useRef(false);
  // Locked with Lock now: wait for a tap on Unlock, until Keylo has been away and comes back.
  const [waitForTap, setWaitForTap] = useState(takeLockedByHand);
  const words = useDeviceWords();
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
      if (s === 'background') setWaitForTap(false);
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
    // A vault that couldn't open (changed outside Keylo, the key gone) shows the ways back.
    const now = getVault().status();
    if (now.problem !== undefined) {
      setStatus(now);
      return;
    }
    if (r.needsScreenLock) setLocked(false);
    else if (!r.canceled) setError(r.message);
  }, [session, status.exists]);

  // A new vault in place of the lost one, then where the secrets come back from.
  const [recovering, setRecovering] = useState<Recovery>();
  const recover = useCallback(async (how: Recovery) => {
    setError(undefined);
    setRecovering(how);
    try {
      startNewVault(status.problem);
    } catch (e) {
      setRecovering(undefined);
      setError(errorText(e));
      return;
    }
    setStatus(getVault().status());
    await whenActive();
    const r = await unlockVault('Set up Keylo on this device');
    setRecovering(undefined);
    if (r.ok) {
      session.markUnlocked(how === 'new', how === 'sync' ? 'Sync' : how === 'backup' ? 'Backup' : undefined);
      return;
    }
    if (r.needsScreenLock) setLocked(false);
    else if (!r.canceled) setError(r.message);
  }, [session, status.problem]);
  const confirmRecover = useCallback((how: Recovery) => {
    const what = how === 'sync'
      ? 'Keylo starts a new vault on this device and brings your secrets back with sync.'
      : how === 'backup'
        ? 'Keylo starts a new vault on this device, then you choose the backup file to restore.'
        : 'Keylo starts a new, empty vault on this device.';
    showAlert('Start a new vault?', `${what} The old vault file is kept aside, not deleted.`, [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Continue', style: how === 'new' ? 'destructive' : 'default', onPress: () => void recover(how) },
    ]);
  }, [recover]);

  // An existing vault asks at once, as a password manager should: as soon as the cold-start intro
  // has finished or been skipped, never during it, and only once Keylo is in front.
  useEffect(() => {
    if (status.exists && status.problem === undefined && locked && intro.done && active && !waitForTap && !tried.current) {
      tried.current = true;
      void unlock();
    }
  }, [status.exists, status.problem, locked, intro.done, active, waitForTap, unlock]);

  // Tell the intro where this mark is, so its lift lands on it.
  const { setLandingMark } = intro;
  const onMarkLayout = useCallback(() => {
    mark.current?.measureInWindow((x, y, width, height) => setLandingMark({ x, y, width, height }));
  }, [setLandingMark]);
  useEffect(() => () => setLandingMark(undefined), [setLandingMark]);

  const problem = status.problem !== undefined ? PROBLEM[status.problem] : undefined;
  if (problem) {
    return (
      <SafeAreaView style={[styles.root, { backgroundColor: t.bg }]}>
        <ScrollView contentContainerStyle={styles.recovery}>
          <View ref={mark} style={styles.logo} onLayout={onMarkLayout} accessibilityElementsHidden importantForAccessibility="no-hide-descendants">
            <KeyloMark size={MARK_SIZE} />
          </View>
          <Text style={[styles.heading, { color: t.text }]} accessibilityRole="header">{problem.title}</Text>
          <Text style={[styles.body, { color: t.muted }]}>{problem.body}</Text>
          <Text style={[styles.body, { color: t.muted }]}>
            If you sync or kept a backup, you can get your secrets back. Whatever you choose, the old file is kept aside, never deleted.
          </Text>
          {!locked && (
            <Text style={[styles.error, { color: t.danger }]} accessibilityLiveRegion="polite">{screenLockHelp()}</Text>
          )}
          {!!error && (
            <Text style={[styles.error, { color: t.danger }]} accessibilityLiveRegion="polite">{error}</Text>
          )}
          <View style={styles.choices}>
            <Button testID="recover-sync" title="Restore from sync" icon="sync" busy={recovering === 'sync'} onPress={() => confirmRecover('sync')} />
            <Text style={[styles.note, { color: t.muted }]}>
              {status.syncs
                ? 'This device synced before: its next sync brings everything back from your other devices.'
                : 'Join sync again with a code from Keylo on your computer.'}
            </Text>
            <Button testID="recover-backup" kind="secondary" title="Restore from a backup file" icon="backup" busy={recovering === 'backup'} onPress={() => confirmRecover('backup')} />
            <Button testID="recover-new" kind="danger" title="Start a new vault" icon="add" busy={recovering === 'new'} onPress={() => confirmRecover('new')} />
            <Pressable accessibilityRole="link" hitSlop={8} onPress={() => void Linking.openURL(TROUBLESHOOTING)}>
              <Text style={[styles.link, { color: t.accent }]}>What happened, and what to do</Text>
            </Pressable>
          </View>
        </ScrollView>
      </SafeAreaView>
    );
  }

  const how = biometricsOnly() ? words.biometric : words.unlock;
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
            {screenLockHelp()}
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
        ) : !locked ? (
          // iOS has no link to its passcode settings: the steps are above; this looks again.
          <Button testID="screen-lock-check" title="Check again" icon="sync" onPress={() => setLocked(hasScreenLock())} />
        ) : (
          <Button testID="unlock" title={status.exists ? 'Unlock' : 'Create my vault'} icon={words.icon} onPress={unlock} busy={busy} retryWhileBusy />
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
  recovery: { flexGrow: 1, alignItems: 'center', justifyContent: 'center', gap: 12, paddingVertical: 24 },
  heading: { fontSize: 24, fontWeight: '700', textAlign: 'center' },
  choices: { gap: 12, width: '100%', maxWidth: 480, marginTop: 12 },
  link: { fontSize: 15, textAlign: 'center', marginTop: 4 },
});
