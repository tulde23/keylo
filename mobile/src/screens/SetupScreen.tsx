/**
 * A short setup, shown once right after the vault is created (and again from Settings → Set up
 * Keylo again). Four steps, each with Not now, and Back to the step before. A row of stops across the
 * top (an icon each, as on the desktop) shows where you are:
 *
 * 1. Unlock with a touch: Keylo's key already takes a strong fingerprint or face as well as the
 *    screen lock, so this only makes sure the phone has one enrolled. Skipped when the phone has no
 *    such hardware.
 * 2. How careful Keylo should be: Relaxed or Balanced (when it locks, when copies clear). The stricter
 *    levels need biometrics only, so they're offered in Settings, after a backup.
 * 3. Fill passwords in other apps: opens the system's autofill setting, and shows whether Keylo is
 *    on when the person comes back. On Android, Chrome also has to be told to use it (its own
 *    "Autofill using another service" setting), so that's part of the step when Chrome has it off.
 *    Skipped where the phone can't autofill.
 * 4. Where your passwords are now: sync with Keylo on a computer, import from another password
 *    manager, or add the first one. Ends with a line about backups.
 *
 * Nothing here is required, and everything is in Settings afterwards.
 */
import { LEVELS, levelOf, Shield } from '../profile';
import { useNavigation, useRoute, type RouteProp } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import * as LocalAuthentication from 'expo-local-authentication';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AppState, Linking, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

import KeyloAutofill from '../../modules/keylo-autofill';
import { refreshAutofillIndex } from '../autofill/autofillIndex';
import { biometricsOnly, getVault } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Icon, type IconName } from '../ui';
import { showAlert } from '../Dialog';
import { useBack } from '../back';
import { iosAutofillPath, useDeviceWords } from '../deviceWords';

type Step = 'unlock' | 'profile' | 'autofill' | 'passwords';
type Bio = { hardware: boolean; enrolled: boolean; face: boolean };

const IOS = Platform.OS === 'ios';

/**
 * Setup left for the system's settings (to choose Keylo for AutoFill, or add a fingerprint), at this
 * step. Keylo may lock while it's away, and unlocking starts its screens afresh: then setup opens
 * again at that step instead of the list. Kept in memory only, so it ends with the app.
 */
let resume: { again: boolean; index: number } | undefined;

/** Whether setup was left part-way for the system's settings and should open again after unlocking. */
export function setupInProgress(): boolean {
  return resume !== undefined;
}

async function readBio(): Promise<Bio> {
  try {
    const [hardware, enrolled, types] = await Promise.all([
      LocalAuthentication.hasHardwareAsync(),
      LocalAuthentication.isEnrolledAsync(),
      LocalAuthentication.supportedAuthenticationTypesAsync(),
    ]);
    const face = types.includes(LocalAuthentication.AuthenticationType.FACIAL_RECOGNITION)
      && !types.includes(LocalAuthentication.AuthenticationType.FINGERPRINT);
    return { hardware, enrolled, face };
  } catch {
    return { hardware: false, enrolled: false, face: false };
  }
}

/** Opens the phone's fingerprint / face setup (Android; true when it opened). iOS has no link to it. */
async function openBiometricSetup(): Promise<boolean> {
  if (IOS) return false;
  for (const action of ['android.settings.BIOMETRIC_ENROLL', 'android.settings.FINGERPRINT_ENROLL', 'android.settings.SECURITY_SETTINGS']) {
    try {
      await Linking.sendIntent(action);
      return true;
    } catch {
      // Not on this device: try the next, more general screen.
    }
  }
  return false;
}

export default function SetupScreen() {
  const t = useTheme();
  const session = useSession();
  const navigation = useNavigation<NativeStackNavigationProp<Routes>>();
  const again = useRoute<RouteProp<Routes, 'Setup'>>().params?.again ?? resume?.again ?? false;

  const [bio, setBio] = useState<Bio | null>(null);
  const autofillSupported = KeyloAutofill?.isSupported() ?? false;
  const [autofill, setAutofill] = useState(() => KeyloAutofill?.isEnabled() ?? false);
  const [chrome, setChrome] = useState(() => KeyloAutofill?.chromeAutofill?.() ?? null);
  /** Keylo can fill: it's the autofill service, and Chrome (if it says) lets it. */
  const filling = autofill && chrome !== 'off';
  const [index, setIndex] = useState(() => resume?.index ?? 0);
  /** About to open the system's settings: come back to this step even if Keylo locks meanwhile. */
  const leaving = () => {
    resume = { again, index };
  };

  // Look again whenever the person comes back from the system's settings.
  useEffect(() => {
    void readBio().then(setBio);
    const sub = AppState.addEventListener('change', (s) => {
      if (s !== 'active') return;
      void readBio().then(setBio);
      const on = KeyloAutofill?.isEnabled() ?? false;
      setAutofill(on);
      setChrome(KeyloAutofill?.chromeAutofill?.() ?? null);
      if (on) refreshAutofillIndex();
    });
    return () => sub.remove();
  }, []);

  const steps = useMemo<Step[]>(() => [
    ...(bio?.hardware ? (['unlock'] as const) : []),
    'profile' as const,
    ...(autofillSupported ? (['autofill'] as const) : []),
    'passwords' as const,
  ], [bio?.hardware, autofillSupported]);
  const step = steps[Math.min(index, steps.length - 1)];
  const last = index >= steps.length - 1;

  /** Leaves setup: back where it came from, or to the list (then `to`, if given). */
  const finish = useCallback((to?: 'Sync' | 'Import' | 'Edit') => {
    resume = undefined;
    session.setupDone();
    // Opened again after unlocking, setup is the first screen: there's nothing to go back to.
    if (again && navigation.canGoBack()) {
      navigation.goBack();
      if (to) navigation.navigate(to);
      return;
    }
    navigation.reset({ index: to ? 1 : 0, routes: to ? [{ name: 'List' }, { name: to }] : [{ name: 'List' }] });
  }, [again, navigation, session]);
  const next = () => (last ? finish() : setIndex((i) => i + 1));
  const words = useDeviceWords();
  const later = () => showAlert('Finish setup later?', 'You can finish it any time in Settings → Set up Keylo again.', [
    { text: 'Keep going', style: 'cancel' },
    { text: 'Finish later', onPress: () => finish() },
  ]);
  // Android's Back goes to the previous step; on the first step it asks before leaving setup.
  useBack(() => {
    if (index > 0) setIndex((i) => i - 1);
    else if (again) finish();
    else later();
    return true;
  });

  // Transparent, so the glow behind shows through (a tablet's narrower column has no hard edge).
  if (bio === null) return <View style={{ flex: 1 }} />;

  const touch = bio.face ? (IOS ? 'Face ID' : 'your face') : IOS ? 'Touch ID' : 'your fingerprint';
  const Touch = `${touch[0].toUpperCase()}${touch.slice(1)}`;
  const bioIcon: IconName = bio.face ? 'scanFace' : 'fingerprint';
  const stopOf = (s: Step): { label: string; icon: IconName } => ({
    unlock: { label: 'Unlock', icon: bioIcon },
    profile: { label: 'Protection', icon: 'shieldCheck' as IconName },
    autofill: { label: 'Autofill', icon: 'key' as IconName },
    passwords: { label: 'Passwords', icon: 'import' as IconName },
  })[s];
  return (
    <SafeAreaView style={styles.root} edges={['top', 'bottom']}>
      <View style={styles.top}>
        {index > 0 ? (
          <Pressable accessibilityRole="button" accessibilityLabel="Back" onPress={() => setIndex((i) => i - 1)} testID="setup-back"
            style={({ pressed }) => [styles.topButton, { opacity: pressed ? 0.5 : 1 }]}>
            <Icon name="chevronLeft" size={20} color={t.accent} />
            <Text style={{ color: t.accent, fontSize: 15 }}>Back</Text>
          </Pressable>
        ) : <View style={styles.topButton} />}
        <Pressable accessibilityRole="button" onPress={() => (again ? finish() : later())} testID="setup-close"
          style={({ pressed }) => [styles.topButton, { justifyContent: 'flex-end', opacity: pressed ? 0.5 : 1 }]}>
          <Text style={{ color: t.muted, fontSize: 15 }}>{again ? 'Close' : 'Finish later'}</Text>
        </Pressable>
      </View>

      {/* The stops, as on the desktop's setup: an icon on each, a check once done, the current one
          larger, on a track that fills as you go. Only the steps this device has. */}
      <View style={styles.stops} accessible accessibilityRole="progressbar" accessibilityLabel="Setup"
        accessibilityValue={{ min: 1, max: steps.length, now: index + 1, text: `Step ${index + 1} of ${steps.length}: ${stopOf(steps[index]).label}` }}>
        <View style={[styles.track, { backgroundColor: t.border }]}>
          <View style={{ height: '100%', width: `${steps.length > 1 ? (index / (steps.length - 1)) * 100 : 0}%`, backgroundColor: t.accent }} />
        </View>
        {steps.map((s, i) => {
          const stop = stopOf(s);
          const done = i < index, now = i === index;
          return (
            <View key={s} style={styles.stop}>
              <View style={[styles.stopDot, {
                backgroundColor: done ? t.accent : t.surface,
                borderColor: done || now ? t.accent : t.border,
                transform: [{ scale: now ? 1.12 : 1 }],
              }]}>
                <Icon name={done ? 'check' : stop.icon} size={15} color={done ? t.onAccent : now ? t.accent : t.muted} />
              </View>
              <Text style={{ fontSize: 12, color: now ? t.text : t.muted, fontWeight: now ? '600' : '400' }} numberOfLines={1}>{stop.label}</Text>
            </View>
          );
        })}
      </View>

      <ScrollView contentContainerStyle={styles.body}>
        {step === 'unlock' && (
          <>
            <Hero title={`Unlock with ${touch}`} />
            {bio.enrolled ? (
              <>
                <Para>Keylo already unlocks with {touch}.{biometricsOnly() ? '' : ` Your ${IOS ? 'passcode' : 'screen lock'} works too, as a backup.`}</Para>
                <Done text={`${Touch} is ready`} />
              </>
            ) : (
              <>
                <Para>
                  Right now you unlock Keylo with your {IOS ? 'passcode' : 'PIN, pattern or password'}. Set up {touch} on
                  this {words.device} and Keylo unlocks with {bio.face ? 'a glance' : 'a touch'} instead.
                </Para>
                {IOS
                  ? <Para small>Open the Settings app → {bio.face ? 'Face ID' : 'Touch ID'} & Passcode, set it up, then come back.</Para>
                  : <Para small>Keylo checks again when you come back.</Para>}
              </>
            )}
          </>
        )}

        {step === 'profile' && (
          <>
            <Hero title="How careful should Keylo be?" />
            <Para>This sets when Keylo locks and when a copied password is cleared. Balanced suits most people.</Para>
            <View style={{ gap: 10 }}>
              {LEVELS.filter((l) => !l.biometricsOnly).map((l) => {
                const on = levelOf(session.settings, biometricsOnly()) === l.id;
                return (
                  <Pressable key={l.id} accessibilityRole="radio" accessibilityState={{ checked: on }} testID={`setup-profile-${l.id}`}
                    onPress={() => {
                      session.saveSettings({ ...session.settings, lockAfterSeconds: l.lockAfterSeconds, clipboardClearSeconds: l.clipboardClearSeconds });
                      try { getVault().publishProfile(l.id); } catch { /* best effort */ }
                    }}
                    style={({ pressed }) => [styles.choice, { backgroundColor: on ? t.accentSoft : t.surface, borderColor: on ? t.accent : t.border, borderWidth: on ? 2 : StyleSheet.hairlineWidth, padding: on ? 15 : 16 }, pressed && { backgroundColor: t.accentSoft }]}>
                    <Shield level={l.id} size={34} notch={t.surface} />
                    <View style={{ flex: 1 }}>
                      <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }}>{l.label}</Text>
                      <Text style={{ color: t.muted, fontSize: 14 }}>{l.sub}</Text>
                    </View>
                    {on && <Icon name="check" size={22} color={t.accent} />}
                  </Pressable>
                );
              })}
            </View>
            <Para small>Careful and Paranoid also let only {touch} open Keylo. Make a backup first, then pick them in Settings → Security profile.</Para>
          </>
        )}

        {step === 'autofill' && (
          <>
            <Hero title="Fill passwords in other apps" />
            <Para>
              {IOS
                ? 'Keylo can fill your logins in apps and Safari. You tap a sign-in field, pick the login, and confirm it’s you.'
                : 'Keylo can fill your logins in apps and your browser. You tap a sign-in field, pick the login, and confirm it’s you.'}
            </Para>
            {filling
              ? <Done text="Keylo fills your passwords" />
              : autofill
              ? <Para small>One more setting, in Chrome: it fills with Google's password manager until you choose Autofill using another service. Keylo checks again when you come back.</Para>
              : <Para small>{IOS ? `Turn on Keylo in the Settings app → ${iosAutofillPath()}.` : 'Choose Keylo as the autofill service.'} Keylo checks again when you come back.</Para>}
          </>
        )}

        {step === 'passwords' && (
          <>
            <Hero title="Where are your passwords now?" />
            <View style={{ gap: 10 }}>
              <Choice icon="sync" title="In Keylo on my computer" sub="Sync this device with it, through a cloud drive." testID="setup-sync" onPress={() => finish('Sync')} />
              <Choice icon="import" title="In another password manager" sub="Bring them straight from the app, or from a file." testID="setup-import" onPress={() => finish('Import')} />
              <Choice icon="add" title="Nowhere yet" sub="Add your first password." testID="setup-add" onPress={() => finish('Edit')} />
            </View>
            <View style={[styles.note, { borderColor: t.border }]}>
              <Icon name="backup" size={18} color={t.accent} />
              <Text style={{ flex: 1, color: t.muted, fontSize: 14, lineHeight: 20 }}>
                Nobody can recover a lost vault, not even Keylo. Once you’ve added a few secrets, make a backup in Settings → Backup.
              </Text>
            </View>
          </>
        )}
      </ScrollView>

      <View style={styles.bottom}>
        {step === 'unlock' && !bio.enrolled && !IOS && (
          <Button title={`Set up ${bio.face ? 'face unlock' : 'a fingerprint'}`} icon={bioIcon} testID="setup-bio"
            onPress={async () => { leaving(); if (!(await openBiometricSetup())) showAlert('Fingerprint', 'Open Android’s Settings → Security to add one.'); }} />
        )}
        {step === 'autofill' && autofill && chrome === 'off' && (
          <Button title="Open Chrome settings" icon="key" testID="setup-chrome"
            onPress={() => {
              leaving();
              if (KeyloAutofill?.openChromeAutofill?.()) return;
              showAlert('Chrome', 'Open Chrome, then Settings → Autofill services, and choose Autofill using another service.');
            }} />
        )}
        {step === 'autofill' && !autofill && (
          <Button title={IOS ? 'Open AutoFill settings' : 'Choose Keylo'} icon="key" testID="setup-autofill"
            onPress={() => {
              leaving();
              if (KeyloAutofill?.openSettings()) return;
              showAlert('AutoFill', `Open the Settings app, go to ${iosAutofillPath()}, and turn on Keylo.`);
            }} />
        )}
        {step === 'passwords' ? (
          <Button title="Not now" kind="secondary" testID="setup-finish" onPress={() => finish()} />
        ) : (
          <Button title={(step === 'unlock' && bio.enrolled) || (step === 'autofill' && filling) || step === 'profile' ? 'Next' : 'Not now'}
            kind={(step === 'unlock' && bio.enrolled) || (step === 'autofill' && filling) || step === 'profile' ? 'primary' : 'secondary'}
            testID="setup-next" onPress={next} />
        )}
      </View>
    </SafeAreaView>
  );
}

/** A step's title. Its icon is on the step's stop above, so it isn't repeated here. */
function Hero({ title }: { title: string }) {
  const t = useTheme();
  return (
    <View style={{ marginBottom: 4 }}>
      <Text style={[styles.title, { color: t.text }]} accessibilityRole="header">{title}</Text>
    </View>
  );
}

function Para({ children, small }: { children: React.ReactNode; small?: boolean }) {
  const t = useTheme();
  return <Text style={{ color: t.muted, fontSize: small ? 14 : 16, lineHeight: small ? 20 : 23 }}>{children}</Text>;
}

function Done({ text }: { text: string }) {
  const t = useTheme();
  return (
    <View style={[styles.done, { backgroundColor: t.accentSoft }]} accessibilityLiveRegion="polite">
      <Icon name="check" size={20} color={t.accent} />
      <Text style={{ color: t.text, fontSize: 15, fontWeight: '600' }}>{text}</Text>
    </View>
  );
}

function Choice({ icon, title, sub, onPress, testID }: { icon: IconName; title: string; sub: string; onPress: () => void; testID?: string }) {
  const t = useTheme();
  return (
    <Pressable accessibilityRole="button" testID={testID} onPress={onPress}
      style={({ pressed }) => [styles.choice, { backgroundColor: t.surface, borderColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}>
      <Icon name={icon} size={22} color={t.accent} />
      <View style={{ flex: 1 }}>
        <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }}>{title}</Text>
        <Text style={{ color: t.muted, fontSize: 14, marginTop: 2 }}>{sub}</Text>
      </View>
      <Icon name="chevronRight" size={18} color={t.muted} />
    </Pressable>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1 },
  top: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingHorizontal: 12, paddingTop: 8, minHeight: 48 },
  topButton: { flexDirection: 'row', alignItems: 'center', gap: 2, minWidth: 96, minHeight: 44, paddingHorizontal: 8 },
  stops: { flexDirection: 'row', justifyContent: 'space-between', paddingHorizontal: 20, paddingTop: 8, maxWidth: 440, width: '100%', alignSelf: 'center' },
  // From the middle of the first stop to the middle of the last (stops are 72 wide, dots 32 tall).
  track: { position: 'absolute', top: 8 + 16 - 1.5, left: 20 + 36, right: 20 + 36, height: 3, borderRadius: 1.5, overflow: 'hidden' },
  stop: { width: 72, alignItems: 'center', gap: 6 },
  stopDot: { width: 32, height: 32, borderRadius: 16, borderWidth: 2, alignItems: 'center', justifyContent: 'center' },
  body: { padding: 24, paddingTop: 28, gap: 16 },
  title: { fontSize: 26, fontWeight: '700' },
  done: { flexDirection: 'row', alignItems: 'center', gap: 10, padding: 14, borderRadius: 12 },
  choice: { flexDirection: 'row', alignItems: 'center', gap: 14, padding: 16, borderRadius: 14, borderWidth: StyleSheet.hairlineWidth },
  note: { flexDirection: 'row', gap: 10, alignItems: 'flex-start', paddingTop: 16, marginTop: 8, borderTopWidth: StyleSheet.hairlineWidth },
  bottom: { paddingHorizontal: 24, paddingBottom: 12, gap: 10 },
});
