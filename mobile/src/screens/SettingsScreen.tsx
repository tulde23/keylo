import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import React, { useEffect, useState } from 'react';
import { AppState, Linking, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import KeyloAutofill from '../../modules/keylo-autofill';
import { refreshAutofillIndex } from '../autofill/autofillIndex';
import { canExportToApp, exportSummary, exportToApp, leftOutText } from '../exchange';
import { authenticate, biometricsOnly, biometricsProblem, errorText, getVault, setRequireBiometrics } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { MODES, THEMES, useTheme } from '../theme';
import SelectRow from '../SelectRow';
import { Button, Row } from '../ui';
import { showAlert } from '../Dialog';
import { when } from './BackupScreen';
import { heldCount } from './HeldChangesScreen';
import { LEVELS, levelOf, Shield, type Level } from '../profile';

const LOCK_CHOICES = [
  { seconds: 0, label: 'Immediately' },
  { seconds: 60, label: 'After 1 minute' },
  { seconds: 300, label: 'After 5 minutes' },
  { seconds: 900, label: 'After 15 minutes' },
];

const CLIP_CHOICES = [
  { seconds: 10, label: '10 seconds' },
  { seconds: 15, label: '15 seconds' },
  { seconds: 30, label: '30 seconds' },
  { seconds: 60, label: '1 minute' },
  { seconds: 120, label: '2 minutes' },
];

/** keylo.dev's legal pages, under Settings → About. */
const LEGAL = [
  { page: 'terms', label: 'Terms of use' },
  { page: 'privacy', label: 'Privacy' },
  { page: 'license', label: 'License' },
];

const PROTECTION: Record<string, string> = {
  'android-keystore': 'Android Keystore (hardware-backed)',
  'ios-secure-enclave': 'Secure Enclave',
  'ios-keychain': 'Keychain, behind your passcode',
};

/**
 * iOS 26: sends every login, passkey and note to the password manager the person picks in iOS's
 * sheet, after confirming it's them.
 */
async function moveToAnotherApp() {
  const ok = await authenticate('Send your logins to another app');
  if (!ok.ok) {
    if (!ok.canceled) showAlert('Couldn’t confirm it’s you', ok.message);
    return;
  }
  try {
    const sent = await exportToApp();
    if (!sent) return;
    const note = leftOutText(sent.leftOut);
    showAlert('Sent', `Sent ${exportSummary(sent)}. They’re still in Keylo too.${note ? `\n\n${note}` : ''}`);
  } catch (e) {
    showAlert('Couldn’t send them', errorText(e));
  }
}

export default function SettingsScreen() {
  const t = useTheme();
  const session = useSession();
  const s = session.settings;
  const navigation = useNavigation<NativeStackNavigationProp<Routes>>();
  // Whether Keylo is the phone's autofill service (Android) or turned on in AutoFill & Passwords (iOS);
  // looked at again on coming back from the system's settings.
  const [autofill, setAutofill] = useState(() => KeyloAutofill?.isEnabled() ?? false);
  // Android: whether Chrome lets Keylo fill (its own "Autofill using another service" setting).
  const [chrome, setChrome] = useState(() => KeyloAutofill?.chromeAutofill?.() ?? null);
  const [showMatches, setShowMatches] = useState(() => KeyloAutofill?.showsMatches() ?? false);
  // The key itself says whether only biometrics open it; the setting follows it.
  const [strict, setStrict] = useState(biometricsOnly);
  const [changingKey, setChangingKey] = useState(false);
  // A level chosen on another device that this phone hasn't applied or set aside.
  const [offer, setOffer] = useState(() => {
    try { return getVault().profileOffer(levelOf(s, biometricsOnly()) ?? undefined) ?? null; } catch { return null; }
  });
  useEffect(() => {
    const sub = AppState.addEventListener('change', (st) => {
      if (st !== 'active') return;
      setAutofill(KeyloAutofill?.isEnabled() ?? false);
      setChrome(KeyloAutofill?.chromeAutofill?.() ?? null);
    });
    return () => sub.remove();
  }, []);

  // Coming back from the system's settings can re-render this screen after Keylo locked itself in
  // the background and before the lock screen replaces it: nothing can be read then.
  const status = getVault().status();
  if (!status.unlocked) return null;
  const sync = getVault().syncStatus();
  const syncLine = !sync ? 'Off' : !sync.last ? 'On' : sync.last.ok ? 'On' : 'Needs attention';
  const lastBackup = getVault().lastBackupMs();
  const conflicts = getVault().conflicts().length;
  const held = sync ? heldCount() : 0;

  const changeKey = async (on: boolean) => {
    setChangingKey(true);
    const r = await setRequireBiometrics(on);
    setChangingKey(false);
    if (!r.ok) {
      if (!r.canceled) showAlert(on ? 'Couldn’t require biometrics' : 'Couldn’t turn it off', r.message);
      setStrict(biometricsOnly());
      return;
    }
    setStrict(on);
    session.saveSettings({ ...s, requireBiometrics: on });
  };

  // A security profile sets locking and copying in one choice; from Careful on it also asks to
  // require biometrics, with the same warning as turning that on by hand.
  // A level chosen here is offered to your other devices; one taken from them isn't sent back.
  const level = levelOf(s, strict);
  const chooseLevel = (id: Level, fromOffer = false) => {
    const l = LEVELS.find((x) => x.id === id)!;
    session.saveSettings({ ...s, lockAfterSeconds: l.lockAfterSeconds, clipboardClearSeconds: l.clipboardClearSeconds, keepCodesSeparate: l.keepCodesSeparate });
    if (l.biometricsOnly !== strict) void toggleBiometrics(l.biometricsOnly);
    try {
      if (fromOffer) getVault().dismissProfileOffer();
      else getVault().publishProfile(id);
    } catch { /* offering it elsewhere is best effort */ }
  };

  // "Keep 2FA codes separate": turning it off lets more in, so it asks for biometrics first.
  const toggleCodesSeparate = async () => {
    const on = !s.keepCodesSeparate;
    if (!on) {
      const r = await authenticate('Allow 2FA codes next to passwords');
      if (!r.ok) return;
    }
    session.saveSettings({ ...s, keepCodesSeparate: on });
  };

  // A level chosen on another device: apply it (a looser one asks for biometrics first) or keep this phone's.
  const applyOffer = async () => {
    if (!offer) return;
    if (offer.looser) {
      const r = await authenticate(`Use the ${LEVELS.find((l) => l.id === offer.level)?.label} profile`);
      if (!r.ok) return;
    }
    chooseLevel(offer.level as Level, true);
    setOffer(null);
  };
  const keepOffer = () => {
    try { getVault().dismissProfileOffer(); } catch { /* shown again next time */ }
    setOffer(null);
  };

  const toggleBiometrics = async (want?: boolean) => {
    const on = want ?? !strict;
    if (!on) {
      showAlert('Let your passcode open Keylo?', Platform.OS === 'ios'
        ? 'Keylo will open with Face ID, Touch ID or your passcode. Confirm with Face ID or Touch ID to change it.'
        : 'Keylo will open with your fingerprint, face or screen lock. Confirm with your fingerprint or face to change it.', [
        { text: 'Cancel', style: 'cancel' },
        { text: 'Allow passcode', onPress: () => void changeKey(false) },
      ]);
      return;
    }
    const problem = await biometricsProblem();
    if (problem) {
      showAlert('Can’t require biometrics', problem);
      return;
    }
    showAlert(
      'Require biometrics?',
      `Keylo will open only with your ${Platform.OS === 'ios' ? 'Face ID or Touch ID' : 'fingerprint or face'}, never your ${Platform.OS === 'ios' ? 'passcode' : 'screen lock'}.\n\n`
        + 'If your fingerprints or face change (you add or remove one), or biometrics stop working, Keylo on this device can’t be opened again, even by you. '
        + 'To get back in, you’d delete the app, install it again, and bring your secrets back from a backup file or by syncing with your computer.\n\n'
        + (lastBackup === undefined && !sync ? 'You have no backup and don’t sync. Make a backup first.' : 'Make sure your backup is recent.'),
      [
        { text: 'Cancel', style: 'cancel' },
        { text: 'Back up first', onPress: () => navigation.navigate('Backup') },
        { text: 'Require biometrics', style: 'destructive', onPress: () => void changeKey(true) },
      ],
    );
  };

  const Group = ({ title, footer, children }: { title: string; footer?: string; children: React.ReactNode }) => (
    <View style={{ gap: 6 }}>
      <Text style={[styles.groupTitle, { color: t.muted }]}>{title}</Text>
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>{children}</View>
      {footer && <Text style={[styles.footer, { color: t.muted }]}>{footer}</Text>}
    </View>
  );

  const Choice = ({ label, on, first, onPress }: { label: string; on: boolean; first: boolean; onPress: () => void }) => (
    <Pressable
      accessibilityRole="radio"
      accessibilityState={{ checked: on }}
      onPress={onPress}
      style={({ pressed }) => [styles.row, !first && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}
    >
      <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>{label}</Text>
      {on && <Text style={{ color: t.accent, fontSize: 18, fontWeight: '700' }}>✓</Text>}
    </Pressable>
  );

  return (
    <ScrollView style={{ backgroundColor: t.bg }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
      <Group title="YOUR SECRETS">
        <Row first icon="shieldCheck" label="Check passwords" sub="Weak, reused and old passwords" onPress={() => navigation.navigate('Health')} testID="settings-health" />
        <Row icon="activity" label="Activity" sub={sync ? 'This phone and your other devices' : 'Every change on this phone'} onPress={() => navigation.navigate('Activity')} testID="settings-activity" />
        <Row icon="backup" label="Backup" value={lastBackup === undefined ? 'Never' : when(lastBackup)} onPress={() => navigation.navigate('Backup')} testID="settings-backup" />
        <Row icon="import" label="Import from another app" onPress={() => navigation.navigate('Import')} testID="settings-import" />
        <Row icon="palette" label="Secret types" sub="Make your own, or change icons and colors" onPress={() => navigation.navigate('Types')} testID="settings-types" />
        {canExportToApp && (
          <Row icon="export" label="Send to another app" sub="Logins, passkeys and notes, to another password manager" onPress={() => void moveToAnotherApp()} testID="settings-export" />
        )}
        <Row icon="shieldCheck" label="Set up Keylo again" sub="Unlock, AutoFill and where your passwords are" onPress={() => navigation.navigate('Setup', { again: true })} testID="settings-setup" />
        {conflicts > 0 && (
          <Row icon="merge" label="Sync conflicts" value={String(conflicts)} onPress={() => navigation.navigate('Conflicts')} testID="settings-conflicts" />
        )}
      </Group>
      {KeyloAutofill?.isSupported() && (
        <>
        <Group title="AUTOFILL" footer={Platform.OS === 'ios'
          ? autofill
            ? 'Keylo fills passwords in apps and Safari. Tap a sign-in field, tap your login above the keyboard (or the key, then Keylo), then confirm it’s you.'
            : 'Let Keylo fill passwords in apps and Safari. Turn on Keylo in Settings → General → AutoFill & Passwords.'
          : autofill && chrome === 'off'
            ? 'Chrome fills with Google’s password manager until you choose Autofill using another service in its settings. Tap Use Keylo in Chrome.'
          : autofill
            ? 'Keylo fills sign-in forms in apps and browsers. Tap a login under a field, or "Fill with Keylo", then confirm it’s you.'
            : 'Let Keylo fill sign-in forms in other apps and in your browser. Choose Keylo in Android’s autofill settings.'}>
          <Row first icon="key" label="Fill passwords in other apps" value={autofill ? 'On' : 'Off'} testID="settings-autofill"
            onPress={() => {
              if (KeyloAutofill?.openSettings()) return;
              showAlert('Autofill', Platform.OS === 'ios'
                ? 'Open the Settings app, go to Passwords → Password Options, and turn on Keylo.'
                : "This device doesn't let apps fill passwords.");
            }} />
          {autofill && chrome && (
            <Row icon="key" label="Use Keylo in Chrome" value={chrome === 'on' ? 'On' : 'Off'} testID="settings-chrome-autofill"
              onPress={() => {
                if (KeyloAutofill?.openChromeAutofill?.()) return;
                showAlert('Chrome', 'Open Chrome, then Settings → Autofill services, and choose Autofill using another service.');
              }} />
          )}
          <Row icon="eye" label="Suggest before unlocking" value={showMatches ? 'On' : 'Off'} checked={showMatches} testID="settings-autofill-matches"
            onPress={() => {
              const next = !showMatches;
              KeyloAutofill?.setShowsMatches(next);
              if (next) refreshAutofillIndex();
              setShowMatches(next);
            }} />
        </Group>
        {autofill && (
          <Text style={[styles.footer, { color: t.muted, marginTop: -12 }]}>
            {Platform.OS === 'ios'
              ? showMatches
                ? 'Your logins show above the keyboard before you unlock. For that, Keylo gives iOS their usernames and websites (never passwords, and no app-only secrets).'
                : 'Choose Keylo from the key above the keyboard. iOS knows nothing about your logins.'
              : showMatches
              ? 'Logins for the site show by name under the field, before you unlock. Web profiles fill names and addresses at once in your browser and in apps you’ve filled from Keylo before; other apps ask you to unlock first. Keylo keeps their names, usernames and profile details (never passwords, and no app-only secrets) encrypted on this device for that.'
              : 'Only "Fill with Keylo" shows under a field, and Web profiles aren’t offered. Nothing from your vault is kept outside it.'}
          </Text>
        )}
        </>
      )}
      <Group title="SECURITY PROFILE" footer={level
        ? 'Sets locking, copying and biometrics in one choice. Change one of them below and your profile becomes Custom. A level you pick is offered to your other devices, and each one applies it only when you say so.'
        : 'Custom: your own mix of the settings below. Pick a level to set them all at once.'}>
        {offer && (
          <View testID="profile-offer" style={[styles.row, { flexDirection: 'column', alignItems: 'stretch', gap: 8 }]}>
            <Text style={{ color: t.text, fontSize: 15 }}>
              {offer.device} changed your profile to {LEVELS.find((l) => l.id === offer.level)?.label}.
              {offer.looser ? ' It asks less often. Apply it only if you made that change.' : ''}
            </Text>
            <View style={{ flexDirection: 'row', gap: 16, justifyContent: 'flex-end' }}>
              <Pressable accessibilityRole="button" onPress={keepOffer} testID="profile-offer-keep"><Text style={{ color: t.muted, fontSize: 15 }}>Keep this phone’s</Text></Pressable>
              <Pressable accessibilityRole="button" onPress={() => void applyOffer()} testID="profile-offer-apply"><Text style={{ color: t.accent, fontSize: 15, fontWeight: '700' }}>Apply here</Text></Pressable>
            </View>
          </View>
        )}
        {LEVELS.map((l, i) => (
          <Pressable key={l.id} testID={`profile-${l.id}`} accessibilityRole="radio" accessibilityState={{ checked: level === l.id }}
            onPress={() => level !== l.id && chooseLevel(l.id)}
            style={({ pressed }) => [styles.row, { gap: 12 }, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}>
            <Shield level={l.id} size={28} notch={t.surface} />
            <View style={{ flex: 1 }}>
              <Text style={{ color: t.text, fontSize: 16, fontWeight: level === l.id ? '700' : '400' }}>{l.label}</Text>
              <Text style={{ color: t.muted, fontSize: 13 }}>{l.sub}</Text>
            </View>
            {level === l.id && <Text style={{ color: t.accent, fontSize: 18, fontWeight: '700' }}>✓</Text>}
          </Pressable>
        ))}
      </Group>
      <Group title="LOCKING AND COPYING" footer={`Keylo locks when it's been off the screen this long, even if you don't come back to it${Platform.OS === 'ios' ? ', and as soon as iOS pauses it in the background' : ''}. You unlock again with your ${strict ? 'fingerprint or face' : 'fingerprint, face or screen lock'}. A copied password or code is removed from the clipboard after its time, if it's still there, and never goes to your other devices.`}>
        <SelectRow first testID="lock-after" label="Lock Keylo" value={s.lockAfterSeconds}
          options={LOCK_CHOICES.map((c) => ({ value: c.seconds, label: c.label }))}
          onChange={(v) => session.saveSettings({ ...s, lockAfterSeconds: v })} />
        <SelectRow testID="clear-after" label="Clear copied values" value={s.clipboardClearSeconds}
          options={CLIP_CHOICES.map((c) => ({ value: c.seconds, label: c.label }))}
          onChange={(v) => session.saveSettings({ ...s, clipboardClearSeconds: v })} />
        <Row icon="fingerprint" label="Require biometrics" testID="require-biometrics"
          sub={strict ? `Only your ${Platform.OS === 'ios' ? 'Face ID or Touch ID' : 'fingerprint or face'} opens Keylo` : `Your ${Platform.OS === 'ios' ? 'passcode' : 'screen lock'} opens Keylo too`}
          value={changingKey ? '…' : strict ? 'On' : 'Off'} checked={strict}
          onPress={changingKey ? undefined : () => void toggleBiometrics()} />
      </Group>
      <Group title="2FA CODES" footer={s.keepCodesSeparate
        ? 'Keylo won’t save a one-time code in a login that has a password. Codes you already saved stay: Check passwords lists the important ones.'
        : 'Keeping a code with its password is handy, but anyone who gets into Keylo then has both. For email, banking and other key accounts, a passkey or a separate authenticator app is safer.'}>
        <Row first icon="shieldCheck" label="Keep 2FA codes separate" testID="keep-codes-separate"
          value={s.keepCodesSeparate ? 'On' : 'Off'} checked={!!s.keepCodesSeparate}
          onPress={() => void toggleCodesSeparate()} />
      </Group>
      <Group title="THEME" footer="The same themes as Keylo on your computer. With sync, the theme you pick applies on all your devices. Light or dark is set on each device.">
        <SelectRow first testID="theme" label="Theme" value={s.theme || 'quietviolet'} options={THEMES}
          onChange={(v) => session.saveSettings({ ...s, theme: v })} />
      </Group>
      <Group title="LIGHT OR DARK">
        {MODES.map((c, i) => (
          <Choice key={c.value} first={i === 0} label={c.label} on={(s.mode || 'system') === c.value} onPress={() => session.saveSettings({ ...s, mode: c.value })} />
        ))}
      </Group>
      <Group title="SYNC" footer={sync ? undefined : 'Optional: share secrets with Keylo on your computer, through Google Drive or iCloud Drive.'}>
        <Pressable
          accessibilityRole="button"
          onPress={() => navigation.navigate('Sync')}
          style={({ pressed }) => [styles.row, pressed && { backgroundColor: t.accentSoft }]}
          testID="settings-sync"
        >
          <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>Sync your devices</Text>
          {held > 0 ? (
            <View
              accessibilityLabel={`${held} rule change${held === 1 ? '' : 's'} to review`}
              style={[styles.badge, { backgroundColor: t.danger }]}
              testID="settings-sync-held"
            >
              <Text style={{ color: '#fff', fontSize: 13, fontWeight: '700' }}>{held}</Text>
            </View>
          ) : (
            <Text style={{ color: t.muted, fontSize: 15, marginRight: 8 }}>{syncLine}</Text>
          )}
          <Text style={{ color: t.muted, fontSize: 18 }}>›</Text>
        </Pressable>
      </Group>
      <Group title="THIS PHONE">
        <View style={styles.row}>
          <Text style={{ color: t.text, fontSize: 16, marginRight: 12 }}>Vault key</Text>
          <Text style={{ flex: 1, textAlign: 'right', color: t.muted, fontSize: 15 }}>{PROTECTION[status.protection] ?? status.protection}</Text>
        </View>
      </Group>
      <Group title="ABOUT" footer={`© ${new Date().getFullYear()} Admonis LLC. Keylo is free and open source (MIT).`}>
        {LEGAL.map((l, i) => (
          <Pressable
            key={l.page}
            accessibilityRole="link"
            onPress={() => void Linking.openURL(`https://keylo.dev/${l.page}/`)}
            style={({ pressed }) => [styles.row, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}
          >
            <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>{l.label}</Text>
            <Text style={{ color: t.muted, fontSize: 16 }}>↗</Text>
          </Pressable>
        ))}
      </Group>
      {__DEV__ && (
        <Group title="DEVELOPER" footer="Debug builds only. Adds made-up secrets of every type, for trying out screens.">
          <Pressable style={styles.row} accessibilityRole="button" onPress={() => {
            // Required here so a release build never bundles the samples.
            // eslint-disable-next-line @typescript-eslint/no-require-imports
            const { seedSampleVault } = require('../devSeed') as typeof import('../devSeed');
            const { added, error } = seedSampleVault();
            session.changed();
            showAlert('Sample secrets', [added ? `Added ${added === 1 ? '1 sample secret' : `${added} sample secrets`}.` : 'No samples were added.', error && `Skipped: ${error}`].filter(Boolean).join('\n\n'));
          }}>
            <Text style={{ color: t.accent, fontSize: 16 }}>Add 25 sample secrets</Text>
          </Pressable>
        </Group>
      )}
      <Button title="Lock now" icon="lock" kind="secondary" onPress={session.lock} />
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 24, paddingBottom: 48 },
  groupTitle: { fontSize: 13, marginLeft: 16 },
  footer: { fontSize: 13, marginHorizontal: 16, lineHeight: 18 },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  row: { flexDirection: 'row', alignItems: 'center', paddingHorizontal: 16, minHeight: 50 },
  badge: { minWidth: 22, height: 22, borderRadius: 11, paddingHorizontal: 6, alignItems: 'center', justifyContent: 'center', marginRight: 8 },
});
