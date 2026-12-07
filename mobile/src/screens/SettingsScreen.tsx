import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import React, { useEffect, useState } from 'react';
import { Alert, AppState, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import KeyloAutofill from '../../modules/keylo-autofill';
import { refreshAutofillIndex } from '../autofill/autofillIndex';
import { getVault } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { MODES, THEMES, useTheme } from '../theme';
import { Button, Row } from '../ui';
import { when } from './BackupScreen';

const LOCK_CHOICES = [
  { seconds: 0, label: 'Immediately' },
  { seconds: 60, label: 'After 1 minute' },
  { seconds: 300, label: 'After 5 minutes' },
  { seconds: 900, label: 'After 15 minutes' },
];

const CLIP_CHOICES = [
  { seconds: 15, label: '15 seconds' },
  { seconds: 30, label: '30 seconds' },
  { seconds: 60, label: '1 minute' },
  { seconds: 120, label: '2 minutes' },
];

const PROTECTION: Record<string, string> = {
  'android-keystore': 'Android Keystore (hardware-backed)',
  'ios-secure-enclave': 'Secure Enclave',
  'ios-keychain': 'Keychain, behind your passcode',
};

export default function SettingsScreen() {
  const t = useTheme();
  const session = useSession();
  const s = session.settings;
  const navigation = useNavigation<NativeStackNavigationProp<Routes>>();
  // Whether Keylo is the phone's autofill service (Android) or turned on in AutoFill & Passwords (iOS);
  // looked at again on coming back from the system's settings.
  const [autofill, setAutofill] = useState(() => KeyloAutofill?.isEnabled() ?? false);
  const [showMatches, setShowMatches] = useState(() => KeyloAutofill?.showsMatches() ?? false);
  useEffect(() => {
    const sub = AppState.addEventListener('change', (st) => st === 'active' && setAutofill(KeyloAutofill?.isEnabled() ?? false));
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

  const Group = ({ title, footer, children }: { title: string; footer?: string; children: React.ReactNode }) => (
    <View style={{ gap: 6 }}>
      <Text style={[styles.groupTitle, { color: t.muted }]}>{title}</Text>
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>{children}</View>
      {footer && <Text style={[styles.footer, { color: t.muted }]}>{footer}</Text>}
    </View>
  );

  const Choice = ({ label, on, first, onPress, swatch }: { label: string; on: boolean; first: boolean; onPress: () => void; swatch?: [string, string] }) => (
    <Pressable
      accessibilityRole="radio"
      accessibilityState={{ checked: on }}
      onPress={onPress}
      style={({ pressed }) => [styles.row, !first && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}
    >
      {swatch && (
        <View style={styles.swatch}>
          <View style={[styles.swatchHalf, { backgroundColor: swatch[0] }]} />
          <View style={[styles.swatchHalf, { backgroundColor: swatch[1] }]} />
        </View>
      )}
      <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>{label}</Text>
      {on && <Text style={{ color: t.accent, fontSize: 18, fontWeight: '700' }}>✓</Text>}
    </Pressable>
  );

  return (
    <ScrollView style={{ backgroundColor: t.bg }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
      <Group title="YOUR SECRETS">
        <Row first icon="shieldCheck" label="Check passwords" sub="Weak, reused and old passwords" onPress={() => navigation.navigate('Health')} testID="settings-health" />
        <Row icon="backup" label="Backup" value={lastBackup === undefined ? 'Never' : when(lastBackup)} onPress={() => navigation.navigate('Backup')} testID="settings-backup" />
        <Row icon="import" label="Import from another app" onPress={() => navigation.navigate('Import')} testID="settings-import" />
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
          : autofill
            ? 'Keylo fills sign-in forms in apps and browsers. Tap a login under a field, or "Fill with Keylo", then confirm it’s you.'
            : 'Let Keylo fill sign-in forms in other apps and in your browser. Choose Keylo in Android’s autofill settings.'}>
          <Row first icon="key" label="Fill passwords in other apps" value={autofill ? 'On' : 'Off'} testID="settings-autofill"
            onPress={() => {
              if (KeyloAutofill?.openSettings()) return;
              Alert.alert('Autofill', Platform.OS === 'ios'
                ? 'Open the Settings app, go to Passwords → Password Options, and turn on Keylo.'
                : "This phone doesn't let apps fill passwords.");
            }} />
          <Row icon="eye" label="Suggest before unlocking" value={showMatches ? 'On' : 'Off'} testID="settings-autofill-matches"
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
              ? 'Logins for the site show by name under the field, and Web profiles fill names and addresses, before you unlock. Keylo keeps their names, usernames and profile details (never passwords, and no app-only secrets) encrypted on this phone for that.'
              : 'Only "Fill with Keylo" shows under a field, and Web profiles aren’t offered. Nothing from your vault is kept outside it.'}
          </Text>
        )}
        </>
      )}
      <Group title="LOCK KEYLO" footer="When Keylo leaves the screen for this long, it locks. You unlock again with your fingerprint, face or screen lock.">
        {LOCK_CHOICES.map((c, i) => (
          <Choice key={c.seconds} first={i === 0} label={c.label} on={s.lockAfterSeconds === c.seconds} onPress={() => session.saveSettings({ ...s, lockAfterSeconds: c.seconds })} />
        ))}
      </Group>
      <Group title="CLEAR COPIED VALUES" footer="A copied password or code is removed from the clipboard after this long, if it's still there. Copies never go to your other devices.">
        {CLIP_CHOICES.map((c, i) => (
          <Choice key={c.seconds} first={i === 0} label={c.label} on={s.clipboardClearSeconds === c.seconds} onPress={() => session.saveSettings({ ...s, clipboardClearSeconds: c.seconds })} />
        ))}
      </Group>
      <Group title="THEME" footer="The same themes as Keylo on your computer. Each device keeps its own choice.">
        {THEMES.map((c, i) => (
          <Choice key={c.value} first={i === 0} label={c.label} swatch={c.swatch} on={(s.theme || 'quietviolet') === c.value} onPress={() => session.saveSettings({ ...s, theme: c.value })} />
        ))}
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
          <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>Sync with your computer</Text>
          <Text style={{ color: t.muted, fontSize: 15, marginRight: 8 }}>{syncLine}</Text>
          <Text style={{ color: t.muted, fontSize: 18 }}>›</Text>
        </Pressable>
      </Group>
      <Group title="THIS PHONE">
        <View style={styles.row}>
          <Text style={{ color: t.text, fontSize: 16, marginRight: 12 }}>Vault key</Text>
          <Text style={{ flex: 1, textAlign: 'right', color: t.muted, fontSize: 15 }}>{PROTECTION[status.protection] ?? status.protection}</Text>
        </View>
      </Group>
      {__DEV__ && (
        <Group title="DEVELOPER" footer="Debug builds only. Adds made-up secrets of every type, for trying out screens.">
          <Pressable style={styles.row} accessibilityRole="button" onPress={() => {
            // Required here so a release build never bundles the samples.
            // eslint-disable-next-line @typescript-eslint/no-require-imports
            const { seedSampleVault } = require('../devSeed') as typeof import('../devSeed');
            const { added, error } = seedSampleVault();
            session.changed();
            Alert.alert('Sample secrets', [added ? `Added ${added} sample secrets.` : 'No samples were added.', error && `Skipped: ${error}`].filter(Boolean).join('\n\n'));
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
  swatch: { flexDirection: 'row', width: 22, height: 22, borderRadius: 11, overflow: 'hidden', marginRight: 12 },
  swatchHalf: { flex: 1 },
});
