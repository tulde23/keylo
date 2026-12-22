import { useNavigation, useRoute } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import React, { useEffect, useLayoutEffect, useState } from 'react';
import { AppState, Linking, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import KeyloAutofill from '../../modules/keylo-autofill';
import { refreshAutofillIndex } from '../autofill/autofillIndex';
import { canExportToApp, exportSummary, exportToApp, leftOutText } from '../exchange';
import { authenticate, biometricsOnly, biometricsProblem, errorText, getVault, setRequireBiometrics } from '../keylo';
import type { Routes } from '../navigation';
import { sendFeedback, STORE_PAGE, SUPPORT_EMAIL } from '../feedback';
import { useLayout, versionText } from '../layout';
import { useSession } from '../session';
import { MODES, THEMES, useTheme } from '../theme';
import SelectRow from '../SelectRow';
import { Button, Icon, Row, TextButton, type IconName } from '../ui';
import { iosAutofillPath, useDeviceWords } from '../deviceWords';
import { showAlert } from '../Dialog';
import { when } from './BackupScreen';
import { heldCount } from './HeldChangesScreen';
import { LEVELS, levelOf, Shield, type Level } from '../profile';
import { ProfileCard } from '../ProfileCard';
import { AppearanceCards } from '../AppearanceCards';
import TypesScreen from './TypesScreen';
import { autoCheckOn, checkForUpdate, installUpdate, setAutoCheck, type UpdateCheck } from '../updates';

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

/** Where the vault's key is kept, in plain words. */
const protection = (id: string, device: string): string => ({
  'android-keystore': `In this ${device}'s security chip`,
  'ios-secure-enclave': `In this ${device}'s security chip`,
  'ios-keychain': 'Behind your passcode',
}[id] ?? id);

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
  // A tablet, as on the desktop: the sections on the left, and one section at a time on the right.
  const { wide } = useLayout();
  const asked = (useRoute().params as { section?: string } | undefined)?.section;
  const [section, setSection] = useState(SECTIONS.find((x) => x.id === asked)?.id ?? SECTIONS[0].id);
  // A phone, as a tablet but one page at a time: Settings opens on a short list; each section is a page.
  const page = !wide ? SECTIONS.find((x) => x.id === asked) : undefined;
  const words = useDeviceWords();
  useLayoutEffect(() => {
    if (page) navigation.setOptions({ title: page.label });
  }, [navigation, page]);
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

  // "Keep one-time codes separate": turning it off lets more in, so it asks for biometrics first.
  const toggleCodesSeparate = async () => {
    const on = !s.keepCodesSeparate;
    if (!on) {
      const r = await authenticate('Allow one-time codes next to passwords');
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
      showAlert(`Let your ${words.lock} open Keylo?`, Platform.OS === 'ios'
        ? `Keylo will open with ${words.unlock}. Confirm with ${words.biometric} to change it.`
        : `Keylo will open with ${words.unlock}. Confirm with ${words.biometric} to change it.`, [
        { text: 'Cancel', style: 'cancel' },
        { text: `Allow ${words.lock}`, onPress: () => void changeKey(false) },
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
      `Keylo will open only with ${words.biometric}, never your ${words.lock}.\n\n`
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

  const [update, setUpdate] = useState<'idle' | 'checking' | UpdateCheck>('idle');
  const [autoUpdate, setAutoUpdate] = useState(autoCheckOn);
  const checkUpdate = async () => {
    setUpdate('checking');
    setUpdate(await checkForUpdate());
  };

  const Group = ({ title, footer, children }: { title: string; footer?: string; children: React.ReactNode }) => (
    (wide && (sectionOf(title) !== section || DESKTOP_CARDS.includes(title))) || (!wide && (!page || sectionOf(title) !== page.id)) ? null : <View style={{ gap: 6 }}>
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
      {on && <Icon name="check" size={20} color={t.accent} />}
    </Pressable>
  );

  // The phone's first page: the tools, then one row per section of settings.
  const levelLabel = level ? LEVELS.find((l) => l.id === level)?.label : 'Custom';
  // Grouped by what you came to do: check, organize, your own settings, your data, help.
  const Section = ({ title, children }: { title: string; children: React.ReactNode }) => (
    <View style={{ gap: 6 }}>
      <Text style={[styles.groupTitle, { color: t.muted }]} accessibilityRole="header">{title}</Text>
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>{children}</View>
    </View>
  );
  const home = !wide && !page && (
    <>
      {conflicts > 0 && (
        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.accent }]}>
          <Row first icon="merge" label="Sync conflicts" sub="Secrets changed in two places. Choose which to keep." value={String(conflicts)}
            onPress={() => navigation.navigate('Conflicts')} testID="settings-conflicts" />
        </View>
      )}
      <Section title="CHECK">
        <Row first icon="shieldCheck" label="Passwords" sub="Weak, reused and old passwords" onPress={() => navigation.navigate('Health')} testID="settings-health" />
        <Row icon="doctor" label="Doctor" sub="Secrets saved twice, old copies and look-alikes" onPress={() => navigation.navigate('Doctor')} testID="settings-doctor" />
        <Row icon="activity" label="Activity" sub={sync ? `This ${words.device} and your other devices` : `Every change on this ${words.device}`} onPress={() => navigation.navigate('Activity')} testID="settings-activity" />
      </Section>
      <Section title="ORGANIZE">
        <Row first icon="folder" label="Folders" sub="Make, rename, move and delete them" onPress={() => navigation.navigate('Folders')} testID="settings-folders" />
        <Row icon="shapes" label="Secret types" sub="Make your own, or change icons and colors" onPress={() => navigation.navigate('Types')} testID="settings-types" />
        <Row icon="dice" label="Password generator" sub="Make a strong password to copy" onPress={() => navigation.navigate('PasswordGenerator')} testID="settings-generator" />
      </Section>
      <Section title="YOU">
        <Row first icon="shield" label="Security profile" value={levelLabel} onPress={() => navigation.push('Settings', { section: 'profile' })} testID="settings-section-profile" />
        <Row icon="lock" label="Unlock & locking" onPress={() => navigation.push('Settings', { section: 'locking' })} testID="settings-section-locking" />
        {KeyloAutofill?.isSupported() && (
          <Row icon="key" label="Autofill" value={autofill ? 'On' : 'Off'} onPress={() => navigation.push('Settings', { section: 'autofill' })} testID="settings-section-autofill" />
        )}
        <Row icon="palette" label="Appearance" onPress={() => navigation.push('Settings', { section: 'appearance' })} testID="settings-section-appearance" />
      </Section>
      <Section title="DATA">
        <Row first icon="sync" label="Sync" value={held > 0 ? `${held} to review` : syncLine} onPress={() => navigation.navigate('Sync')} testID="settings-sync" />
        <Row icon="backup" label="Backup" value={lastBackup === undefined ? 'Never' : when(lastBackup)} onPress={() => navigation.navigate('Backup')} testID="settings-backup" />
        <Row icon="print" label="Paper copy" sub="Print your most important passwords for a safe" onPress={() => navigation.navigate('Paper')} testID="settings-paper" />
        <Row icon="import" label="Import from another app" onPress={() => navigation.navigate('Import')} testID="settings-import" />
        {canExportToApp && (
          <Row icon="export" label="Send to another app" sub="Logins, passkeys and notes, to another password manager" onPress={() => void moveToAnotherApp()} testID="settings-export" />
        )}
      </Section>
      <Section title="HELP">
        <Row first icon="info" label="Feedback & about" onPress={() => navigation.push('Settings', { section: 'about' })} testID="settings-section-about" />
        <Row icon="settings" label="Set up Keylo again" sub="Unlock, AutoFill and where your passwords are" onPress={() => navigation.navigate('Setup', { again: true })} testID="settings-setup" />
        {__DEV__ && <Row icon="book" label="Developer" onPress={() => navigation.push('Settings', { section: 'dev' })} testID="settings-section-dev" />}
      </Section>
      {/* On its own, in red, so it's easy to find in a hurry. */}
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.danger }]}>
        <Row first icon="panic" iconColor={t.danger} label="Panic button" sub="Something was exposed? What to change first" onPress={() => navigation.navigate('Panic')} testID="settings-panic" />
      </View>
    </>
  );

  const body = (
    <ScrollView key={wide ? section : 'all'} style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic"
      contentContainerStyle={[styles.content, wide && styles.wideContent]}>
      {!wide && !page && <Button title="Lock now" icon="lock" kind="secondary" onPress={session.lock} testID="settings-lock" />}
      {home}
      {(wide || page) && (
        <>
          <Group title="BACKUP & IMPORT" footer="A backup is one encrypted file with everything in your vault. Keep it somewhere safe, away from this device.">
            <Row first icon="backup" label="Backup" value={lastBackup === undefined ? 'Never' : when(lastBackup)} onPress={() => navigation.navigate('Backup')} testID="settings-backup" />
            <Row icon="print" label="Paper copy" sub="Print your most important passwords for a safe" onPress={() => navigation.navigate('Paper')} testID="settings-paper" />
            <Row icon="import" label="Import from another app" onPress={() => navigation.navigate('Import')} testID="settings-import" />
            {canExportToApp && (
              <Row icon="export" label="Send to another app" sub="Logins, passkeys and notes, to another password manager" onPress={() => void moveToAnotherApp()} testID="settings-export" />
            )}
          </Group>
          {conflicts > 0 && (
            <Group title="SYNC CONFLICTS">
              <Row first icon="merge" label="Sync conflicts" value={String(conflicts)} onPress={() => navigation.navigate('Conflicts')} testID="settings-conflicts" />
            </Group>
          )}
        </>
      )}
      {wide && section === 'appearance' && (
        <AppearanceCards theme={s.theme || 'quietviolet'} mode={s.mode || 'system'}
          onTheme={(v) => session.saveSettings({ ...s, theme: v })} onMode={(v) => session.saveSettings({ ...s, mode: v })} />
      )}
      {KeyloAutofill?.isSupported() && (
        <>
        <Group title="AUTOFILL" footer={Platform.OS === 'ios'
          ? autofill
            ? 'Keylo fills passwords in apps and Safari. Tap a sign-in field, tap your login above the keyboard (or the key, then Keylo), then confirm it’s you.'
            : `Let Keylo fill passwords in apps and Safari. Turn on Keylo in the Settings app → ${iosAutofillPath()}.`
          : autofill && chrome === 'off'
            ? 'Chrome fills with Google’s password manager until you choose Autofill using another service in its settings. Tap Use Keylo in Chrome.'
          : autofill
            ? 'Keylo fills sign-in forms in apps and browsers. Tap a login under a field, or "Fill with Keylo", then confirm it’s you.'
            : 'Let Keylo fill sign-in forms in other apps and in your browser. Choose Keylo in Android’s autofill settings.'}>
          <Row first icon="key" label="Fill passwords in other apps" value={autofill ? 'On' : 'Off'} testID="settings-autofill"
            onPress={() => {
              if (KeyloAutofill?.openSettings()) return;
              showAlert('Autofill', Platform.OS === 'ios'
                ? `Open the Settings app, go to ${iosAutofillPath()}, and turn on Keylo.`
                : "This device doesn't let apps fill passwords.");
            }} />
          {autofill && chrome && (
            <Row icon="key" label="Use Keylo in Chrome" value={chrome === 'on' ? 'On' : 'Off'} testID="settings-chrome-autofill"
              onPress={() => {
                if (KeyloAutofill?.openChromeAutofill?.()) return;
                showAlert('Chrome', 'Open Chrome, then Settings → Autofill services, and choose Autofill using another service.');
              }} />
          )}
          <Row icon="eye" label="Suggest before unlocking" checked={showMatches} testID="settings-autofill-matches"
            onPress={() => {
              const next = !showMatches;
              KeyloAutofill?.setShowsMatches(next);
              if (next) refreshAutofillIndex();
              setShowMatches(next);
            }} />
        </Group>
        {autofill && (wide ? section === 'autofill' : page?.id === 'autofill') && (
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
      {wide && section === 'profile' && offer && (
        <View testID="profile-offer" style={[styles.card, { backgroundColor: t.surface, borderColor: t.accent, padding: 16, gap: 10 }]}>
          <Text style={{ color: t.text, fontSize: 15 }}>
            {offer.device} changed your profile to {LEVELS.find((l) => l.id === offer.level)?.label}.
            {offer.looser ? ' It asks less often. Apply it only if you made that change.' : ''}
          </Text>
          <View style={{ flexDirection: 'row', gap: 10, justifyContent: 'flex-end' }}>
            <TextButton title="Keep this device's" onPress={keepOffer} testID="profile-offer-keep" />
            <TextButton title="Apply here" primary onPress={() => void applyOffer()} testID="profile-offer-apply" />
          </View>
        </View>
      )}
      {wide && section === 'profile' && (
        <ProfileCard settings={s} biometricsOnly={strict} level={level} onChoose={(id) => chooseLevel(id)} onToggleCodes={() => void toggleCodesSeparate()} onFineTune={() => setSection('locking')} />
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
              <TextButton title={`Keep this ${words.device}’s`} onPress={keepOffer} testID="profile-offer-keep" />
              <TextButton title="Apply here" primary onPress={() => void applyOffer()} testID="profile-offer-apply" />
            </View>
          </View>
        )}
        {LEVELS.map((l, i) => (
          <Pressable key={l.id} testID={`profile-${l.id}`} accessibilityRole="radio" accessibilityState={{ checked: level === l.id }}
            onPress={() => level !== l.id && chooseLevel(l.id)}
            style={({ pressed }) => [styles.row, { gap: 12, paddingVertical: 12 }, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}>
            <Shield level={l.id} size={28} notch={t.surface} />
            <View style={{ flex: 1 }}>
              <Text style={{ color: t.text, fontSize: 16, fontWeight: level === l.id ? '700' : '400' }}>{l.label}</Text>
              <Text style={{ color: t.muted, fontSize: 13 }}>{l.sub}</Text>
            </View>
            {level === l.id && <Icon name="check" size={20} color={t.accent} />}
          </Pressable>
        ))}
      </Group>
      <Group title="LOCKING AND COPYING" footer={`Keylo locks when it's been off the screen this long, even if you don't come back to it${Platform.OS === 'ios' ? ', and as soon as iOS pauses it in the background' : ''}. You unlock again with ${strict ? words.biometric : words.unlock}. A copied password or code is removed from the clipboard after its time, if it's still there, and never goes to your other devices.`}>
        <SelectRow first testID="lock-after" label="Lock Keylo" value={s.lockAfterSeconds}
          options={LOCK_CHOICES.map((c) => ({ value: c.seconds, label: c.label }))}
          onChange={(v) => session.saveSettings({ ...s, lockAfterSeconds: v })} />
        <SelectRow testID="clear-after" label="Clear copied values" value={s.clipboardClearSeconds}
          options={CLIP_CHOICES.map((c) => ({ value: c.seconds, label: c.label }))}
          onChange={(v) => session.saveSettings({ ...s, clipboardClearSeconds: v })} />
        <Row icon={words.icon} label="Require biometrics" testID="require-biometrics"
          sub={strict ? `Only ${words.biometric} opens Keylo` : `Your ${words.lock} opens Keylo too`}
          checked={strict}
          onPress={changingKey ? undefined : () => void toggleBiometrics()} />
      </Group>
      <Group title="ONE-TIME CODES" footer={s.keepCodesSeparate
        ? 'Keylo won’t save a one-time code in a login that has a password. Codes you already saved stay: Passwords lists the important ones.'
        : 'Keeping a code with its password is handy, but anyone who gets into Keylo then has both. For email, banking and other key accounts, a passkey or a separate authenticator app is safer.'}>
        <Row first icon="shieldCheck" label="Keep one-time codes separate" testID="keep-codes-separate"
          checked={!!s.keepCodesSeparate}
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
      <Group title="SYNC" footer={sync ? undefined : `Optional: share secrets with your other devices, through ${Platform.OS === 'ios' ? 'iCloud Drive or Google Drive' : 'Google Drive'}.`}>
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
          <Icon name="chevronRight" size={18} color={t.muted} />
        </Pressable>
      </Group>
      <Group title={`THIS ${words.device.toUpperCase()}`}>
        <View style={styles.row}>
          <Text style={{ color: t.text, fontSize: 16, marginRight: 12 }}>Vault key</Text>
          <Text style={{ flex: 1, textAlign: 'right', color: t.muted, fontSize: 15 }}>{protection(status.protection, words.device)}</Text>
        </View>
      </Group>
      {(wide || page) && (
        <Group title="SET UP AGAIN">
          <Row first icon="shieldCheck" label="Set up Keylo again" sub="Unlock, AutoFill and where your passwords are" onPress={() => navigation.navigate('Setup', { again: true })} testID="settings-setup" />
        </Group>
      )}
      <Group title="SEND FEEDBACK" footer="Problems, ideas and questions go to Keylo's public GitHub page. Email stays between you and us. Keylo fills in its version and your device, never anything from your vault. Don't paste a secret's value.">
        <Row first icon="bug" label="Report a problem" onPress={() => void sendFeedback('bug')} testID="feedback-bug" />
        <Row icon="lightbulb" label="Suggest an idea" onPress={() => void sendFeedback('idea')} testID="feedback-idea" />
        <Row icon="help" label="Ask a question" onPress={() => void sendFeedback('question')} testID="feedback-question" />
        <Row icon="mail" label="Email us" sub={SUPPORT_EMAIL} onPress={() => void sendFeedback('email')} testID="feedback-email" />
        {STORE_PAGE && <Row icon="star" label="Rate Keylo" sub="In Google Play" onPress={() => void Linking.openURL(STORE_PAGE!)} testID="feedback-rate" />}
      </Group>
      <Group title="UPDATES" footer={`${STORE_TITLE} installs Keylo's updates. Keylo asks it at most once a day, or when you tap, and sends nothing about you or your vault.`}>
        <UpdatesRow state={update} check={() => void checkUpdate()} />
        <Row label="Check automatically" sub="Once a day, after Keylo opens. A note above your secrets says when there's an update." checked={autoUpdate}
          onPress={() => { setAutoCheck(!autoUpdate); setAutoUpdate(!autoUpdate); }} testID="updates-auto" />
      </Group>
      <Group title="ABOUT" footer={`© ${new Date().getFullYear()} Admonis LLC. Keylo is free and open source (MIT).`}>
        <View style={styles.row} testID="settings-version" accessible accessibilityLabel={`Version ${versionText()}`}>
          <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>Version</Text>
          <Text selectable style={{ color: t.muted, fontSize: 16 }}>{versionText()}</Text>
        </View>
        {LEGAL.map((l) => (
          <Pressable
            key={l.page}
            accessibilityRole="link"
            onPress={() => void Linking.openURL(`https://keylo.dev/${l.page}/`)}
            style={({ pressed }) => [styles.row, { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}
          >
            <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>{l.label}</Text>
            <Icon name="external" size={18} color={t.muted} />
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
            <Text style={{ color: t.accent, fontSize: 16 }}>Add sample secrets</Text>
          </Pressable>
        </Group>
      )}
    </ScrollView>
  );
  if (!wide) return body;

  // A tablet, as on the desktop: the sections on the left, the chosen one on the right under a header.
  const here = SECTIONS.find((x) => x.id === section) ?? SECTIONS[0];
  return (
    <View style={{ flex: 1, flexDirection: 'row', backgroundColor: 'transparent' }}>
      <ScrollView style={[styles.side, { backgroundColor: t.surface, borderRightColor: t.border }]} contentContainerStyle={{ padding: 10, gap: 2 }}>
        {SECTIONS.filter((x) => x.id !== 'dev' || __DEV__).map((x) => {
          const on = x.id === section;
          return (
            <Pressable key={x.id} accessibilityRole="tab" accessibilityState={{ selected: on }} testID={`section-${x.id}`} onPress={() => setSection(x.id)}
              style={({ pressed }) => [styles.sideRow, { backgroundColor: on ? t.accentSoft : pressed ? t.border : 'transparent' }]}>
              <Icon name={x.icon} size={18} color={on ? t.accent : t.muted} />
              <Text style={{ color: t.text, fontSize: 15, fontWeight: on ? '600' : '400' }}>{x.label}</Text>
            </Pressable>
          );
        })}
      </ScrollView>
      <View style={{ flex: 1 }}>
        <View style={[styles.sectionHead, { backgroundColor: t.surface, borderBottomColor: t.border }]}>
          <Icon name={here.icon} size={20} color={t.accent} />
          <Text accessibilityRole="header" style={{ color: t.text, fontSize: 18, fontWeight: '600' }}>{here.label}</Text>
        </View>
        {section === 'types' ? <View style={{ flex: 1, width: '100%', maxWidth: 900, alignSelf: 'center' }}><TypesScreen /></View> : body}
      </View>
    </View>
  );
}

/** The store where this Keylo's updates come from. */
const STORE_NAME = Platform.OS === 'ios' ? 'the App Store' : 'Google Play';
const STORE_TITLE = Platform.OS === 'ios' ? 'The App Store' : 'Google Play';

/**
 * Updates: asks the store whether there's a newer Keylo, when tapped. The store installs it;
 * a found update opens Google Play's update screen or the App Store page. The screen keeps the
 * state (its Group is remade each render, so a row inside it can't).
 */
function UpdatesRow({ state, check }: { state: 'idle' | 'checking' | UpdateCheck; check: () => void }) {
  let row: React.ReactNode;
  if (state === 'idle') {
    row = <Row first icon="sync" label="Check for updates" sub={`Asks ${STORE_NAME} whether there's a newer Keylo.`} onPress={check} testID="updates-check" />;
  } else if (state === 'checking') {
    row = <Row first icon="sync" label="Checking for updates…" testID="updates-checking" />;
  } else if (state.kind === 'current') {
    row = <Row first icon="check" label="Keylo is up to date" sub={`Version ${versionText()}. Tap to check again.`} onPress={check} testID="updates-current" />;
  } else if (state.kind === 'available') {
    const found = state;
    row = (
      <Row
        first
        icon="arrowDown"
        label={found.version ? `Update to Keylo ${found.version}` : 'Update Keylo'}
        sub={found.notes ?? `A newer Keylo is in ${STORE_NAME}.`}
        onPress={() => void installUpdate(found)}
        testID="updates-available"
      />
    );
  } else if (state.kind === 'unlisted') {
    row = (
      <Row
        first
        icon="info"
        label={`Not from ${STORE_NAME}`}
        sub={`${STORE_TITLE} doesn't list this Keylo. If you installed it from ${Platform.OS === 'ios' ? 'TestFlight' : 'somewhere else'}, check for updates there.`}
        onPress={check}
        testID="updates-unlisted"
      />
    );
  } else {
    row = <Row first icon="warning" label="Couldn't check for updates" sub={`${state.message} Tap to try again.`} onPress={check} testID="updates-failed" />;
  }
  return row;
}

/** Settings' sections on a tablet, in the desktop's order and words, and the groups each shows.
 *  Passwords, Activity, Doctor and Folders aren't here: as on the desktop, they're under the
 *  Security and Folders tabs. */
const SECTIONS: { id: string; label: string; icon: IconName; groups: string[] }[] = [
  { id: 'profile', label: 'Security profile', icon: 'shield', groups: ['SECURITY PROFILE', 'ONE-TIME CODES'] },
  { id: 'locking', label: 'Unlock & locking', icon: 'lock', groups: ['LOCKING AND COPYING', 'THIS DEVICE', 'THIS PHONE', 'THIS TABLET', 'THIS IPHONE', 'THIS IPAD', 'SET UP AGAIN'] },
  { id: 'appearance', label: 'Appearance', icon: 'palette', groups: ['THEME', 'LIGHT OR DARK'] },
  { id: 'types', label: 'Secret types', icon: 'shapes', groups: [] },
  { id: 'autofill', label: 'Autofill', icon: 'globe', groups: ['AUTOFILL'] },
  { id: 'sync', label: 'Sync', icon: 'sync', groups: ['SYNC', 'SYNC CONFLICTS'] },
  { id: 'backup', label: 'Backup & import', icon: 'backup', groups: ['BACKUP & IMPORT'] },
  { id: 'about', label: 'Feedback & about', icon: 'info', groups: ['UPDATES', 'SEND FEEDBACK', 'ABOUT'] },
  { id: 'dev', label: 'Developer', icon: 'book', groups: ['DEVELOPER'] },
];
/** Groups a tablet shows as the desktop's cards instead (ProfileCard). */
const DESKTOP_CARDS = ['SECURITY PROFILE', 'ONE-TIME CODES', 'THEME', 'LIGHT OR DARK', 'YOUR SECRETS'];
/** The section a group is in: a group no section names shows under About, never nowhere. */
const sectionOf = (title: string) => SECTIONS.find((x) => x.groups.includes(title))?.id ?? 'about';

const styles = StyleSheet.create({
  content: { padding: 16, gap: 24, paddingBottom: 48 },
  wideContent: { paddingHorizontal: 28, paddingTop: 24, maxWidth: 820, width: '100%', alignSelf: 'center' },
  side: { width: 250, flexGrow: 0, borderRightWidth: StyleSheet.hairlineWidth },
  sideRow: { flexDirection: 'row', alignItems: 'center', gap: 10, minHeight: 44, paddingHorizontal: 12, borderRadius: 9 },
  sectionHead: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 14, paddingLeft: 28, paddingRight: 16, borderBottomWidth: StyleSheet.hairlineWidth },
  groupTitle: { fontSize: 13, marginLeft: 16 },
  footer: { fontSize: 13, marginHorizontal: 16, lineHeight: 18 },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  row: { flexDirection: 'row', alignItems: 'center', paddingHorizontal: 16, minHeight: 50 },
  badge: { minWidth: 22, height: 22, borderRadius: 11, paddingHorizontal: 6, alignItems: 'center', justifyContent: 'center', marginRight: 8 },
});
