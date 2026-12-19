/** Security on a tablet, as on the desktop: a list of pages on the left (your profile, password
 *  checks, activity, tools, the panic button) and the chosen page on the right. The desktop's score isn't
 *  here: it rates agents, access keys and sandboxes, which live on your computer. */
import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import { generatePassphrase, generatePassword } from 'keylo-rn';
import React, { useCallback, useEffect, useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import { biometricsOnly, copySecret, getVault } from '../keylo';
import type { Routes } from '../navigation';
import { LEVELS, levelOf, Shield } from '../profile';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { TopBar } from '../TabletShell';
import { PanicPage } from '../PanicPage';
import { useLayout } from '../layout';
import { Icon, TextButton, ThemedSwitch, type IconName } from '../ui';
import { breakable } from '../Generator';
import { useDeviceWords } from '../deviceWords';
import { dateLabel } from '../dates';
import ActivityScreen from './ActivityScreen';
import DoctorScreen from './DoctorScreen';
import HealthScreen from './HealthScreen';

type Page = 'overview' | 'passwords' | 'doctor' | 'activity' | 'tools' | 'panic';
const PAGES: { id: Page; label: string; hint: string; icon: IconName }[] = [
  { id: 'overview', label: 'Overview', hint: 'How Keylo is protected', icon: 'shield' },
  { id: 'passwords', label: 'Passwords', hint: 'Weak, reused and old', icon: 'shieldCheck' },
  { id: 'doctor', label: 'Doctor', hint: 'Duplicates and stale copies', icon: 'doctor' },
  { id: 'activity', label: 'Activity', hint: 'Every use and change', icon: 'activity' },
  { id: 'tools', label: 'Password generator', hint: 'Make a strong password', icon: 'dice' },
  { id: 'panic', label: 'Panic button', hint: 'Something was exposed', icon: 'panic' },
];

export default function SecurityScreen() {
  const t = useTheme();
  const [page, setPage] = useState<Page>('overview');
  const here = PAGES.find((p) => p.id === page)!;
  const nav = useNavigation<NativeStackNavigationProp<Routes>>();
  const { wide } = useLayout();
  useEffect(() => nav.setOptions({ headerShown: !wide }), [nav, wide]);
  return (
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
    {wide && <TopBar active="Security" />}
    <View style={{ flex: 1, flexDirection: 'row' }}>
      <ScrollView style={[styles.side, { backgroundColor: t.surface, borderRightColor: t.border }]} contentContainerStyle={{ padding: 10, gap: 2 }}>
        {PAGES.map((p) => {
          const on = p.id === page;
          return (
            <Pressable key={p.id} accessibilityRole="tab" accessibilityState={{ selected: on }} testID={`security-${p.id}`} onPress={() => setPage(p.id)}
              style={({ pressed }) => [styles.sideRow, { backgroundColor: on ? t.accentSoft : pressed ? t.border : 'transparent' }]}>
              <Icon name={p.icon} size={18} color={on ? t.accent : t.muted} />
              <View style={{ flex: 1 }}>
                <Text style={{ color: t.text, fontSize: 15, fontWeight: on ? '600' : '500' }}>{p.label}</Text>
                <Text style={{ color: t.muted, fontSize: 12 }}>{p.hint}</Text>
              </View>
            </Pressable>
          );
        })}
      </ScrollView>
      <View style={{ flex: 1 }}>
        <View style={[styles.pageHead, { backgroundColor: t.surface, borderBottomColor: t.border }]}>
          <Icon name={here.icon} size={20} color={t.accent} />
          <Text accessibilityRole="header" style={{ color: t.text, fontSize: 18, fontWeight: '600' }}>{here.label}</Text>
        </View>
        {page === 'overview' && <Overview onPage={setPage} />}
        {page === 'passwords' && <HealthScreen />}
        {page === 'doctor' && <DoctorScreen />}
        {page === 'activity' && <ActivityScreen />}
        {page === 'tools' && <Tools />}
        {page === 'panic' && <PanicPage />}
      </View>
    </View>
    </View>
  );
}

/** Your security profile and the things that keep the vault safe, each with where to change it. */
function Overview({ onPage }: { onPage: (p: Page) => void }) {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes>>();
  const { settings } = useSession();
  const words = useDeviceWords();
  const level = levelOf(settings, biometricsOnly());
  const info = LEVELS.find((l) => l.id === level);
  const v = getVault();
  const sync = v.syncStatus();
  const lastBackup = v.lastBackupMs();
  const lock = settings.lockAfterSeconds === 0 ? 'As soon as you leave Keylo' : `After ${Math.round(settings.lockAfterSeconds / 60)} minute${settings.lockAfterSeconds === 60 ? '' : 's'} away`;
  const facts: { label: string; value: string; action: string; onPress: () => void }[] = [
    { label: 'Locks', value: lock, action: 'Change', onPress: () => nav.navigate('Settings') },
    { label: 'Copied passwords clear', value: `After ${settings.clipboardClearSeconds} seconds`, action: 'Change', onPress: () => nav.navigate('Settings') },
    { label: 'Unlock with', value: biometricsOnly() ? `${cap(words.biometric)} only` : cap(words.unlock), action: 'Change', onPress: () => nav.navigate('Settings') },
    { label: 'Backup', value: lastBackup === undefined ? 'Never made' : `Last made ${dateLabel(Number(lastBackup)).toLowerCase()}`, action: 'Back up', onPress: () => nav.navigate('Backup') },
    { label: 'Sync', value: sync ? `On, with ${sync.location}` : 'Off', action: sync ? 'Open' : 'Set up', onPress: () => nav.navigate('Sync') },
  ];
  return (
    <ScrollView contentContainerStyle={styles.content}>
      <View style={[styles.card, styles.profile, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Shield level={level} size={44} notch={t.surface} />
        <View style={{ flex: 1, gap: 4 }}>
          <Text style={{ color: t.text, fontSize: 18, fontWeight: '700' }}>{info ? `${info.label} profile` : 'Custom profile'}</Text>
          <Text style={{ color: t.muted, fontSize: 14, lineHeight: 20 }}>{info?.sub ?? 'Your own mix of settings.'}</Text>
        </View>
        <TextButton title="Change profile" onPress={() => nav.navigate('Settings')} />
      </View>
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
        {facts.map((f, i) => (
          <View key={f.label} style={[styles.fact, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }]}>
            <Text style={{ color: t.muted, fontSize: 14, width: 190 }}>{f.label}</Text>
            <Text style={{ color: t.text, fontSize: 15, flex: 1 }}>{f.value}</Text>
            <TextButton title={f.action} onPress={f.onPress} />
          </View>
        ))}
      </View>
      <View style={[styles.card, styles.profile, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name="doctor" size={26} color={t.accent} />
        <Text style={{ color: t.text, fontSize: 15, flex: 1, lineHeight: 21 }}>Clean up your vault: find secrets saved twice, old copies and look-alikes.</Text>
        <TextButton title="Open Doctor" onPress={() => onPage('doctor')} />
      </View>
      <View style={[styles.card, styles.profile, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name="shieldCheck" size={26} color={t.accent} />
        <Text style={{ color: t.text, fontSize: 15, flex: 1, lineHeight: 21 }}>Find weak, reused and old passwords, and logins without a one-time code.</Text>
        <TextButton title="Check passwords" primary onPress={() => onPage('passwords')} />
      </View>
    </ScrollView>
  );
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** The password generator, as on the desktop: make a password or a passphrase and copy it. Nothing is
 *  saved. A tablet's Security tab shows it; on a phone it's its own screen, from Settings. */
export function Tools() {
  const t = useTheme();
  return (
    <ScrollView style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
      <Text style={{ color: t.muted, fontSize: 15, lineHeight: 21 }}>Make a strong password or passphrase. Nothing here is saved unless you paste it into a secret.</Text>
      <MakeOne kind="password" />
      <MakeOne kind="passphrase" />
    </ScrollView>
  );
}

function MakeOne({ kind }: { kind: 'password' | 'passphrase' }) {
  const t = useTheme();
  const { settings } = useSession();
  const isPassword = kind === 'password';
  const [min, max] = isPassword ? [8, 64] : [3, 10];
  const [size, setSize] = useState(isPassword ? 20 : 5);
  const [symbols, setSymbols] = useState(true);
  const [value, setValue] = useState('');
  const [copied, setCopied] = useState(false);
  const make = useCallback(() => {
    setValue(isPassword ? generatePassword(size, symbols) : generatePassphrase(size));
    setCopied(false);
  }, [isPassword, size, symbols]);
  useEffect(make, [make]);
  const step = (d: number) => setSize((n) => Math.max(min, Math.min(max, n + d)));
  const stepButton = (d: number) => (
    <Pressable accessibilityRole="button" accessibilityLabel={`${d < 0 ? 'Fewer' : 'More'} ${isPassword ? 'characters' : 'words'}`}
      accessibilityState={{ disabled: d < 0 ? size <= min : size >= max }} disabled={d < 0 ? size <= min : size >= max}
      onPress={() => step(d)} onLongPress={() => step(d * (isPassword ? 8 : 2))} testID={`tools-${kind}-${d < 0 ? 'less' : 'more'}`}
      style={[styles.step, { borderColor: t.border, opacity: (d < 0 ? size <= min : size >= max) ? 0.4 : 1 }]}>
      <Icon name={d < 0 ? 'minus' : 'add'} size={16} color={t.text} />
    </Pressable>
  );
  return (
    <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, padding: 18, gap: 10 }]}>
      <Text style={{ color: t.text, fontSize: 17, fontWeight: '600' }}>{isPassword ? 'Password' : 'Passphrase'}</Text>
      <Text style={{ color: t.muted, fontSize: 13 }}>
        {isPassword ? "Random characters: best where you'll paste it." : 'Random words: easier to type and remember, just as hard to guess when it\'s long.'}
      </Text>
      <Text selectable accessible accessibilityLabel={`${isPassword ? 'Password' : 'Passphrase'}: ${value}`} accessibilityLiveRegion="polite" testID={`tools-${kind}-value`}
        style={[styles.value, { color: t.text, borderColor: t.border, backgroundColor: t.bg }]}>{isPassword ? value : breakable(value)}</Text>
      <View style={styles.controls}>
        {stepButton(-1)}
        <Text style={{ color: t.text, fontSize: 14, minWidth: 100, textAlign: 'center' }}>{isPassword ? `${size} characters` : `${size} words`}</Text>
        {stepButton(1)}
        {isPassword && (
          <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6, marginLeft: 12 }}>
            <ThemedSwitch value={symbols} onValueChange={setSymbols} accessibilityLabel="Symbols" />
            <Text style={{ color: t.text, fontSize: 14 }}>Symbols</Text>
          </View>
        )}
        <View style={{ flex: 1 }} />
        <TextButton title="New" label={`Make another ${kind}`} icon="sync" onPress={make} testID={`tools-${kind}-new`} />
        <TextButton title={copied ? 'Copied' : 'Copy'} icon="copy" primary onPress={() => {
          copySecret(value, settings.clipboardClearSeconds);
          setCopied(true);
        }} testID={`tools-${kind}-copy`} />
      </View>
      {copied && <Text style={{ color: t.muted, fontSize: 13 }}>Copied. Keylo doesn't keep a copy of it, and it clears from the clipboard in {settings.clipboardClearSeconds} seconds.</Text>}
    </View>
  );
}

const styles = StyleSheet.create({
  side: { width: 250, flexGrow: 0, borderRightWidth: StyleSheet.hairlineWidth },
  sideRow: { flexDirection: 'row', alignItems: 'center', gap: 10, minHeight: 52, paddingHorizontal: 12, borderRadius: 9 },
  pageHead: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 14, paddingLeft: 28, paddingRight: 16, borderBottomWidth: StyleSheet.hairlineWidth },
  content: { padding: 24, gap: 16, maxWidth: 820, width: '100%', alignSelf: 'center' },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  profile: { flexDirection: 'row', alignItems: 'center', gap: 16, padding: 18 },
  value: { fontFamily: 'monospace', fontSize: 17, padding: 14, borderRadius: 10, borderWidth: StyleSheet.hairlineWidth },
  controls: { flexDirection: 'row', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  step: { width: 44, height: 44, borderRadius: 9, borderWidth: StyleSheet.hairlineWidth, alignItems: 'center', justifyContent: 'center' },
  fact: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 18, minHeight: 56 },
});
