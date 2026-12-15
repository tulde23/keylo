/**
 * Settings → Security profile on a tablet, laid out as the desktop's (SecurityProfileSection): the
 * level with a large shield, the four levels side by side, Custom with the way back to the closest
 * level, a table of what the level sets here, then where to keep 2FA codes.
 */
import type { MobileSettings } from 'keylo-rn';
import React from 'react';
import { Platform, Pressable, StyleSheet, Switch, Text, View } from 'react-native';

import { CUSTOM_COLOR, LEVELS, Shield, type Level } from './profile';
import { useTheme } from './theme';
import { TextButton } from './ui';

/** How a device opens Keylo with biometrics only, in its own words. */
const BIOMETRIC = Platform.OS === 'ios' ? 'Face ID or Touch ID' : 'your fingerprint or face';

/** The desktop's words for each level, said for a phone or tablet. */
const WORDS: Record<Level, { short: string; blurb: string }> = {
  relaxed: { short: 'Asks least', blurb: 'Asks the least. For a device only you use.' },
  balanced: { short: "Keylo's defaults", blurb: "Keylo's defaults. Good for most people." },
  careful: { short: 'Asks more', blurb: `Locks at once, and only ${BIOMETRIC} opens Keylo.` },
  paranoid: { short: 'Asks every time', blurb: 'The strictest. Also keeps 2FA codes apart from passwords.' },
};

type Values = { lockAfterSeconds: number; clipboardClearSeconds: number; biometricsOnly: boolean; keepCodesSeparate: boolean };

const time = (s: number) => (s % 60 === 0 ? `${s / 60} minute${s === 60 ? '' : 's'}` : `${s} seconds`);

function rows(v: Values): { key: string; label: string; value: string }[] {
  const face = Platform.OS === 'ios' ? 'Face ID or Touch ID' : 'Fingerprint or face';
  return [
    { key: 'lock', label: 'Lock Keylo', value: v.lockAfterSeconds === 0 ? 'As soon as you leave it' : `After ${time(v.lockAfterSeconds)} away` },
    { key: 'clip', label: 'Clear copied values', value: `After ${time(v.clipboardClearSeconds)}` },
    { key: 'unlock', label: 'Unlock with', value: v.biometricsOnly ? `${face} only` : `${face}, or your ${Platform.OS === 'ios' ? 'passcode' : 'screen lock'}` },
    { key: 'codes', label: 'Keep 2FA codes separate', value: v.keepCodesSeparate ? 'On' : 'Off' },
  ];
}

export function ProfileCard({ settings, biometricsOnly, level, onChoose, onToggleCodes, onFineTune }: {
  settings: MobileSettings;
  biometricsOnly: boolean;
  /** The level the settings match; null: Custom. */
  level: Level | null;
  onChoose: (level: Level) => void;
  onToggleCodes: () => void;
  /** Opens the settings one by one (Locking & copying). */
  onFineTune: () => void;
}) {
  const t = useTheme();
  const current: Values = { lockAfterSeconds: settings.lockAfterSeconds, clipboardClearSeconds: settings.clipboardClearSeconds, biometricsOnly, keepCodesSeparate: !!settings.keepCodesSeparate };
  const custom = level === null;
  const shown = LEVELS.find((l) => l.id === level);
  // The closest level: the one sharing the most settings (the stricter on a tie).
  const base = [...LEVELS].reverse().reduce((best, l) => {
    const n = rows(l).filter((r, i) => r.value === rows(current)[i].value).length;
    return n > best.n ? { l, n } : best;
  }, { l: LEVELS[1], n: -1 }).l;
  const mine = rows(current);
  const theirs = rows(base);
  const differs = mine.filter((r, i) => r.value !== theirs[i].value);

  return (
    <View style={{ gap: 18 }}>
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, gap: 14 }]} accessibilityLabel="Security profile" testID="profile-card">
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 16 }}>
          <Shield level={level} size={56} notch={t.surface} />
          <View style={{ flex: 1 }}>
            <Text style={{ color: t.text, fontSize: 18, fontWeight: '700' }}>{shown ? shown.label : 'Custom'}</Text>
            <Text style={{ color: t.muted, fontSize: 13 }}>{shown ? WORDS[shown.id].blurb : `Your own mix of settings. Closest to ${base.label}.`}</Text>
          </View>
        </View>

        {custom && (
          <View style={[styles.custom, { borderColor: CUSTOM_COLOR, backgroundColor: t.bg }]} accessibilityRole="text" testID="profile-custom">
            <Text style={{ flex: 1, color: t.text, fontSize: 13, lineHeight: 19 }}>
              You changed {differs.length === 1 ? <Text style={{ fontWeight: '700' }}>{differs[0].label}</Text> : <Text style={{ fontWeight: '700' }}>{differs.length} settings</Text>} by hand, so this is a
              Custom profile. The closest level is <Text style={{ fontWeight: '700', color: base.color }}>{base.label}</Text>.
            </Text>
            <TextButton title={`Back to ${base.label}`} onPress={() => onChoose(base.id)} testID="profile-back" />
          </View>
        )}

        <View accessibilityRole="radiogroup" accessibilityLabel="Level" style={styles.levels}>
          {LEVELS.map((l) => {
            const on = !custom && level === l.id;
            return (
              <Pressable key={l.id} accessibilityRole="radio" accessibilityState={{ checked: on }} testID={`profile-${l.id}`}
                onPress={() => !on && onChoose(l.id)}
                style={({ pressed }) => [styles.level, {
                  borderColor: on ? l.color : pressed ? l.color : t.border,
                  borderWidth: on ? 2 : 1,
                  backgroundColor: on ? `${l.color}1A` : t.surface,
                }]}>
                <Shield level={l.id} size={26} notch={t.surface} />
                <View style={{ flex: 1 }}>
                  <Text style={{ color: t.text, fontSize: 14, fontWeight: '700' }}>{l.label}</Text>
                  <Text style={{ color: t.muted, fontSize: 12 }} numberOfLines={1}>{WORDS[l.id].short}</Text>
                </View>
              </Pressable>
            );
          })}
        </View>
        <Text style={{ color: t.muted, fontSize: 12 }}>
          A level you pick is offered to your other devices, and each one applies it only when you say so. From Careful on, only {BIOMETRIC} opens Keylo.
        </Text>

        <View style={[styles.table, { borderColor: t.border }]}>
          {mine.map((r, i) => {
            const changed = custom && r.value !== theirs[i].value;
            return (
              <View key={r.key} style={[styles.tr, { backgroundColor: changed ? t.bg : 'transparent' }, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }]}>
                <Text style={{ flex: 1, color: t.text, fontSize: 13 }}>{r.label}</Text>
                <Text style={{ color: t.text, fontSize: 13, fontWeight: '600', textAlign: 'right' }}>
                  {r.value}{changed && <Text style={{ color: t.muted, fontWeight: '400' }}> ({base.label}: {theirs[i].value})</Text>}
                </Text>
              </View>
            );
          })}
        </View>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 12 }}>
          <Text style={{ flex: 1, color: t.muted, fontSize: 12, lineHeight: 17 }}>
            Always on, at every level: encryption, {Platform.OS === 'ios' ? 'Face ID, Touch ID or your passcode' : 'your fingerprint, face or screen lock'} to unlock, and locking when your device locks.
            Change a setting on its own and your profile becomes Custom.
          </Text>
          <TextButton title="Fine-tune" icon="settings" onPress={onFineTune} testID="profile-fine-tune" />
        </View>
      </View>

      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, gap: 10 }]} accessibilityLabel="Where to keep 2FA codes">
        <Text style={{ color: t.text, fontSize: 17, fontWeight: '600' }}>Where to keep 2FA codes</Text>
        <Text style={{ color: t.muted, fontSize: 14, lineHeight: 20 }}>
          Keylo can keep a login's one-time code next to its password. That's handy, but anyone who gets into Keylo then has
          both. For your email, bank and other key accounts, a passkey or a separate authenticator app is safer. Check
          passwords lists the ones to look at.
        </Text>
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 12 }}>
          <View style={{ flex: 1 }}>
            <Text style={{ color: t.text, fontSize: 15, fontWeight: '600' }}>Keep 2FA codes separate</Text>
            <Text style={{ color: t.muted, fontSize: 13 }}>
              {current.keepCodesSeparate
                ? "Keylo won't save a one-time code in a login that has a password, anywhere. Codes you already saved stay."
                : 'Off: you can keep a login\'s code with its password. The Paranoid level turns this on.'}
            </Text>
          </View>
          <Switch value={current.keepCodesSeparate} onValueChange={onToggleCodes} accessibilityLabel="Keep 2FA codes separate"
            testID="keep-codes-separate" trackColor={{ true: t.accent, false: t.border }} />
        </View>
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, padding: 18 },
  custom: { flexDirection: 'row', alignItems: 'center', gap: 10, padding: 12, borderRadius: 8, borderWidth: 1, borderStyle: 'dashed' },
  levels: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  level: { flexGrow: 1, flexBasis: '22%', minWidth: 150, flexDirection: 'row', alignItems: 'center', gap: 10, paddingVertical: 10, paddingHorizontal: 12, borderRadius: 10 },
  table: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 8, overflow: 'hidden' },
  tr: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingVertical: 8, paddingHorizontal: 12 },
});
