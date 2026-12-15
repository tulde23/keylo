/**
 * Settings → Appearance on a tablet, as the desktop's (AppearanceSection): light or dark as three
 * tiles with a tiny Keylo window each, then the themes as colour tiles. Each applies as it's picked.
 */
import React from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import Svg, { Defs, LinearGradient, Rect, Stop } from 'react-native-svg';

import { MODES, THEMES, useTheme } from './theme';
import { Icon, type IconName } from './ui';

const MODE_ICON: Record<string, IconName> = { system: 'device', light: 'sun', dark: 'moon' };
const MODE_HELP: Record<string, string> = {
  system: 'Follows your device as it switches.',
  light: 'Always light.',
  dark: 'Always dark.',
};

export function AppearanceCards({ theme, mode, onTheme, onMode }: {
  theme: string;
  mode: string;
  onTheme: (v: string) => void;
  onMode: (v: string) => void;
}) {
  const t = useTheme();
  const chosen = THEMES.find((x) => x.value === theme) ?? THEMES[0];
  const card = [styles.card, { backgroundColor: t.surface, borderColor: t.border }];
  return (
    <View style={{ gap: 18 }}>
      <View style={card}>
        <Text style={[styles.h2, { color: t.text }]}>Light or dark</Text>
        <Text style={{ color: t.muted, fontSize: 14 }}>Changes right away. Set on each device.</Text>
        <View accessibilityRole="radiogroup" accessibilityLabel="Light or dark" style={styles.tiles}>
          {MODES.map((m) => {
            const on = mode === m.value;
            return (
              <Pressable key={m.value} accessibilityRole="radio" accessibilityState={{ checked: on }} testID={`mode-${m.value}`}
                onPress={() => onMode(m.value)}
                style={({ pressed }) => [styles.tile, { borderColor: on ? t.accent : t.border, backgroundColor: on ? t.accentSoft : pressed ? t.border : t.bg }]}>
                <MiniWindow mode={m.value} accent={chosen.swatch} border={on ? t.accent : t.border} />
                <View style={{ flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' }}>
                  <View style={{ flexDirection: 'row', alignItems: 'center', gap: 6 }}>
                    <Icon name={MODE_ICON[m.value] ?? 'settings'} size={15} color={t.text} />
                    <Text style={{ color: t.text, fontSize: 14, fontWeight: '700' }}>{m.label}</Text>
                  </View>
                  {on && <Icon name="check" size={16} color={t.accent} />}
                </View>
                <Text style={{ color: t.muted, fontSize: 12.5 }}>{MODE_HELP[m.value]}</Text>
              </Pressable>
            );
          })}
        </View>
      </View>

      <View style={card}>
        <Text style={[styles.h2, { color: t.text }]}>Theme</Text>
        <Text style={{ color: t.muted, fontSize: 14 }}>The accent color and the tint of the surfaces. With sync, it applies on all your devices.</Text>
        <View accessibilityRole="radiogroup" accessibilityLabel="Theme" style={styles.themes}>
          {THEMES.map((x) => {
            const on = theme === x.value;
            return (
              <Pressable key={x.value} accessibilityRole="radio" accessibilityState={{ checked: on }} accessibilityLabel={x.label} testID={`theme-${x.value}`}
                onPress={() => onTheme(x.value)}
                style={({ pressed }) => [styles.theme, { borderColor: on ? t.accent : t.border, backgroundColor: on ? t.accentSoft : pressed ? t.border : t.bg }]}>
                <View style={styles.swatch}>
                  <Svg width="100%" height="100%" style={StyleSheet.absoluteFill}>
                    <Defs>
                      <LinearGradient id={`g-${x.value}`} x1="0" y1="0" x2="1" y2="1">
                        <Stop offset="0" stopColor={x.swatch[0]} />
                        <Stop offset="1" stopColor={x.swatch[1]} />
                      </LinearGradient>
                    </Defs>
                    <Rect x="0" y="0" width="100%" height="100%" fill={`url(#g-${x.value})`} />
                  </Svg>
                  {on && <Icon name="check" size={18} color="#FFFFFF" />}
                </View>
                <Text style={{ color: t.text, fontSize: 13, fontWeight: '700' }} numberOfLines={1}>{x.label}</Text>
              </Pressable>
            );
          })}
        </View>
        <Text style={{ color: t.muted, fontSize: 12.5 }}>{chosen.description}</Text>
      </View>
    </View>
  );
}

const LIGHT = { bg: '#FFFFFF', side: '#F1F1F4', line: '#DCDCE3' };
const DARK = { bg: '#18181B', side: '#232328', line: '#3A3A42' };

/** A tiny Keylo window: a sidebar, a few rows and an accent button, in light, dark or both. */
function MiniWindow({ mode, accent, border }: { mode: string; accent: [string, string]; border: string }) {
  const half = (c: typeof LIGHT) => (
    <View style={{ flex: 1, flexDirection: 'row', backgroundColor: c.bg }}>
      <View style={{ width: '28%', backgroundColor: c.side, gap: 5, paddingVertical: 8, paddingHorizontal: 6 }}>
        <View style={[styles.bar, { backgroundColor: accent[1], opacity: 0.8 }]} />
        <View style={[styles.bar, { backgroundColor: c.line }]} />
        <View style={[styles.bar, { backgroundColor: c.line }]} />
      </View>
      <View style={{ flex: 1, gap: 6, paddingVertical: 9, paddingHorizontal: 8 }}>
        <View style={[styles.row, { backgroundColor: c.line }]} />
        <View style={[styles.row, { backgroundColor: c.line, width: '60%' }]} />
        <View style={[styles.row, { backgroundColor: c.line }]} />
        <View style={{ marginTop: 'auto', alignSelf: 'flex-end', width: '34%', height: 10, borderRadius: 4, backgroundColor: accent[0] }} />
      </View>
    </View>
  );
  return (
    <View style={[styles.mini, { borderColor: border }]} accessibilityElementsHidden importantForAccessibility="no-hide-descendants">
      {mode === 'system' ? <>{half(LIGHT)}{half(DARK)}</> : half(mode === 'dark' ? DARK : LIGHT)}
    </View>
  );
}

const styles = StyleSheet.create({
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, padding: 18, gap: 8 },
  h2: { fontSize: 17, fontWeight: '600' },
  tiles: { flexDirection: 'row', gap: 12, marginTop: 6 },
  tile: { flex: 1, gap: 6, padding: 14, borderRadius: 12, borderWidth: 1 },
  mini: { flexDirection: 'row', height: 76, borderRadius: 8, overflow: 'hidden', borderWidth: 1, marginBottom: 4 },
  bar: { height: 5, borderRadius: 3 },
  row: { height: 6, borderRadius: 3 },
  themes: { flexDirection: 'row', flexWrap: 'wrap', gap: 10, marginTop: 10 },
  theme: { width: '18.4%', minWidth: 96, flexGrow: 1, alignItems: 'center', gap: 8, paddingTop: 10, paddingHorizontal: 8, paddingBottom: 12, borderRadius: 12, borderWidth: 1 },
  swatch: { width: '100%', height: 64, borderRadius: 10, overflow: 'hidden', alignItems: 'center', justifyContent: 'center' },
});
