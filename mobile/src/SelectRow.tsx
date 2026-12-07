/**
 * A setting with a few fixed choices, as one row: its name, then the current choice and a ▾. A tap
 * opens a sheet listing the choices; picking one saves it and closes the sheet. Takes the space of
 * one row instead of one per choice.
 */
import React, { useState } from 'react';
import { Modal, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useTheme } from './theme';
import { Icon } from './ui';

export type SelectOption<T> = { value: T; label: string; swatch?: [string, string] };

export function Swatch({ colors }: { colors: [string, string] }) {
  return (
    <View style={styles.swatch}>
      <View style={[styles.swatchHalf, { backgroundColor: colors[0] }]} />
      <View style={[styles.swatchHalf, { backgroundColor: colors[1] }]} />
    </View>
  );
}

export default function SelectRow<T extends string | number>({ label, options, value, onChange, first, testID }: {
  label: string;
  options: SelectOption<T>[];
  value: T;
  onChange: (value: T) => void;
  first?: boolean;
  testID?: string;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const [open, setOpen] = useState(false);
  const current = options.find((o) => o.value === value) ?? options[0];

  return (
    <>
      <Pressable testID={testID} accessibilityRole="button" accessibilityLabel={`${label}: ${current.label}`} accessibilityHint="Opens the choices"
        onPress={() => setOpen(true)}
        style={({ pressed }) => [styles.row, !first && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}>
        <Text style={{ flex: 1, color: t.text, fontSize: 16 }} numberOfLines={1}>{label}</Text>
        {current.swatch && <Swatch colors={current.swatch} />}
        <Text style={{ color: t.muted, fontSize: 15 }} numberOfLines={1}>{current.label}</Text>
        <Icon name="chevronDown" size={18} color={t.muted} />
      </Pressable>
      <Modal visible={open} transparent animationType="fade" statusBarTranslucent onRequestClose={() => setOpen(false)}>
        <Pressable style={styles.backdrop} onPress={() => setOpen(false)} accessibilityLabel="Close" accessibilityRole="button">
          <Pressable onPress={() => {}} accessibilityViewIsModal
            style={[styles.sheet, { backgroundColor: t.surface, borderColor: t.border, marginBottom: insets.bottom + 12 }]}>
            <Text style={[styles.title, { color: t.muted }]} accessibilityRole="header">{label}</Text>
            <ScrollView bounces={false} style={{ maxHeight: 420 }}>
              {options.map((o, i) => {
                const on = o.value === value;
                return (
                  <Pressable key={String(o.value)} accessibilityRole="radio" accessibilityState={{ checked: on }}
                    testID={testID ? `${testID}-${o.value}` : undefined}
                    onPress={() => { setOpen(false); if (!on) onChange(o.value); }}
                    style={({ pressed }) => [styles.row, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}>
                    {o.swatch && <Swatch colors={o.swatch} />}
                    <Text style={{ flex: 1, color: t.text, fontSize: 16, fontWeight: on ? '600' : '400' }}>{o.label}</Text>
                    {on && <Icon name="check" size={20} color={t.accent} />}
                  </Pressable>
                );
              })}
            </ScrollView>
          </Pressable>
        </Pressable>
      </Modal>
    </>
  );
}

const styles = StyleSheet.create({
  row: { flexDirection: 'row', alignItems: 'center', gap: 10, paddingHorizontal: 16, minHeight: 50 },
  backdrop: { flex: 1, justifyContent: 'flex-end', padding: 12, backgroundColor: 'rgba(0,0,0,0.35)' },
  sheet: { borderRadius: 16, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden', paddingTop: 12 },
  title: { fontSize: 13, fontWeight: '600', marginHorizontal: 16, marginBottom: 4, textTransform: 'uppercase', letterSpacing: 0.4 },
  swatch: { width: 22, height: 22, borderRadius: 11, overflow: 'hidden', flexDirection: 'row' },
  swatchHalf: { flex: 1 },
});
