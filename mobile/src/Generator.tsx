/** The password generator: a strong random password or a passphrase of words, from the Rust core. */
import { generatePassphrase, generatePassword } from 'keylo-rn';
import React, { useCallback, useEffect, useState } from 'react';
import { Modal, Pressable, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useTheme } from './theme';
import { Button, Icon, IconButton, Segmented, SheetHeader, ThemedSwitch } from './ui';

type Kind = 'password' | 'words';

const LENGTHS = { password: { min: 12, max: 64, step: 4, start: 20 }, words: { min: 4, max: 10, step: 1, start: 5 } };

export function Generator({ visible, onUse, onClose }: { visible: boolean; onUse: (value: string) => void; onClose: () => void }) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const [kind, setKind] = useState<Kind>('password');
  const [length, setLength] = useState<Record<Kind, number>>({ password: LENGTHS.password.start, words: LENGTHS.words.start });
  const [symbols, setSymbols] = useState(true);
  const [value, setValue] = useState('');

  const make = useCallback(() => {
    setValue(kind === 'password' ? generatePassword(length.password, symbols) : generatePassphrase(length.words));
  }, [kind, length, symbols]);

  useEffect(() => {
    if (visible) make();
  }, [visible, make]);

  const range = LENGTHS[kind];
  const n = length[kind];
  const step = (d: number) => setLength({ ...length, [kind]: Math.max(range.min, Math.min(range.max, n + d * range.step)) });

  const words = kind === 'words';
  const unit = words ? 'words' : 'characters';
  return (
    <Modal visible={visible} animationType="slide" transparent statusBarTranslucent navigationBarTranslucent onRequestClose={onClose}>
      <Pressable accessibilityLabel="Close" style={styles.scrim} onPress={onClose} />
      <View style={[styles.sheet, { backgroundColor: t.bg, paddingBottom: insets.bottom + 16 }]}>
        <SheetHeader title="Password generator" onClose={onClose} />

        <Segmented<Kind> label="Kind" options={[{ value: 'password', label: 'Password' }, { value: 'words', label: 'Words' }]} value={kind} onChange={setKind} />

        <View style={[styles.preview, { backgroundColor: t.surface, borderColor: t.border }]}>
          {/* Read out as the password itself; "Make another" is its own button. */}
          <Text selectable accessible accessibilityLabel={`${words ? 'Passphrase' : 'Password'}: ${value}`} accessibilityLiveRegion="polite"
            style={[styles.value, { color: t.text }]} testID="generator-value">{breakable(value)}</Text>
          <IconButton name="dice" label="Make another" color={t.accent} onPress={make} testID="generator-again" />
        </View>

        {/* The same height for both kinds, so the sheet doesn't jump when you switch. */}
        <View style={styles.options}>
          <View style={[styles.option, { borderColor: t.border }]}>
            <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>{words ? 'Words' : 'Characters'}</Text>
            <Pressable accessibilityRole="button" accessibilityLabel={`Fewer ${unit}`} accessibilityState={{ disabled: n <= range.min }} disabled={n <= range.min} onPress={() => step(-1)}
              style={[styles.step, { borderColor: t.border, opacity: n <= range.min ? 0.4 : 1 }]}>
              <Icon name="minus" size={20} color={t.accent} />
            </Pressable>
            <Text style={[styles.count, { color: t.text }]} accessibilityLabel={`${n} ${unit}`} accessibilityLiveRegion="polite">{n}</Text>
            <Pressable accessibilityRole="button" accessibilityLabel={`More ${unit}`} accessibilityState={{ disabled: n >= range.max }} disabled={n >= range.max} onPress={() => step(1)}
              style={[styles.step, { borderColor: t.border, opacity: n >= range.max ? 0.4 : 1 }]}>
              <Icon name="add" size={20} color={t.accent} />
            </Pressable>
          </View>
          {!words && (
            <Pressable accessibilityRole="switch" accessibilityLabel="Use symbols" accessibilityState={{ checked: symbols }} onPress={() => setSymbols(!symbols)}
              style={[styles.option, { borderColor: t.border }]}>
              <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>Symbols (!@#…)</Text>
              <ThemedSwitch value={symbols} onValueChange={setSymbols} accessibilityElementsHidden importantForAccessibility="no-hide-descendants" />
            </Pressable>
          )}
        </View>

        <Button title={words ? 'Use this passphrase' : 'Use this password'} testID="generator-use" onPress={() => onUse(value)} />
      </View>
    </Modal>
  );
}

/** A passphrase breaks onto the next line only after a hyphen, never inside a word. */
export const breakable = (value: string) => value.replace(/-/g, '-\u200B');

const styles = StyleSheet.create({
  scrim: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0,0,0,0.45)' },
  sheet: { marginTop: 'auto', width: '100%', maxWidth: 640, alignSelf: 'center', borderTopLeftRadius: 20, borderTopRightRadius: 20, paddingHorizontal: 16, gap: 14 },
  options: { minHeight: 104 },
  preview: { flexDirection: 'row', alignItems: 'center', gap: 8, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, paddingLeft: 16, paddingRight: 6, paddingVertical: 12, minHeight: 80 },
  value: { flex: 1, fontFamily: 'monospace', fontSize: 18, lineHeight: 26 },
  option: { flexDirection: 'row', alignItems: 'center', gap: 12, minHeight: 52, borderBottomWidth: StyleSheet.hairlineWidth },
  step: { minWidth: 44, minHeight: 44, borderRadius: 10, borderWidth: StyleSheet.hairlineWidth, alignItems: 'center', justifyContent: 'center' },
  count: { minWidth: 36, textAlign: 'center', fontSize: 17, fontVariant: ['tabular-nums'] },
});
