/** The password generator: a strong random password or a passphrase of words, from the Rust core. */
import { generatePassphrase, generatePassword } from 'keylo-rn';
import React, { useCallback, useEffect, useState } from 'react';
import { Modal, Pressable, StyleSheet, Switch, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useTheme } from './theme';
import { Button, Icon, IconButton, Segmented } from './ui';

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

  return (
    <Modal visible={visible} animationType="slide" transparent statusBarTranslucent navigationBarTranslucent onRequestClose={onClose}>
      <Pressable accessibilityLabel="Close" style={styles.scrim} onPress={onClose} />
      <View style={[styles.sheet, { backgroundColor: t.bg, paddingBottom: insets.bottom + 16 }]}>
        <View style={[styles.grabber, { backgroundColor: t.border }]} />
        <View style={styles.header}>
          <Text style={[styles.title, { color: t.text }]}>Make a password</Text>
          <View style={styles.close}>
            <IconButton name="close" label="Close" onPress={onClose} color={t.muted} />
          </View>
        </View>

        <Segmented<Kind> options={[{ value: 'password', label: 'Password' }, { value: 'words', label: 'Words' }]} value={kind} onChange={setKind} />

        <Pressable accessibilityRole="button" accessibilityLabel="Make another" onPress={make}
          style={[styles.preview, { backgroundColor: t.surface, borderColor: t.border }]}>
          <Text selectable style={[styles.value, { color: t.text }]}>{value}</Text>
          <Icon name="dice" size={22} color={t.accent} />
        </Pressable>

        <View style={[styles.option, { borderColor: t.border }]}>
          <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>{kind === 'password' ? 'Characters' : 'Words'}</Text>
          <Pressable accessibilityRole="button" accessibilityLabel="Fewer" disabled={n <= range.min} onPress={() => step(-1)} style={[styles.step, { borderColor: t.border, opacity: n <= range.min ? 0.4 : 1 }]}>
            <Text style={[styles.stepText, { color: t.accent }]}>−</Text>
          </Pressable>
          <Text style={[styles.count, { color: t.text }]} accessibilityLiveRegion="polite">{n}</Text>
          <Pressable accessibilityRole="button" accessibilityLabel="More" disabled={n >= range.max} onPress={() => step(1)} style={[styles.step, { borderColor: t.border, opacity: n >= range.max ? 0.4 : 1 }]}>
            <Text style={[styles.stepText, { color: t.accent }]}>+</Text>
          </Pressable>
        </View>
        {kind === 'password' && (
          <Pressable accessibilityRole="switch" accessibilityLabel="Use symbols" accessibilityState={{ checked: symbols }} onPress={() => setSymbols(!symbols)}
            style={[styles.option, { borderColor: t.border }]}>
            <Text style={{ flex: 1, color: t.text, fontSize: 16 }}>Symbols (!@#…)</Text>
            <Switch value={symbols} onValueChange={setSymbols} trackColor={{ true: t.accent }} accessibilityElementsHidden importantForAccessibility="no-hide-descendants" />
          </Pressable>
        )}

        <Button title="Use this password" testID="generator-use" onPress={() => onUse(value)} />
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  scrim: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0,0,0,0.45)' },
  sheet: { marginTop: 'auto', width: '100%', maxWidth: 640, alignSelf: 'center', borderTopLeftRadius: 20, borderTopRightRadius: 20, paddingHorizontal: 16, gap: 14 },
  grabber: { alignSelf: 'center', width: 36, height: 5, borderRadius: 3, marginTop: 8 },
  header: { height: 40, alignItems: 'center', justifyContent: 'center' },
  title: { fontSize: 17, fontWeight: '600' },
  close: { position: 'absolute', right: 0 },
  preview: { flexDirection: 'row', alignItems: 'center', gap: 12, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, padding: 16, minHeight: 72 },
  value: { flex: 1, fontFamily: 'monospace', fontSize: 18, lineHeight: 26 },
  option: { flexDirection: 'row', alignItems: 'center', gap: 12, minHeight: 48, borderBottomWidth: StyleSheet.hairlineWidth },
  step: { width: 40, height: 36, borderRadius: 10, borderWidth: StyleSheet.hairlineWidth, alignItems: 'center', justifyContent: 'center' },
  stepText: { fontSize: 22, fontWeight: '500' },
  count: { width: 32, textAlign: 'center', fontSize: 17, fontVariant: ['tabular-nums'] },
});
