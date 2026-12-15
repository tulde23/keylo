/**
 * Settings → Secret types: your own types, which you can make, change and delete here, and Keylo's
 * built-in ones, whose icon and color you can change. The same types as on your computer; changes
 * sync to your other devices.
 */
import { useFocusEffect, useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { SecretType } from 'keylo-rn';
import React, { useCallback, useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import { errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Group, Icon, Para, SecretIcon } from '../ui';
import { showAlert } from '../Dialog';

export default function TypesScreen() {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'Types'>>();
  const session = useSession();
  const [types, setTypes] = useState<SecretType[]>([]);
  const [uses, setUses] = useState<Record<string, number>>({});

  // Read again on coming back from the editor.
  useFocusEffect(
    useCallback(() => {
      try {
        const v = getVault();
        setTypes(v.types());
        const count: Record<string, number> = {};
        for (const s of v.list()) {
          if (s.typeId) count[s.typeId.toLowerCase()] = (count[s.typeId.toLowerCase()] ?? 0) + 1;
        }
        setUses(count);
      } catch (e) {
        if (isLockedError(e)) session.lock();
        else showAlert('Keylo', errorText(e));
      }
    }, [session, session.revision]),
  );

  const own = types.filter((x) => x.custom).sort((a, b) => a.name.localeCompare(b.name));
  // Passkeys are made by signing up on a site or app; their look is Keylo's.
  const builtIn = types.filter((x) => !x.custom && x.id !== 'passkey').sort((a, b) => a.name.localeCompare(b.name));
  const usedBy = (x: SecretType) => {
    const n = uses[x.id.toLowerCase()] ?? 0;
    return n === 0 ? 'Not used yet' : n === 1 ? '1 secret' : `${n} secrets`;
  };

  const row = (x: SecretType, i: number) => (
    <Pressable key={x.id} accessibilityRole="button" accessibilityLabel={`${x.name}, ${usedBy(x)}`} onPress={() => nav.navigate('TypeEdit', { id: x.id })}
      testID={`type-${x.id}`}
      style={({ pressed }) => [styles.row, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}>
      <SecretIcon icon={x.icon} color={x.color} size={32} />
      <View style={{ flex: 1, paddingVertical: 10 }}>
        <Text style={{ color: t.text, fontSize: 16 }} numberOfLines={1}>{x.name}</Text>
        <Text style={{ color: t.muted, fontSize: 13, marginTop: 2 }} numberOfLines={1}>
          {[usedBy(x), x.fields.map((f) => f.label).join(', ')].join('  ·  ')}
        </Text>
      </View>
      <Icon name="chevronRight" size={18} color={t.muted} />
    </Pressable>
  );

  return (
    <ScrollView style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
      <Para>A type gives a secret its fields, like a card number and expiry date for a credit card. Changes here reach your other devices when they sync.</Para>
      <Group title="YOUR TYPES">
        {own.map(row)}
        <Pressable accessibilityRole="button" onPress={() => nav.navigate('TypeEdit', {})} testID="type-new"
          style={({ pressed }) => [styles.row, own.length > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}>
          <View style={[styles.add, { backgroundColor: t.accentSoft }]}><Icon name="add" size={18} color={t.accent} /></View>
          <Text style={{ flex: 1, color: t.accent, fontSize: 16 }}>{own.length ? 'New type' : 'Make your own type'}</Text>
        </Pressable>
      </Group>
      <Group title="BUILT-IN TYPES" footer="Their fields are fixed. You can change their icon and color.">
        {builtIn.map(row)}
      </Group>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 24, paddingBottom: 48 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 16, minHeight: 56 },
  add: { width: 32, height: 32, borderRadius: 8, alignItems: 'center', justifyContent: 'center' },
});
