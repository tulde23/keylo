/**
 * Filter Secrets by type: every type you have, with how many secrets each holds, most first (Login,
 * API key, Passkey…). A panel from the bottom, a page sheet on iOS, like the folder list. The search
 * also takes `type:passkey`, as on the desktop.
 */
import React from 'react';
import { FlatList, Modal, Platform, Pressable, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useTheme } from './theme';
import { Icon } from './ui';

export type TypeRow = { id: string; name: string; n: number };

export default function TypeSheet({ visible, types, total, current, onPick, onClose }: {
  visible: boolean;
  types: TypeRow[];
  total: number;
  current?: string;
  /** undefined: every type. */
  onPick: (typeId: string | undefined) => void;
  onClose: () => void;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const ios = Platform.OS === 'ios';
  const rows: (TypeRow | null)[] = [null, ...types];

  const list = (
    <FlatList
      data={rows}
      keyExtractor={(r) => r?.id ?? '(all)'}
      contentContainerStyle={{ paddingVertical: 8, paddingBottom: insets.bottom + 16 }}
      renderItem={({ item }) => {
        const on = item ? item.id === current : !current;
        const name = item ? item.name : 'All types';
        const n = item ? item.n : total;
        return (
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ selected: on }}
            accessibilityLabel={`${name}, ${n === 1 ? '1 secret' : `${n} secrets`}`}
            testID={`type-${item?.id ?? 'all'}`}
            onPress={() => onPick(item?.id)}
            style={({ pressed }) => [styles.row, { backgroundColor: on ? t.accentSoft : pressed ? t.surface : 'transparent' }]}
          >
            <Text style={[styles.name, { color: on ? t.accent : t.text, fontWeight: on ? '600' : '400' }]} numberOfLines={1}>{name}</Text>
            <Text style={[styles.count, { color: t.muted }]}>{n}</Text>
            {on && <Icon name="check" size={18} color={t.accent} />}
          </Pressable>
        );
      }}
    />
  );

  const header = (
    <View style={[styles.header, { borderBottomColor: t.border }]}>
      <Text style={[styles.title, { color: t.text }]}>Types</Text>
      <Pressable accessibilityRole="button" onPress={onClose} hitSlop={10} style={styles.close}>
        <Text style={{ color: t.accent, fontSize: 17 }}>{ios ? 'Cancel' : 'Close'}</Text>
      </Pressable>
    </View>
  );

  if (ios) {
    return (
      <Modal visible={visible} animationType="slide" presentationStyle="pageSheet" onRequestClose={onClose}>
        <View style={{ flex: 1, backgroundColor: t.bg }}>
          {header}
          {list}
        </View>
      </Modal>
    );
  }
  return (
    <Modal visible={visible} animationType="slide" transparent statusBarTranslucent navigationBarTranslucent onRequestClose={onClose}>
      <Pressable accessibilityLabel="Close" style={styles.scrim} onPress={onClose} />
      <View style={[styles.sheet, { backgroundColor: t.bg }]}>
        <View style={[styles.grabber, { backgroundColor: t.border }]} />
        {header}
        {list}
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  header: { height: 52, alignItems: 'center', justifyContent: 'center', borderBottomWidth: StyleSheet.hairlineWidth },
  title: { fontSize: 17, fontWeight: '600' },
  close: { position: 'absolute', right: 16 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingLeft: 20, paddingRight: 20, minHeight: 50, marginHorizontal: 8, borderRadius: 12 },
  name: { flex: 1, fontSize: 16 },
  count: { fontSize: 14, fontVariant: ['tabular-nums'] },
  scrim: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0,0,0,0.45)' },
  sheet: { maxHeight: '75%', marginTop: 'auto', width: '100%', maxWidth: 640, alignSelf: 'center', borderTopLeftRadius: 20, borderTopRightRadius: 20, overflow: 'hidden' },
  grabber: { alignSelf: 'center', width: 36, height: 5, borderRadius: 3, marginTop: 8 },
});
