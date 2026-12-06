/** Browse folders: a panel from the bottom with every folder as a tree, and how many secrets each holds. */
import React, { useEffect, useState } from 'react';
import { FlatList, Modal, Platform, Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useTheme } from './theme';
import { Icon } from './ui';

export type FolderRow = { path: string; count: number };

export default function FolderSheet({
  visible,
  folders,
  total,
  current,
  onPick,
  onClose,
}: {
  visible: boolean;
  /** Every folder path, parents included, sorted, with its secret count (subfolders included). */
  folders: FolderRow[];
  /** How many secrets in all. */
  total: number;
  current?: string;
  onPick: (folder: string | undefined) => void;
  onClose: () => void;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const ios = Platform.OS === 'ios';
  const [filter, setFilter] = useState('');
  useEffect(() => {
    if (!visible) setFilter('');
  }, [visible]);
  // Filtering shows the matching folders flat, by full path; otherwise the whole tree.
  const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
  const flat = words.length > 0;
  const rows: (FolderRow | null)[] = flat
    ? folders.filter((f) => words.every((w) => f.path.toLowerCase().includes(w)))
    : [null, ...folders]; // null: all secrets

  const list = (
    <FlatList
      data={rows}
      keyExtractor={(r) => r?.path ?? '(all)'}
      keyboardShouldPersistTaps="handled"
      ListEmptyComponent={<Text style={[styles.none, { color: t.muted }]}>No folder matches “{filter.trim()}”.</Text>}
      contentContainerStyle={{ paddingVertical: 8, paddingBottom: insets.bottom + 16 }}
      renderItem={({ item }) => {
        const depth = item && !flat ? item.path.split('/').length - 1 : 0;
        const on = item ? item.path.toLowerCase() === current?.toLowerCase() : current === undefined;
        const name = item ? (flat ? item.path : item.path.split('/').pop()) : 'All secrets';
        return (
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ selected: on }}
            accessibilityLabel={item ? `${item.path}, ${item.count} secrets` : `All secrets, ${total}`}
            onPress={() => onPick(item?.path)}
            style={({ pressed }) => [styles.row, { paddingLeft: 20 + depth * 22, backgroundColor: on ? t.accentSoft : pressed ? t.surface : 'transparent' }]}
          >
            <Icon name={item ? 'folder' : 'search'} size={18} color={on ? t.accent : t.muted} />
            <Text style={[styles.name, { color: on ? t.accent : t.text, fontWeight: on || (depth === 0 && !flat) ? '600' : '400' }]} numberOfLines={1}>
              {name}
            </Text>
            <Text style={[styles.count, { color: t.muted }]}>{item ? item.count : total}</Text>
            {on && <Icon name="check" size={18} color={t.accent} />}
          </Pressable>
        );
      }}
    />
  );

  const header = (
    <View style={[styles.header, { borderBottomColor: t.border }]}>
      <Text style={[styles.title, { color: t.text }]}>Folders</Text>
      <Pressable accessibilityRole="button" onPress={onClose} hitSlop={10} style={styles.close}>
        <Text style={{ color: t.accent, fontSize: 17 }}>{ios ? 'Cancel' : 'Close'}</Text>
      </Pressable>
    </View>
  );

  const filterBox = (
    <View style={[styles.filter, { backgroundColor: t.surface, borderColor: t.border }]}>
      <Icon name="search" size={18} color={t.muted} />
      <TextInput
        value={filter}
        onChangeText={setFilter}
        placeholder="Filter folders"
        placeholderTextColor={t.muted}
        autoCapitalize="none"
        autoCorrect={false}
        accessibilityLabel="Filter folders"
        style={[styles.filterInput, { color: t.text }]}
      />
      {filter !== '' && (
        <Pressable accessibilityRole="button" accessibilityLabel="Clear filter" hitSlop={10} onPress={() => setFilter('')}>
          <Icon name="close" size={16} color={t.muted} />
        </Pressable>
      )}
    </View>
  );

  if (ios) {
    return (
      <Modal visible={visible} animationType="slide" presentationStyle="pageSheet" onRequestClose={onClose}>
        <View style={{ flex: 1, backgroundColor: t.bg }}>
          {header}
          {filterBox}
          {list}
        </View>
      </Modal>
    );
  }
  return (
    <Modal visible={visible} animationType="slide" transparent statusBarTranslucent navigationBarTranslucent onRequestClose={onClose}>
      <Pressable accessibilityLabel="Close" style={styles.scrim} onPress={onClose} />
      {/* A fixed height, so filtering doesn't make it jump, and the filter box stays above the keyboard. */}
      <View style={[styles.sheet, { backgroundColor: t.bg }]}>
        <View style={[styles.grabber, { backgroundColor: t.border }]} />
        {header}
        {filterBox}
        {list}
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  header: { height: 52, alignItems: 'center', justifyContent: 'center', borderBottomWidth: StyleSheet.hairlineWidth },
  title: { fontSize: 17, fontWeight: '600' },
  close: { position: 'absolute', right: 16 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingRight: 20, minHeight: 50, marginHorizontal: 8, borderRadius: 12 },
  name: { flex: 1, fontSize: 16 },
  count: { fontSize: 14, fontVariant: ['tabular-nums'] },
  filter: { flexDirection: 'row', alignItems: 'center', gap: 10, margin: 12, marginBottom: 4, paddingHorizontal: 12, height: 44, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth },
  filterInput: { flex: 1, fontSize: 16, paddingVertical: 0 },
  none: { textAlign: 'center', fontSize: 15, paddingVertical: 32 },
  scrim: { flex: 1, backgroundColor: 'rgba(0,0,0,0.45)' },
  sheet: { height: '75%', borderTopLeftRadius: 20, borderTopRightRadius: 20, overflow: 'hidden' },
  grabber: { alignSelf: 'center', width: 36, height: 5, borderRadius: 3, marginTop: 8 },
});
