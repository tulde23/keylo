/**
 * Folders as a tree, with how many secrets each holds: a panel from the bottom (a page sheet on
 * iOS). To browse ("All secrets" first), or, with `choosing`, to choose where a secret goes ("No
 * folder" first, and a new folder from what's typed in the filter).
 */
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
  choosing = false,
}: {
  visible: boolean;
  /** Every folder path, parents included, sorted, with its secret count (subfolders included). */
  folders: FolderRow[];
  /** How many secrets in all. */
  total: number;
  current?: string;
  onPick: (folder: string | undefined) => void;
  onClose: () => void;
  /** Choose a folder for a secret, rather than browse: "No folder" first, and new folders allowed. */
  choosing?: boolean;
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
  // What's typed, as a folder path: "Work / New " is "Work/New".
  const typed = filter.split('/').map((p) => p.trim()).filter(Boolean).join('/');
  const exists = folders.some((f) => f.path.toLowerCase() === typed.toLowerCase());
  const create: FolderRow | undefined = choosing && typed && !exists ? { path: typed, count: -1 } : undefined;
  const rows: (FolderRow | null)[] = flat
    ? [...(create ? [create] : []), ...folders.filter((f) => words.every((w) => f.path.toLowerCase().includes(w)))]
    : [null, ...folders]; // null: all secrets (browsing), or no folder (choosing)

  const list = (
    <FlatList
      data={rows}
      keyExtractor={(r) => r?.path ?? '(all)'}
      keyboardShouldPersistTaps="handled"
      ListEmptyComponent={<Text style={[styles.none, { color: t.muted }]}>No folder matches “{filter.trim()}”.</Text>}
      contentContainerStyle={{ paddingVertical: 8, paddingBottom: insets.bottom + 16 }}
      renderItem={({ item }) => {
        const isNew = item?.count === -1;
        const depth = item && !flat ? item.path.split('/').length - 1 : 0;
        const on = !isNew && (item ? item.path.toLowerCase() === current?.toLowerCase() : !current);
        const none = choosing ? 'No folder' : 'All secrets';
        const name = isNew ? `New folder “${item!.path}”` : item ? (flat ? item.path : item.path.split('/').pop()) : none;
        return (
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ selected: on }}
            accessibilityLabel={isNew ? name : item ? `${item.path}, ${item.count === 1 ? '1 secret' : `${item.count} secrets`}` : choosing ? none : `All secrets, ${total === 1 ? '1 secret' : `${total} secrets`}`}
            onPress={() => onPick(item?.path)}
            style={({ pressed }) => [styles.row, { paddingLeft: 20 + depth * 22, backgroundColor: on ? t.accentSoft : pressed ? t.surface : 'transparent' }]}
          >
            <Icon name={isNew ? 'add' : item ? 'folder' : choosing ? 'close' : 'search'} size={18} color={on || isNew ? t.accent : t.muted} />
            <Text style={[styles.name, { color: on || isNew ? t.accent : t.text, fontWeight: on || isNew || (depth === 0 && !flat) ? '600' : '400' }]} numberOfLines={1}>
              {name}
            </Text>
            {!isNew && !(choosing && !item) && <Text style={[styles.count, { color: t.muted }]}>{item ? item.count : total}</Text>}
            {on && <Icon name="check" size={18} color={t.accent} />}
          </Pressable>
        );
      }}
    />
  );

  const header = (
    <View style={[styles.header, { borderBottomColor: t.border }]}>
      <Text style={[styles.title, { color: t.text }]}>{choosing ? 'Choose a folder' : 'Folders'}</Text>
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
        placeholder={choosing ? 'Find or create a folder' : 'Filter folders'}
        placeholderTextColor={t.muted}
        autoCapitalize="none"
        autoCorrect={false}
        accessibilityLabel={choosing ? 'Find or create a folder' : 'Filter folders'}
        returnKeyType={choosing ? 'done' : undefined}
        onSubmitEditing={choosing && typed ? () => onPick(folders.find((f) => f.path.toLowerCase() === typed.toLowerCase())?.path ?? typed) : undefined}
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
  scrim: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(0,0,0,0.45)' },
  sheet: { height: '75%', marginTop: 'auto', width: '100%', maxWidth: 640, alignSelf: 'center', borderTopLeftRadius: 20, borderTopRightRadius: 20, overflow: 'hidden' },
  grabber: { alignSelf: 'center', width: 36, height: 5, borderRadius: 3, marginTop: 8 },
});
