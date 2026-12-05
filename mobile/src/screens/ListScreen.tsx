import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { SecretSummary } from 'keylo-rn';
import React, { useEffect, useLayoutEffect, useMemo, useState } from 'react';
import { FlatList, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Icon, IconButton, SecretIcon } from '../ui';

export default function ListScreen() {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'List'>>();
  const session = useSession();
  const insets = useSafeAreaInsets();
  const [query, setQuery] = useState('');
  const [folder, setFolder] = useState<string | undefined>();
  const [items, setItems] = useState<SecretSummary[]>([]);
  const [folders, setFolders] = useState<string[]>([]);
  const [error, setError] = useState<string>();

  useLayoutEffect(() => {
    nav.setOptions({
      // iOS: Add sits in the navigation bar (the search field takes the bottom of the screen on
      // iOS 26); Android: a floating button.
      headerRight: () => (
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 4 }}>
          <IconButton name="settings" label="Settings" onPress={() => nav.navigate('Settings')} />
          {Platform.OS === 'ios' && <IconButton name="add" label="Add a secret" onPress={() => nav.navigate('Edit', { folder })} />}
        </View>
      ),
      headerSearchBarOptions: {
        placeholder: 'Search',
        hideWhenScrolling: false,
        autoCapitalize: 'none',
        onChangeText: (e) => setQuery(e.nativeEvent.text),
        onCancelButtonPress: () => setQuery(''),
      },
    });
  }, [nav, folder]);

  useEffect(() => {
    try {
      const v = getVault();
      setItems(v.search(query.trim() || undefined, folder));
      setFolders(v.folders());
      setError(undefined);
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else setError(errorText(e));
    }
  }, [query, folder, session, session.revision]);

  const chips = useMemo(() => [undefined, ...folders], [folders]);

  return (
    <View style={{ flex: 1, backgroundColor: t.bg }}>
      <FlatList
        data={items}
        keyExtractor={(s) => s.name}
        contentInsetAdjustmentBehavior="automatic"
        contentContainerStyle={{ paddingBottom: insets.bottom + 96 }}
        ListHeaderComponent={
          folders.length > 0 ? (
            <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chips}>
              {chips.map((f) => {
                const on = f === folder;
                return (
                  <Pressable
                    key={f ?? '(all)'}
                    accessibilityRole="button"
                    accessibilityState={{ selected: on }}
                    onPress={() => setFolder(f)}
                    style={[styles.chip, { backgroundColor: on ? t.accent : t.surface, borderColor: on ? t.accent : t.border }]}
                  >
                    {f && <Icon name="folder" size={14} color={on ? t.onAccent : t.muted} />}
                    <Text style={{ color: on ? t.onAccent : t.text, fontSize: 14 }}>{f ?? 'All'}</Text>
                  </Pressable>
                );
              })}
            </ScrollView>
          ) : null
        }
        ItemSeparatorComponent={() => <View style={[styles.sep, { backgroundColor: t.border }]} />}
        renderItem={({ item }) => (
          <Pressable
            accessibilityRole="button"
            onPress={() => nav.navigate('Detail', { name: item.name })}
            style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.accentSoft : t.surface }]}
          >
            <SecretIcon icon={item.icon} color={item.color} />
            <View style={styles.rowText}>
              <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>
                {item.title}
              </Text>
              <Text style={[styles.rowSub, { color: t.muted }]} numberOfLines={1}>
                {[item.username ?? item.subtitle ?? item.typeName, item.folder].filter(Boolean).join('  ·  ')}
              </Text>
            </View>
            {item.hasTotp && <Icon name="timer" size={18} color={t.muted} />}
          </Pressable>
        )}
        ListEmptyComponent={
          <View style={styles.empty}>
            <Text style={[styles.emptyTitle, { color: t.text }]}>{error ? "Couldn't load" : query || folder ? 'Nothing matches' : 'No secrets yet'}</Text>
            <Text style={[styles.emptyBody, { color: t.muted }]}>
              {error ?? (query || folder ? 'Try another search or folder.' : 'Tap + to add a login, an API key or a note.')}
            </Text>
          </View>
        }
      />
      {Platform.OS === 'android' && (
        <Pressable
          testID="add"
          accessibilityRole="button"
          accessibilityLabel="Add a secret"
          onPress={() => nav.navigate('Edit', { folder })}
          style={({ pressed }) => [styles.fab, { backgroundColor: t.accent, bottom: insets.bottom + 20, opacity: pressed ? 0.8 : 1 }]}
        >
          <Icon name="add" size={28} color={t.onAccent} />
        </Pressable>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  chips: { paddingHorizontal: 16, paddingVertical: 10, gap: 8 },
  chip: { flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 12, height: 34, borderRadius: 17, borderWidth: StyleSheet.hairlineWidth },
  row: { flexDirection: 'row', alignItems: 'center', gap: 14, paddingHorizontal: 16, paddingVertical: 12 },
  rowText: { flex: 1 },
  rowTitle: { fontSize: 16, fontWeight: '600' },
  rowSub: { fontSize: 13, marginTop: 2 },
  sep: { height: StyleSheet.hairlineWidth, marginLeft: 70 },
  empty: { alignItems: 'center', paddingTop: 80, paddingHorizontal: 32, gap: 6 },
  emptyTitle: { fontSize: 18, fontWeight: '600' },
  emptyBody: { fontSize: 15, textAlign: 'center' },
  fab: { position: 'absolute', right: 20, width: 58, height: 58, borderRadius: 29, alignItems: 'center', justifyContent: 'center', elevation: 4, shadowColor: '#000', shadowOpacity: 0.2, shadowRadius: 6, shadowOffset: { width: 0, height: 3 } },
});
