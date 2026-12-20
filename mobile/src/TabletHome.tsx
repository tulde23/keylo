/** A tablet's Secrets tab, laid out as the desktop's Home (app/src/components/HomeView.tsx): with
 *  nothing searched or picked, the logo and a big search box, then pinned tiles and recent secrets;
 *  while searching, the matching folders and secrets; with a folder picked in the rail, its secrets. */
import type { SecretSummary } from 'keylo-rn';
import React from 'react';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { SvgXml } from 'react-native-svg';

import { LOGO_XML } from './logo';
import { useTheme } from './theme';
import { FolderChip, Icon, SecretIcon, TextButton, useFolderLooks } from './ui';

export const TAGLINE = 'Secrets for you. Access for your agents.';

const keys = (n: number) => (n === 1 ? '1 secret' : `${n} secrets`);
const leaf = (p: string) => p.split('/').pop() ?? p;

export interface HomeProps {
  query: string;
  onQuery: (q: string) => void;
  folder?: string;
  onOpenFolder: (path: string | undefined) => void;
  onManageFolder: (path: string) => void;
  types: { id: string; name: string }[];
  typeId?: string;
  onType: (id: string | undefined) => void;
  tag?: string;
  onClearTag: () => void;
  /** Search or folder results. */
  items: SecretSummary[];
  folderHits: { path: string; count: number }[];
  pinned: SecretSummary[];
  recent: SecretSummary[];
  selected?: string;
  onOpen: (name: string) => void;
  onNew: () => void;
  total: number;
  suggestion?: string;
  error?: string;
  /** Notices the desktop shows as toasts or prompts: sync conflicts, a backup to make. */
  notices?: React.ReactNode;
  /** Every type, in a list (the chips show the top three). */
  onAllTypes?: () => void;
  /** Select → Move to folder…, as on the desktop: rows get ticks while selecting. */
  selecting?: boolean;
  checked?: Set<string>;
  onToggle?: (name: string) => void;
  onSelect?: () => void;
}

export function TabletHome(p: HomeProps) {
  const t = useTheme();
  const looks = useFolderLooks();
  const searching = !!p.query.trim() || !!p.typeId;
  const idle = !searching && !p.folder && !p.tag;

  const row = (s: SecretSummary, i: number) => {
    const ticked = !!p.selecting && !!p.checked?.has(s.name);
    const on = !p.selecting && s.name === p.selected;
    return (
      <Pressable key={s.name} accessibilityRole={p.selecting ? 'checkbox' : 'button'} accessibilityState={p.selecting ? { checked: ticked } : { selected: on }}
        onPress={() => (p.selecting ? p.onToggle?.(s.name) : p.onOpen(s.name))} testID={`row-${s.name}`}
        style={({ pressed }) => [styles.row, { backgroundColor: on || ticked ? t.accentSoft : pressed ? t.border : i % 2 ? 'rgba(255,255,255,0.02)' : 'transparent' },
          on && { borderLeftWidth: 2, borderLeftColor: t.accent }]}>
        {p.selecting && (
          <View style={[styles.tick, ticked ? { backgroundColor: t.accent, borderColor: t.accent } : { borderColor: t.muted }]}>
            {ticked && <Icon name="check" size={14} color={t.onAccent} />}
          </View>
        )}
        <SecretIcon icon={s.icon} color={s.color} size={30} />
        <View style={{ flex: 1, minWidth: 0 }}>
          <Text style={[styles.name, { color: t.text }]} numberOfLines={1}>{s.title}</Text>
          <Text style={[styles.sub, { color: t.muted }]} numberOfLines={1}>
            {[s.folder, s.typeName].filter(Boolean).join(' · ') || 'Secret'}
            {s.tags.length > 0 && `   ${s.tags.slice(0, 4).map((x) => `#${x}`).join(' ')}`}
          </Text>
        </View>
        {s.hasTotp && <Icon name="timer" size={16} color={t.muted} />}
      </Pressable>
    );
  };
  const selectButton = p.onSelect && !p.selecting ? <TextButton title="Select" icon="check" onPress={p.onSelect} testID="home-select" /> : null;
  const card = (children: React.ReactNode) => <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>{children}</View>;
  const group = (label: string) => <Text style={[styles.group, { color: t.accent }]}>{label}</Text>;
  const plabel = (label: string) => <Text style={[styles.plabel, { color: t.muted }]}>{label}</Text>;

  return (
    <ScrollView style={{ flex: 1, backgroundColor: 'transparent' }} contentContainerStyle={styles.home} keyboardShouldPersistTaps="handled" keyboardDismissMode="on-drag">
      <View style={[styles.searchWrap, idle && styles.idleTop]}>
        {idle && (
          <View style={styles.mark}>
            <View style={styles.markRow}>
              <SvgXml xml={LOGO_XML} width={46} height={46} />
              <Text style={[styles.word, { color: t.text }]}>keylo</Text>
            </View>
            <Text style={{ color: t.muted, fontSize: 13 }}>{TAGLINE}</Text>
          </View>
        )}
        <View style={[styles.search, { backgroundColor: t.surface, borderColor: searching ? t.accent : t.border }]}>
          <Icon name="search" size={idle ? 18 : 16} color={t.muted} />
          <TextInput value={p.query} onChangeText={p.onQuery} placeholder="Search secrets" placeholderTextColor={t.muted}
            autoCapitalize="none" autoCorrect={false} returnKeyType="search" accessibilityLabel="Search secrets" testID="home-search"
            style={[styles.input, { color: t.text, minWidth: 0 }]} />
          {(p.query !== '' || p.typeId) && (
            <Pressable accessibilityRole="button" accessibilityLabel="Clear search" onPress={() => { p.onQuery(''); p.onType(undefined); }} style={styles.clear}>
              <Icon name="close" size={16} color={t.muted} />
            </Pressable>
          )}
        </View>
        {(idle || p.typeId) && p.types.length > 0 && (
          <View style={styles.quick}>
            {p.types.map((ty) => {
              const on = ty.id === p.typeId;
              return (
                <Pressable key={ty.id} accessibilityRole="button" accessibilityState={{ selected: on }} onPress={() => p.onType(on ? undefined : ty.id)}
                  style={({ pressed }) => [styles.chip, { backgroundColor: on ? t.accentSoft : pressed ? t.border : t.surface, borderColor: on ? t.accent : t.border }]}>
                  <Text style={{ color: t.text, fontSize: 13 }}>{ty.name}</Text>
                </Pressable>
              );
            })}
            {p.onAllTypes && (
              <Pressable accessibilityRole="button" onPress={p.onAllTypes} testID="home-types"
                style={({ pressed }) => [styles.chip, styles.chipIcon, { backgroundColor: pressed ? t.border : t.surface, borderColor: t.border }]}>
                <Icon name="filter" size={13} color={t.muted} />
                <Text style={{ color: t.text, fontSize: 13 }}>More types</Text>
              </Pressable>
            )}
          </View>
        )}
      </View>

      <View style={styles.body}>
        {idle && p.notices}
        {searching ? (
          p.items.length === 0 && p.folderHits.length === 0 ? (
            <View style={styles.empty}>
              <Text style={{ color: t.muted, fontSize: 14 }}>{p.error ?? `Nothing matches “${p.query.trim()}”.`}</Text>
              {p.suggestion && (
                <Pressable accessibilityRole="button" onPress={() => p.onQuery(p.suggestion!)}>
                  <Text style={{ color: t.accent, fontSize: 14 }}>Did you mean {p.suggestion}?</Text>
                </Pressable>
              )}
            </View>
          ) : card(
            <>
              {p.folderHits.length > 0 && (
                <>
                  {group('FOLDERS')}
                  {p.folderHits.map((f) => (
                    <Pressable key={f.path} accessibilityRole="button" onPress={() => p.onOpenFolder(f.path)}
                      style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.border : 'transparent' }]}>
                      <FolderChip look={looks.get(f.path.toLowerCase())} size={28} />
                      <View style={{ flex: 1 }}>
                        <Text style={[styles.name, { color: t.text }]} numberOfLines={1}>{leaf(f.path)}</Text>
                        <Text style={[styles.sub, { color: t.muted }]}>{keys(f.count)}</Text>
                      </View>
                      <Icon name="chevronRight" size={16} color={t.muted} />
                    </Pressable>
                  ))}
                </>
              )}
              {p.items.length > 0 && (
                <>
                  <View style={styles.groupRow}>
                    <View style={{ flex: 1 }}>{group('SECRETS')}</View>
                    {selectButton}
                  </View>
                  {p.items.map(row)}
                </>
              )}
            </>,
          )
        ) : p.folder || p.tag ? (
          <>
            <View style={styles.folderHead}>
              <TextButton title="All secrets" icon="chevronLeft" onPress={() => (p.tag ? p.onClearTag() : p.onOpenFolder(undefined))} testID="home-all" />
              <Text accessibilityRole="header" style={[styles.folderTitle, { color: t.text }]} numberOfLines={1}>{p.tag ? `#${p.tag}` : p.folder}</Text>
              <Text style={{ color: t.muted, fontSize: 14 }}>{keys(p.items.length)}</Text>
              <View style={{ flex: 1 }} />
              {p.items.length > 0 && selectButton}
              {p.folder && !p.tag && <TextButton title="Manage folder" icon="folder" onPress={() => p.onManageFolder(p.folder!)} testID="home-manage-folder" />}
            </View>
            {p.items.length === 0
              ? <View style={styles.empty}><Text style={{ color: t.muted, fontSize: 14 }}>{p.tag ? 'No secrets have this tag.' : 'No secrets in this folder yet.'}</Text></View>
              : card(p.items.map(row))}
          </>
        ) : (
          <>
            {p.pinned.length > 0 && (
              <>
                {plabel('Pinned')}
                <View style={styles.tiles}>
                  {p.pinned.map((s) => (
                    <Pressable key={s.name} accessibilityRole="button" onPress={() => p.onOpen(s.name)}
                      style={({ pressed }) => [styles.tile, { backgroundColor: pressed ? t.border : t.surface, borderColor: s.name === p.selected ? t.accent : t.border }]}>
                      <SecretIcon icon={s.icon} color={s.color} size={34} />
                      <View style={{ flex: 1, minWidth: 0 }}>
                        <Text style={[styles.tileName, { color: t.text }]} numberOfLines={1}>{s.title}</Text>
                        <Text style={[styles.sub, { color: t.muted }]} numberOfLines={1}>{[s.folder, s.typeName].filter(Boolean).join(' · ') || 'Secret'}</Text>
                      </View>
                    </Pressable>
                  ))}
                </View>
              </>
            )}
            {p.recent.length > 0 && (
              <>
                {plabel('Recent')}
                {card(p.recent.map(row))}
              </>
            )}
            {p.total === 0 && (
              <View style={styles.empty}>
                <Text style={{ color: t.muted, fontSize: 14 }}>No secrets yet.</Text>
                <TextButton title="New secret" icon="add" primary onPress={p.onNew} />
              </View>
            )}
          </>
        )}
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  home: { alignItems: 'center', paddingHorizontal: 24, paddingTop: 24, paddingBottom: 40 },
  searchWrap: { width: '100%', maxWidth: 620, alignItems: 'center' },
  idleTop: { paddingTop: 72 },
  mark: { alignItems: 'center', gap: 7, marginBottom: 24 },
  markRow: { flexDirection: 'row', alignItems: 'center', gap: 13 },
  word: { fontSize: 34, fontWeight: '700', letterSpacing: -0.6 },
  search: { width: '100%', flexDirection: 'row', alignItems: 'center', gap: 11, minHeight: 50, paddingHorizontal: 16, borderRadius: 25, borderWidth: 1,
    shadowColor: '#000', shadowOpacity: 0.12, shadowRadius: 12, shadowOffset: { width: 0, height: 6 }, elevation: 3 },
  input: { flex: 1, fontSize: 15, paddingVertical: 0 },
  quick: { flexDirection: 'row', flexWrap: 'wrap', justifyContent: 'center', gap: 8, marginTop: 16 },
  chip: { minHeight: 40, paddingVertical: 6, paddingHorizontal: 14, borderRadius: 20, borderWidth: 1, justifyContent: 'center' },
  clear: { width: 44, height: 44, flexShrink: 0, marginRight: -12, alignItems: 'center', justifyContent: 'center' },
  chipIcon: { flexDirection: 'row', alignItems: 'center', gap: 6 },
  groupRow: { flexDirection: 'row', alignItems: 'center', paddingRight: 4 },
  tick: { width: 22, height: 22, borderRadius: 11, borderWidth: 2, alignItems: 'center', justifyContent: 'center' },
  body: { width: '100%', maxWidth: 760, marginTop: 26, gap: 4 },
  plabel: { fontSize: 12, marginTop: 10, marginBottom: 12, marginHorizontal: 4 },
  tiles: { flexDirection: 'row', flexWrap: 'wrap', gap: 12 },
  tile: { flexGrow: 1, flexBasis: 220, maxWidth: '100%', flexDirection: 'row', alignItems: 'center', gap: 11, paddingVertical: 12, paddingHorizontal: 13, borderRadius: 12, borderWidth: 1 },
  tileName: { fontSize: 14, fontWeight: '600' },
  card: { borderRadius: 14, borderWidth: 1, padding: 6, overflow: 'hidden' },
  group: { fontSize: 11, fontWeight: '600', letterSpacing: 0.7, paddingTop: 10, paddingHorizontal: 12, paddingBottom: 5 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, minHeight: 50, paddingVertical: 8, paddingHorizontal: 12, borderRadius: 9 },
  name: { fontSize: 14.5, fontWeight: '600' },
  sub: { fontSize: 12.5, marginTop: 1 },
  folderHead: { flexDirection: 'row', alignItems: 'center', gap: 12, marginBottom: 14 },
  folderTitle: { fontSize: 18, fontWeight: '700', flexShrink: 1 },
  empty: { alignItems: 'center', gap: 12, paddingVertical: 30 },
});
