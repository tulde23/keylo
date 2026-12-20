/** A tablet's frame around the list, laid out like Keylo on a computer: tabs and buttons along the
 *  top, folders on the left, counts and the version along the bottom. Every button has words: a
 *  finger has no hover to name an icon. */
import { SyncTextButton } from './SyncButton';
import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import React, { useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import type { FolderRow } from './FolderSheet';
import { versionText } from './layout';
import type { Routes } from './navigation';
import { LEVELS, Shield, type Level } from './profile';
import { useSession } from './session';
import { useTheme } from './theme';
import { FolderChip, Icon, IconButton, TextButton, useFolderLooks, type IconName } from './ui';

type Nav = NativeStackNavigationProp<Routes>;

/** The tabs and buttons along the top, as on the desktop (which has its search on the page, too). */
export function TopBar({ folder, active = 'List' }: { folder?: string; active?: 'List' | 'Folders' | 'Security' }) {
  const t = useTheme();
  const nav = useNavigation<Nav>();
  const session = useSession();
  const insets = useSafeAreaInsets();
  // Tabs swap pages rather than stack them: Secrets is the root, the others sit one above it.
  const go = (to: 'List' | 'Folders' | 'Security') => () => {
    if (to === active) return;
    if (to === 'List') nav.popTo('List');
    else if (active === 'List') nav.navigate(to);
    else nav.replace(to);
  };
  const tab = (label: string, icon: IconName, on: boolean, onPress?: () => void, testID?: string) => (
    <Pressable key={label} testID={testID} accessibilityRole="tab" accessibilityState={{ selected: on }} onPress={onPress}
      style={[styles.tab, { borderBottomColor: on ? t.accent : 'transparent' }]}>
      <Icon name={icon} size={17} color={on ? t.accent : t.muted} />
      <Text style={{ color: on ? t.accent : t.muted, fontSize: 15, fontWeight: on ? '600' : '500' }}>{label}</Text>
    </Pressable>
  );
  return (
    <View style={[styles.top, { paddingTop: insets.top + 6, paddingLeft: insets.left + 14, paddingRight: insets.right + 14, backgroundColor: t.surface, borderBottomColor: t.border }]}>
      <View accessibilityRole="tablist" style={styles.tabs}>
        {tab('Secrets', 'key', active === 'List', go('List'), 'tab-secrets')}
        {tab('Folders', 'folderTree', active === 'Folders', go('Folders'), 'tab-folders')}
        {tab('Security', 'shieldCheck', active === 'Security', go('Security'), 'tab-security')}
      </View>
      <View style={styles.actions}>
        <TextButton title="New" icon="add" primary onPress={() => nav.navigate('Edit', { folder })} testID="add" />
        {/* New is the one filled button; the rest stay quiet, as on the desktop. */}
        <TextButton title="Import" icon="import" quiet onPress={() => nav.navigate('Import')} testID="top-import" />
        <TextButton title="Lock" icon="lock" quiet onPress={session.lock} testID="top-lock" />
        <SyncTextButton />
        <TextButton title="Settings" icon="settings" quiet onPress={() => nav.navigate('Settings')} testID="top-settings" />
      </View>
    </View>
  );
}

const depth = (path: string) => path.split('/').length - 1;
const leaf = (path: string) => path.split('/').pop() ?? path;

/** The folders, always on screen: a tree with counts, or (`strip`, when space is short) a strip of
 *  initials whose › opens the tree over the list (`over`, drawn by the screen, so it takes taps). */
export function FolderRail({ folders, total, current, onPick, strip, over, onExpand, onClose, onCollapse, allLabel = 'All secrets', tags, tag, onTag }: {
  folders: FolderRow[]; total: number; current?: string; onPick: (path: string | undefined) => void; allLabel?: string;
  strip?: boolean; over?: boolean; onExpand?: () => void; onClose?: () => void;
  /** Shrinks the tree to the icon strip, as the desktop's ‹ does. */
  onCollapse?: () => void;
  /** Tags below the folders, as on the desktop. */
  tags?: { tag: string; count: number }[]; tag?: string; onTag?: (tag: string | undefined) => void;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const [filter, setFilter] = useState('');
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const looks = useFolderLooks();
  const sorted = [...folders].sort((a, b) => a.path.localeCompare(b.path, undefined, { sensitivity: 'base' }));
  const isOn = (path?: string) => !tag && (path ?? '').toLowerCase() === (current ?? '').toLowerCase();

  if (strip) {
    return (
      <View style={[styles.strip, { paddingLeft: insets.left + 6, backgroundColor: t.surface, borderRightColor: t.border }]}>
        <IconButton name="chevronRight" label="Show folders" onPress={() => onExpand?.()} color={t.muted} />
        <ScrollView contentContainerStyle={{ gap: 6, alignItems: 'center', paddingBottom: 16 }}>
          {[{ path: undefined as string | undefined, label: allLabel }, ...sorted.filter((f) => depth(f.path) === 0).map((f) => ({ path: f.path as string | undefined, label: leaf(f.path) }))].map((f) => (
            <Pressable key={f.path ?? ''} accessibilityRole="button" accessibilityLabel={f.label} accessibilityState={{ selected: isOn(f.path) }}
              onPress={() => onPick(f.path)} onLongPress={() => onExpand?.()}
              style={[styles.stripItem, { backgroundColor: isOn(f.path) ? t.accentSoft : 'transparent' }]}>
              <FolderChip look={f.path ? looks.get(f.path.toLowerCase()) : undefined} glyph={f.path ? undefined : 'star'} />
            </Pressable>
          ))}
        </ScrollView>
      </View>
    );
  }

  // As on the desktop: the top level always shows; deeper levels when their parent is open (or holds
  // the folder shown); a filter shows every match with the folders above it.
  const q = filter.trim().toLowerCase();
  const keep = q ? new Set(sorted.filter((f) => f.path.toLowerCase().includes(q)).flatMap((f) => ancestors(f.path))) : undefined;
  const hasKids = (p: string) => sorted.some((f) => f.path.toLowerCase().startsWith(`${p.toLowerCase()}/`));
  const expanded = (p: string) => (keep ? true : open[p.toLowerCase()] ?? !!current?.toLowerCase().startsWith(`${p.toLowerCase()}/`));
  const shown = sorted.filter((f) => (keep ? keep.has(f.path.toLowerCase()) : ancestors(f.path).slice(0, -1).every((a) => expanded(a))));
  const shownTags = (tags ?? []).filter((x) => !q || x.tag.toLowerCase().includes(q));

  const row = (path: string | undefined, label: string, count: number, level: number, icon: 'folder' | 'star' | 'hash', on: boolean, onPress: () => void, key: string) => (
    <Pressable key={key} accessibilityRole="button" accessibilityState={{ selected: on }}
      accessibilityLabel={`${label}, ${count === 1 ? '1 secret' : `${count} secrets`}`} testID={key}
      onPress={() => { onPress(); onClose?.(); }}
      style={({ pressed }) => [styles.railRow, { paddingLeft: 4 + Math.min(level, 3) * 14, backgroundColor: on ? t.accentSoft : pressed ? t.border : 'transparent' }]}>
      {path && hasKids(path) && !keep ? (
        <Pressable accessibilityRole="button" accessibilityLabel={expanded(path) ? `Collapse ${label}` : `Expand ${label}`} hitSlop={10}
          onPress={() => setOpen((o) => ({ ...o, [path.toLowerCase()]: !expanded(path) }))} style={styles.twisty}>
          <Icon name={expanded(path) ? 'chevronDown' : 'chevronRight'} size={14} color={t.muted} />
        </Pressable>
      ) : <View style={styles.twisty} />}
      <FolderChip look={path ? looks.get(path.toLowerCase()) : undefined} glyph={icon === 'folder' ? undefined : icon} />
      <Text style={{ flex: 1, color: t.text, fontSize: 14, fontWeight: '500' }} numberOfLines={1}>{label}</Text>
      <Text style={{ color: t.muted, fontSize: 12 }}>{count}</Text>
    </Pressable>
  );
  return (
    <View style={[styles.rail, { paddingLeft: insets.left + 8, backgroundColor: t.surface, borderRightColor: t.border }, over && styles.railOver]}>
      <View style={styles.railHead}>
        {(onCollapse || over) && <IconButton name={over ? 'close' : 'chevronLeft'} label={over ? 'Hide folders' : 'Collapse folders'} onPress={() => (over ? onClose?.() : onCollapse?.())} color={t.muted} />}
        <Text style={[styles.railTitle, { color: t.muted }]}>FOLDERS</Text>
      </View>
      <View style={[styles.railFilter, { backgroundColor: t.bg, borderColor: t.border }]}>
        <Icon name="search" size={14} color={t.muted} />
        <TextInput value={filter} onChangeText={setFilter} placeholder="Filter folders…" placeholderTextColor={t.muted} autoCapitalize="none" autoCorrect={false}
          accessibilityLabel="Filter folders" style={{ flex: 1, color: t.text, fontSize: 13, paddingVertical: 0 }} />
        {filter !== '' && <Pressable accessibilityRole="button" accessibilityLabel="Clear" hitSlop={8} onPress={() => setFilter('')}><Icon name="close" size={13} color={t.muted} /></Pressable>}
      </View>
      <ScrollView contentContainerStyle={{ gap: 1, paddingBottom: 24 }} keyboardShouldPersistTaps="handled">
        {!q && row(undefined, allLabel, total, 0, 'star', isOn(undefined), () => onPick(undefined), 'rail-all')}
        {shown.map((f) => row(f.path, leaf(f.path), f.count, depth(f.path), 'folder', isOn(f.path), () => onPick(f.path), `rail-${f.path}`))}
        {q && shown.length === 0 && shownTags.length === 0 && <Text style={{ color: t.muted, fontSize: 13, padding: 10 }}>No folders or tags match “{filter}”.</Text>}
        {shownTags.length > 0 && onTag && (
          <>
            <Text style={[styles.railTitle, { color: t.muted, marginTop: 14, marginBottom: 4, paddingLeft: 8 }]}>TAGS</Text>
            {shownTags.map((x) => row(undefined, x.tag, x.count, 0, 'hash', tag?.toLowerCase() === x.tag.toLowerCase(),
              () => onTag(tag?.toLowerCase() === x.tag.toLowerCase() ? undefined : x.tag), `rail-tag-${x.tag}`))}
          </>
        )}
      </ScrollView>
    </View>
  );
}

/** A folder and every folder above it, lowercase: "a/b/c" gives a, a/b, a/b/c. */
function ancestors(path: string): string[] {
  const parts = path.toLowerCase().split('/');
  return parts.map((_, i) => parts.slice(0, i + 1).join('/'));
}

/** Along the bottom, as on the desktop: what's in the vault, today's uses, sync, the build and the
 *  security profile. */
export function Footer({ secrets, folders, today, sync, level, onSecrets, onFolders, onActivity, onSync, onAbout, onProfile }: {
  secrets: number; folders: number; today: number; sync?: string; level: Level | null;
  onSecrets: () => void; onFolders: () => void; onActivity: () => void; onSync: () => void; onAbout: () => void; onProfile: () => void;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const stat = (icon: IconName, text: string, onPress: () => void, label: string, testID?: string) => (
    <Pressable accessibilityRole="button" accessibilityLabel={label} onPress={onPress} hitSlop={8} testID={testID}
      style={({ pressed }) => [styles.stat, { opacity: pressed ? 0.6 : 1 }]}>
      <Icon name={icon} size={13} color={t.muted} />
      <Text style={[styles.footText, { color: t.muted }]} numberOfLines={1}>{text}</Text>
    </Pressable>
  );
  const info = LEVELS.find((l) => l.id === level);
  return (
    <View style={[styles.footer, { paddingBottom: Math.max(insets.bottom, 6), paddingLeft: insets.left + 14, paddingRight: insets.right + 14, backgroundColor: t.surface, borderTopColor: t.border }]}>
      {stat('key', secrets === 1 ? '1 secret' : `${secrets} secrets`, onSecrets, 'All secrets')}
      {stat('folderTree', folders === 1 ? '1 folder' : `${folders} folders`, onFolders, 'Organize folders on the Folders page', 'footer-folders')}
      {stat('activity', `${today} today`, onActivity, `${today} uses today. Open Activity`)}
      {stat('sync', sync ?? 'Sync off', onSync, 'Open Sync')}
      <View style={{ flex: 1 }} />
      <Pressable accessibilityRole="button" accessibilityLabel={`Keylo ${versionText()}. Open About`} onPress={onAbout} hitSlop={8} testID="footer-version">
        <Text style={[styles.footText, { color: t.muted }]}>Keylo {versionText()}</Text>
      </Pressable>
      <Pressable accessibilityRole="button" accessibilityLabel={`Security profile ${info?.label ?? 'Custom'}`} onPress={onProfile} hitSlop={8}
        style={({ pressed }) => [styles.profile, { borderColor: info?.color ?? t.border, opacity: pressed ? 0.6 : 1 }]}>
        <Shield level={level} size={13} notch={t.surface} />
        <Text style={[styles.footText, { color: t.text }]}>{info?.label ?? 'Custom'}</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  top: { flexDirection: 'row', alignItems: 'flex-end', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, borderBottomWidth: StyleSheet.hairlineWidth },
  tabs: { flexDirection: 'row', alignItems: 'stretch' },
  tab: { flexDirection: 'row', alignItems: 'center', gap: 7, paddingHorizontal: 12, minHeight: 48, borderBottomWidth: 2 },
  actions: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingBottom: 8 },
  rail: { width: 248, paddingRight: 8, paddingTop: 8, borderRightWidth: StyleSheet.hairlineWidth },
  railOver: { position: 'absolute', top: 0, bottom: 0, left: 0, zIndex: 10, elevation: 8, shadowColor: '#000', shadowOpacity: 0.3, shadowRadius: 16, shadowOffset: { width: 6, height: 0 } },
  railHead: { flexDirection: 'row', alignItems: 'center', gap: 2, minHeight: 40, paddingHorizontal: 2 },
  railFilter: { flexDirection: 'row', alignItems: 'center', gap: 6, height: 36, borderRadius: 8, borderWidth: 1, paddingHorizontal: 8, marginBottom: 6 },
  twisty: { width: 16, alignItems: 'center' },
  stat: { flexDirection: 'row', alignItems: 'center', gap: 5 },
  profile: { flexDirection: 'row', alignItems: 'center', gap: 5, borderWidth: 1, borderRadius: 999, paddingHorizontal: 9, paddingVertical: 2 },
  railTitle: { flex: 1, fontSize: 11, fontWeight: '600', letterSpacing: 0.8, paddingLeft: 4 },
  railRow: { flexDirection: 'row', alignItems: 'center', gap: 7, minHeight: 40, paddingRight: 8, borderRadius: 8 },
  chipMark: { width: 24, height: 24, borderRadius: 7, alignItems: 'center', justifyContent: 'center' },
  strip: { width: 64, paddingRight: 6, paddingTop: 8, alignItems: 'center', borderRightWidth: StyleSheet.hairlineWidth },
  stripItem: { width: 48, height: 48, borderRadius: 10, alignItems: 'center', justifyContent: 'center' },
  footer: { flexDirection: 'row', alignItems: 'center', gap: 18, paddingTop: 6, borderTopWidth: StyleSheet.hairlineWidth },
  footText: { fontSize: 12 },
});
