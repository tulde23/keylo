import { useNavigation, useRoute, type RouteProp } from '@react-navigation/native';
import { SyncIconButton } from '../SyncButton';
import { KeyloMark } from '../brand/KeyloMark';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { ConflictCopy, DoctorGroup, SecretSummary, TagCount } from 'keylo-rn';
import React, { useEffect, useLayoutEffect, useMemo, useState } from 'react';
import { FlatList, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import DoctorGroupSheet, { type Choices } from '../DoctorGroupSheet';
import FolderSheet, { type FolderRow } from '../FolderSheet';
import { confirmToCheck } from './HealthScreen';
import TypeSheet from '../TypeSheet';
import { authenticate, biometricsOnly, errorText, getVault, isLockedError } from '../keylo';
import { levelOf } from '../profile';
import type { Routes } from '../navigation';
import { useLayout } from '../layout';
import { useSession } from '../session';
import { FolderRail, Footer, TopBar } from '../TabletShell';
import { TabletHome } from '../TabletHome';
import { SecretView } from './DetailScreen';
import { useTheme } from '../theme';
import { showAlert } from '../Dialog';
import { Button, Icon, IconButton, SecretIcon, type IconName } from '../ui';
import { dailyUpdate, dismissUpdate, installUpdate, type UpdateCheck } from '../updates';

/** Ask phone-only people to make a backup once they have this many secrets and none in this long. */
const NUDGE_SECRETS = 5;
const NUDGE_DAYS = 30;
let nudgeDismissed = false; // for this run of the app

const isUnder = (path: string | undefined, folder: string) => {
  const p = path?.toLowerCase();
  const f = folder.toLowerCase();
  return !!p && (p === f || p.startsWith(`${f}/`));
};

// Search first, as on the desktop: the search field leads, folders open from the bottom, and the most
// used types are one tap away.
export default function ListScreen() {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'List'>>();
  const session = useSession();
  const insets = useSafeAreaInsets();
  const [query, setQuery] = useState('');
  // A search handed in by a link (an assistant, an app shortcut).
  const params = useRoute<RouteProp<Routes, 'List'>>().params;
  const asked = params?.query;
  useEffect(() => {
    if (asked !== undefined) {
      setQuery(asked);
      setFolder(undefined);
      setTypeId(undefined);
    }
  }, [asked]);
  // A tag tapped on a secret's page: the secrets with it.
  const askedTag = params?.tag;
  useEffect(() => {
    if (askedTag !== undefined) {
      setTag(askedTag);
      setQuery('');
      setFolder(undefined);
      setTypeId(undefined);
    }
  }, [askedTag]);
  const [folder, setFolder] = useState<string | undefined>();
  const [typeId, setTypeId] = useState<string | undefined>();
  const [tag, setTag] = useState<string | undefined>();
  const [tags, setTags] = useState<TagCount[]>([]);
  const [all, setAll] = useState<SecretSummary[]>([]);
  const [items, setItems] = useState<SecretSummary[]>([]);
  const [folderPaths, setFolderPaths] = useState<string[]>([]);
  const [browsing, setBrowsing] = useState(false);
  const [choosingType, setChoosingType] = useState(false);
  // Select → Move to folder…, as on the desktop: tick secrets in the list, then move them together.
  const [selecting, setSelecting] = useState(false);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [moving, setMoving] = useState(false);
  const [error, setError] = useState<string>();
  const [pinned, setPinned] = useState<string[]>([]);
  const [recent, setRecent] = useState<string[]>([]);
  const [conflicts, setConflicts] = useState<ConflictCopy[]>([]);
  const [nudge, setNudge] = useState(false);
  const [update, setUpdate] = useState<Extract<UpdateCheck, { kind: 'available' }> | null>(null);
  // The daily update check, a few seconds after the list first shows, out of the unlock's way.
  useEffect(() => {
    let live = true;
    const timer = setTimeout(() => void dailyUpdate().then((u) => live && setUpdate(u)).catch(() => {}), 4000);
    return () => { live = false; clearTimeout(timer); };
  }, []);
  const updateBanner = update && (
    <Banner icon="arrowDown" testID="update-banner"
      title={update.version ? `Keylo ${update.version} is available` : 'A new Keylo is available'}
      body={`Tap to update from ${Platform.OS === 'ios' ? 'the App Store' : 'Google Play'}.`}
      onPress={() => void installUpdate(update)} onClose={() => { dismissUpdate(update); setUpdate(null); }} />
  );
  // "Did you mean …?" when a search finds nothing.
  const [suggestion, setSuggestion] = useState<string>();
  // A tablet: the desktop's layout, with the chosen secret's details beside (or over) the list.
  const { wide, dock } = useLayout();
  const [selected, setSelected] = useState<string>();
  const [railOpen, setRailOpen] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [today, setToday] = useState(0);
  const [syncText, setSyncText] = useState<string>();
  // A secret just saved (new, or renamed) opens in the details pane.
  const askedOpen = params?.open;
  useEffect(() => {
    if (askedOpen) setSelected(askedOpen);
  }, [askedOpen]);
  /** A secret's details: its own screen on a phone, the pane on a tablet. */
  const open = (name: string) => (wide ? setSelected(name) : nav.navigate('Detail', { name }));

  useLayoutEffect(() => {
    nav.setOptions({
      headerShown: !wide, // a tablet has the desktop's top bar instead
      // The mark beside the name, as on the desktop (a custom title, so no large title on iOS).
      headerLargeTitle: false,
      headerTitle: () => (
        <View style={styles.brand} accessibilityRole="header" accessibilityLabel="Keylo">
          <KeyloMark size={30} />
          <Text style={[styles.brandName, { color: t.text }]}>Keylo</Text>
        </View>
      ),
      headerRight: () => (
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 4 }}>
          <IconButton name="lock" label="Lock Keylo" onPress={() => session.lock()} />
          <SyncIconButton />
          <IconButton name="settings" label="Settings" onPress={() => nav.navigate('Settings')} />
          {Platform.OS === 'ios' && <IconButton name="add" label="Add a secret" onPress={() => nav.navigate('Edit', { folder })} />}
        </View>
      ),
      headerSearchBarOptions: undefined, // the search field is on the page, as on the desktop
    });
  }, [nav, folder, wide, session, t]);

  useEffect(() => {
    try {
      const v = getVault();
      const q = [query.trim(), typeId && `type:${typeId}`].filter(Boolean).join(' ');
      const secrets = v.list();
      setAll(secrets);
      // The open secret was deleted, or renamed, elsewhere: close its pane.
      setSelected((cur) => (cur && !secrets.some((s) => s.name.toLowerCase() === cur.toLowerCase()) ? undefined : cur));
      const sync = v.syncStatus();
      setSyncText(sync ? `Syncing with ${sync.location}` : undefined);
      if (wide) {
        try {
          const midnight = new Date().setHours(0, 0, 0, 0);
          setToday(v.activity(500, false).filter((a) => a.kind === 'use' && Date.parse(a.time) >= midnight).length);
        } catch {
          setToday(0);
        }
      }
      const wanted = tag?.toLowerCase();
      // A search of one or two letters matches by spelling only (a fuzzy match of "ex" is everything).
      const short = query.trim().length > 0 && query.trim().length < 3 ? query.trim().toLowerCase() : undefined;
      const found = v.search(q || undefined, folder)
        .filter((s) => !wanted || s.tags.some((x) => x.toLowerCase() === wanted))
        .filter((s) => !short || shownText(s).includes(short));
      setItems(found);
      // Its own try: a failed count mustn't leave the list filtered by a tag with no chip to clear.
      try {
        setTags(v.tags());
      } catch (e) {
        if (isLockedError(e)) throw e;
        setTags([]);
      }
      setSuggestion(found.length === 0 && query.trim() ? v.searchSuggestion(query.trim(), folder) ?? undefined : undefined);
      setFolderPaths(v.folders());
      setPinned(v.pinned());
      setRecent(v.recent());
      setConflicts(v.conflicts());
      const last = v.lastBackupMs();
      const stale = last === undefined || Date.now() - Number(last) > NUDGE_DAYS * 86_400_000;
      setNudge(!nudgeDismissed && !v.syncStatus() && stale && v.list().length >= NUDGE_SECRETS);
      setError(undefined);
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else setError(errorText(e));
    }
  }, [query, folder, typeId, tag, session, session.revision, wide]);

  const folders: FolderRow[] = useMemo(
    () => folderPaths.map((path) => ({ path, count: all.filter((s) => isUnder(s.folder, path)).length })),
    [folderPaths, all],
  );
  // Every type you have, the most used first: the Type list, and the top three as quick filters.
  const allTypes = useMemo(() => {
    const by = new Map<string, { id: string; name: string; n: number }>();
    for (const s of all) {
      if (!s.typeId) continue;
      const e = by.get(s.typeId) ?? { id: s.typeId, name: s.typeName, n: 0 };
      e.n++;
      by.set(s.typeId, e);
    }
    return [...by.values()].sort((a, b) => b.n - a.n || a.name.localeCompare(b.name));
  }, [all]);
  const topTypes = allTypes.slice(0, 3);
  const typeName = typeId ? allTypes.find((x) => x.id === typeId)?.name ?? typeId : undefined;

  // A new search or filter starts a new selection.
  useEffect(() => {
    setSelecting(false);
    setChecked(new Set());
  }, [query, folder, typeId, tag]);
  const toggle = (name: string) =>
    setChecked((cur) => {
      const next = new Set(cur);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  const allChecked = items.length > 0 && items.every((s) => checked.has(s.name));

  /** Moves the ticked secrets into `dest` ("": no folder), after asking, as the desktop does. */
  // Merge: the picked secrets side by side, as the Doctor shows duplicates, to combine into one.
  const [merging, setMerging] = useState<DoctorGroup>();
  const [mergeBusy, setMergeBusy] = useState(false);
  const startMerge = async () => {
    const auth = await confirmToCheck('Compare secrets');
    if (!auth.ok) {
      if (!auth.canceled) showAlert('Keylo', auth.message);
      return;
    }
    try {
      setMerging(getVault().doctorGroupOf([...checked]));
    } catch (e) {
      if (isLockedError(e)) return session.lock();
      showAlert("Couldn't compare them", errorText(e));
    }
  };
  const merge = (keeper: string, others: string[], choices: Choices) => {
    showAlert(`Combine into ${keeper}?`, `${others.join(', ')} ${others.length === 1 ? 'is' : 'are'} merged into it and deleted. Fields both have are combined, websites and notes add up, and rules and pins follow. Different passwords are kept in its earlier passwords.`, [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Combine', onPress: async () => {
        const auth = await authenticate('Combine secrets');
        if (!auth.ok) return;
        setMergeBusy(true);
        try {
          const done = getVault().doctorMerge(keeper, others, new Map(Object.entries(choices)));
          setMerging(undefined);
          setChecked(new Set());
          setSelecting(false);
          session.changed();
          const notes = [done.copied.length ? `Copied in: ${done.copied.join(', ')}.` : '', done.keptInHistory ? `${done.keptInHistory} earlier password${done.keptInHistory === 1 ? '' : 's'} kept.` : '', ...done.warnings].filter(Boolean);
          showAlert(`Combined into ${keeper}`, notes.join('\n') || undefined);
        } catch (e) {
          if (isLockedError(e)) return session.lock();
          showAlert("Couldn't combine them", errorText(e));
        } finally {
          setMergeBusy(false);
        }
      } },
    ]);
  };
  const moveTo = (dest: string) => {
    setMoving(false);
    const names = items.filter((s) => checked.has(s.name)).map((s) => s.name);
    const where = dest || 'no folder';
    let plan;
    try {
      plan = getVault().planMoveSecrets(names, dest);
    } catch (e) {
      if (isLockedError(e)) return session.lock();
      return showAlert("Couldn't move them", errorText(e));
    }
    if (plan.moving === 0) return showAlert('Already there', names.length === 1 ? `It's already in ${where}.` : `They're already in ${where}.`);
    const n = plan.moving === 1 ? '1 secret' : `${plan.moving} secrets`;
    const go = async () => {
      // Moving secrets with rules for agents changes signed rules: check it's you, as for a folder.
      if (plan.needsApproval) {
        const auth = await authenticate(`Move ${n}`);
        if (!auth.ok) {
          if (!auth.canceled) showAlert("Couldn't move them", auth.message);
          return;
        }
      }
      try {
        getVault().moveSecrets(names, dest);
        setSelecting(false);
        setChecked(new Set());
        session.changed();
      } catch (e) {
        if (isLockedError(e)) session.lock();
        else showAlert("Couldn't move them", errorText(e));
      }
    };
    showAlert(`Move ${n} to ${where}?`, plan.references > 0 ? 'They keep their names. Pins and rules for agents follow them.' : 'They keep their names.', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Move', onPress: () => void go() },
    ]);
  };

  const searching = !!query.trim();
  const filtered = searching || !!folder || !!typeId || !!tag;
  const byName = useMemo(() => new Map(all.map((s) => [s.name.toLowerCase(), s])), [all]);
  const pick = (names: string[]) => names.map((n) => byName.get(n.toLowerCase())).filter((s): s is SecretSummary => !!s);
  const pinnedItems = filtered ? [] : pick(pinned);
  // Recent leaves out what's already pinned, and stops at five.
  const recentItems = filtered ? [] : pick(recent).filter((s) => !pinnedItems.includes(s)).slice(0, 5);
  // Folders whose path has every word of the search, the fullest first.
  const folderHits = useMemo(() => {
    if (!searching) return [];
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    return folders
      .filter((f) => f.path.toLowerCase() !== folder?.toLowerCase() && (!folder || isUnder(f.path, folder)))
      .filter((f) => words.every((w) => f.path.toLowerCase().includes(w)))
      .sort((a, b) => b.count - a.count || a.path.localeCompare(b.path))
      .slice(0, 4);
  }, [searching, query, folders, folder]);

  const openFolder = (path: string | undefined) => {
    setFolder(path);
    setQuery('');
    setBrowsing(false);
  };

  const chip = (label: string, on: boolean, onPress: () => void, icon?: 'folder' | 'filter', trailing?: 'chevronDown', onClear?: () => void, clearLabel?: string) => (
    <Pressable
      key={label}
      accessibilityRole="button"
      accessibilityState={{ selected: on }}
      onPress={onPress}
      hitSlop={{ top: 2, bottom: 2 }}
      style={({ pressed }) => [styles.chip, { backgroundColor: on ? t.accent : pressed ? t.accentSoft : t.surface, borderColor: on ? t.accent : t.border }]}
    >
      {icon && <Icon name={icon} size={15} color={on ? t.onAccent : t.muted} />}
      <Text style={{ color: on ? t.onAccent : t.text, fontSize: 14, fontWeight: on ? '600' : '400', flexShrink: 1 }} numberOfLines={1}>
        {label}
      </Text>
      {trailing && <Icon name={trailing} size={15} color={on ? t.onAccent : t.muted} />}
      {onClear && (
        <Pressable accessibilityRole="button" accessibilityLabel={clearLabel ?? `Show all folders, not just ${label}`} hitSlop={{ top: 6, bottom: 6, right: 8 }} onPress={onClear} style={styles.chipClear}>
          <Icon name="close" size={14} color={t.onAccent} />
        </Pressable>
      )}
    </Pressable>
  );

  const header = (
    <View style={styles.head}>
      <View style={[styles.search, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name="search" size={20} color={t.muted} />
        <TextInput
          value={query}
          onChangeText={setQuery}
          placeholder={folder ? `Search ${folder}` : 'Search secrets'}
          placeholderTextColor={t.muted}
          autoCapitalize="none"
          autoCorrect={false}
          returnKeyType="search"
          clearButtonMode="never"
          accessibilityLabel="Search secrets"
          style={[styles.searchInput, { color: t.text }]}
        />
        {/* Its own 44-point square beside the field (never under it), so a tap on the X clears. */}
        {query !== '' && (
          <Pressable accessibilityRole="button" accessibilityLabel="Clear search" onPress={() => setQuery('')} style={styles.searchClear}>
            <Icon name="close" size={18} color={t.muted} />
          </Pressable>
        )}
      </View>
      {/* One row of filters, scrolling sideways: Folders and Types, then your tags. Nothing to filter
          in an empty vault: the row comes with the first secret. */}
      {(all.length > 0 || !!tag) && (
        <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chips} keyboardShouldPersistTaps="handled">
          {!wide && chip(folder ? folder.split('/').pop()! : 'Folders', !!folder, () => setBrowsing(true), 'folder', 'chevronDown', folder ? () => setFolder(undefined) : undefined)}
          {chip(typeName ?? 'Types', !!typeId, () => setChoosingType(true), 'filter', 'chevronDown', typeId ? () => setTypeId(undefined) : undefined, `Show every type, not just ${typeName}`)}
          {/* Quick type chips only on a tablet, as on the desktop. On a phone, Types lists the most used first. */}
          {wide && !typeId && topTypes.map((ty) => chip(ty.name, false, () => setTypeId(ty.id)))}
          {/* Filter by tag: every tag with its count, or the chosen one (tap it again for all). The
              chosen tag always shows, so it can always be cleared, whatever the tag list holds. */}
          {(tag ? tags.filter((x) => x.tag.toLowerCase() === tag.toLowerCase()) : tags).map((x) => {
            const on = !!tag;
            return (
              <Pressable key={x.tag} accessibilityRole="button" accessibilityState={{ selected: on }} testID={`tag-${x.tag}`}
                accessibilityLabel={on ? `Showing secrets tagged ${x.tag}. Show all` : `Show secrets tagged ${x.tag}, ${x.count}`}
                onPress={() => setTag(on ? undefined : x.tag)} hitSlop={{ top: 4, bottom: 4 }}
                style={({ pressed }) => [styles.tagChip, { backgroundColor: on ? t.accent : pressed ? t.border : t.accentSoft }]}>
                <Text style={{ color: on ? t.onAccent : t.accent, fontSize: 13, fontWeight: '600' }} numberOfLines={1}>#{x.tag}</Text>
                {on ? <Icon name="close" size={13} color={t.onAccent} /> : <Text style={{ color: t.muted, fontSize: 12 }}>{x.count}</Text>}
              </Pressable>
            );
          })}
          {tag && !tags.some((x) => x.tag.toLowerCase() === tag.toLowerCase()) && (
            <Pressable accessibilityRole="button" accessibilityLabel={`Showing secrets tagged ${tag}. Show all`} onPress={() => setTag(undefined)} hitSlop={{ top: 4, bottom: 4 }}
              style={[styles.tagChip, { backgroundColor: t.accent }]}>
              <Text style={{ color: t.onAccent, fontSize: 13, fontWeight: '600' }}>#{tag}</Text>
              <Icon name="close" size={13} color={t.onAccent} />
            </Pressable>
          )}
        </ScrollView>
      )}
      {conflicts.length > 0 && !filtered && (
        <Banner icon="merge" testID="conflicts-banner"
          title={conflicts.length === 1 ? '1 secret changed in two places' : `${conflicts.length} secrets changed in two places`}
          body="Choose which version to keep." onPress={() => nav.navigate('Conflicts')} />
      )}
      {nudge && !filtered && conflicts.length === 0 && (
        <Banner icon="warning" tone="warn" testID="backup-nudge" title="Back up your secrets"
          body="They're only on this device. Save an encrypted copy somewhere safe."
          onPress={() => nav.navigate('Backup')} onClose={() => { nudgeDismissed = true; setNudge(false); }} />
      )}
      {!filtered && updateBanner}
      {pinnedItems.length > 0 && (
        <>
          <Text style={[styles.group, { color: t.muted }]}>PINNED</Text>
          <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
            {pinnedItems.map((s, i) => (
              <Pressable key={s.name} accessibilityRole="button" onPress={() => open(s.name)}
                style={({ pressed }) => [styles.folderRow, { backgroundColor: pressed ? t.accentSoft : 'transparent', borderTopColor: t.border, borderTopWidth: i ? StyleSheet.hairlineWidth : 0 }]}>
                <SecretIcon icon={s.icon} color={s.color} size={32} />
                <View style={styles.rowText}>
                  <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>{s.title}</Text>
                  <Text style={[styles.rowSub, { color: t.muted }]} numberOfLines={1}>{s.username ?? s.subtitle ?? s.typeName}</Text>
                </View>
                {s.hasTotp && <Icon name="timer" size={18} color={t.muted} />}
              </Pressable>
            ))}
          </View>
        </>
      )}
      {recentItems.length > 0 && (
        <>
          <Text style={[styles.group, { color: t.muted }]}>RECENT</Text>
          <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.recent} keyboardShouldPersistTaps="handled">
            {recentItems.map((s) => (
              <Pressable key={s.name} accessibilityRole="button" accessibilityLabel={`Open ${s.title}`} onPress={() => open(s.name)}
                style={({ pressed }) => [styles.recentChip, { backgroundColor: pressed ? t.accentSoft : t.surface, borderColor: t.border }]}>
                <SecretIcon icon={s.icon} color={s.color} size={24} />
                <Text style={{ color: t.text, fontSize: 14, fontWeight: '500', maxWidth: 140 }} numberOfLines={1}>{s.title}</Text>
              </Pressable>
            ))}
          </ScrollView>
        </>
      )}
      {folderHits.length > 0 && (
        <>
          <Text style={[styles.group, { color: t.muted }]}>FOLDERS</Text>
          <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
            {folderHits.map((f, i) => (
              <Pressable
                key={f.path}
                accessibilityRole="button"
                onPress={() => openFolder(f.path)}
                style={({ pressed }) => [styles.folderRow, { backgroundColor: pressed ? t.accentSoft : 'transparent', borderTopColor: t.border, borderTopWidth: i ? StyleSheet.hairlineWidth : 0 }]}
              >
                <Icon name="folder" size={20} color={t.accent} />
                <View style={styles.rowText}>
                  <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>{f.path.split('/').pop()}</Text>
                  <Text style={[styles.rowSub, { color: t.muted }]} numberOfLines={1}>
                    {f.path}  ·  {f.count === 1 ? '1 secret' : `${f.count} secrets`}
                  </Text>
                </View>
                <Icon name="chevronRight" size={18} color={t.muted} />
              </Pressable>
            ))}
          </View>
        </>
      )}
      {items.length > 0 && (
        <View style={styles.groupRow}>
          <Text style={[styles.group, { color: t.muted, flex: 1 }]}>
            {filtered ? (items.length === 1 ? '1 SECRET' : `${items.length} SECRETS`) : 'ALL SECRETS'}
          </Text>
          {!wide && !selecting && (
            <Pressable accessibilityRole="button" accessibilityHint="Select several secrets to move them together" testID="select" hitSlop={{ top: 12, bottom: 6, left: 8, right: 8 }}
              onPress={() => setSelecting(true)} style={styles.groupAction}>
              <Text style={{ color: t.accent, fontSize: 14, fontWeight: '600' }}>Select</Text>
            </Pressable>
          )}
        </View>
      )}
    </View>
  );

  const selectBar = (
    selecting && (
        <View style={[styles.selectBar, { backgroundColor: t.surface, borderTopColor: t.border, paddingBottom: insets.bottom + 12 }]}>
          <View style={styles.selectTop}>
            <Text style={{ color: t.text, fontSize: 15, fontWeight: '600', flex: 1 }}>
              {checked.size === 0 ? 'Select secrets to move or merge' : `${checked.size} selected`}
            </Text>
            <Pressable accessibilityRole="button" hitSlop={12} onPress={() => setChecked(allChecked ? new Set() : new Set(items.map((s) => s.name)))}>
              <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600' }}>{allChecked ? 'Select none' : 'Select all'}</Text>
            </Pressable>
          </View>
          <View style={styles.selectTop}>
            <Pressable accessibilityRole="button" testID="move-selected" disabled={checked.size === 0} onPress={() => setMoving(true)}
              style={({ pressed }) => [styles.selectMain, { backgroundColor: t.accent, opacity: checked.size === 0 ? 0.4 : pressed ? 0.8 : 1 }]}>
              <Icon name="folder" size={18} color={t.onAccent} />
              <Text style={{ color: t.onAccent, fontSize: 16, fontWeight: '600' }}>Move to folder…</Text>
            </Pressable>
            <Pressable accessibilityRole="button" testID="merge-selected" accessibilityLabel="Merge the selected secrets" disabled={checked.size < 2}
              onPress={() => void startMerge()}
              style={({ pressed }) => [styles.selectDone, { borderColor: t.border, opacity: checked.size < 2 ? 0.4 : 1, backgroundColor: pressed ? t.accentSoft : 'transparent', flexDirection: 'row', gap: 6 }]}>
              <Icon name="merge" size={18} color={t.text} />
              <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }}>Merge</Text>
            </Pressable>
            <Pressable accessibilityRole="button" onPress={() => { setSelecting(false); setChecked(new Set()); }}
              style={({ pressed }) => [styles.selectDone, { borderColor: t.border, backgroundColor: pressed ? t.accentSoft : 'transparent' }]}>
              <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }}>Done</Text>
            </Pressable>
          </View>
        </View>
      )
  );
  const selectSheets = (
    <>
      <DoctorGroupSheet group={merging} picked busy={mergeBusy} onClose={() => setMerging(undefined)} onCombine={merge} />
      <FolderSheet visible={moving} choosing folders={folders} total={all.length} onPick={(f) => moveTo(f ?? '')} onClose={() => setMoving(false)} />
      <TypeSheet visible={choosingType} types={allTypes} total={all.length} current={typeId}
        onPick={(id) => { setTypeId(id); setChoosingType(false); }} onClose={() => setChoosingType(false)} />
    </>
  );

  const list = (
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
      <FlatList
        data={items}
        keyExtractor={(s) => s.name}
        keyboardShouldPersistTaps="handled"
        keyboardDismissMode="on-drag"
        contentInsetAdjustmentBehavior="automatic"
        contentContainerStyle={{ paddingBottom: insets.bottom + (selecting ? 150 : 96) }}
        ListHeaderComponent={header}
        ItemSeparatorComponent={() => <View style={[styles.sep, { backgroundColor: t.border }]} />}
        renderItem={({ item }) => (
          <Pressable
            accessibilityRole={selecting ? 'checkbox' : 'button'}
            onPress={() => (selecting ? toggle(item.name) : open(item.name))}
            onLongPress={wide || selecting ? undefined : () => { setSelecting(true); toggle(item.name); }}
            accessibilityState={selecting ? { checked: checked.has(item.name) } : { selected: wide && item.name === selected }}
            style={({ pressed }) => [styles.row, { backgroundColor: pressed || (wide && item.name === selected) ? t.accentSoft : t.surface },
              wide && item.name === selected && { borderLeftWidth: 3, borderLeftColor: t.accent, paddingLeft: 13 }]}
          >
            {selecting && (
              <View style={[styles.tick, checked.has(item.name) ? { backgroundColor: t.accent, borderColor: t.accent } : { borderColor: t.muted }]}>
                {checked.has(item.name) && <Icon name="check" size={16} color={t.onAccent} />}
              </View>
            )}
            <SecretIcon icon={item.icon} color={item.color} />
            <View style={styles.rowText}>
              <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>
                {item.title}
              </Text>
              <Text style={[styles.rowSub, { color: t.muted }]} numberOfLines={1}>
                {[item.username ?? item.subtitle ?? item.typeName, item.folder, searching && !spelledIn(item, query) ? 'similar spelling' : undefined].filter(Boolean).join('  ·  ')}
              </Text>
            </View>
            {item.hasTotp && <Icon name="timer" size={18} color={t.muted} />}
          </Pressable>
        )}
        ListEmptyComponent={
          folderHits.length > 0 ? null : (
            <View style={styles.empty}>
              <Text style={[styles.emptyTitle, { color: t.text }]}>{error ? "Couldn't load" : filtered ? 'Nothing matches' : 'No secrets yet'}</Text>
              <Text style={[styles.emptyBody, { color: t.muted }]}>
                {error ?? (filtered ? 'Try another search, type, folder or tag.' : 'Keep a login, an API key, a card or a note here.')}
              </Text>
              {!error && !filtered && (
                <Button title="Add your first secret" icon="add" onPress={() => nav.navigate('Edit', { folder })} style={{ marginTop: 14, alignSelf: 'stretch' }} testID="add-first" />
              )}
              {!error && suggestion && (
                <Pressable accessibilityRole="button" onPress={() => setQuery(suggestion)} hitSlop={8}>
                  <Text style={[styles.emptyBody, { color: t.accent }]}>Did you mean “{suggestion}”?</Text>
                </Pressable>
              )}
            </View>
          )
        }
      />
      {selectBar}
      {Platform.OS === 'android' && !wide && !selecting && all.length > 0 && (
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
      <FolderSheet visible={browsing} folders={folders} total={all.length} current={folder} onPick={openFolder} onClose={() => setBrowsing(false)} />
      {selectSheets}
    </View>
  );
  if (!wide) return list;

  // A tablet, as on the desktop: tabs along the top, folders on the left, the list, and the chosen
  // secret's details docked on the right (landscape) or sliding over the list (portrait).
  const close = () => setSelected(undefined);
  const pane = selected && <SecretView key={selected} name={selected} pane={{ onClose: close, onDeleted: close, onMoved: setSelected }} />;
  return (
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
      <TopBar folder={folder} />
      <View style={{ flex: 1, flexDirection: 'row' }}>
        <FolderRail folders={folders} total={all.length} current={folder} onPick={(f) => { setTag(undefined); openFolder(f); }} strip={!dock || collapsed}
          onExpand={() => (dock ? setCollapsed(false) : setRailOpen(true))} onCollapse={() => setCollapsed(true)} tags={tags} tag={tag} onTag={(x) => { setFolder(undefined); setQuery(''); setTag(x); }} />
        <View style={{ flex: 1 }}>
          <TabletHome query={query} onQuery={setQuery} folder={folder} onOpenFolder={openFolder} onManageFolder={() => nav.navigate('Folders')}
            types={typeId && !topTypes.some((x) => x.id === typeId) ? [...topTypes, ...allTypes.filter((x) => x.id === typeId)] : topTypes}
            typeId={typeId} onType={setTypeId} onAllTypes={() => setChoosingType(true)}
            selecting={selecting} checked={checked} onToggle={toggle} onSelect={() => setSelecting(true)} tag={tag} onClearTag={() => setTag(undefined)}
            items={items} folderHits={folderHits} pinned={pinnedItems} recent={pick(recent).filter((s) => !pinnedItems.includes(s)).slice(0, 8)}
            selected={selected} onOpen={open} onNew={() => nav.navigate('Edit', { folder })} total={all.length} suggestion={suggestion} error={error}
            notices={<>
              {conflicts.length > 0 && (
                <Banner icon="merge" testID="conflicts-banner"
                  title={conflicts.length === 1 ? '1 secret changed in two places' : `${conflicts.length} secrets changed in two places`}
                  body="Choose which version to keep." onPress={() => nav.navigate('Conflicts')} />
              )}
              {nudge && conflicts.length === 0 && (
                <Banner icon="warning" tone="warn" testID="backup-nudge" title="Back up your secrets"
                  body="They're only on this device. Save an encrypted copy somewhere safe."
                  onPress={() => nav.navigate('Backup')} onClose={() => { nudgeDismissed = true; setNudge(false); }} />
              )}
              {updateBanner}
            </>} />
          {selectBar}
        </View>
        {selectSheets}
        {dock && pane && <View style={[styles.dock, { borderLeftColor: t.border }]} testID="details-pane">{pane}</View>}
        {!dock && pane && (
          <>
            <Pressable accessibilityRole="button" accessibilityLabel="Close details" onPress={close} style={styles.backdrop} />
            <View style={[styles.slideOver, { borderLeftColor: t.border, backgroundColor: t.bg }]} testID="details-pane">{pane}</View>
          </>
        )}
        {!dock && railOpen && (
          <>
            <Pressable accessibilityRole="button" accessibilityLabel="Hide folders" onPress={() => setRailOpen(false)} style={styles.backdrop} />
            <FolderRail folders={folders} total={all.length} current={folder} onPick={(f) => { setTag(undefined); openFolder(f); }} over onClose={() => setRailOpen(false)}
              tags={tags} tag={tag} onTag={(x) => { setFolder(undefined); setQuery(''); setTag(x); }} />
          </>
        )}
      </View>
      <Footer secrets={all.length} folders={folders.length} today={today} sync={syncText} level={levelOf(session.settings, biometricsOnly())}
        onSecrets={() => { openFolder(undefined); setTag(undefined); }} onFolders={() => nav.navigate('Folders')} onActivity={() => nav.navigate('Security')}
        onSync={() => nav.navigate('Sync')} onAbout={() => nav.navigate('Settings', { section: 'about' })} onProfile={() => nav.navigate('Settings', { section: 'profile' })} />
    </View>
  );
}

/** A tappable notice above the list: sync conflicts to settle, a backup to make. */
/**
 * Amber for "needs your attention, nothing's wrong yet" (no backup). Not red, which means a real
 * problem or something that can't be undone, and not the accent, which reads as a tip. Text keeps
 * the theme's colors; only the tint, border and icon are amber (contrast checked in both modes).
 */
const WARN = {
  light: { tint: '#FFF7E6', border: '#D97706', icon: '#B45309' },
  dark: { tint: 'rgba(245,158,11,0.12)', border: '#F59E0B', icon: '#FBBF24' },
};

function Banner({ icon, title, body, onPress, onClose, testID, tone = 'accent' }: { icon: IconName; title: string; body: string; onPress: () => void; onClose?: () => void; testID?: string; tone?: 'accent' | 'warn' }) {
  const t = useTheme();
  const warn = tone === 'warn' ? WARN[t.dark ? 'dark' : 'light'] : null;
  // The close button sits beside the banner's button, not inside it: one button inside another is
  // hidden from VoiceOver (and from UI tests), so the banner could be opened but never dismissed.
  return (
    <View style={[styles.banner, { backgroundColor: warn ? warn.tint : t.surface, borderColor: warn ? warn.border : t.accent }]}>
      <Pressable testID={testID} accessibilityRole="button" onPress={onPress}
        style={({ pressed }) => [styles.bannerMain, { opacity: pressed ? 0.6 : 1 }]}>
        <Icon name={icon} size={22} color={warn ? warn.icon : t.accent} />
        <View style={styles.rowText}>
          <Text style={[styles.rowTitle, { color: t.text, fontSize: 15 }]}>{title}</Text>
          <Text style={[styles.rowSub, { color: t.muted }]}>{body}</Text>
        </View>
        {!onClose && <Icon name="chevronRight" size={18} color={t.muted} />}
      </Pressable>
      {onClose && <IconButton name="close" label="Not now" onPress={onClose} color={t.muted} />}
    </View>
  );
}

const styles = StyleSheet.create({
  head: { paddingTop: 8 },
  banner: { flexDirection: 'row', alignItems: 'center', gap: 12, marginHorizontal: 16, marginTop: 14, paddingLeft: 14, paddingRight: 8, paddingVertical: 12, borderRadius: 14, borderWidth: 1 },
  bannerMain: { flex: 1, flexDirection: 'row', alignItems: 'center', gap: 12 },
  recent: { gap: 8, paddingHorizontal: 16 },
  recentChip: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingLeft: 8, paddingRight: 14, minHeight: 44, paddingVertical: 6, borderRadius: 22, borderWidth: StyleSheet.hairlineWidth },
  search: { flexDirection: 'row', alignItems: 'center', gap: 10, marginHorizontal: 16, paddingLeft: 14, paddingRight: 4, minHeight: 50, borderRadius: 14, borderWidth: StyleSheet.hairlineWidth },
  searchInput: { flex: 1, minWidth: 0, fontSize: 17, paddingVertical: 10 },
  searchClear: { width: 44, height: 44, flexShrink: 0, alignItems: 'center', justifyContent: 'center' },
  brand: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  brandName: { fontSize: 22, fontWeight: '700' },
  chips: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 16, paddingTop: 12 },
  tagChip: { flexDirection: 'row', alignItems: 'center', gap: 5, paddingHorizontal: 12, minHeight: 36, paddingVertical: 4, borderRadius: 18, maxWidth: 200 },
  chip: { flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 14, minHeight: 40, paddingVertical: 6, borderRadius: 20, borderWidth: StyleSheet.hairlineWidth, maxWidth: 220 },
  chipClear: { marginLeft: 2, paddingLeft: 8, minHeight: 28, justifyContent: 'center', borderLeftWidth: StyleSheet.hairlineWidth, borderLeftColor: 'rgba(255,255,255,0.5)' },
  group: { fontSize: 12, fontWeight: '600', letterSpacing: 0.6, marginHorizontal: 18, marginTop: 20, marginBottom: 8 },
  groupRow: { flexDirection: 'row', alignItems: 'flex-end' },
  groupAction: { marginRight: 14, paddingHorizontal: 8, minHeight: 32, justifyContent: 'flex-end', paddingBottom: 6 },
  tick: { width: 24, height: 24, borderRadius: 12, borderWidth: 2, alignItems: 'center', justifyContent: 'center' },
  selectBar: { position: 'absolute', left: 0, right: 0, bottom: 0, paddingHorizontal: 16, paddingTop: 12, gap: 12, borderTopWidth: StyleSheet.hairlineWidth },
  selectTop: { flexDirection: 'row', alignItems: 'center', gap: 12 },
  selectMain: { flex: 1, flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: 8, height: 48, borderRadius: 12 },
  selectDone: { height: 48, paddingHorizontal: 20, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth, alignItems: 'center', justifyContent: 'center' },
  card: { marginHorizontal: 16, borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  folderRow: { flexDirection: 'row', alignItems: 'center', gap: 14, paddingHorizontal: 14, paddingVertical: 12 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 14, paddingHorizontal: 16, paddingVertical: 12 },
  rowText: { flex: 1 },
  rowTitle: { fontSize: 16, fontWeight: '600' },
  rowSub: { fontSize: 13, marginTop: 2 },
  sep: { height: StyleSheet.hairlineWidth, marginLeft: 70 },
  empty: { alignItems: 'center', paddingTop: 80, paddingHorizontal: 32, gap: 6 },
  emptyTitle: { fontSize: 18, fontWeight: '600' },
  emptyBody: { fontSize: 15, textAlign: 'center' },
  dock: { width: 460, borderLeftWidth: StyleSheet.hairlineWidth },
  slideOver: { position: 'absolute', top: 0, right: 0, bottom: 0, width: '72%', maxWidth: 600, borderLeftWidth: StyleSheet.hairlineWidth, elevation: 12, shadowColor: '#000', shadowOpacity: 0.35, shadowRadius: 24, shadowOffset: { width: -8, height: 0 } },
  backdrop: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(6,6,10,0.42)' },
  fab: { position: 'absolute', right: 20, width: 58, height: 58, borderRadius: 29, alignItems: 'center', justifyContent: 'center', elevation: 4, shadowColor: '#000', shadowOpacity: 0.2, shadowRadius: 6, shadowOffset: { width: 0, height: 3 } },
});

/** What a row shows of a secret, in lower case: what a short search matches against. */
function shownText(s: SecretSummary): string {
  return [s.title, s.name, s.username, s.subtitle, s.typeName, s.folder, ...s.tags].filter(Boolean).join(' ').toLowerCase();
}

/** Whether every word of the search is spelled out in what the row shows (else it's a fuzzy match). */
function spelledIn(s: SecretSummary, query: string): boolean {
  const text = shownText(s);
  return query.toLowerCase().split(/\s+/).filter(Boolean).every((w) => text.includes(w));
}
