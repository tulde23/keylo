/** Folders: make, rename, move, restyle and delete them. On a tablet, as on the desktop: every folder
 *  in one centered list, and the one you tap in a panel beside it (landscape) or over it (portrait).
 *  On a phone, one folder at a time, with its subfolders to open. */
import { useNavigation, useRoute } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { FolderDetails, ItemStyle, SecretSummary } from 'keylo-rn';
import React, { useEffect, useMemo, useState } from 'react';
import { KeyboardAvoidingView, Modal, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';

import { useBack } from '../back';
import { useDeviceWords } from '../deviceWords';

import { showAlert } from '../Dialog';
import FolderSheet, { type FolderRow } from '../FolderSheet';
import { authenticate, errorText, getVault, isLockedError } from '../keylo';
import { useLayout } from '../layout';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { FolderEditor } from '../FolderEditor';
import { SecretView } from './DetailScreen';
import { FolderRail, TopBar } from '../TabletShell';
import { useTheme } from '../theme';
import { FolderChip, Icon, IconButton, SecretIcon, TextButton, useFolderLooks } from '../ui';
import { MenuButton } from '../Menu';
import StylePicker from '../StylePicker';
import { folderSites } from '../iconImages';

const isUnder = (path: string | undefined, folder: string) => {
  const p = path?.toLowerCase();
  const f = folder.toLowerCase();
  return !!p && (p === f || p.startsWith(`${f}/`));
};
const leaf = (path: string) => path.split('/').pop() ?? path;
const parentOf = (path: string) => (path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : undefined);
const join = (parent: string | undefined, name: string) => (parent ? `${parent}/${name}` : name);

/** Why a folder name can't be used, or nothing. */
function nameProblem(name: string, siblings: string[], current?: string): string | undefined {
  const n = name.trim();
  if (!n) return 'Give it a name.';
  if (n.includes('/')) return 'A name can’t have a “/”. To put it inside another folder, use Move to.';
  if (n.length > 64) return 'Keep it to 64 characters.';
  if (siblings.some((s) => s.toLowerCase() === n.toLowerCase() && s.toLowerCase() !== current?.toLowerCase())) return `There's already a folder called ${n} here.`;
  return undefined;
}

export default function FoldersScreen() {
  const t = useTheme();
  const nav = useNavigation<NativeStackNavigationProp<Routes>>();
  const session = useSession();
  const looks = useFolderLooks();
  const { wide, dock } = useLayout();
  /** A tablet: the open folder's panel (with `current`; none and open: the secrets in no folder). */
  const [panel, setPanel] = useState(false);
  const [filter, setFilter] = useState('');
  const [closed, setClosed] = useState<Record<string, boolean>>({});
  const [paths, setPaths] = useState<string[]>([]);
  const [all, setAll] = useState<SecretSummary[]>([]);
  /** The folder shown; none: the top level. */
  const [current, setCurrent] = useState<string>();
  const [naming, setNaming] = useState<{ title: string; value: string; siblings: string[]; was?: string; onSave: (name: string) => void }>();
  /** The folder being moved, and the one whose settings are open. */
  const [moving, setMoving] = useState<string>();
  const [editing, setEditing] = useState<string>();
  /** On a tablet, the secret whose details slide over the page (the desktop's Folders page does this). */
  const [openSecret, setOpenSecret] = useState<string>();
  const askedOpen = (useRoute().params as { open?: string } | undefined)?.open;
  useEffect(() => {
    if (askedOpen) setOpenSecret(askedOpen);
  }, [askedOpen]);
  const words = useDeviceWords();
  // Android's Back closes an open panel, then goes up a folder, before it leaves the page.
  useBack(() => {
    if (openSecret) setOpenSecret(undefined);
    else if (editing) setEditing(undefined);
    else if (wide && panel) setPanel(false);
    else if (current) setCurrent(parentOf(current));
    else return false;
    return true;
  });

  const fail = (e: unknown, title = 'Keylo') => {
    if (isLockedError(e)) session.lock();
    else showAlert(title, errorText(e));
  };

  useEffect(() => {
    try {
      const v = getVault();
      const folders = v.folders();
      setPaths(folders);
      setAll(v.list());
      // The shown folder was renamed or deleted (here or on another device): back to the top.
      setCurrent((cur) => (cur && !folders.some((f) => f.toLowerCase() === cur.toLowerCase()) ? undefined : cur));
    } catch (e) {
      fail(e);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.revision]);

  const rows: FolderRow[] = useMemo(() => paths.map((path) => ({ path, count: all.filter((s) => isUnder(s.folder, path)).length })), [paths, all]);
  const children = paths.filter((p) => parentOf(p)?.toLowerCase() === current?.toLowerCase());
  const secrets = all.filter((s) => (s.folder ?? '').toLowerCase() === (current ?? '').toLowerCase());
  const below = current ? paths.filter((p) => isUnder(p, current) && p.toLowerCase() !== current.toLowerCase()).length : paths.length;
  const inAll = current ? all.filter((s) => isUnder(s.folder, current)).length : all.length;

  const done = () => session.changed();

  const newFolder = (parent: string | undefined = current) =>
    setNaming({
      title: parent ? `New folder in ${leaf(parent)}` : 'New folder',
      value: '',
      siblings: paths.filter((p) => parentOf(p)?.toLowerCase() === parent?.toLowerCase()).map(leaf),
      onSave: (name) => {
        try {
          const path = join(parent, name.trim());
          getVault().createFolder(path);
          done();
          setCurrent(path);
          if (wide) setPanel(true);
        } catch (e) {
          fail(e, "Couldn't make the folder");
        }
      },
    });

  const rename = (path: string) =>
    setNaming({
      title: `Rename ${leaf(path)}`,
      value: leaf(path),
      was: leaf(path),
      siblings: paths.filter((p) => parentOf(p)?.toLowerCase() === parentOf(path)?.toLowerCase()).map(leaf),
      onSave: (name) => renameTo(path, name),
    });

  /** After a folder moves or is renamed: what showed it follows it. */
  const followed = (path: string, to: string) => {
    const swap = (p: string | undefined) => (p && isUnder(p, path) ? to + p.slice(path.length) : p);
    setCurrent(swap);
    setEditing(swap);
  };
  const renameTo = (path: string, name: string) => {
    const to = join(parentOf(path), name.trim());
    if (to === path) return;
    void withRules(path, `Rename ${leaf(path)}`, () => {
      getVault().renameFolder(path, to);
      done();
      followed(path, to);
    });
  };

  const moveTo = (path: string, target: string | undefined) => {
    setMoving(undefined);
    if (target && isUnder(target, path)) {
      showAlert("Can't move it there", 'A folder can’t go inside itself.');
      return;
    }
    if ((target ?? '').toLowerCase() === (parentOf(path) ?? '').toLowerCase()) return; // already there
    const to = join(target, leaf(path));
    void withRules(path, `Move ${leaf(path)}`, () => {
      getVault().renameFolder(path, to);
      done();
      followed(path, to);
    });
  };

  /** Runs a change to a folder; one with rules for agents (signed) asks for your fingerprint or face first. */
  const withRules = async (path: string, reason: string, run: () => void, always = false) => {
    try {
      const { hasRules } = getVault().folderContents(path);
      if (always || hasRules) {
        const auth = await authenticate(reason);
        if (!auth.ok) {
          if (!auth.canceled) showAlert("Couldn't confirm it's you", auth.message);
          return;
        }
      }
      run();
    } catch (e) {
      fail(e, "Couldn't change the folder");
    }
  };

  const remove = (path: string) => {
    let held;
    try {
      held = getVault().folderContents(path);
    } catch (e) {
      fail(e);
      return;
    }
    const what = [held.secrets === 1 ? '1 secret' : `${held.secrets} secrets`, held.subfolders === 1 ? '1 subfolder' : `${held.subfolders} subfolders`].join(' and ');
    const up = parentOf(path) ? leaf(parentOf(path)!) : 'the top level';
    const after = () => {
      done();
      setEditing(undefined);
      setCurrent((c) => (c && isUnder(c, path) ? parentOf(path) : c));
      // A tablet: back to the folder above, or the list when it was a top-level folder.
      if (wide && !parentOf(path)) setPanel(false);
    };
    if (held.secrets === 0 && held.subfolders === 0) {
      showAlert(`Delete ${leaf(path)}?`, "It's empty.", [
        { text: 'Cancel', style: 'cancel' },
        { text: 'Delete folder', style: 'destructive', onPress: () => void withRules(path, `Delete ${leaf(path)}`, () => { getVault().deleteFolder(path, false); after(); }) },
      ]);
      return;
    }
    showAlert(`Delete ${leaf(path)}?`, `It holds ${what}.\n\nKeep what's inside: they move up to ${up}.\nDelete everything: they're deleted on all your devices. This can't be undone, so Keylo asks for ${words.biometric}.`, [
      { text: 'Cancel', style: 'cancel' },
      { text: "Keep what's inside", onPress: () => void withRules(path, `Delete ${leaf(path)} and keep what's inside`, () => { getVault().deleteFolder(path, false); after(); }) },
      { text: 'Delete everything', style: 'destructive', onPress: () => void withRules(path, `Delete ${leaf(path)} and everything in it`, () => { getVault().deleteFolder(path, true); after(); }, true) },
    ]);
  };

  const crumbs = current ? current.split('/').map((seg, i, all) => ({ seg, path: all.slice(0, i + 1).join('/') })) : [];
  const actions = (
    <>
      {current && <TextButton title="Folder settings" icon="edit" onPress={() => setEditing(current)} testID="folders-edit" />}
      <TextButton title={current ? 'Add a sub-folder' : 'New folder'} icon="add" primary onPress={newFolder} testID="folders-new" />
    </>
  );
  const content = (
    <ScrollView style={{ flex: 1, backgroundColor: 'transparent' }} contentContainerStyle={styles.content} contentInsetAdjustmentBehavior="automatic">
      <View style={styles.crumbs}>
        <Pressable accessibilityRole="button" onPress={() => setCurrent(undefined)} style={styles.crumb}>
          <Text style={{ color: current ? t.accent : t.text, fontSize: 14, fontWeight: '600' }}>All folders</Text>
        </Pressable>
        {crumbs.map((c) => (
          <React.Fragment key={c.path}>
            <Icon name="chevronRight" size={14} color={t.muted} />
            <Pressable accessibilityRole="button" onPress={() => setCurrent(c.path)} style={styles.crumb}>
              <Text style={{ color: c.path === current ? t.text : t.accent, fontSize: 14, fontWeight: '600' }}>{c.seg}</Text>
            </Pressable>
          </React.Fragment>
        ))}
      </View>
      <View style={styles.head}>
        <FolderChip look={current ? looks.get(current.toLowerCase()) : undefined} size={48} />
        <View style={{ flex: 1 }}>
          <Text accessibilityRole="header" style={{ color: t.text, fontSize: 22, fontWeight: '700' }}>{current ? leaf(current) : 'All folders'}</Text>
          <Text style={{ color: t.muted, fontSize: 14 }}>
            {[inAll === 1 ? '1 secret' : `${inAll} secrets`, below === 1 ? '1 subfolder' : `${below} subfolders`].join('  ·  ')}
          </Text>
        </View>
        {wide && actions}
      </View>
      {/* A phone is too narrow for the name and both buttons: they get their own row. */}
      {!wide && <View style={styles.actions}>{actions}</View>}

      {children.length > 0 && (
        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
          {children.map((p, i) => {
            const n = rows.find((r) => r.path === p)?.count ?? 0;
            const subs = paths.filter((x) => parentOf(x)?.toLowerCase() === p.toLowerCase()).length;
            return (
              <View key={p} style={[styles.row, { borderTopColor: t.border, borderTopWidth: i ? StyleSheet.hairlineWidth : 0 }]}>
                <Pressable accessibilityRole="button" accessibilityLabel={`Open ${leaf(p)}`} testID={`folder-${p}`} onPress={() => setCurrent(p)}
                  style={({ pressed }) => [styles.rowMain, { opacity: pressed ? 0.6 : 1 }]}>
                  <FolderChip look={looks.get(p.toLowerCase())} size={32} />
                  <View style={{ flex: 1 }}>
                    <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }} numberOfLines={1}>{leaf(p)}</Text>
                    <Text style={{ color: t.muted, fontSize: 13 }}>{[n === 1 ? '1 secret' : `${n} secrets`, subs ? (subs === 1 ? '1 subfolder' : `${subs} subfolders`) : undefined].filter(Boolean).join('  ·  ')}</Text>
                  </View>
                  <Icon name="chevronRight" size={18} color={t.muted} />
                </Pressable>
                <IconButton name="edit" size={18} label={`Folder settings for ${leaf(p)}`} onPress={() => setEditing(p)} color={t.muted} testID={`folder-edit-${p}`} />
              </View>
            );
          })}
        </View>
      )}

      {secrets.length > 0 && (
        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
          {secrets.map((s, i) => (
            <Pressable key={s.name} accessibilityRole="button" onPress={() => (wide ? setOpenSecret(s.name) : nav.navigate('Detail', { name: s.name }))}
              style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.accentSoft : 'transparent', borderTopColor: t.border, borderTopWidth: i ? StyleSheet.hairlineWidth : 0 }]}>
              <SecretIcon icon={s.icon} color={s.color} size={32} />
              <View style={{ flex: 1 }}>
                <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }} numberOfLines={1}>{s.title}</Text>
                <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>{s.typeName}</Text>
              </View>
            </Pressable>
          ))}
        </View>
      )}

      {children.length === 0 && secrets.length === 0 && (
        <View style={styles.empty}>
          <Text style={{ color: t.text, fontSize: 17, fontWeight: '600' }}>{current ? `Nothing in ${leaf(current)} yet.` : 'No folders yet.'}</Text>
          {current && <TextButton title="New secret here" icon="add" onPress={() => nav.navigate('Edit', { folder: current })} />}
        </View>
      )}
    </ScrollView>
  );

  useEffect(() => nav.setOptions({ headerShown: !wide }), [nav, wide]);
  // The secrets in no folder: their row closes once they're all filed.
  const loose = all.filter((x) => !x.folder);
  useEffect(() => { if (wide && panel && !current && loose.length === 0) setPanel(false); }, [wide, panel, current, loose.length]);

  if (wide) {
    const q = filter.trim().toLowerCase();
    const shown = (p: string) => !q || paths.some((x) => isUnder(x, p) && x.toLowerCase().includes(q)) || p.toLowerCase().includes(q);
    const kids = (p: string | undefined) => paths.filter((x) => parentOf(x)?.toLowerCase() === p?.toLowerCase());
    // The tree, flattened: each folder under its parent, closed ones hiding theirs (a filter opens all).
    const flat: { path: string; depth: number; hasKids: boolean }[] = [];
    const walk = (p: string | undefined, depth: number) => {
      for (const c of kids(p)) {
        if (!shown(c)) continue;
        const hasKids = kids(c).length > 0;
        flat.push({ path: c, depth, hasKids });
        if (hasKids && (q || !closed[c.toLowerCase()])) walk(c, depth + 1);
      }
    };
    walk(undefined, 0);
    const open = (p: string | undefined) => { setCurrent(p); setPanel(true); };
    const close = () => setPanel(false);
    const pane = panel && (
      <FolderPanel key={current ?? ''} path={current} paths={paths} all={all} onClose={close} onOpen={open}
        onOpenSecret={setOpenSecret} onNewSecret={() => nav.navigate('Edit', { folder: current })}
        onNewFolder={() => newFolder(current)} onRename={rename} onMove={setMoving} onDelete={remove} />
    );
    return (
      <View style={{ flex: 1, backgroundColor: 'transparent' }}>
        {/* New adds to the open folder, as on the desktop. */}
        <TopBar active="Folders" folder={panel ? current : undefined} />
        <View style={{ flex: 1, flexDirection: 'row' }}>
          <ScrollView style={{ flex: 1 }} contentContainerStyle={styles.listCol} keyboardShouldPersistTaps="handled">
            <View style={{ gap: 2 }}>
              <Text accessibilityRole="header" style={{ color: t.text, fontSize: 22, fontWeight: '700' }}>Folders</Text>
              <Text style={{ color: t.muted, fontSize: 14 }}>Organize your secrets. Tap a folder to open it.</Text>
            </View>
            {paths.length > 0 && (
              <View style={styles.toolbarRow}>
                <View style={[styles.filter, { borderColor: t.border, backgroundColor: t.surface }]}>
                  <Icon name="search" size={16} color={t.muted} />
                  <TextInput value={filter} onChangeText={setFilter} placeholder="Filter folders" placeholderTextColor={t.muted}
                    accessibilityLabel="Filter folders" style={{ flex: 1, color: t.text, fontSize: 15, paddingVertical: 8 }} testID="folders-filter" />
                  {!!filter && <IconButton name="close" size={16} label="Clear filter" onPress={() => setFilter('')} color={t.muted} />}
                </View>
                <TextButton title="New folder" icon="add" primary onPress={() => newFolder(undefined)} testID="folders-new" />
              </View>
            )}
            {(flat.length > 0 || loose.length > 0) && (
              <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
                {flat.map((f, i) => {
                  const on = panel && current?.toLowerCase() === f.path.toLowerCase();
                  const n = rows.find((r) => r.path === f.path)?.count ?? 0;
                  const isClosed = !q && !!closed[f.path.toLowerCase()];
                  return (
                    <View key={f.path} style={[styles.treeRow, { paddingLeft: 6 + f.depth * 24, borderTopColor: t.border, borderTopWidth: i ? StyleSheet.hairlineWidth : 0,
                      backgroundColor: on ? t.accentSoft : 'transparent' }]}>
                      {f.hasKids && !q ? (
                        <IconButton name={isClosed ? 'chevronRight' : 'chevronDown'} size={16} color={t.muted}
                          label={isClosed ? `Show what's in ${leaf(f.path)}` : `Hide what's in ${leaf(f.path)}`}
                          onPress={() => setClosed((c) => ({ ...c, [f.path.toLowerCase()]: !isClosed }))} />
                      ) : <View style={{ width: 44 }} />}
                      <Pressable accessibilityRole="button" accessibilityLabel={`Open ${leaf(f.path)}, ${n === 1 ? '1 secret' : `${n} secrets`}`}
                        accessibilityState={{ selected: on }} testID={`folder-${f.path}`} onPress={() => open(f.path)}
                        style={({ pressed }) => [styles.treeMain, { opacity: pressed ? 0.6 : 1 }]}>
                        <FolderChip look={looks.get(f.path.toLowerCase())} size={30} />
                        <Text style={{ flex: 1, color: t.text, fontSize: 16, fontWeight: on ? '700' : '600' }} numberOfLines={1}>{leaf(f.path)}</Text>
                        <Text style={{ color: t.muted, fontSize: 13 }}>{n}</Text>
                        <Icon name="chevronRight" size={16} color={t.muted} />
                      </Pressable>
                    </View>
                  );
                })}
                {!q && loose.length > 0 && (
                  <Pressable accessibilityRole="button" accessibilityLabel={`Not in a folder, ${loose.length === 1 ? '1 secret' : `${loose.length} secrets`}`} testID="folder-loose"
                    onPress={() => open(undefined)}
                    style={({ pressed }) => [styles.treeRow, styles.treeMain, { paddingLeft: 50, paddingRight: 14, borderTopColor: t.border, borderTopWidth: flat.length ? StyleSheet.hairlineWidth : 0,
                      backgroundColor: panel && !current ? t.accentSoft : pressed ? t.accentSoft : 'transparent' }]}>
                    <FolderChip glyph="folder" size={30} />
                    <Text style={{ flex: 1, color: t.text, fontSize: 16, fontWeight: '600' }}>Not in a folder</Text>
                    <Text style={{ color: t.muted, fontSize: 13 }}>{loose.length}</Text>
                    <Icon name="chevronRight" size={16} color={t.muted} />
                  </Pressable>
                )}
              </View>
            )}
            {q && flat.length === 0 && <Text style={{ color: t.muted, fontSize: 14 }}>No folder matches “{filter.trim()}”.</Text>}
            {paths.length === 0 && (
              <View style={styles.empty}>
                <Text style={{ color: t.text, fontSize: 17, fontWeight: '600' }}>No folders yet</Text>
                <Text style={{ color: t.muted, fontSize: 14, textAlign: 'center' }}>Folders keep secrets apart. Make one, then move secrets into it.</Text>
                <TextButton title="New folder" icon="add" primary onPress={() => newFolder(undefined)} />
              </View>
            )}
          </ScrollView>
          {dock && pane && <View style={[styles.dock, { borderLeftColor: t.border, backgroundColor: t.bg }]} testID="folder-panel">{pane}</View>}
          {!dock && pane && (
            <>
              <Pressable accessibilityRole="button" accessibilityLabel="Close the folder" onPress={close} style={styles.backdrop} />
              <View style={[styles.slideOver, { borderLeftColor: t.border, backgroundColor: t.bg }]} testID="folder-panel">{pane}</View>
            </>
          )}
          {openSecret && (
            <>
              <Pressable accessibilityRole="button" accessibilityLabel="Close details" onPress={() => setOpenSecret(undefined)} style={styles.backdrop} />
              <View style={[styles.slideOver, { borderLeftColor: t.border, backgroundColor: t.bg }]} testID="details-pane">
                <SecretView key={openSecret} name={openSecret} pane={{ onClose: () => setOpenSecret(undefined), onDeleted: () => setOpenSecret(undefined), onMoved: setOpenSecret }} />
              </View>
            </>
          )}
        </View>
        <NameSheet naming={naming} onClose={() => setNaming(undefined)} />
        <FolderSheet visible={!!moving} choosing folders={rows.filter((r) => !moving || !isUnder(r.path, moving))} total={all.length}
          current={moving ? parentOf(moving) : undefined} onPick={(f) => moving && moveTo(moving, f)} onClose={() => setMoving(undefined)} />
      </View>
    );
  }

  return (
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
    {wide && <TopBar active="Folders" />}
    <View style={{ flex: 1, flexDirection: 'row' }}>
      {wide && <FolderRail folders={rows} total={all.length} current={current} onPick={setCurrent} allLabel="All folders" />}
      <View style={{ flex: 1 }}>{content}</View>
      {wide && openSecret && (
        <>
          <Pressable accessibilityRole="button" accessibilityLabel="Close details" onPress={() => setOpenSecret(undefined)} style={styles.backdrop} />
          <View style={[styles.slideOver, { borderLeftColor: t.border, backgroundColor: t.bg }]} testID="details-pane">
            <SecretView key={openSecret} name={openSecret} pane={{ onClose: () => setOpenSecret(undefined), onDeleted: () => setOpenSecret(undefined) }} />
          </View>
        </>
      )}
    </View>
      <NameSheet naming={naming} onClose={() => setNaming(undefined)} />
      {editing && (
        <FolderEditor path={editing} wide={wide} onClose={() => setEditing(undefined)}
          problem={(name) => nameProblem(name, paths.filter((x) => parentOf(x)?.toLowerCase() === parentOf(editing)?.toLowerCase()).map(leaf), leaf(editing))}
          onRename={renameTo} onMove={setMoving} onDelete={remove} />
      )}
      <FolderSheet visible={!!moving} choosing folders={rows.filter((r) => !moving || !isUnder(r.path, moving))} total={all.length}
        current={moving ? parentOf(moving) : undefined} onPick={(f) => moving && moveTo(moving, f)} onClose={() => setMoving(undefined)} />
    </View>
  );
}

/**
 * A tablet's open folder, as on the desktop: its icon (tap it for icon and color), where it sits, its
 * name and description, the pin and a … menu, then what's in it. With no `path`: the secrets in no
 * folder. Rules for agents are set on a computer; they still sync.
 */
function FolderPanel({ path, paths, all, onClose, onOpen, onOpenSecret, onNewSecret, onNewFolder, onRename, onMove, onDelete }: {
  path: string | undefined;
  paths: string[];
  all: SecretSummary[];
  onClose: () => void;
  onOpen: (path: string | undefined) => void;
  onOpenSecret: (name: string) => void;
  onNewSecret: () => void;
  onNewFolder: () => void;
  onRename: (path: string) => void;
  onMove: (path: string) => void;
  onDelete: (path: string) => void;
}) {
  const t = useTheme();
  const session = useSession();
  const looks = useFolderLooks();
  const [d, setD] = useState<FolderDetails>();
  const [desc, setDesc] = useState('');
  const [style, setStyle] = useState<ItemStyle>();
  const fail = (e: unknown) => (isLockedError(e) ? session.lock() : showAlert("Couldn't save", errorText(e)));
  useEffect(() => {
    if (!path) return;
    try {
      const got = getVault().folderDetails(path);
      setD(got);
      setDesc(got.description ?? '');
    } catch (e) {
      fail(e);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, session.revision]);
  const act = (run: () => void) => { try { run(); session.changed(); } catch (e) { fail(e); } };

  const subs = path ? paths.filter((x) => parentOf(x)?.toLowerCase() === path.toLowerCase()) : [];
  const here = all.filter((x) => (x.folder ?? '').toLowerCase() === (path ?? '').toLowerCase());
  const total = path ? all.filter((x) => isUnder(x.folder, path)).length : here.length;
  const below = path ? paths.filter((x) => isUnder(x, path) && x.toLowerCase() !== path.toLowerCase()).length : 0;
  const ups = path ? path.split('/').slice(0, -1).map((seg, i, a) => ({ seg, path: a.slice(0, i + 1).join('/') })) : [];
  const pinned = !!d?.pinned;
  const plural = (n: number, one: string) => `${n} ${n === 1 ? one : `${one}s`}`;

  return (
    <View style={{ flex: 1 }}>
      <View style={styles.panelBar}>
        <View style={{ flex: 1 }} />
        {path && <IconButton name={pinned ? 'unpin' : 'pin'} label={pinned ? 'Unpin from the top of Secrets' : 'Pin to the top of Secrets'}
          color={pinned ? t.accent : t.muted} onPress={() => act(() => getVault().setFolderPinned(path, !pinned))} testID="folder-pin" />}
        {path && <MenuButton label={`More for ${leaf(path)}`} testID="folder-more" items={[
          { label: 'Add a sub-folder', icon: 'add', onPress: onNewFolder, testID: 'folder-new-sub' },
          { label: 'Rename', icon: 'edit', onPress: () => onRename(path), testID: 'folder-rename' },
          { label: 'Move to…', icon: 'folder', onPress: () => onMove(path), testID: 'folder-move' },
          'separator',
          { label: 'Delete…', icon: 'trash', danger: true, onPress: () => onDelete(path), testID: 'folder-delete' },
        ]} />}
        <IconButton name="close" label="Close the folder" onPress={onClose} color={t.muted} testID="folder-close" />
      </View>
      <ScrollView contentContainerStyle={styles.panelBody} keyboardShouldPersistTaps="handled">
        <View style={styles.head}>
          {path ? (
            <Pressable accessibilityRole="button" accessibilityLabel={`Change the icon and color of ${leaf(path)}`} hitSlop={6} testID="folder-style"
              onPress={() => { try { setStyle(getVault().folderStyle(path)); } catch (e) { fail(e); } }}>
              <FolderChip look={looks.get(path.toLowerCase())} size={52} />
              <View style={[styles.badge, { backgroundColor: t.surface, borderColor: t.border }]}><Icon name="palette" size={12} color={t.accent} /></View>
            </Pressable>
          ) : <FolderChip glyph="folder" size={52} />}
          <View style={{ flex: 1 }}>
            {ups.length > 0 && (
              <View style={{ flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center' }}>
                {ups.map((u, i) => (
                  <React.Fragment key={u.path}>
                    {i > 0 && <Icon name="chevronRight" size={12} color={t.muted} />}
                    <Pressable accessibilityRole="button" accessibilityLabel={`Open ${u.seg}`} onPress={() => onOpen(u.path)} hitSlop={8}>
                      <Text style={{ color: t.accent, fontSize: 13, fontWeight: '600' }}>{u.seg}</Text>
                    </Pressable>
                  </React.Fragment>
                ))}
              </View>
            )}
            <Text accessibilityRole="header" style={{ color: t.text, fontSize: 22, fontWeight: '700' }} numberOfLines={2}>{path ? leaf(path) : 'Not in a folder'}</Text>
            <Text style={{ color: t.muted, fontSize: 14 }}>
              {path ? [plural(total, 'secret'), plural(below, 'subfolder')].join('  ·  ') : `${plural(total, 'secret')}. Move them into a folder from their ⋯ menu.`}
            </Text>
          </View>
        </View>
        {path && (
          <TextInput value={desc} onChangeText={setDesc} multiline maxLength={d?.descriptionMax ?? 280}
            placeholder="Add a description…" placeholderTextColor={t.muted} accessibilityLabel={`Description of ${leaf(path)}`} testID="folder-description"
            onBlur={() => { if ((d?.description ?? '') !== desc.trim()) act(() => getVault().setFolderDescription(path, desc.trim() || undefined)); }}
            style={[styles.desc, { color: t.text, borderColor: t.border }]} />
        )}

        {subs.length > 0 && (
          <View style={{ gap: 6 }}>
            <Text style={[styles.section, { color: t.muted }]}>SUBFOLDERS</Text>
            <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
              {subs.map((p, i) => {
                const n = all.filter((x) => isUnder(x.folder, p)).length;
                return (
                  <Pressable key={p} accessibilityRole="button" accessibilityLabel={`Open ${leaf(p)}`} onPress={() => onOpen(p)}
                    style={({ pressed }) => [styles.row, { gap: 12, paddingRight: 14, backgroundColor: pressed ? t.accentSoft : 'transparent', borderTopColor: t.border, borderTopWidth: i ? StyleSheet.hairlineWidth : 0 }]}>
                    <FolderChip look={looks.get(p.toLowerCase())} size={30} />
                    <Text style={{ flex: 1, color: t.text, fontSize: 16, fontWeight: '600' }} numberOfLines={1}>{leaf(p)}</Text>
                    <Text style={{ color: t.muted, fontSize: 13 }}>{n}</Text>
                    <Icon name="chevronRight" size={16} color={t.muted} />
                  </Pressable>
                );
              })}
            </View>
          </View>
        )}
        {here.length > 0 && (
          <View style={{ gap: 6 }}>
            <Text style={[styles.section, { color: t.muted }]}>SECRETS</Text>
            <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
              {here.map((x, i) => (
                <Pressable key={x.name} accessibilityRole="button" accessibilityLabel={`Open ${x.title}`} onPress={() => onOpenSecret(x.name)}
                  style={({ pressed }) => [styles.row, { gap: 12, backgroundColor: pressed ? t.accentSoft : 'transparent', borderTopColor: t.border, borderTopWidth: i ? StyleSheet.hairlineWidth : 0 }]}>
                  <SecretIcon icon={x.icon} color={x.color} size={30} />
                  <View style={{ flex: 1 }}>
                    <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }} numberOfLines={1}>{x.title}</Text>
                    <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>{x.typeName}</Text>
                  </View>
                </Pressable>
              ))}
            </View>
          </View>
        )}
        {path && subs.length === 0 && here.length === 0 && (
          <View style={styles.empty}>
            <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }}>Nothing in {leaf(path)} yet.</Text>
            <View style={{ flexDirection: 'row', gap: 8 }}>
              <TextButton title="New secret here" icon="add" onPress={onNewSecret} />
              <TextButton title="Add a sub-folder" icon="folder" onPress={onNewFolder} />
            </View>
          </View>
        )}
      </ScrollView>
      {path && (
        <StylePicker visible={!!style} title={`Icon and color for ${leaf(path)}`} icon={style?.icon} color={style?.color}
          fallbackIcon={style?.defaultIcon} fallbackColor={style?.defaultColor} note="Subfolders and secrets without their own icon or color use these."
          sites={style ? folderSites(path, d?.egress) : []}
          onSave={(icon, color) => { setStyle(undefined); act(() => getVault().setFolderStyle(path, icon, color)); }} onClose={() => setStyle(undefined)} />
      )}
    </View>
  );
}

/** Asks for a folder's name: a new one, or a rename. */
function NameSheet({ naming, onClose }: { naming?: { title: string; value: string; siblings: string[]; was?: string; onSave: (name: string) => void }; onClose: () => void }) {
  const t = useTheme();
  const [value, setValue] = useState('');
  useEffect(() => setValue(naming?.value ?? ''), [naming]);
  const problem = naming ? nameProblem(value, naming.siblings, naming.was) : undefined;
  const save = () => {
    if (!naming || problem) return;
    onClose();
    naming.onSave(value);
  };
  return (
    <Modal visible={!!naming} transparent animationType="fade" onRequestClose={onClose}>
      <KeyboardAvoidingView behavior={Platform.OS === 'ios' ? 'padding' : undefined} style={styles.modalBack}>
        <View style={[styles.sheet, { backgroundColor: t.surface, borderColor: t.border }]}>
          <Text accessibilityRole="header" style={{ color: t.text, fontSize: 18, fontWeight: '700' }}>{naming?.title}</Text>
          <TextInput value={value} onChangeText={setValue} autoFocus placeholder="Folder name" placeholderTextColor={t.muted}
            onSubmitEditing={save} returnKeyType="done" accessibilityLabel="Folder name" testID="folder-name"
            style={[styles.input, { color: t.text, borderColor: t.border, backgroundColor: t.bg }]} />
          {value.trim() !== '' && problem && <Text style={{ color: t.danger, fontSize: 13 }}>{problem}</Text>}
          <View style={styles.sheetButtons}>
            <TextButton title="Cancel" onPress={onClose} />
            <TextButton title="Save" primary onPress={save} disabled={!!problem} testID="folder-name-save" />
          </View>
        </View>
      </KeyboardAvoidingView>
    </Modal>
  );
}

const styles = StyleSheet.create({
  listCol: { padding: 24, gap: 16, paddingBottom: 48, maxWidth: 760, width: '100%', alignSelf: 'center' },
  toolbarRow: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  filter: { flex: 1, flexDirection: 'row', alignItems: 'center', gap: 8, borderWidth: 1, borderRadius: 10, paddingLeft: 12, minHeight: 44 },
  treeRow: { flexDirection: 'row', alignItems: 'center', minHeight: 54 },
  treeMain: { flex: 1, flexDirection: 'row', alignItems: 'center', gap: 12, minHeight: 54, paddingRight: 14 },
  dock: { width: 460, borderLeftWidth: StyleSheet.hairlineWidth },
  panelBar: { flexDirection: 'row', alignItems: 'center', paddingHorizontal: 8, paddingTop: 8 },
  panelBody: { paddingHorizontal: 22, paddingBottom: 40, gap: 16 },
  badge: { position: 'absolute', right: -5, bottom: -5, width: 22, height: 22, borderRadius: 11, borderWidth: StyleSheet.hairlineWidth, alignItems: 'center', justifyContent: 'center' },
  desc: { borderWidth: 1, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 8, fontSize: 15, minHeight: 44, textAlignVertical: 'top' },
  section: { fontSize: 12, fontWeight: '600', letterSpacing: 0.4, marginLeft: 4 },
  content: { padding: 20, gap: 16, paddingBottom: 48, maxWidth: 820, width: '100%', alignSelf: 'center' },
  crumbs: { flexDirection: 'row', alignItems: 'center', flexWrap: 'wrap', gap: 2 },
  crumb: { minHeight: 44, justifyContent: 'center', paddingHorizontal: 4 },
  head: { flexDirection: 'row', alignItems: 'center', gap: 14 },
  actions: { flexDirection: 'row', flexWrap: 'wrap', gap: 10 },
  mark: { width: 48, height: 48, borderRadius: 12, alignItems: 'center', justifyContent: 'center' },
  toolbar: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 4, paddingLeft: 14, paddingRight: 4, minHeight: 58 },
  backdrop: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(6,6,10,0.42)' },
  slideOver: { position: 'absolute', top: 0, right: 0, bottom: 0, width: '60%', maxWidth: 720, borderLeftWidth: StyleSheet.hairlineWidth, elevation: 12, shadowColor: '#000', shadowOpacity: 0.35, shadowRadius: 24, shadowOffset: { width: -8, height: 0 } },
  rowMain: { flex: 1, flexDirection: 'row', alignItems: 'center', gap: 12, minHeight: 58 },
  rowMark: { width: 32, height: 32, borderRadius: 9, alignItems: 'center', justifyContent: 'center' },
  empty: { alignItems: 'center', gap: 12, paddingTop: 40 },
  modalBack: { flex: 1, backgroundColor: 'rgba(6,6,10,0.42)', alignItems: 'center', justifyContent: 'center', padding: 24 },
  sheet: { width: '100%', maxWidth: 440, borderRadius: 16, borderWidth: StyleSheet.hairlineWidth, padding: 20, gap: 12 },
  input: { height: 48, borderRadius: 10, borderWidth: StyleSheet.hairlineWidth, paddingHorizontal: 14, fontSize: 16 },
  sheetButtons: { flexDirection: 'row', justifyContent: 'flex-end', gap: 8 },
});
