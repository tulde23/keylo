/** Folders: make, rename, move, restyle and delete them, as in the desktop's folder manager. On a
 *  tablet the tree sits on the left and the chosen folder on the right; on a phone, one folder at a
 *  time, with its subfolders to open. */
import { useNavigation, useRoute } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { ItemStyle, SecretSummary } from 'keylo-rn';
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
  const { wide } = useLayout();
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

  const newFolder = () =>
    setNaming({
      title: current ? `New folder in ${leaf(current)}` : 'New folder',
      value: '',
      siblings: children.map(leaf),
      onSave: (name) => {
        try {
          const path = join(current, name.trim());
          getVault().createFolder(path);
          done();
          setCurrent(path);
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
