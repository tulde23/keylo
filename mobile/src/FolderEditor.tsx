/** A folder's settings, sliding in from the right as on the desktop's folder manager: name,
 *  description, icon and color, pin. The desktop's Rules tab (what agents and the command line may do
 *  with its secrets) isn't here: neither runs on a phone or tablet. Rules still sync, and the
 *  computer keeps applying them. */
import type { FolderDetails, ItemStyle } from 'keylo-rn';
import React, { useEffect, useMemo, useState } from 'react';
import { Modal, Pressable, StyleSheet, Text, TextInput, View } from 'react-native';

import { FormScroll } from './FormScroll';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { DialogHost, showAlert } from './Dialog';
import { errorText, getVault, isLockedError } from './keylo';
import { useSession } from './session';
import StylePicker from './StylePicker';
import { folderSites } from './iconImages';
import { useTheme } from './theme';
import { FolderChip, Group, IconButton, Row, SwitchRow, TextButton, useFolderLooks } from './ui';

const leaf = (p: string) => p.split('/').pop() ?? p;

export function FolderEditor({ path, wide, problem, onClose, onRename, onMove, onDelete }: {
  path: string;
  /** A tablet: a panel beside the page; a phone: the whole screen. */
  wide: boolean;
  /** Why a new name can't be used, or nothing. */
  problem: (name: string) => string | undefined;
  onClose: () => void;
  onRename: (from: string, name: string) => void;
  onMove: (path: string) => void;
  onDelete: (path: string) => void;
}) {
  const t = useTheme();
  const session = useSession();
  const insets = useSafeAreaInsets();
  const looks = useFolderLooks();
  const [d, setD] = useState<FolderDetails>();
  const [name, setName] = useState(leaf(path));
  const [desc, setDesc] = useState('');
  const [style, setStyle] = useState<ItemStyle>();

  const fail = (e: unknown) => (isLockedError(e) ? session.lock() : showAlert("Couldn't save", errorText(e)));
  useEffect(() => {
    try {
      const got = getVault().folderDetails(path);
      setD(got);
      setDesc(got.description ?? '');
    } catch (e) {
      fail(e);
    }
    setName(leaf(path));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, session.revision]);

  const nameProblem = name.trim() !== leaf(path) ? problem(name) : undefined;
  const saveName = () => {
    if (name.trim() === leaf(path)) return;
    if (nameProblem) return;
    onRename(path, name.trim());
  };
  const saveDesc = () => {
    if ((d?.description ?? '') === desc.trim()) return;
    try {
      getVault().setFolderDescription(path, desc.trim() || undefined);
      session.changed();
    } catch (e) {
      fail(e);
    }
  };
  const pin = (on: boolean) => {
    try {
      getVault().setFolderPinned(path, on);
      session.changed();
    } catch (e) {
      fail(e);
    }
  };
  // The same dialog a secret's details page opens.
  const openStyle = () => {
    try {
      setStyle(getVault().folderStyle(path));
    } catch (e) {
      fail(e);
    }
  };
  const saveStyle = (icon: string | undefined, color: string | undefined) => {
    setStyle(undefined);
    try {
      getVault().setFolderStyle(path, icon, color);
      session.changed();
    } catch (e) {
      fail(e);
    }
  };

  const label = (text: string) => <Text style={[styles.label, { color: t.muted }]}>{text}</Text>;
  // Agents read a folder's description on a computer: only worth saying when this vault syncs with one.
  const synced = useMemo(() => {
    try { return !!getVault().syncStatus(); } catch { return false; }
  }, []);

  const panel = (
      <View style={[wide ? styles.panel : styles.sheet, { backgroundColor: t.bg, borderLeftColor: t.border }]} testID="folder-editor">
        <View style={[styles.head, { paddingTop: wide ? insets.top + 12 : 12, borderBottomColor: t.border, backgroundColor: t.surface }]}>
          <FolderChip look={looks.get(path.toLowerCase())} size={40} />
          <View style={{ flex: 1 }}>
            <Text accessibilityRole="header" style={{ color: t.text, fontSize: 17, fontWeight: '700' }} numberOfLines={1}>{leaf(path)}</Text>
            <Text style={{ color: t.muted, fontSize: 12 }} numberOfLines={1}>{path}</Text>
          </View>
          <IconButton name="close" label="Close" onPress={onClose} color={t.muted} />
        </View>
        <FormScroll inModal={!wide} contentInsetAdjustmentBehavior="never" contentContainerStyle={styles.body}>
              {label('Name')}
              <View style={{ flexDirection: 'row', gap: 8, alignItems: 'center' }}>
                <TextInput value={name} onChangeText={setName} onSubmitEditing={saveName} returnKeyType="done" accessibilityLabel="Folder name" testID="folder-edit-name"
                  style={[styles.input, { flex: 1, color: t.text, borderColor: nameProblem ? t.danger : t.border, backgroundColor: t.surface }]} />
                {name.trim() !== leaf(path) && <TextButton title="Rename" primary onPress={saveName} testID="folder-edit-rename" />}
              </View>
              {nameProblem && <Text style={{ color: t.danger, fontSize: 12 }}>{nameProblem}</Text>}

              {label('Description')}
              <TextInput value={desc} onChangeText={setDesc} onBlur={saveDesc} multiline maxLength={d?.descriptionMax ?? 280}
                placeholder="What's in this folder" placeholderTextColor={t.muted} accessibilityLabel="Description" testID="folder-edit-description"
                style={[styles.input, styles.area, { color: t.text, borderColor: t.border, backgroundColor: t.surface }]} />
              <View style={{ flexDirection: 'row', justifyContent: 'space-between' }}>
                <Text style={{ color: t.muted, fontSize: 12, flex: 1 }}>{synced ? 'Agents on your computer can read this. ' : ''}Don't put secrets in it.</Text>
                <Text style={{ color: t.muted, fontSize: 12 }}>{desc.length}/{d?.descriptionMax ?? 280}</Text>
              </View>

              <View style={{ height: 10 }} />
              <Group title="LOOK">
                <Row first icon="palette" label="Icon and color" value={d?.icon || d?.color ? 'Its own' : 'Default'} onPress={openStyle} testID="folder-edit-style" />
                <SwitchRow icon="pin" label="Pin to the top of Secrets" value={!!d?.pinned} onValueChange={pin} testID="folder-edit-pin" />
              </Group>
        </FormScroll>
        <View style={[styles.foot, { paddingBottom: Math.max(insets.bottom, 12), borderTopColor: t.border, backgroundColor: t.surface }]}>
          <TextButton title="Move to…" icon="folder" onPress={() => onMove(path)} testID="folder-edit-move" />
          <View style={{ flex: 1 }} />
          <TextButton title="Delete…" icon="trash" danger onPress={() => onDelete(path)} testID="folder-edit-delete" />
        </View>
      </View>
  );

  return (
    <>
      {wide ? (
        <>
          <Pressable accessibilityRole="button" accessibilityLabel="Close folder settings" onPress={onClose} style={styles.backdrop} />
          {panel}
        </>
      ) : (
        // A phone: a sheet over the whole screen, header included, that Back closes.
        <Modal visible transparent animationType="slide" statusBarTranslucent navigationBarTranslucent onRequestClose={onClose}>
          <Pressable accessibilityRole="button" accessibilityLabel="Close folder settings" onPress={onClose} style={styles.backdrop} />
          {panel}
          {/* Delete…'s question and errors show over the sheet, not behind it. */}
          <DialogHost />
        </Modal>
      )}
      <StylePicker visible={!!style} title={`Icon and color for ${leaf(path)}`} icon={style?.icon} color={style?.color}
        fallbackIcon={style?.defaultIcon} fallbackColor={style?.defaultColor} note="Secrets in this folder show it, unless they have their own."
        sites={style ? folderSites(path, d?.egress) : []}
        onSave={saveStyle} onClose={() => setStyle(undefined)} />
    </>
  );
}

const styles = StyleSheet.create({
  backdrop: { position: 'absolute', top: 0, right: 0, bottom: 0, left: 0, backgroundColor: 'rgba(6,6,10,0.42)' },
  panel: { position: 'absolute', top: 0, right: 0, bottom: 0, width: '62%', minWidth: 460, maxWidth: 760, borderLeftWidth: StyleSheet.hairlineWidth,
    elevation: 12, shadowColor: '#000', shadowOpacity: 0.35, shadowRadius: 24, shadowOffset: { width: -8, height: 0 } },
  sheet: { position: 'absolute', left: 0, right: 0, bottom: 0, maxHeight: '92%', borderTopLeftRadius: 20, borderTopRightRadius: 20, overflow: 'hidden' },
  head: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 16, paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth },
  mark: { width: 40, height: 40, borderRadius: 10, alignItems: 'center', justifyContent: 'center' },
  body: { padding: 18, gap: 6, paddingBottom: 40 },
  label: { fontSize: 12, fontWeight: '600', letterSpacing: 0.4, marginTop: 14, marginBottom: 2 },
  input: { minHeight: 44, borderRadius: 9, borderWidth: 1, paddingHorizontal: 12, fontSize: 15 },
  area: { minHeight: 96, paddingTop: 10, textAlignVertical: 'top' },
  line: { flexDirection: 'row', alignItems: 'center', gap: 10, borderWidth: 1, borderRadius: 10, paddingLeft: 14, paddingRight: 6, minHeight: 52 },
  foot: { flexDirection: 'row', alignItems: 'center', gap: 8, padding: 12, borderTopWidth: StyleSheet.hairlineWidth },
});
