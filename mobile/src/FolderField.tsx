/** Where a secret goes: a field that opens the folder tree to choose one, or to make a new one. */
import React, { useState } from 'react';
import { Pressable, StyleSheet, Text } from 'react-native';

import FolderSheet, { type FolderRow } from './FolderSheet';
import { getVault } from './keylo';
import { useTheme } from './theme';
import { Icon } from './ui';

const isUnder = (folder: string | undefined, path: string) => {
  const f = (folder ?? '').toLowerCase();
  const p = path.toLowerCase();
  return f === p || f.startsWith(`${p}/`);
};

/** The vault's folders with their counts; empty when it can't be read (locked). */
function readFolders(): { folders: FolderRow[]; total: number } {
  try {
    const v = getVault();
    const all = v.list();
    const paths = v.folders();
    return { folders: paths.map((path) => ({ path, count: all.filter((s) => isUnder(s.folder, path)).length })), total: all.length };
  } catch {
    return { folders: [], total: 0 };
  }
}

export default function FolderField({ value, onChange, testID = 'folder', placeholder = 'No folder' }: { value: string; onChange: (folder: string) => void; testID?: string; placeholder?: string }) {
  const t = useTheme();
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<{ folders: FolderRow[]; total: number }>({ folders: [], total: 0 });
  // A folder that's typed but has no secrets yet still shows in the tree, so it can be chosen again.
  const folders = value && !data.folders.some((f) => f.path.toLowerCase() === value.toLowerCase())
    ? [...data.folders, { path: value, count: 0 }].sort((a, b) => a.path.localeCompare(b.path))
    : data.folders;
  return (
    <>
      <Pressable
        testID={testID}
        accessibilityRole="button"
        accessibilityLabel={`Folder: ${value || 'none'}. Change`}
        onPress={() => {
          setData(readFolders());
          setOpen(true);
        }}
        style={({ pressed }) => [styles.field, { backgroundColor: pressed ? t.accentSoft : t.surface, borderColor: t.border }]}
      >
        <Icon name="folder" size={18} color={t.muted} />
        <Text style={{ flex: 1, fontSize: 16, color: value ? t.text : t.muted }} numberOfLines={1}>{value || placeholder}</Text>
        <Icon name="chevronDown" color={t.muted} />
      </Pressable>
      <FolderSheet
        visible={open}
        choosing
        folders={folders}
        total={data.total}
        current={value || undefined}
        onPick={(f) => {
          onChange(f ?? '');
          setOpen(false);
        }}
        onClose={() => setOpen(false)}
      />
    </>
  );
}

const styles = StyleSheet.create({
  field: { flexDirection: 'row', alignItems: 'center', borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, gap: 10 },
});
