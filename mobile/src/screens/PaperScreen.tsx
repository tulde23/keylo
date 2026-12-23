/**
 * Paper copy: the passwords someone can't afford to lose, printed for a safe. Pinned secrets and
 * important accounts (email, bank, …) start selected; any other can be selected too. Printing asks for
 * Face ID / fingerprint first, then opens the system print dialog: Keylo writes no file.
 */
import type { PaperCandidate } from 'keylo-rn';
import React, { useMemo, useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { showAlert } from '../Dialog';
import { FormScroll } from '../FormScroll';
import { authenticate, errorText, getVault, isLockedError } from '../keylo';
import { paperHtml, printHtml } from '../print';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Icon, Para } from '../ui';
import { paint } from './BackupScreen';

export default function PaperScreen() {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const session = useSession();
  const v = getVault();
  const [list] = useState<PaperCandidate[]>(() => {
    try {
      return v.paperCandidates();
    } catch {
      return [];
    }
  });
  const [picked, setPicked] = useState<Set<string>>(() => new Set(list.filter((c) => c.suggested).map((c) => c.name)));
  const [query, setQuery] = useState('');
  /** The type shown (its label), or undefined for every type. */
  const [kind, setKind] = useState<string>();
  const [busy, setBusy] = useState(false);

  // The types in the vault, most secrets first: someone may want every card, or every Wi-Fi network.
  const kinds = useMemo(() => {
    const counts = new Map<string, number>();
    for (const c of list) counts.set(c.typeLabel, (counts.get(c.typeLabel) ?? 0) + 1);
    return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [list]);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return list.filter((c) => (kind === undefined || c.typeLabel === kind)
      && (!q || c.name.toLowerCase().includes(q) || (c.website ?? '').toLowerCase().includes(q)));
  }, [list, query, kind]);
  const allShownSelected = shown.length > 0 && shown.every((c) => picked.has(c.name));
  /** Selects every secret shown, or clears them all when they already are. */
  const selectShown = () => setPicked((p) => {
    const next = new Set(p);
    for (const c of shown) {
      if (allShownSelected) next.delete(c.name);
      else next.add(c.name);
    }
    return next;
  });

  const kindChip = (label: string, n: number, value: string | undefined) => {
    const on = kind === value;
    return (
      <Pressable key={label} accessibilityRole="radio" accessibilityState={{ selected: on }} accessibilityLabel={`${label}, ${n}`} testID={`paper-kind-${label}`}
        onPress={() => setKind(value)} hitSlop={{ top: 4, bottom: 4 }}
        style={({ pressed }) => [styles.chip, { backgroundColor: on ? t.accent : pressed ? t.border : t.accentSoft }]}>
        <Text style={{ color: on ? t.onAccent : t.accent, fontSize: 14, fontWeight: '600' }} numberOfLines={1}>{label}</Text>
        <Text style={{ color: on ? t.onAccent : t.muted, fontSize: 13 }}>{n}</Text>
      </Pressable>
    );
  };

  const toggle = (name: string) => setPicked((p) => {
    const next = new Set(p);
    if (next.has(name)) next.delete(name);
    else next.add(name);
    return next;
  });

  const print = async () => {
    const names = list.filter((c) => picked.has(c.name)).map((c) => c.name);
    if (!names.length) return;
    const auth = await authenticate('Print passwords on paper');
    if (!auth.ok) {
      if (!auth.canceled) showAlert('Keylo', auth.message);
      return;
    }
    setBusy(true);
    await paint();
    try {
      const sheet = v.paperSheet(names);
      await printHtml(paperHtml(sheet));
      if (sheet.skipped.length) {
        showAlert('Left out', sheet.skipped.map((s) => `${s.name}: ${s.reason}`).join('\n'));
      }
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else showAlert('Keylo', errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const count = picked.size;
  return (
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
      <FormScroll contentContainerStyle={styles.content}>
        <Para>
          A printed copy of the passwords you can't lose, for a safe or a fire box. Your pinned secrets and important accounts
          (email, bank and others) are selected. Select anything else you want on the page.
        </Para>
        <TextInput testID="paper-search" accessibilityLabel="Find a secret" placeholder="Find a secret" placeholderTextColor={t.muted} value={query} onChangeText={setQuery}
          autoCapitalize="none" autoCorrect={false} style={[styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }]} />
        {kinds.length > 1 && (
          <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chips} keyboardShouldPersistTaps="handled"
            accessibilityRole="radiogroup" accessibilityLabel="Show a type" style={styles.chipScroll}>
            {kindChip('All', list.length, undefined)}
            {kinds.map(([label, n]) => kindChip(label, n, label))}
          </ScrollView>
        )}
        {shown.length > 0 && (
          <View style={styles.selectRow}>
            <Pressable accessibilityRole="button" testID="paper-select-all" onPress={selectShown} hitSlop={8}>
              <Text style={{ color: t.accent, fontSize: 15, fontWeight: '600' }}>
                {allShownSelected ? 'Clear all' : shown.length === 1 ? 'Select it' : `Select all ${shown.length}`}
              </Text>
            </Pressable>
            <Text style={{ color: t.muted, fontSize: 14 }}>{count === 1 ? '1 selected' : `${count} selected`}</Text>
          </View>
        )}
        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
          {shown.length === 0 && <Text style={[styles.empty, { color: t.muted }]}>{list.length ? 'No secrets match.' : 'No secrets to print yet.'}</Text>}
          {shown.map((c, i) => {
            const on = picked.has(c.name);
            const tags = [c.pinned && 'Pinned', c.important && 'Important', c.typeLabel].filter(Boolean).join(' · ');
            return (
              <Pressable key={c.name} testID={`paper-${c.name}`} accessibilityRole="checkbox" accessibilityState={{ checked: on }} accessibilityLabel={c.name} accessibilityHint={tags}
                onPress={() => toggle(c.name)}
                style={({ pressed }) => [styles.row, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}>
                <Icon name={on ? 'boxChecked' : 'box'} size={22} color={on ? t.accent : t.muted} />
                <View style={{ flex: 1 }}>
                  <Text style={{ color: t.text, fontSize: 16 }} numberOfLines={1}>{c.name}</Text>
                  <Text style={{ color: t.muted, fontSize: 13, marginTop: 2 }} numberOfLines={1}>{tags}</Text>
                </View>
              </Pressable>
            );
          })}
        </View>
        <Para small>
          Each login prints its website, username, password and one-time code setup key, plus its notes (where recovery codes
          usually are). Passkeys aren't printed: nobody can type one back in, so keep the account's recovery codes instead.
          Anyone who reads the paper can sign in as you, so keep it locked away. If you choose Save as PDF in the
          print dialog, that file isn't encrypted: print it, then delete it.
        </Para>
      </FormScroll>
      {/* Pinned under the list (#321), as on Import: in view however long the list is. */}
      <View style={[styles.bar, { borderColor: t.border, backgroundColor: t.bg, paddingBottom: insets.bottom + 12 }]}>
        <Button title={count === 1 ? 'Print 1 secret' : `Print ${count} secrets`} icon="print" testID="paper-print" busy={busy} onPress={() => void print()}
          disabled={count === 0} disabledReason="Select at least one secret." />
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 14, paddingBottom: 24 },
  bar: { paddingHorizontal: 16, paddingTop: 12, borderTopWidth: StyleSheet.hairlineWidth },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 10, fontSize: 16 },
  card: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 12, overflow: 'hidden' },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 14, paddingVertical: 10, minHeight: 52 },
  empty: { padding: 14, fontSize: 15 },
  // The type filter scrolls sideways, edge to edge, under the search.
  chipScroll: { marginHorizontal: -16 },
  chips: { flexDirection: 'row', alignItems: 'center', gap: 8, paddingHorizontal: 16 },
  chip: { flexDirection: 'row', alignItems: 'center', gap: 6, paddingHorizontal: 14, minHeight: 36, borderRadius: 18, maxWidth: 220 },
  selectRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', paddingHorizontal: 2 },
});
