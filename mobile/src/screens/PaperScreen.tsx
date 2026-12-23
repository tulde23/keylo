/**
 * Paper copy: the passwords someone can't afford to lose, printed for a safe. Pinned secrets and
 * important accounts (email, bank, …) start ticked; any other can be ticked too. Printing asks for
 * Face ID / fingerprint first, then opens the system print dialog: Keylo writes no file.
 */
import type { PaperCandidate } from 'keylo-rn';
import React, { useMemo, useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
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
  const [busy, setBusy] = useState(false);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? list.filter((c) => c.name.toLowerCase().includes(q) || (c.website ?? '').toLowerCase().includes(q)) : list;
  }, [list, query]);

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
          (email, bank and others) are ticked. Tick anything else you want on the page.
        </Para>
        <TextInput testID="paper-search" accessibilityLabel="Find a secret" placeholder="Find a secret" placeholderTextColor={t.muted} value={query} onChangeText={setQuery}
          autoCapitalize="none" autoCorrect={false} style={[styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }]} />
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
          usually are). Anyone who reads the paper can sign in as you, so keep it locked away. If you choose Save as PDF in the
          print dialog, that file isn't encrypted: print it, then delete it.
        </Para>
      </FormScroll>
      {/* Pinned under the list (#321), as on Import: in view however long the list is. */}
      <View style={[styles.bar, { borderColor: t.border, backgroundColor: t.bg, paddingBottom: insets.bottom + 12 }]}>
        <Button title={count === 1 ? 'Print 1 secret' : `Print ${count} secrets`} icon="print" testID="paper-print" busy={busy} onPress={() => void print()}
          disabled={count === 0} disabledReason="Tick at least one secret." />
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
});
