/**
 * The safe groups, listed before any is combined: what each keeps and what it deletes, with a tick
 * per group. Groups across folders start unticked. The desktop's review
 * (app/src/components/DoctorTab.tsx, BatchReview), full screen on a phone and a dialog on a tablet.
 */
import type { DoctorGroup } from 'keylo-rn';
import React, { useState } from 'react';
import { ActivityIndicator, Modal, Platform, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import { useLayout } from './layout';
import { useTheme } from './theme';
import { Icon, SheetHeader, TextButton } from './ui';

/** A folder often says which app a secret is for, so the same value in two folders can be meant. */
function acrossFolders(g: DoctorGroup): boolean {
  return new Set(g.members.map((m) => (m.folder ?? '').toLowerCase())).size > 1;
}

export default function DoctorBatchSheet({ groups, busy, onClose, onCombine }: {
  groups: DoctorGroup[];
  busy: boolean;
  onClose: () => void;
  onCombine: (groups: DoctorGroup[]) => void;
}) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const { wide } = useLayout();
  const near = groups.filter((g) => !acrossFolders(g));
  const across = groups.filter(acrossFolders);
  const [ticked, setTicked] = useState(() => new Set(near.map((g) => g.id)));
  const toggle = (id: string) => setTicked((was) => {
    const next = new Set(was);
    if (!next.delete(id)) next.add(id);
    return next;
  });
  const chosen = groups.filter((g) => ticked.has(g.id));
  const gone = chosen.reduce((n, g) => n + g.members.length - 1, 0);
  const close = () => { if (!busy) onClose(); };

  const section = (title: string, items: DoctorGroup[], note?: string) => items.length > 0 && (
    <View style={{ gap: 8 }}>
      <Text accessibilityRole="header" style={{ color: t.text, fontSize: 15, fontWeight: '700' }}>{title}</Text>
      {note && <Text style={{ color: t.muted, fontSize: 13, lineHeight: 18 }}>{note}</Text>}
      {items.map((g) => {
        const on = ticked.has(g.id);
        const others = g.members.filter((m) => m.name !== g.keeper).map((m) => m.name);
        return (
          <Pressable key={g.id} accessibilityRole="checkbox" accessibilityState={{ checked: on, disabled: busy }} disabled={busy}
            accessibilityLabel={`Keep ${g.keeper}, delete ${others.join(', ')}`} onPress={() => toggle(g.id)} testID={`doctor-tick-${g.keeper}`}
            style={[styles.row, { backgroundColor: t.surface, borderColor: on ? t.accent : t.border }]}>
            <Icon name={on ? 'boxChecked' : 'box'} size={20} color={on ? t.accent : t.muted} />
            <View style={{ flex: 1, gap: 3 }}>
              <Text style={{ color: t.text, fontSize: 14 }}><Text style={{ color: t.accent, fontWeight: '700' }}>Keep  </Text>{g.keeper}</Text>
              {others.map((n) => (
                <Text key={n} style={{ color: t.text, fontSize: 14 }}><Text style={{ color: t.danger, fontWeight: '700' }}>Delete  </Text>{n}</Text>
              ))}
            </View>
          </Pressable>
        );
      })}
    </View>
  );

  const header = (
    <View style={[styles.header, { borderBottomColor: t.border }]}>
      <SheetHeader title="Combine the safe ones" onClose={close} style={{ paddingHorizontal: 12 }} />
    </View>
  );
  const body = (
    <ScrollView style={{ flexShrink: 1 }} contentContainerStyle={styles.content}>
      <Text style={{ color: t.text, fontSize: 14, lineHeight: 20 }}>
        Each group below is the same secret saved more than once. Keylo keeps one and deletes the others. Their settings move to the one kept. This can’t be undone.
      </Text>
      {section('In the same folder', near)}
      {section('In different folders', across, 'Left out unless you check them. The same secret in two folders is often on purpose, like one for each app.')}
      <Text style={{ color: t.muted, fontSize: 13 }}>To keep a different one, close this and open the group from the list.</Text>
    </ScrollView>
  );
  const footer = (pad: number) => (
    <View style={[styles.footer, { borderTopColor: t.border, paddingBottom: 12 + pad }]}>
      {busy && <ActivityIndicator color={t.accent} />}
      {chosen.length === 0 && <Text style={{ color: t.muted, fontSize: 13, flexShrink: 1 }}>Check a group to combine it.</Text>}
      <TextButton title={busy ? 'Combining…' : chosen.length ? `Combine ${chosen.length} and delete ${gone} secret${gone === 1 ? '' : 's'}` : 'Combine'} primary
        disabled={busy || chosen.length === 0} onPress={() => onCombine(chosen)} testID="doctor-batch-combine" />
    </View>
  );

  if (Platform.OS === 'ios' || !wide) {
    return (
      <Modal visible animationType="slide" presentationStyle={Platform.OS === 'ios' ? 'pageSheet' : undefined} onRequestClose={close}>
        <View style={{ flex: 1, backgroundColor: t.bg, paddingTop: Platform.OS === 'ios' ? 0 : insets.top }}>
          {header}
          <View style={{ flex: 1 }}>{body}</View>
          {footer(insets.bottom)}
        </View>
      </Modal>
    );
  }
  return (
    <Modal visible transparent animationType="fade" statusBarTranslucent onRequestClose={close}>
      <View style={styles.scrim}>
        <View style={[styles.dialog, { backgroundColor: t.bg, borderColor: t.border }]}>{header}{body}{footer(0)}</View>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  header: { borderBottomWidth: StyleSheet.hairlineWidth, paddingBottom: 4 },
  content: { padding: 20, gap: 18 },
  row: { flexDirection: 'row', alignItems: 'flex-start', gap: 12, padding: 12, minHeight: 48, borderRadius: 12, borderWidth: 1 },
  footer: { flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'flex-end', gap: 8, paddingHorizontal: 20, paddingTop: 12, borderTopWidth: StyleSheet.hairlineWidth },
  scrim: { flex: 1, backgroundColor: 'rgba(0,0,0,0.45)', alignItems: 'center', justifyContent: 'center', padding: 32 },
  dialog: { width: '100%', maxWidth: 720, maxHeight: '100%', flexShrink: 1, borderRadius: 16, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
});
