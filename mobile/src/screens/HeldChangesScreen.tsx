/**
 * Rule changes to review: looser rules another device sent are held here, not applied, until you look
 * at them (see keylo-ffi held.rs). The same review as the desktop's: apply the change; folder-rule
 * changes can also be rejected (the rules last approved here come back). A secret's change has no
 * reject: it stays held, and the secret blocked here, until applied or changed on a computer.
 * Applying loosens what's allowed, so it asks for your fingerprint, face or screen lock first.
 */
import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { HeldChange } from 'keylo-rn';
import React, { useCallback, useEffect, useState } from 'react';
import { ScrollView, StyleSheet, Text, View } from 'react-native';

import { authenticate, errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Icon, Para } from '../ui';
import { showAlert } from '../Dialog';

/** How many changes wait for review (0 while locked or on any error): for badges. */
export function heldCount(): number {
  try {
    return getVault().heldChanges().length;
  } catch {
    return 0;
  }
}

function title(c: HeldChange): string {
  if (c.kind === 'secret') return c.name;
  return c.name === 'categories.json' ? 'Folder rules' : c.name;
}

function source(c: HeldChange): string {
  const from = c.fromDevice ? `From ${c.fromDevice}` : 'Changed outside Keylo on this device';
  if (c.changedMs == null) return from;
  const at = new Date(Number(c.changedMs)).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
  return `${from}, ${at}`;
}

export default function HeldChangesScreen() {
  const t = useTheme();
  const session = useSession();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'HeldChanges'>>();
  const [list, setList] = useState<HeldChange[]>([]);
  const [busy, setBusy] = useState<string>();

  const load = useCallback(() => {
    try {
      setList(getVault().heldChanges());
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else showAlert("Couldn't read the changes", errorText(e));
    }
  }, [session]);

  useEffect(load, [load, session.revision]);

  const act = async (c: HeldChange, apply: boolean) => {
    // Applying loosens the rules: check it's you, as for approving a device.
    if (apply) {
      const auth = await authenticate(`Apply looser rules for ${title(c)}`);
      if (!auth.ok) {
        if (!auth.canceled) showAlert("Couldn't confirm it's you", auth.message);
        return;
      }
    }
    setBusy(c.id);
    try {
      if (apply) getVault().applyHeldChange(c.id);
      else getVault().rejectHeldChange(c.id);
      session.changed();
      const left = getVault().heldChanges();
      setList(left);
      if (left.length === 0) nav.goBack();
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else showAlert(apply ? "Couldn't apply it" : "Couldn't reject it", errorText(e));
    }
    setBusy(undefined);
  };

  const reject = (c: HeldChange) =>
    showAlert(
      'Reject this change?',
      'Keylo puts back the folder rules you last approved here. Your other devices get them on the next sync.',
      [
        { text: 'Reject', style: 'destructive', onPress: () => void act(c, false) },
        { text: 'Cancel', style: 'cancel' },
      ],
    );

  if (list.length === 0) {
    return (
      <View style={[styles.empty, { backgroundColor: 'transparent' }]}>
        <Icon name="check" size={36} color={t.accent} />
        <Text style={{ color: t.text, fontSize: 18, fontWeight: '600' }}>Nothing to review</Text>
        <Para>Every rule change from your other devices is applied.</Para>
      </View>
    );
  }

  return (
    <ScrollView style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
      <Para>
        Another device made these rules looser. Keylo keeps the stricter rules here until you choose. Apply a change only if you made it yourself.
      </Para>
      {list.map((c) => (
        <View key={c.id} style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]} testID="held-change">
          <View style={{ gap: 2 }}>
            <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }} numberOfLines={2}>{title(c)}</Text>
            <Text style={{ color: t.muted, fontSize: 13 }}>{source(c)}</Text>
          </View>
          {c.kind === 'secret' && (
            <Text style={{ color: t.danger, fontSize: 13 }}>Blocked here until you apply it.</Text>
          )}
          {c.rules.length === 0 ? (
            <Text style={{ color: t.muted, fontSize: 14 }}>Keylo's settings file {c.name} changed. Review it on your computer if you didn't change it.</Text>
          ) : (
            c.rules.map((r, i) => (
              <View key={`${r.subject}-${r.rule}-${i}`} style={[styles.rule, { borderColor: t.border }]}>
                <Text style={[styles.label, { color: t.muted }]}>
                  {(c.kind === 'secret' ? r.rule : `${r.subject}: ${r.rule}`).toUpperCase()}
                </Text>
                {c.kind !== 'secret' && <Text style={{ color: t.muted, fontSize: 14 }}>Now: {r.now}</Text>}
                <Text style={{ color: t.text, fontSize: 14 }}>{c.kind === 'secret' ? r.proposed : `New: ${r.proposed}`}</Text>
              </View>
            ))
          )}
          {c.kind === 'secret' ? (
            <>
              <Text style={{ color: t.muted, fontSize: 13 }}>
                Keep it held: it stays blocked here until you apply it, or change its rules in Keylo on your computer.
              </Text>
              <Button title="Apply" onPress={() => void act(c, true)} busy={busy === c.id} style={{ minHeight: 42 }} testID="held-apply" />
            </>
          ) : (
            <View style={{ flexDirection: 'row', gap: 10 }}>
              <Button title="Reject" kind="secondary" onPress={() => reject(c)} busy={busy === c.id} style={{ flex: 1, minHeight: 42 }} testID="held-reject" />
              <Button title="Apply" onPress={() => void act(c, true)} busy={busy === c.id} style={{ flex: 1, minHeight: 42 }} testID="held-apply" />
            </View>
          )}
        </View>
      ))}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 16, paddingBottom: 48 },
  empty: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 8, padding: 32 },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, padding: 14, gap: 10 },
  rule: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, padding: 10, gap: 2 },
  label: { fontSize: 11, fontWeight: '600', letterSpacing: 0.4 },
});
