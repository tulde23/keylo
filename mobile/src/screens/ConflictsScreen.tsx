/**
 * Sync conflicts: a secret changed on two devices before they synced. Sync keeps both, the other as
 * "name (conflict Device date)"; here the person picks the version to keep, as on the desktop.
 */
import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { ConflictCopy, SecretDetail } from 'keylo-rn';
import React, { useEffect, useState } from 'react';
import { Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import { errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Icon, Para, SecretIcon } from '../ui';
import { showAlert } from '../Dialog';

const leaf = (name: string) => name.split('/').pop() ?? name;

/** "2026-12-06 1420" as words. */
function when(stamp: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2}) (\d{2})(\d{2})$/.exec(stamp);
  if (!m) return stamp;
  const d = new Date(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]);
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
}

export default function ConflictsScreen() {
  const t = useTheme();
  const session = useSession();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'Conflicts'>>();
  const [list, setList] = useState<ConflictCopy[]>([]);

  useEffect(() => {
    try {
      setList(getVault().conflicts());
    } catch (e) {
      if (isLockedError(e)) session.lock();
    }
  }, [session, session.revision]);

  const resolve = (c: ConflictCopy, keepCopy: boolean) => {
    try {
      getVault().resolveConflict(c.copy, keepCopy);
      session.changed();
      if (list.length === 1) nav.goBack();
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else showAlert("Couldn't settle it", errorText(e));
    }
  };

  if (list.length === 0) {
    return (
      <View style={[styles.empty, { backgroundColor: 'transparent' }]}>
        <Icon name="check" size={36} color={t.accent} />
        <Text style={{ color: t.text, fontSize: 18, fontWeight: '600' }}>No conflicts</Text>
        <Para>Every secret has one version.</Para>
      </View>
    );
  }

  return (
    <ScrollView style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
      <Para>
        These secrets changed on two devices before they could sync. Keylo kept both. Pick the one to keep; the other is deleted on every device.
      </Para>
      {list.map((c) => (
        <Conflict key={c.copy} c={c} onResolve={(keep) => resolve(c, keep)} onOpen={(name) => nav.navigate('Detail', { name })} />
      ))}
    </ScrollView>
  );
}

function Conflict({ c, onResolve, onOpen }: { c: ConflictCopy; onResolve: (keepCopy: boolean) => void; onOpen: (name: string) => void }) {
  const t = useTheme();
  const read = (name: string): SecretDetail | undefined => {
    try {
      return getVault().secret(name);
    } catch {
      return undefined;
    }
  };
  const current = c.baseExists ? read(c.base) : undefined;
  const copy = read(c.copy);

  const side = (label: string, d: SecretDetail | undefined, name: string, keepCopy: boolean, testID: string) => (
    <View style={[styles.side, { borderColor: t.border }]}>
      <Text style={[styles.sideLabel, { color: t.muted }]}>{label}</Text>
      {d ? (
        <Pressable accessibilityRole="button" accessibilityLabel={`Open ${label}`} onPress={() => onOpen(name)} style={{ gap: 2 }}>
          <Text style={{ color: t.text, fontSize: 15 }} numberOfLines={1}>{d.summary.username ?? d.summary.subtitle ?? d.summary.typeName}</Text>
          <Text style={{ color: t.muted, fontSize: 13 }}>Changed {new Date(Number(d.summary.updatedMs)).toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })}</Text>
          <Text style={{ color: t.accent, fontSize: 13, fontWeight: '600', marginTop: 2 }}>View</Text>
        </Pressable>
      ) : (
        <Text style={{ color: t.muted, fontSize: 14 }}>Deleted</Text>
      )}
      <Button title="Keep this" kind={keepCopy ? 'secondary' : 'primary'} testID={testID} onPress={() => onResolve(keepCopy)} style={{ minHeight: 40, marginTop: 8 }} />
    </View>
  );

  return (
    <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
      <View style={styles.head}>
        <SecretIcon icon={(current ?? copy)?.summary.icon} color={(current ?? copy)?.summary.color} size={36} />
        <View style={{ flex: 1 }}>
          <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }} numberOfLines={1}>{leaf(c.base)}</Text>
          {c.base.includes('/') && <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>{c.base.slice(0, c.base.lastIndexOf('/'))}</Text>}
        </View>
      </View>
      <View style={styles.sides}>
        {c.baseExists
          ? side('THIS VERSION', current, c.base, false, 'conflict-keep-current')
          : (
            <View style={[styles.side, { borderColor: t.border }]}>
              <Text style={[styles.sideLabel, { color: t.muted }]}>THIS VERSION</Text>
              <Text style={{ color: t.muted, fontSize: 14 }}>Deleted</Text>
              <Button title="Delete both" kind="secondary" onPress={() => onResolve(false)} style={{ minHeight: 40, marginTop: 8 }} />
            </View>
          )}
        {side(`FROM ${c.device.toUpperCase()}, ${when(c.when).toUpperCase()}`, copy, c.copy, true, 'conflict-keep-copy')}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 16, paddingBottom: 48 },
  empty: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 8, padding: 32 },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, padding: 14, gap: 12 },
  head: { flexDirection: 'row', alignItems: 'center', gap: 12 },
  sides: { flexDirection: 'row', gap: 10 },
  side: { flex: 1, borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, padding: 10, gap: 4 },
  sideLabel: { fontSize: 11, fontWeight: '600', letterSpacing: 0.4 },
});
