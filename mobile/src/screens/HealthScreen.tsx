/**
 * Check passwords: weak, reused and old passwords, and logins with no one-time code. It reads every
 * saved password, so the person confirms it's them first. Everything runs on the phone.
 */
import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { HealthFinding, HealthReport } from 'keylo-rn';
import React, { useCallback, useEffect, useState } from 'react';
import { ActivityIndicator, ScrollView, StyleSheet, Text, View } from 'react-native';

import { authenticate, errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Group, Icon, Para, Row } from '../ui';
import { paint } from './BackupScreen';

const leaf = (name: string) => name.split('/').pop() ?? name;
const folderOf = (name: string) => (name.includes('/') ? name.slice(0, name.lastIndexOf('/')) : undefined);

export default function HealthScreen() {
  const t = useTheme();
  const session = useSession();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'Health'>>();
  const [report, setReport] = useState<HealthReport>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const run = useCallback(async () => {
    setError(undefined);
    const auth = await authenticate('Check your passwords');
    if (!auth.ok) {
      setError(auth.canceled ? 'Confirm it’s you to check your passwords.' : auth.message);
      return;
    }
    setBusy(true);
    await paint();
    try {
      setReport(getVault().passwordCheck());
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }, [session]);

  // Once, on opening: the session changes as secrets do, and that shouldn't ask again.
  useEffect(() => {
    void run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const open = (name: string) => nav.navigate('Detail', { name });
  const findingRow = (f: HealthFinding, i: number, note = true) => (
    <Row key={`${f.name}:${f.field}`} first={i === 0} label={leaf(f.name)} onPress={() => open(f.name)}
      sub={[note && f.note, folderOf(f.name), f.field !== 'Password' && f.field].filter(Boolean).join('  ·  ')} />
  );

  if (!report) {
    return (
      <View style={[styles.center, { backgroundColor: t.bg }]}>
        {busy ? <ActivityIndicator color={t.accent} size="large" /> : (
          <>
            {error && <Para danger>{error}</Para>}
            <Button title="Check passwords" icon="shieldCheck" onPress={() => void run()} />
          </>
        )}
      </View>
    );
  }

  const issues = report.weak.length + report.reused.length + report.old.length;
  return (
    <ScrollView style={{ backgroundColor: t.bg }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
      <View style={[styles.summary, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name={issues ? 'warning' : 'shieldCheck'} size={30} color={issues ? t.danger : t.accent} />
        <View style={{ flex: 1 }}>
          <Text style={{ color: t.text, fontSize: 18, fontWeight: '700' }}>
            {issues === 0 ? 'Your passwords look good' : issues === 1 ? '1 thing to fix' : `${issues} things to fix`}
          </Text>
          <Text style={{ color: t.muted, fontSize: 14, marginTop: 2 }}>
            Checked {report.checked === 1 ? '1 password' : `${report.checked} passwords`} on this device. Nothing was sent anywhere.
          </Text>
        </View>
      </View>

      {report.weak.length > 0 && (
        <Group title={`WEAK  ·  ${report.weak.length}`} footer="Easy to guess. Change each one on its website, then save the new password here.">
          {report.weak.map((f, i) => findingRow(f, i))}
        </Group>
      )}
      {report.reused.map((group, g) => (
        <Group key={g} title={g === 0 ? `REUSED  ·  ${report.reused.length === 1 ? '1 password' : `${report.reused.length} passwords`}` : undefined}
          footer={g === report.reused.length - 1 ? 'If one of these sites leaks, the others are open too. Give each its own password.' : undefined}>
          {group.map((f, i) => findingRow(f, i, false))}
        </Group>
      ))}
      {report.old.length > 0 && (
        <Group title={`NOT CHANGED IN A YEAR  ·  ${report.old.length}`} footer="Worth a fresh password, especially for email and banking.">
          {report.old.map((f, i) => findingRow(f, i))}
        </Group>
      )}
      {report.noCodes.length > 0 && (
        <Group title={`NO ONE-TIME CODE  ·  ${report.noCodes.length}`} footer="If a site offers two-step sign-in, turn it on and add its setup key to the login here.">
          {report.noCodes.map((name, i) => (
            <Row key={name} first={i === 0} label={leaf(name)} sub={folderOf(name)} onPress={() => open(name)} />
          ))}
        </Group>
      )}
      <Button title="Check again" kind="secondary" busy={busy} onPress={() => void run()} />
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 16, padding: 32 },
  content: { padding: 16, gap: 24, paddingBottom: 48 },
  summary: { flexDirection: 'row', alignItems: 'center', gap: 14, padding: 16, borderRadius: 14, borderWidth: StyleSheet.hairlineWidth },
});
