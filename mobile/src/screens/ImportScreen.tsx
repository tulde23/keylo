/**
 * Import: a CSV export from another password manager (1Password, Bitwarden, LastPass, Chrome, Apple
 * Passwords, …). Keylo shows what it found first, then imports. The same reader as the desktop's.
 */
import { useNavigation } from '@react-navigation/native';
import type { ImportPlan } from 'keylo-rn';
import React, { useEffect, useRef, useState } from 'react';
import { Alert, ScrollView, StyleSheet, Switch, Text, TextInput, View } from 'react-native';

import { forget, pickFile } from '../files';
import { errorText, getVault, isLockedError } from '../keylo';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Group, Para, Row } from '../ui';
import { paint } from './BackupScreen';

const SHOWN = 30;

export default function ImportScreen() {
  const t = useTheme();
  const session = useSession();
  const nav = useNavigation();
  const [folder, setFolder] = useState('Imported');
  const [file, setFile] = useState<{ path: string; name: string; uri: string }>();
  const [plan, setPlan] = useState<ImportPlan>();
  const [replace, setReplace] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  // The picked copy holds passwords in the clear: remove it when leaving.
  const picked = useRef<string | undefined>(undefined);
  useEffect(() => () => forget(picked.current), []);

  const fail = (e: unknown) => {
    if (isLockedError(e)) session.lock();
    else setError(errorText(e));
  };

  const read = async (f: { path: string }, into: string) => {
    setBusy(true);
    setError(undefined);
    await paint();
    try {
      setPlan(getVault().importPlan(f.path, into.trim() || undefined));
    } catch (e) {
      setPlan(undefined);
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const choose = async () => {
    try {
      const f = await pickFile(['text/csv', 'text/comma-separated-values', 'text/plain', 'application/vnd.ms-excel', 'public.comma-separated-values-text']);
      if (!f) return;
      forget(picked.current);
      picked.current = f.uri;
      setFile(f);
      await read(f, folder);
    } catch (e) {
      fail(e);
    }
  };

  const run = async () => {
    if (!file || !plan) return;
    setBusy(true);
    await paint();
    try {
      const done = getVault().importRun(file.path, folder.trim() || undefined, replace);
      session.changed();
      forget(file.uri);
      picked.current = undefined;
      Alert.alert(
        'Imported',
        `Added ${done.imported === 1 ? '1 secret' : `${done.imported} secrets`}${folder.trim() ? ` to ${folder.trim()}` : ''}.\n\nNow delete the CSV file you exported: it has your passwords in plain text.`,
        [{ text: 'OK', onPress: () => nav.goBack() }],
      );
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const existing = plan?.items.filter((i) => i.exists).length ?? 0;
  const count = plan ? (replace ? plan.items.length : plan.items.length - existing) : 0;

  return (
    <ScrollView style={{ backgroundColor: t.bg }} contentInsetAdjustmentBehavior="automatic" keyboardShouldPersistTaps="handled" contentContainerStyle={styles.content}>
      <Para>
        Export your passwords as a CSV file from your old password manager or browser, then choose it here. Keylo reads exports from 1Password, Bitwarden, LastPass, KeePassXC, Apple Passwords, Chrome, Edge,
        Brave and Firefox.
      </Para>

      <View style={{ gap: 6 }}>
        <Text style={[styles.label, { color: t.muted }]}>Put them in this folder</Text>
        <TextInput style={[styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }]} value={folder} onChangeText={setFolder}
          onEndEditing={() => file && void read(file, folder)} placeholder="Optional" placeholderTextColor={t.muted} autoCapitalize="none" autoCorrect={false} />
      </View>

      <Group>
        <Row first icon="import" label={file ? file.name : 'Choose a CSV file'} onPress={choose} testID="import-choose" />
      </Group>
      {error && <Para danger>{error}</Para>}

      {plan && (
        <>
          <Group title={`FOUND ${plan.items.length}`} footer={`From ${plan.format}.`}>
            {plan.items.slice(0, SHOWN).map((item, i) => (
              <Row key={`${item.name}:${i}`} first={i === 0} label={item.name.split('/').pop() ?? item.name}
                sub={[item.username, item.url, item.hasOneTimeCode && 'one-time code'].filter(Boolean).join('  ·  ') || undefined}
                value={item.exists ? (replace ? 'Replaces' : 'Already here') : undefined} />
            ))}
            {plan.items.length > SHOWN && <Row label={`And ${plan.items.length - SHOWN} more`} />}
          </Group>
          {plan.skipped.length > 0 && (
            <Group title={`CAN'T IMPORT  ·  ${plan.skipped.length}`}>
              {plan.skipped.slice(0, SHOWN).map((s, i) => (
                <Row key={s.row} first={i === 0} label={s.title || `Row ${s.row}`} sub={s.reason} />
              ))}
            </Group>
          )}
          {existing > 0 && (
            <Group footer={replace ? 'Secrets with the same name are overwritten.' : 'Secrets you already have are left alone.'}>
              <Row first label={`Replace the ${existing} already here`} right={<Switch value={replace} onValueChange={setReplace} trackColor={{ true: t.accent }} />} />
            </Group>
          )}
          <Button title={count === 0 ? 'Nothing new to import' : `Import ${count === 1 ? '1 secret' : `${count} secrets`}`} testID="import-run" busy={busy}
            onPress={() => count > 0 && void run()} style={count === 0 ? { opacity: 0.5 } : undefined} />
        </>
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 20, paddingBottom: 48 },
  label: { fontSize: 13, marginLeft: 4 },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
});
