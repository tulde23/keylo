/**
 * Check passwords: weak, reused and old passwords, logins with no one-time code, and logins with no
 * website (autofill never offers those; Keylo suggests one from the name and adds them in one go). It
 * reads every saved password, so the person confirms it's them first. Everything runs on the phone.
 */
import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { CodeBesidePassword, HealthFinding, HealthReport, NoWebsiteLogin } from 'keylo-rn';
import React, { useCallback, useEffect, useState } from 'react';
import { ActivityIndicator, ScrollView, StyleSheet, Text, View } from 'react-native';

import { authenticate, errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Group, Icon, Para, Row } from '../ui';
import { showAlert } from '../Dialog';
import { paint } from './BackupScreen';

const leaf = (name: string) => name.split('/').pop() ?? name;
const folderOf = (name: string) => (name.includes('/') ? name.slice(0, name.lastIndexOf('/')) : undefined);

export default function HealthScreen() {
  const t = useTheme();
  const session = useSession();
  const nav = useNavigation<NativeStackNavigationProp<Routes, 'Health'>>();
  const [report, setReport] = useState<HealthReport>();
  const [noWebsite, setNoWebsite] = useState<NoWebsiteLogin[]>([]);
  const [codesBeside, setCodesBeside] = useState<CodeBesidePassword[]>([]);
  const [adding, setAdding] = useState(false);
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
      setNoWebsite(getVault().loginsWithoutWebsite());
      setCodesBeside(getVault().codesBesidePasswords());
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else setError(errorText(e));
    } finally {
      setBusy(false);
    }
  }, [session]);

  // Moving a code to an authenticator app: the other app comes first, or nobody can sign in.
  const removeCode = (c: CodeBesidePassword) => {
    showAlert(`Remove the 2FA code from ${c.title}?`,
      'Set up the other app first: add this account to your authenticator app and check it shows a working code. Once the code is gone from Keylo, Keylo can’t make codes for it. The password and everything else stay.', [
        { text: 'Cancel', style: 'cancel' },
        { text: 'Remove the code', style: 'destructive', onPress: () => {
          try {
            getVault().removeCode(c.name);
            session.changed();
            setCodesBeside((list) => list.filter((x) => x.name !== c.name));
          } catch (e) {
            if (isLockedError(e)) session.lock();
            else setError(errorText(e));
          }
        } },
      ]);
  };

  // Once, on opening: the session changes as secrets do, and that shouldn't ask again.
  useEffect(() => {
    void run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const open = (name: string) => nav.navigate('Detail', { name });
  const suggested = noWebsite.filter((n) => n.suggestedUrl);
  // Adds every suggested website at once; the rest open to be filled in by hand.
  const addSuggested = () => {
    setAdding(true);
    setError(undefined);
    try {
      getVault().addWebsites(suggested.map((n) => ({ name: n.name, url: n.suggestedUrl! })));
      session.changed();
      setNoWebsite(getVault().loginsWithoutWebsite());
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else setError(errorText(e));
    } finally {
      setAdding(false);
    }
  };
  const findingRow = (f: HealthFinding, i: number, note = true) => (
    <Row key={`${f.name}:${f.field}`} first={i === 0} label={leaf(f.name)} onPress={() => open(f.name)}
      sub={[note && f.note, folderOf(f.name), f.field !== 'Password' && f.field].filter(Boolean).join('  ·  ')} />
  );

  if (!report) {
    return (
      <View style={[styles.center, { backgroundColor: 'transparent' }]}>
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
    <ScrollView style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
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
      {report.unused.length > 0 && (
        <Group title={`NOT USED IN A YEAR  ·  ${report.unused.length}`} footer="Keylo hasn't seen these used in a year. If you don't need one, delete it, so there's less to keep safe.">
          {report.unused.map((f, i) => findingRow(f, i))}
        </Group>
      )}
      {report.noCodes.length > 0 && (
        <Group title={`NO ONE-TIME CODE  ·  ${report.noCodes.length}`} footer="If a site offers two-step sign-in, turn it on and add its setup key to the login here.">
          {report.noCodes.map((name, i) => (
            <Row key={name} first={i === 0} label={leaf(name)} sub={folderOf(name)} onPress={() => open(name)} />
          ))}
        </Group>
      )}
      {codesBeside.length > 0 && (
        <Group title={`2FA CODE NEXT TO THE PASSWORD  ·  ${codesBeside.length}`}
          footer="Important accounts whose one-time code is in the same login as the password: if someone gets into Keylo, they have both. Best: add a passkey for the site. Or move the code to an authenticator app, then tap the login here to remove it. Keeping it is your choice.">
          {codesBeside.map((c, i) => (
            <Row key={c.name} first={i === 0} label={c.title} icon="key"
              sub={[c.why, c.folder].filter(Boolean).join('  ·  ')} value="Remove" onPress={() => removeCode(c)} />
          ))}
        </Group>
      )}
      {noWebsite.length > 0 && (
        <Group title={`NO WEBSITE  ·  ${noWebsite.length}`}
          footer="AutoFill offers a login only on its website, so these never show up when you sign in. Keylo suggests the website from the name; tap a login to set one yourself.">
          {noWebsite.map((n, i) => (
            <Row key={n.name} first={i === 0} label={n.title} onPress={() => open(n.name)}
              sub={[n.suggestedUrl ? `Add ${n.suggestedUrl.replace(/^https:\/\//, '')}` : 'No suggestion', n.folder].filter(Boolean).join('  ·  ')} />
          ))}
        </Group>
      )}
      {suggested.length > 0 && (
        <Button title="Add suggested websites" icon="add"
          busy={adding} onPress={addSuggested} />
      )}
      {error && <Para danger>{error}</Para>}
      <Button title="Check again" kind="secondary" busy={busy} onPress={() => void run()} />
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 16, padding: 32 },
  content: { padding: 16, gap: 24, paddingBottom: 48 },
  summary: { flexDirection: 'row', alignItems: 'center', gap: 14, padding: 16, borderRadius: 14, borderWidth: StyleSheet.hairlineWidth },
});
