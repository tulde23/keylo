/**
 * Passwords: weak, reused and old passwords, logins with no one-time code, and logins with no
 * website (autofill never offers those; Keylo suggests one from the name and adds them in one go). It
 * reads every saved password, so the person confirms it's them first (one confirmation covers this
 * and Doctor for a short while: see `confirmToCheck`). Everything runs on the phone.
 */
import { useNavigation } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import type { CodeBesidePassword, HealthFinding, HealthReport, NoWebsiteLogin } from 'keylo-rn';
import React, { useCallback, useEffect, useState } from 'react';
import { ActivityIndicator, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';

import { authenticate, errorText, getVault, isLockedError } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Group, Icon, Para, Row } from '../ui';
import type { AuthResult } from '../keylo';
import { showAlert } from '../Dialog';
import { paint } from './BackupScreen';

/** How long one confirmation covers the read-only checks (Passwords and Doctor). */
const CHECK_GRACE_MS = 2 * 60 * 1000;
let confirmedAt = 0;

/**
 * Confirms it's the person before a read-only check that reads every value (Passwords, Doctor). Both
 * only compare values and show none, so one confirmation covers either check for two minutes while
 * Keylo stays unlocked, instead of asking again when you go from one to the other. Anything that
 * combines secrets still asks each time.
 */
export async function confirmToCheck(reason: string): Promise<AuthResult> {
  if (Date.now() - confirmedAt < CHECK_GRACE_MS && getVault().status().unlocked) return { ok: true };
  const auth = await authenticate(reason);
  if (auth.ok) confirmedAt = Date.now();
  return auth;
}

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
    const auth = await confirmToCheck('Check your passwords');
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
    showAlert(`Remove the one-time code from ${c.title}?`,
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

  // To fix: weak, reused and old passwords. Suggestions: the rest, which are worth a look but optional.
  const issues = report.weak.length + report.reused.length + report.old.length;
  const suggestions = report.expiring.length + report.unused.length + report.noCodes.length + codesBeside.length + noWebsite.length;
  const suggestionText = suggestions === 0 ? '' : suggestions === 1 ? '1 suggestion' : `${suggestions} suggestions`;
  return (
    <ScrollView style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic" contentContainerStyle={styles.content}>
      <View style={[styles.summary, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name={issues ? 'warning' : 'shieldCheck'} size={30} color={issues ? t.danger : t.accent} />
        <View style={{ flex: 1 }}>
          <Text style={{ color: t.text, fontSize: 18, fontWeight: '700' }}>
            {issues === 0 ? 'Your passwords look good' : `${issues} to fix`}
            {suggestionText ? `${issues === 0 ? '. ' : ', '}${suggestionText}` : ''}
          </Text>
          <Text style={{ color: t.muted, fontSize: 14, marginTop: 2 }}>
            Checked {report.checked === 1 ? '1 password' : `${report.checked} passwords`} on this device. Nothing was sent anywhere.
          </Text>
        </View>
      </View>

      {report.weak.length > 0 && (
        <Group title={`Weak  ·  ${report.weak.length}`} footer="Easy to guess. Change each one on its website, then save the new password here.">
          {report.weak.map((f, i) => findingRow(f, i))}
        </Group>
      )}
      {report.reused.map((group, g) => (
        <Group key={g} title={g === 0 ? `Reused  ·  ${report.reused.length === 1 ? '1 password' : `${report.reused.length} passwords`}` : undefined}
          footer={g === report.reused.length - 1 ? 'If one of these sites leaks, the others are open too. Give each its own password.' : undefined}>
          {group.map((f, i) => findingRow(f, i, false))}
        </Group>
      ))}
      {report.old.length > 0 && (
        <Group title={`Not changed in a year  ·  ${report.old.length}`} footer="Worth a fresh password, especially for email and banking.">
          {report.old.map((f, i) => findingRow(f, i))}
        </Group>
      )}
      {report.expiring.length > 0 && (
        <Group title={`Suggestion: tokens expiring  ·  ${report.expiring.length}`} footer="These have expired or will within two weeks. Get a new one from the service and paste it in, or delete the ones you no longer use.">
          {report.expiring.map((f, i) => findingRow(f, i))}
        </Group>
      )}
      {report.unused.length > 0 && (
        <Group title={`Suggestion: not used in a year  ·  ${report.unused.length}`} footer="Keylo hasn't seen these used in a year. If you don't need one, delete it, so there's less to keep safe.">
          {report.unused.map((f, i) => findingRow(f, i))}
        </Group>
      )}
      {report.noCodes.length > 0 && (
        <Group title={`Suggestion: no one-time code  ·  ${report.noCodes.length}`} footer="If a site offers two-step sign-in, turn it on and add its setup key to the login here.">
          {report.noCodes.map((name, i) => (
            <Row key={name} first={i === 0} label={leaf(name)} sub={folderOf(name)} onPress={() => open(name)} />
          ))}
        </Group>
      )}
      {codesBeside.length > 0 && (
        <Group title={`Suggestion: one-time code next to the password  ·  ${codesBeside.length}`}
          footer="Important accounts whose one-time code is in the same login as the password: if someone gets into Keylo, they have both. Best: add a passkey for the site. Or move the code to an authenticator app, then tap Remove. Keeping it is your choice.">
          {codesBeside.map((c, i) => (
            <Row key={c.name} first={i === 0} label={c.title} icon="key" onPress={() => open(c.name)}
              sub={[c.why, c.folder].filter(Boolean).join('  ·  ')}
              right={(
                <Pressable accessibilityRole="button" accessibilityLabel={`Remove the one-time code from ${c.title}`} onPress={() => removeCode(c)}
                  style={({ pressed }) => [styles.remove, pressed && { opacity: 0.5 }]}>
                  <Text style={{ color: t.danger, fontSize: 15, fontWeight: '600' }}>Remove</Text>
                </Pressable>
              )} />
          ))}
        </Group>
      )}
      {noWebsite.length > 0 && (
        <Group title={`Suggestion: no website  ·  ${noWebsite.length}`}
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
  remove: { minHeight: 44, minWidth: 44, justifyContent: 'center', paddingHorizontal: 4 },
  summary: { flexDirection: 'row', alignItems: 'center', gap: 14, padding: 16, borderRadius: 14, borderWidth: StyleSheet.hairlineWidth },
});
