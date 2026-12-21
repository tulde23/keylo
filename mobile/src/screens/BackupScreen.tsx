/**
 * Backup: an encrypted file of every secret, locked with a password the person picks. The same format
 * as the desktop's, so a phone's backup restores on a computer too. Most useful when Keylo is on this
 * phone only, with no sync to fall back on.
 */
import { useNavigation } from '@react-navigation/native';
import { backupPasswordProblem, type BackupPreview } from 'keylo-rn';
import React, { useEffect, useRef, useState } from 'react';
import { StyleSheet, Text, TextInput, View } from 'react-native';

import { FormScroll } from '../FormScroll';
import { useDeviceWords } from '../deviceWords';

import { cacheFile, forget, pickFile, SAVE_TO_PHONE, saveFile, shareFile } from '../files';
import { authenticate, errorText, getVault, isLockedError } from '../keylo';
import { backupPasswordHtml, printHtml } from '../print';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Group, Para, Row } from '../ui';
import { showAlert } from '../Dialog';

/** Lets a spinner draw before a long call into the core (the backup's key takes a moment to make). */
export const paint = () => new Promise((r) => setTimeout(r, 60));

export function when(ms: number | bigint | undefined): string {
  if (ms === undefined) return 'Never';
  const d = new Date(Number(ms));
  const days = Math.floor((Date.now() - d.getTime()) / 86_400_000);
  if (days <= 0) return `Today, ${d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`;
  if (days === 1) return 'Yesterday';
  if (days < 30) return `${days} days ago`;
  return d.toLocaleDateString();
}

const stamp = () => new Date().toISOString().slice(0, 10);

export default function BackupScreen() {
  const t = useTheme();
  const session = useSession();
  const nav = useNavigation();
  const v = getVault();
  const [last, setLast] = useState(() => v.lastBackupMs());
  const syncing = !!v.syncStatus();

  // Making one
  const [password, setPassword] = useState('');
  const [again, setAgain] = useState('');
  const [making, setMaking] = useState<'phone' | 'share'>();
  /** The backup just made (in Keylo's cache), to save or share again. */
  const [made, setMade] = useState<{ uri: string; name: string; secrets: number }>();
  const madeUri = useRef<string | undefined>(undefined);
  /** The password of the backup just made, kept in memory only while this screen is open, to print it. */
  const madePassword = useRef<string | undefined>(undefined);
  useEffect(() => () => { forget(madeUri.current); madePassword.current = undefined; }, []);
  const problem = password ? backupPasswordProblem(password) : undefined;
  const mismatch = !!again && again !== password;
  const words = useDeviceWords();
  // Why Save and Share can't make a backup yet, in words, under the buttons.
  const notReady = !password ? 'Pick a password first.' : problem ? problem : again !== password ? (again ? "The passwords don't match." : 'Type the password again.') : undefined;

  // Restoring one
  const [file, setFile] = useState<{ path: string; name: string; uri: string }>();
  const [filePassword, setFilePassword] = useState('');
  const [preview, setPreview] = useState<BackupPreview>();
  const [restoring, setRestoring] = useState(false);
  const [error, setError] = useState<string>();

  const fail = (e: unknown) => {
    if (isLockedError(e)) session.lock();
    else showAlert('Keylo', errorText(e));
  };

  /** The backup's password on paper, to keep apart from the file. */
  const printPassword = async (name: string) => {
    if (!madePassword.current) return;
    try {
      await printHtml(backupPasswordHtml(madePassword.current, name));
    } catch (e) {
      fail(e);
    }
  };

  /** Saves the backup to a folder on the phone, or hands it to the share sheet. Same encrypted file either way. */
  const deliver = async (to: 'phone' | 'share', b: { uri: string; name: string; secrets: number }) => {
    const what = `${b.secrets === 1 ? '1 secret' : `${b.secrets} secrets`} in one encrypted file`;
    const keep = "Don't lose the password: without it, the backup can't be opened. Print it or write it down, and keep it apart from the file.";
    const buttons = [{ text: 'Print the password', onPress: () => void printPassword(b.name) }, { text: 'OK' }];
    try {
      if (to === 'phone') {
        const saved = await saveFile(b.uri, b.name);
        if (!saved) return;
        showAlert('Backup saved', `${what}, saved as ${saved}. If you lose this ${words.device}, you lose that copy too: share one somewhere else as well. ${keep}`, buttons);
      } else {
        await shareFile(b.uri, 'Save your Keylo backup');
        showAlert('Backup made', `${what}. Keep it somewhere other than this device. ${keep}`, buttons);
      }
    } catch (e) {
      fail(e);
    }
  };

  const make = async (to: 'phone' | 'share') => {
    if (problem || mismatch || !password || password !== again) return;
    const auth = await authenticate('Back up your secrets');
    if (!auth.ok) {
      if (!auth.canceled) showAlert('Keylo', auth.message);
      return;
    }
    setMaking(to);
    await paint();
    try {
      const name = `keylo-backup-${stamp()}.keylo`;
      const out = cacheFile(name);
      const r = v.backupCreate(out.path, password);
      forget(madeUri.current !== out.uri ? madeUri.current : undefined);
      madeUri.current = out.uri;
      madePassword.current = password;
      const b = { uri: out.uri, name, secrets: r.secrets };
      setMade(b);
      setLast(v.lastBackupMs());
      setPassword('');
      setAgain('');
      setMaking(undefined);
      await deliver(to, b);
    } catch (e) {
      fail(e);
    } finally {
      setMaking(undefined);
    }
  };

  const choose = async () => {
    setError(undefined);
    setPreview(undefined);
    try {
      const f = await pickFile();
      if (f) {
        forget(file?.uri);
        setFile(f);
      }
    } catch (e) {
      fail(e);
    }
  };

  const open = async () => {
    if (!file || !filePassword) return;
    setRestoring(true);
    setError(undefined);
    await paint();
    try {
      setPreview(v.backupPreview(file.path, filePassword));
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else setError(errorText(e));
    } finally {
      setRestoring(false);
    }
  };

  const restore = async (replace: boolean) => {
    if (!file || !preview) return;
    setRestoring(true);
    await paint();
    try {
      const r = v.backupRestore(file.path, filePassword, replace);
      session.changed();
      forget(file.uri);
      setFile(undefined);
      setFilePassword('');
      setPreview(undefined);
      const lines = [
        r.added && `Added ${r.added}.`,
        r.replaced && `Replaced ${r.replaced}.`,
        r.skipped && `Kept ${r.skipped} you already had.`,
        r.errors.length > 0 && `Couldn't restore ${r.errors.length}: ${r.errors.slice(0, 3).join('; ')}`,
      ].filter(Boolean);
      showAlert('Restored', lines.join('\n') || 'Nothing to restore.', [{ text: 'OK', onPress: () => nav.goBack() }]);
    } catch (e) {
      fail(e);
    } finally {
      setRestoring(false);
    }
  };

  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];

  return (
    <FormScroll contentContainerStyle={styles.content}>
      <Group footer={syncing ? 'Sync already keeps a copy on your computer. A backup is a second copy you control.' : "Your secrets are only on this device. If you lose it, a backup is how you get them back."}>
        <Row first label="Last backup" value={when(last)} />
      </Group>

      <View style={{ gap: 8 }}>
        <Text style={[styles.heading, { color: t.text }]}>Make a backup</Text>
        <Para small>Pick a password for the file. Keylo can't recover it. Once the backup is made, you can print the password to keep somewhere safe.</Para>
        <Text style={[styles.label, { color: t.muted }]} importantForAccessibility="no">Backup password</Text>
        <TextInput testID="backup-password" accessibilityLabel="Backup password" style={input} value={password} onChangeText={setPassword} placeholder="Backup password" placeholderTextColor={t.muted}
          secureTextEntry autoCapitalize="none" autoCorrect={false} textContentType="newPassword" />
        <Text style={[styles.label, { color: t.muted }]} importantForAccessibility="no">Type it again</Text>
        <TextInput testID="backup-again" accessibilityLabel="Type the backup password again" style={input} value={again} onChangeText={setAgain} placeholder="Type it again" placeholderTextColor={t.muted}
          secureTextEntry autoCapitalize="none" autoCorrect={false} textContentType="newPassword" />
        {(problem || mismatch) && <Para small danger>{problem ?? "The passwords don't match."}</Para>}
        <Button title={SAVE_TO_PHONE} icon="export" testID="backup-make" busy={making === 'phone'} onPress={() => void make('phone')}
          disabled={!!notReady} />
        <Button title="Share" kind="secondary" icon="share" testID="backup-share" busy={making === 'share'} onPress={() => void make('share')}
          disabled={!!notReady} disabledReason={problem || mismatch ? undefined : notReady} />
        {made && (
          <Group title="THE BACKUP YOU JUST MADE" footer="The same encrypted file, in another place. It opens with the password you picked.">
            <Row first icon="export" label={SAVE_TO_PHONE} sub={made.name} onPress={() => void deliver('phone', made)} testID="backup-made-save" />
            <Row icon="share" label="Share" onPress={() => void deliver('share', made)} testID="backup-made-share" />
            <Row icon="print" label="Print the password" sub="To keep somewhere safe, apart from the file" onPress={() => void printPassword(made.name)} testID="backup-made-print" />
          </Group>
        )}
      </View>

      <View style={{ gap: 8 }}>
        <Text style={[styles.heading, { color: t.text }]}>Restore a backup</Text>
        <Para small>A backup from this device or from Keylo on your computer. Secrets you already have are kept unless you choose to replace them.</Para>
        <Group>
          <Row first icon="import" label={file ? file.name : 'Choose a backup file'} onPress={choose} testID="backup-choose" />
        </Group>
        {file && !preview && (
          <>
            <TextInput testID="restore-password" accessibilityLabel="The backup's password" style={input} value={filePassword} onChangeText={setFilePassword} placeholder="The backup's password" placeholderTextColor={t.muted}
              secureTextEntry autoCapitalize="none" autoCorrect={false} onSubmitEditing={open} />
            {error && <Para small danger>{error}</Para>}
            <Button title="Open" kind="secondary" busy={restoring} onPress={open} disabled={!filePassword} disabledReason="Type the backup's password first." />
          </>
        )}
        {preview && (
          <>
            <Group>
              <Row first label="Made" value={new Date(Number(preview.createdMs)).toLocaleString()} />
              <Row label="Secrets" value={String(preview.secrets)} />
              <Row label="Already on this device" value={String(preview.existing)} />
            </Group>
            <Button title={preview.existing === preview.secrets ? 'Nothing new to add' : `Add ${preview.secrets - preview.existing} missing`} busy={restoring}
              onPress={() => void restore(false)} disabled={preview.existing >= preview.secrets} />
            {preview.existing > 0 && (
              <Button title={`Replace ${preview.existing} with the backup's`} kind="secondary" onPress={() =>
                showAlert('Replace with the backup?', `${preview.existing === 1 ? '1 secret' : `${preview.existing} secrets`} on this device will be overwritten with the backup's versions.`, [
                  { text: 'Cancel', style: 'cancel' },
                  { text: 'Replace', style: 'destructive', onPress: () => void restore(true) },
                ])} />
            )}
          </>
        )}
      </View>
    </FormScroll>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 28, paddingBottom: 48 },
  heading: { fontSize: 18, fontWeight: '700', marginHorizontal: 4 },
  label: { fontSize: 13, fontWeight: '600', marginHorizontal: 4, marginTop: 4 },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
});
