/**
 * Import: an export from another password manager (1Password's 1PUX or CSV, Bitwarden, LastPass,
 * Chrome, Apple Passwords, …), a KeePass database (opened with its master password or key file), or straight from another app on the phone (FIDO Credential Exchange:
 * Android asks which app; on iOS 26 the other app's export sheet opens this screen). Keylo shows
 * what it found first, then imports. The same reader as the desktop's: items keep the export's
 * folders (1Password's vaults) and kinds, and are tagged with where they came from ("1password").
 */
import { type RouteProp, useNavigation, useRoute } from '@react-navigation/native';
import type { ImportPlan } from 'keylo-rn';
import React, { useEffect, useRef, useState } from 'react';
import { ActivityIndicator, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import KeyloAutofill from '../../modules/keylo-autofill';
import FolderField from '../FolderField';
import { canImportFromApp, iosExchange } from '../exchange';
import { forget, pickFile } from '../files';
import { goodMoment } from '../feedback';
import { errorText, getVault, importFromAppErrorText, isLockedError } from '../keylo';
import { FormScroll } from '../FormScroll';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Button, Group, Para, Row, SwitchRow } from '../ui';
import { showAlert } from '../Dialog';
import type { Routes } from '../navigation';
import { paint } from './BackupScreen';

const SHOWN = 30;

/** What a row of the export does, in a word or two: nothing for a new one. */
function statusLabel(status: string, update: boolean): string | undefined {
  switch (status) {
    case 'same':
      return 'Already here';
    case 'newer':
      return update ? 'Updates password' : 'Password changed';
    case 'dup':
      return 'Combined';
    default:
      return undefined;
  }
}

/** The files Keylo reads, behind "Which files work?". */
const WHICH_FILES = [
  'Keylo reads exports from 1Password, Bitwarden, Proton Pass, Dashlane, Enpass, mSecure, RoboForm, AliasVault, LastPass, KeePass, Apple Passwords, Google Password Manager, Chrome, Edge, Brave and Firefox.',
  '1Password: choose the 1PUX export. It keeps your vaults as folders, and your cards and notes as they are.',
  'Bitwarden: choose the unencrypted JSON export to bring your passkeys too.',
  'Proton Pass: export without encryption, and choose the .zip file. Dashlane: export as CSV, and choose the .zip file. Enpass: export as JSON.',
  'KeePass, KeePassXC or KeePassDX: choose the database itself (the .kdbx file).',
  'Everything else: the CSV file it exports.',
].join('\n\n');

export default function ImportScreen() {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const session = useSession();
  const nav = useNavigation();
  const route = useRoute<RouteProp<Routes, 'Import'>>();
  // Empty: items keep the export's folders, and an export without any is sorted by kind of site.
  const [folder, setFolder] = useState('');
  const [file, setFile] = useState<{ path: string; name: string; uri: string }>();
  /** What another app handed over (CXF JSON). Held in memory only, never written to a file. */
  const fromApp = useRef<string | undefined>(undefined);
  const [appSource, setAppSource] = useState(false);
  const [plan, setPlan] = useState<ImportPlan>();
  const [replace, setReplace] = useState(false);
  const [busy, setBusy] = useState(false);
  /** The app picker is on its way (Android takes a few seconds to show it). */
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string>();
  // A KeePass database: it opens with its master password, its key file, or both. Kept in memory
  // only while this screen is open.
  const [keePass, setKeePass] = useState(false);
  const [kpPassword, setKpPassword] = useState('');
  const [kpKeyFile, setKpKeyFile] = useState<{ path: string; name: string; uri: string }>();
  const unlocked = useRef<{ password?: string; keyFile?: string } | undefined>(undefined);

  // The picked copy holds passwords in the clear: remove it when leaving.
  const picked = useRef<string | undefined>(undefined);
  const pickedKey = useRef<string | undefined>(undefined);
  useEffect(() => () => { forget(picked.current); forget(pickedKey.current); }, []);

  const fail = (e: unknown) => {
    if (isLockedError(e)) session.lock();
    else setError(errorText(e));
  };

  /** Reads the plan; false when it couldn't (the error is shown). */
  const read = async (f: { path: string } | undefined, into: string): Promise<boolean> => {
    setBusy(true);
    setError(undefined);
    await paint();
    try {
      const folderName = into.trim() || undefined;
      if (fromApp.current) setPlan(getVault().exchangeImportPlan(fromApp.current, folderName));
      else if (f && unlocked.current) setPlan(getVault().importPlanKeepass(f.path, folderName, unlocked.current.password, unlocked.current.keyFile));
      else if (f) setPlan(getVault().importPlan(f.path, folderName));
      return true;
    } catch (e) {
      setPlan(undefined);
      fail(e);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const choose = async () => {
    try {
      // Any file: 1Password's .1pux has no type the picker knows. Keylo reads what's in it.
      const f = await pickFile(['*/*']);
      if (!f) return;
      forget(picked.current);
      picked.current = f.uri;
      fromApp.current = undefined;
      setAppSource(false);
      setFile(f);
      setPlan(undefined);
      unlocked.current = undefined;
      setKpPassword('');
      const isKeePass = getVault().importNeedsKey(f.path);
      setKeePass(isKeePass);
      // A KeePass database waits for its master password.
      if (!isKeePass) await read(f, folder);
    } catch (e) {
      fail(e);
    }
  };

  const chooseKeyFile = async () => {
    try {
      const f = await pickFile(['*/*']);
      if (!f) return;
      forget(pickedKey.current);
      pickedKey.current = f.uri;
      setKpKeyFile(f);
    } catch (e) {
      fail(e);
    }
  };

  const openKeePass = async () => {
    if (!file || (!kpPassword && !kpKeyFile)) return;
    unlocked.current = { password: kpPassword || undefined, keyFile: kpKeyFile?.path };
    // The wrong password or key file: ask again.
    if (!(await read(file, folder))) {
      unlocked.current = undefined;
      setKpPassword('');
    }
  };

  /** Asks another app for its logins: Android shows the apps to choose from; iOS uses what it was handed. */
  const takeFromApp = async () => {
    if (!KeyloAutofill?.importFromApp || asking) return;
    setError(undefined);
    setAsking(true);
    try {
      const json = await KeyloAutofill.importFromApp();
      setAsking(false);
      if (!json) return;
      forget(picked.current);
      picked.current = undefined;
      setFile(undefined);
      setKeePass(false);
      unlocked.current = undefined;
      fromApp.current = json;
      setAppSource(true);
      await read(undefined, folder);
    } catch (e) {
      setAsking(false);
      if (isLockedError(e)) return session.lock();
      // Never Android's own exception: backing out says nothing, anything else a plain sentence.
      const text = importFromAppErrorText(e);
      if (text) setError(text);
    }
  };

  // iOS 26: another app's export sheet opened Keylo on this screen.
  useEffect(() => {
    if (route.params?.fromApp) void takeFromApp();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [route.params?.fromApp]);

  const run = async () => {
    if ((!file && !fromApp.current) || !plan) return;
    setBusy(true);
    await paint();
    try {
      const into = folder.trim() || undefined;
      const json = fromApp.current;
      const key = unlocked.current;
      const done = json
        ? getVault().exchangeImport(json, into, replace)
        : key
          ? getVault().importRunKeepass(file!.path, into, replace, key.password, key.keyFile)
          : getVault().importRun(file!.path, into, replace);
      const added = done.imported - done.updated;
      const parts = [`Added ${added === 1 ? '1 secret' : `${added} secrets`}`, done.updated > 0 && `updated ${done.updated === 1 ? '1 password' : `${done.updated} passwords`}`].filter(Boolean).join(', ');
      session.changed();
      if (file) forget(file.uri);
      picked.current = undefined;
      fromApp.current = undefined;
      unlocked.current = undefined;
      const notes = [
        `${parts}.`,
        added > 0 && `New ones are tagged “${tag}” so you can find them (search for tag:${tag}).`,
        done.updated > 0 && 'The old passwords stay in each login’s history.',
      ].filter(Boolean).join(' ');
      showAlert(
        'Imported',
        `${notes}${json || key ? '' : '\n\nNow delete the file you exported: it has your passwords in plain text.'}`,
        [{ text: 'OK', onPress: () => { nav.goBack(); if (added > 0) void goodMoment(); } }],
      );
    } catch (e) {
      fail(e);
    } finally {
      setBusy(false);
    }
  };

  const tag = plan?.items[0]?.tags[0] ?? 'imported';
  const folders = new Set(plan?.items.map((i) => i.folder ?? '').filter(Boolean)).size;
  // What the import does with each row: new ones (and other accounts under a clearer name) are added;
  // ones you have are left alone; a changed password updates yours only with the switch on.
  const adds = plan?.items.filter((i) => i.status === 'new' || i.status === 'other').length ?? 0;
  const changed = plan?.items.filter((i) => i.status === 'newer').length ?? 0;
  const updates = replace ? changed : 0;
  const count = adds + updates;
  const buttonTitle = count === 0
    ? 'Nothing new to import'
    : [adds > 0 && `Add ${adds === 1 ? '1 secret' : `${adds} secrets`}`, updates > 0 && `update ${updates === 1 ? '1 password' : `${updates} passwords`}`]
      .filter(Boolean).join(', ').replace(/^u/, 'U');

  return (
    <View style={{ flex: 1, backgroundColor: 'transparent' }}>
      <FormScroll contentContainerStyle={styles.content}>
        {canImportFromApp ? (
          <Group title="FROM AN APP" footer="Pick a password manager that can share with Keylo. Logins, passkeys, one-time codes and notes come straight across, with no file in between.">
            <Row first icon="import" label={asking ? 'Opening the list of apps…' : appSource ? 'Brought in from an app' : 'Choose an app'}
              onPress={asking ? undefined : () => void takeFromApp()} testID="import-app"
              right={asking ? <ActivityIndicator color={t.accent} accessibilityLabel="Opening the list of apps" /> : undefined} />
          </Group>
        ) : iosExchange ? (
          <Group title="FROM AN APP">
            {/* Only a how-to: on iOS the other app starts it, so nothing here to tap. Not drawn like an action. */}
            <Row first icon="info" iconColor={t.muted} label="Open your other password manager and choose Export, then pick Keylo."
              sub="Logins, passkeys, one-time codes and notes come straight across, with no file in between." />
          </Group>
        ) : null}

        <Group title="FROM A FILE" footer="Export your passwords from your old password manager or browser, then choose the file here.">
          <Row first icon="import" label={file ? file.name : 'Choose a file'} onPress={choose} testID="import-choose" />
          <Row icon="info" label="Which files work?" onPress={() => showAlert('Which files work?', WHICH_FILES)} testID="import-which-files" />
        </Group>

        <View style={{ gap: 6 }}>
          <Text style={[styles.label, { color: t.muted }]} nativeID="import-folder-label">Folder for items that don't have one</Text>
          <FolderField value={folder} placeholder="Sort them by kind of site" onChange={(f) => {
            setFolder(f);
            if (fromApp.current || (file && (!keePass || unlocked.current))) void read(file, f);
          }} />
        </View>

        {keePass && !plan && (
          <View style={{ gap: 10 }}>
            <Para small>This is a KeePass database. Open it with its master password, its key file, or both. Keylo only reads it: the database stays as it is.</Para>
            <TextInput testID="import-keepass-password" value={kpPassword} onChangeText={setKpPassword} placeholder="Master password" placeholderTextColor={t.muted} accessibilityLabel="Master password" importantForAutofill="no" 
              style={[styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }]}
              secureTextEntry autoCapitalize="none" autoCorrect={false} onSubmitEditing={() => void openKeePass()} />
            <Group>
              <Row first icon="key" label={kpKeyFile ? kpKeyFile.name : 'Key file (if it has one)'} onPress={chooseKeyFile} testID="import-keepass-keyfile" />
            </Group>
            {kpKeyFile && <Button title="Remove the key file" kind="secondary" onPress={() => { forget(pickedKey.current); pickedKey.current = undefined; setKpKeyFile(undefined); }} />}
            <Button title="Open" busy={busy} testID="import-keepass-open" onPress={() => void openKeePass()}
              disabled={!kpPassword && !kpKeyFile} disabledReason="Enter the master password or choose the key file." />
          </View>
        )}
        {error && <Para danger>{error}</Para>}

        {plan && (
          <>
            <Group title={`FOUND ${plan.items.length}`}
              footer={`From ${plan.format}${folders ? `, in ${folders === 1 ? '1 folder' : `${folders} folders`}` : ''}. Each is tagged “${tag}”.`}>
              {plan.items.slice(0, SHOWN).map((item, i) => {
                // A login you have shows under its own name, not the one a new copy would get.
                const yours = (item.status === 'same' || item.status === 'newer') && item.matches ? item.matches : item.name;
                const folder = yours.includes('/') ? yours.slice(0, yours.lastIndexOf('/')) : item.folder;
                return (
                  <Row key={`${item.name}:${i}`} first={i === 0} label={yours.split('/').pop() ?? yours}
                    sub={[folder, item.username, item.url, item.hasOneTimeCode && 'one-time code'].filter(Boolean).join('  ·  ') || undefined}
                    value={statusLabel(item.status, replace)} />
                );
              })}
              {plan.items.length > SHOWN && <Row label={`And ${plan.items.length - SHOWN} more`} />}
            </Group>
            {plan.skipped.length > 0 && (
              <Group title={`CAN'T IMPORT  ·  ${plan.skipped.length}`}>
                {plan.skipped.slice(0, SHOWN).map((s, i) => (
                  <Row key={s.row} first={i === 0} label={s.title || `Row ${s.row}`} sub={s.reason} />
                ))}
              </Group>
            )}
            {changed > 0 && (
              <Group footer={replace ? 'The old passwords stay in each login’s history.' : 'Your logins keep their passwords. Turn this on to use the passwords from the export.'}>
                <SwitchRow first label={`Update ${changed === 1 ? '1 changed password' : `${changed} changed passwords`}`} value={replace} onValueChange={setReplace} testID="import-update" />
              </Group>
            )}
          </>
        )}
      </FormScroll>
      {/* Pinned under the list, so it's in view however long the list is (and on coming back from
          the app that shared the logins). */}
      {plan && (
        <View style={[styles.bar, { borderColor: t.border, backgroundColor: t.bg, paddingBottom: insets.bottom + 12 }]}>
          <Button title={buttonTitle} testID="import-run" busy={busy}
            onPress={() => void run()} disabled={count === 0} />
        </View>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 20, paddingBottom: 48 },
  label: { fontSize: 13, marginLeft: 4 },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
  bar: { paddingHorizontal: 16, paddingTop: 12, borderTopWidth: StyleSheet.hairlineWidth },
});
