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
import { ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';

import KeyloAutofill from '../../modules/keylo-autofill';
import FolderField from '../FolderField';
import { canImportFromApp, iosExchange } from '../exchange';
import { forget, pickFile } from '../files';
import { goodMoment } from '../feedback';
import { errorText, getVault, isLockedError } from '../keylo';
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

const NO_SHARING_APP =
  "No app on this device can share its passwords with Keylo yet. Export them to a file from your old password manager, then choose the file below.";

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
    if (!KeyloAutofill?.importFromApp) return;
    setError(undefined);
    try {
      const json = await KeyloAutofill.importFromApp();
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
      // No password manager on this device offers to share yet: say so, not Android's exception.
      if (String((e as Error)?.message ?? e).includes('NoExportOption')) setError(NO_SHARING_APP);
      else fail(e);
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
      <ScrollView style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic" keyboardShouldPersistTaps="handled" contentContainerStyle={styles.content}>
        {canImportFromApp ? (
          <Group title="FROM AN APP ON THIS PHONE" footer="Pick a password manager that can share with Keylo. Logins, passkeys, one-time codes and notes come straight across, with no file in between.">
            <Row first icon="import" label={appSource ? 'Brought in from an app' : 'Choose an app'} onPress={() => void takeFromApp()} testID="import-app" />
          </Group>
        ) : iosExchange ? (
          <Para>
            To move straight from Apple Passwords or another password manager, open it, choose Export, then pick Keylo. Logins, passkeys, one-time codes and notes come across with no file in between.
          </Para>
        ) : null}

        <Para>
          {canImportFromApp || iosExchange ? 'Or export' : 'Export'} your passwords from your old password manager or browser, then choose the file here. Keylo reads exports from 1Password, Bitwarden, LastPass, KeePassXC, Apple Passwords, Chrome, Edge,
          Brave and Firefox. From 1Password, export as 1PUX to keep your vaults as folders and your cards, notes and other items as they are. To bring your passkeys from Bitwarden too, export as JSON (not the encrypted kind). From KeePass, KeePassXC or KeePassDX, choose the database itself (the .kdbx file).
        </Para>

        <View style={{ gap: 6 }}>
          <Text style={[styles.label, { color: t.muted }]}>Folder for items the export doesn't put in one</Text>
          <FolderField value={folder} placeholder="Sort them by kind of site" onChange={(f) => {
            setFolder(f);
            if (fromApp.current || (file && (!keePass || unlocked.current))) void read(file, f);
          }} />
        </View>

        <Group>
          <Row first icon="import" label={file ? file.name : 'Choose an export file'} onPress={choose} testID="import-choose" />
        </Group>
        {keePass && !plan && (
          <View style={{ gap: 10 }}>
            <Para small>This is a KeePass database. Open it with its master password, its key file, or both. Keylo only reads it: the database stays as it is.</Para>
            <TextInput testID="import-keepass-password" value={kpPassword} onChangeText={setKpPassword} placeholder="Master password" placeholderTextColor={t.muted}
              style={[styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }]}
              secureTextEntry autoCapitalize="none" autoCorrect={false} onSubmitEditing={() => void openKeePass()} />
            <Group>
              <Row first icon="key" label={kpKeyFile ? kpKeyFile.name : 'Key file (if it has one)'} onPress={chooseKeyFile} testID="import-keepass-keyfile" />
            </Group>
            {kpKeyFile && <Button title="Remove the key file" kind="secondary" onPress={() => { forget(pickedKey.current); pickedKey.current = undefined; setKpKeyFile(undefined); }} />}
            <Button title="Open" busy={busy} testID="import-keepass-open" onPress={() => void openKeePass()} style={!kpPassword && !kpKeyFile ? { opacity: 0.5 } : undefined} />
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
      </ScrollView>
      {/* Pinned under the list, so it's in view however long the list is (and on coming back from
          the app that shared the logins). */}
      {plan && (
        <View style={[styles.bar, { borderColor: t.border, backgroundColor: t.bg, paddingBottom: insets.bottom + 12 }]}>
          <Button title={buttonTitle} testID="import-run" busy={busy}
            onPress={() => count > 0 && void run()} style={count === 0 ? { opacity: 0.5 } : undefined} />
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
