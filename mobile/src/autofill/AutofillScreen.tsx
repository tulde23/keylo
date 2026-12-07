/**
 * Keylo's fill screen (Android): opened by the phone's autofill when a sign-in form is on screen, or
 * after a sign-in to save it. Its own React root in its own activity (AutofillActivity), sharing the
 * app's vault. Every fill asks once for the fingerprint, face or screen lock, which also unlocks
 * Keylo if it's locked; Keylo then stays unlocked for the usual lock time (locks at once if that's
 * "immediately").
 */
import type { AutofillMatch, SecretSummary } from 'keylo-rn';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, FlatList, Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';

import KeyloAutofill, { type AutofillRequest } from '../../modules/keylo-autofill';
import { authenticate, errorText, getVault, lockVault, unlockVault } from '../keylo';
import { SessionProvider } from '../session';
import { refreshAutofillIndex } from './autofillIndex';
import { useTheme } from '../theme';
import { Button, Icon, IconButton, SecretIcon } from '../ui';

export default function AutofillApp() {
  return (
    <SafeAreaProvider>
      <SessionProvider autoLock={false}>
        <AutofillScreen />
      </SessionProvider>
    </SafeAreaProvider>
  );
}

/** Who's asking, in words: the website, or the app's name. */
const asking = (r: AutofillRequest) => r.webDomain?.replace(/^www\./, '') || r.appLabel;

/**
 * When the person last confirmed it's them for a fill. Module-level, not component state: one
 * confirmation covers this fill even if the screen re-mounts (a reload in development).
 */
let confirmedAt = 0;
const confirmedRecently = () => Date.now() - confirmedAt < 60_000;

function AutofillScreen() {
  const t = useTheme();
  const [request] = useState(() => KeyloAutofill?.request() ?? null);
  // Whether the vault was locked when this opened. It stays unlocked afterwards for the app's usual
  // lock time, so opening Keylo right after doesn't ask again; with "lock immediately" it locks.
  const wasLocked = useRef(!getVault().status().unlocked);
  /** Confirmed it's the person for this fill, and the vault is unlocked: the one prompt is done. */
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const close = useCallback((how: 'cancel' | 'done') => {
    // The next fill asks again.
    confirmedAt = 0;
    let lockNow = false;
    try {
      lockNow = wasLocked.current && getVault().settings().lockAfterSeconds === 0;
    } catch {
      lockNow = wasLocked.current;
    }
    if (lockNow) {
      try {
        lockVault();
      } catch {
        // Already locked.
      }
    }
    if (how === 'done') KeyloAutofill?.done();
    else KeyloAutofill?.cancel();
  }, []);

  /** The one prompt: unlocks Keylo if it's locked, else just confirms it's the person. */
  const confirm = useCallback(async () => {
    setBusy(true);
    setError(undefined);
    const reason = request?.mode === 'save' ? 'Save to Keylo' : `Fill ${request ? asking(request) : ''} with Keylo`;
    const r = getVault().status().unlocked ? await authenticate(reason) : await unlockVault(reason);
    setBusy(false);
    if (r.ok) {
      confirmedAt = Date.now();
      setReady(true);
    } else if (!r.canceled) setError(r.message);
  }, [request]);

  // Ask at once: that's why the person tapped the suggestion.
  useEffect(() => {
    if (!request || !getVault().status().exists) return;
    if (confirmedRecently() && getVault().status().unlocked) setReady(true);
    else void confirm();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (!request) {
    return (
      <SafeAreaView style={[styles.center, { backgroundColor: t.bg }]}>
        <Text style={{ color: t.muted }}>Nothing to fill.</Text>
        <Button title="Close" kind="secondary" onPress={() => close('cancel')} />
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={{ flex: 1, backgroundColor: t.bg }}>
      <View style={[styles.header, { borderBottomColor: t.border }]}>
        <View style={{ flex: 1 }}>
          <Text style={[styles.title, { color: t.text }]}>{request.mode === 'save' ? 'Save to Keylo' : 'Fill with Keylo'}</Text>
          <Text style={{ color: t.muted, fontSize: 14 }} numberOfLines={1}>
            {request.webDomain ? `${asking(request)} in ${request.appLabel}` : request.appLabel}
          </Text>
        </View>
        <IconButton name="close" label="Cancel" onPress={() => close('cancel')} color={t.muted} />
      </View>

      {!ready ? (
        <View style={styles.center}>
          {!getVault().status().exists ? (
            <Text style={[styles.body, { color: t.muted }]}>Open Keylo and set it up first.</Text>
          ) : busy ? (
            <ActivityIndicator color={t.accent} size="large" />
          ) : (
            <>
              <Icon name="lock" size={36} color={t.accent} />
              {error && <Text style={[styles.body, { color: t.danger }]}>{error}</Text>}
              <Button title={wasLocked.current ? 'Unlock Keylo' : 'Confirm it’s you'} icon="fingerprint" onPress={() => void confirm()} />
            </>
          )}
        </View>
      ) : request.mode === 'save' ? (
        <SaveLogin request={request} onDone={() => close('done')} />
      ) : (
        <PickLogin request={request} onFilled={() => close('done')} />
      )}
    </SafeAreaView>
  );
}

function PickLogin({ request, onFilled }: { request: AutofillRequest; onFilled: () => void }) {
  const t = useTheme();
  const [query, setQuery] = useState('');
  const [error, setError] = useState<string>();
  const matches = useMemo<AutofillMatch[]>(() => {
    try {
      return getVault().autofillMatches(request.webDomain ?? undefined, request.packageName);
    } catch (e) {
      setError(errorText(e));
      return [];
    }
  }, [request]);
  const results = useMemo<SecretSummary[]>(() => {
    if (!query.trim()) return [];
    try {
      return getVault().autofillSearch(query.trim()).slice(0, 40);
    } catch {
      return [];
    }
  }, [query]);

  const pick = async (s: SecretSummary) => {
    setError(undefined);
    // Confirmed when the screen opened; ask again only if that was a while ago.
    if (!confirmedRecently()) {
      const auth = await authenticate(`Fill ${asking(request)} with Keylo`);
      if (!auth.ok) {
        if (!auth.canceled) setError(auth.message);
        return;
      }
      confirmedAt = Date.now();
    }
    try {
      const v = getVault().autofillValues(s.name);
      if (!v.password && !v.username) {
        setError(`${s.title} has no username or password to fill.`);
        return;
      }
      getVault().autofillRemember(s.name, request.webDomain ?? undefined, request.packageName);
      refreshAutofillIndex();
      KeyloAutofill?.fill(s.title, v.username ?? null, v.password ?? null);
      onFilled();
    } catch (e) {
      setError(errorText(e));
    }
  };

  // The person tapped a login by name under the form: fill it straight away, without the list.
  const direct = useRef(request.name ?? undefined);
  useEffect(() => {
    const name = direct.current;
    direct.current = undefined;
    if (!name) return;
    const target = matches.find((m) => m.summary.name.toLowerCase() === name.toLowerCase())?.summary
      ?? (() => {
        try {
          return getVault().autofillSearch(name).find((x) => x.name.toLowerCase() === name.toLowerCase());
        } catch {
          return undefined;
        }
      })();
    if (target) void pick(target);
    else setError('That login isn’t in Keylo any more. Choose another.');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const row = (s: SecretSummary, sub?: string) => (
    <Pressable key={s.name} accessibilityRole="button" accessibilityLabel={`Fill ${s.title}`} onPress={() => void pick(s)}
      style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.accentSoft : t.surface }]}>
      <SecretIcon icon={s.icon} color={s.color} />
      <View style={{ flex: 1 }}>
        <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>{s.title}</Text>
        <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>{[s.username, sub ?? s.folder].filter(Boolean).join('  ·  ')}</Text>
      </View>
    </Pressable>
  );

  const searching = !!query.trim();
  const list = searching ? results.map((s) => ({ s, sub: undefined as string | undefined })) : matches.map((m) => ({ s: m.summary, sub: m.reason }));
  return (
    <View style={{ flex: 1 }}>
      <View style={[styles.search, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name="search" size={18} color={t.muted} />
        <TextInput value={query} onChangeText={setQuery} placeholder="Search all secrets" placeholderTextColor={t.muted}
          autoCapitalize="none" autoCorrect={false} style={{ flex: 1, color: t.text, fontSize: 16, paddingVertical: 0 }}
          importantForAutofill="no" accessibilityLabel="Search all secrets" />
      </View>
      {error && <Text style={[styles.body, { color: t.danger, marginHorizontal: 16 }]}>{error}</Text>}
      <Text style={[styles.group, { color: t.muted }]}>
        {searching ? 'RESULTS' : matches.length ? `FOR ${asking(request).toUpperCase()}` : 'NO SAVED LOGIN FOR THIS'}
      </Text>
      <FlatList
        data={list}
        keyExtractor={(x) => x.s.name}
        keyboardShouldPersistTaps="handled"
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: t.border, marginLeft: 70 }} />}
        renderItem={({ item }) => row(item.s, item.sub)}
        ListEmptyComponent={
          <Text style={[styles.body, { color: t.muted, marginHorizontal: 16 }]}>
            {searching ? 'Nothing matches.' : 'Search for the login to use. Keylo remembers your choice for next time.'}
          </Text>
        }
      />
    </View>
  );
}

function SaveLogin({ request, onDone }: { request: AutofillRequest; onDone: () => void }) {
  const t = useTheme();
  const [title, setTitle] = useState(asking(request));
  const [username, setUsername] = useState(request.username ?? '');
  const [folder, setFolder] = useState('');
  const [error, setError] = useState<string>();
  const existing = useMemo(() => {
    try {
      return getVault().autofillMatches(request.webDomain ?? undefined, request.packageName).filter((m) => m.summary.username === (request.username ?? undefined));
    } catch {
      return [];
    }
  }, [request]);

  const save = () => {
    setError(undefined);
    try {
      getVault().autofillSave(title, username || undefined, request.password ?? '', request.webDomain ?? undefined, request.packageName, folder || undefined);
      refreshAutofillIndex();
      onDone();
    } catch (e) {
      setError(errorText(e));
    }
  };

  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];
  return (
    <View style={{ padding: 16, gap: 8 }}>
      {existing.length > 0 && (
        <Text style={[styles.body, { color: t.muted }]}>
          You already have {existing[0].summary.title} for this. Saving adds a new login; to change a password, edit it in Keylo.
        </Text>
      )}
      <Text style={[styles.label, { color: t.muted }]}>Name</Text>
      <TextInput style={input} value={title} onChangeText={setTitle} importantForAutofill="no" />
      <Text style={[styles.label, { color: t.muted }]}>Username</Text>
      <TextInput style={input} value={username} onChangeText={setUsername} autoCapitalize="none" autoCorrect={false} importantForAutofill="no" />
      <Text style={[styles.label, { color: t.muted }]}>Folder</Text>
      <TextInput style={input} value={folder} onChangeText={setFolder} placeholder="Optional" placeholderTextColor={t.muted} autoCapitalize="none" autoCorrect={false} importantForAutofill="no" />
      <Text style={[styles.body, { color: t.muted }]}>The password you just used is saved too. It stays on this phone, and syncs if you sync.</Text>
      {error && <Text style={[styles.body, { color: t.danger }]}>{error}</Text>}
      <Button title="Save" onPress={save} style={{ marginTop: 8 }} />
    </View>
  );
}

const styles = StyleSheet.create({
  center: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 16, padding: 32 },
  header: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 16, paddingVertical: 12, borderBottomWidth: StyleSheet.hairlineWidth },
  title: { fontSize: 20, fontWeight: '700' },
  body: { fontSize: 15, lineHeight: 21, textAlign: 'center' },
  search: { flexDirection: 'row', alignItems: 'center', gap: 10, margin: 16, marginBottom: 4, paddingHorizontal: 12, height: 46, borderRadius: 12, borderWidth: StyleSheet.hairlineWidth },
  group: { fontSize: 12, fontWeight: '600', letterSpacing: 0.6, marginHorizontal: 18, marginTop: 16, marginBottom: 8 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 14, paddingHorizontal: 16, paddingVertical: 12 },
  rowTitle: { fontSize: 16, fontWeight: '600' },
  label: { fontSize: 13, marginTop: 8 },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
});
