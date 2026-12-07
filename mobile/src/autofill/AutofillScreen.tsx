/**
 * Keylo's fill screen (Android): opened by the phone's autofill when a sign-in form is on screen, or
 * after a sign-in to save it. Its own React root in its own activity (AutofillActivity), sharing the
 * app's vault. Filling always asks for the fingerprint, face or screen lock first; a vault unlocked
 * only for this is locked again when it closes.
 */
import type { AutofillMatch, SecretSummary } from 'keylo-rn';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, FlatList, Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';

import KeyloAutofill, { type AutofillRequest } from '../../modules/keylo-autofill';
import { authenticate, errorText, getVault, lockVault, unlockVault } from '../keylo';
import { SessionProvider } from '../session';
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

function AutofillScreen() {
  const t = useTheme();
  const [request] = useState(() => KeyloAutofill?.request() ?? null);
  // Whether the vault was locked when this opened: then it's locked again on the way out.
  const wasLocked = useRef(!getVault().status().unlocked);
  const [unlocked, setUnlocked] = useState(!wasLocked.current);
  /** Confirmed it's the person just now (the unlock counts). */
  const confirmed = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const close = useCallback((how: 'cancel' | 'done') => {
    if (wasLocked.current) {
      try {
        lockVault();
      } catch {
        // Already locked.
      }
    }
    if (how === 'done') KeyloAutofill?.done();
    else KeyloAutofill?.cancel();
  }, []);

  const unlock = useCallback(async () => {
    setBusy(true);
    setError(undefined);
    const r = await unlockVault(request?.mode === 'save' ? 'Save to Keylo' : `Fill ${request ? asking(request) : ''} with Keylo`);
    setBusy(false);
    if (r.ok) {
      confirmed.current = true;
      setUnlocked(true);
    } else if (!r.canceled) setError(r.message);
  }, [request]);

  // Ask at once when it opens locked: that's why the person tapped "Fill with Keylo".
  useEffect(() => {
    if (!unlocked && request && getVault().status().exists) void unlock();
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

      {!unlocked ? (
        <View style={styles.center}>
          {!getVault().status().exists ? (
            <Text style={[styles.body, { color: t.muted }]}>Open Keylo and set it up first.</Text>
          ) : busy ? (
            <ActivityIndicator color={t.accent} size="large" />
          ) : (
            <>
              <Icon name="lock" size={36} color={t.accent} />
              {error && <Text style={[styles.body, { color: t.danger }]}>{error}</Text>}
              <Button title="Unlock Keylo" icon="fingerprint" onPress={() => void unlock()} />
            </>
          )}
        </View>
      ) : request.mode === 'save' ? (
        <SaveLogin request={request} onDone={() => close('done')} />
      ) : (
        <PickLogin request={request} confirmed={confirmed} onFilled={() => close('done')} />
      )}
    </SafeAreaView>
  );
}

function PickLogin({ request, confirmed, onFilled }: { request: AutofillRequest; confirmed: React.MutableRefObject<boolean>; onFilled: () => void }) {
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
      return getVault().search(query.trim(), undefined).slice(0, 40);
    } catch {
      return [];
    }
  }, [query]);

  const pick = async (s: SecretSummary) => {
    setError(undefined);
    // Unlocked before this opened: still confirm it's the person before a password leaves Keylo.
    if (!confirmed.current) {
      const auth = await authenticate(`Fill ${asking(request)} with Keylo`);
      if (!auth.ok) {
        if (!auth.canceled) setError(auth.message);
        return;
      }
      confirmed.current = true;
    }
    try {
      const v = getVault().autofillValues(s.name);
      if (!v.password && !v.username) {
        setError(`${s.title} has no username or password to fill.`);
        return;
      }
      getVault().autofillRemember(s.name, request.webDomain ?? undefined, request.packageName);
      KeyloAutofill?.fill(s.title, v.username ?? null, v.password ?? null);
      onFilled();
    } catch (e) {
      setError(errorText(e));
    }
  };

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
