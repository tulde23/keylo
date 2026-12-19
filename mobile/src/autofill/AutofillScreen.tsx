/**
 * Keylo's fill screen (Android): opened by the phone's autofill when a sign-in form is on screen, or
 * after a sign-in to save it. On Android 14+ it's also Keylo's passkey screen: the system's passkey
 * sheet opens it to make a passkey for a sign-up, or to sign in with one. And when another password
 * manager asks to bring in Keylo's logins (Android's credential transfer), it confirms and sends them. Its own React root in its own activity (AutofillActivity), sharing the
 * app's vault. A fill while Keylo is unlocked (within its lock time) doesn't ask: it rides that
 * unlock, as the desktop does. Otherwise it asks once for the fingerprint, face or screen lock,
 * which also unlocks Keylo for the usual lock time (or not at all if that's "immediately"). The lock
 * time counts from the last fill, and the fill screen arms the lock itself: the main app may never
 * run in this process.
 *
 * Tapping a login by name under the form shows nothing of its own: the window is see-through, so
 * there's only the fingerprint prompt over the app being filled, or nothing at all.
 */
import type { AutofillCardChoice, AutofillMatch, AutofillSaveOffer, PasskeyCaller, PasskeyRequestInfo, SecretSummary } from 'keylo-rn';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ActivityIndicator, AppState, FlatList, Platform, Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';

import KeyloAutofill, { type AutofillRequest } from '../../modules/keylo-autofill';
import { authenticate, errorText, getVault, lastUsedAt, lockVault, markUsed, onBackgroundLockDue, scheduleBackgroundLock, unlockVault, vaultChangedElsewhere } from '../keylo';
import { SessionProvider } from '../session';
import FolderField from '../FolderField';
import { refreshAutofillIndex } from './autofillIndex';
import { exportSummary, leftOutText } from '../exchange';
import { useTheme } from '../theme';
import { Button, Icon, IconButton, SecretIcon } from '../ui';
import { useDeviceWords } from '../deviceWords';
import { FormScroll } from '../FormScroll';
import { generatePassword } from 'keylo-rn';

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

const isPasskey = (r: AutofillRequest | null) => r?.mode === 'passkey-create' || r?.mode === 'passkey-get';

/** The site a passkey request is for ("example.com"), read without unlocking. */
function passkeySite(r: AutofillRequest): PasskeyRequestInfo | undefined {
  if (!r.passkeyRequest) return undefined;
  try {
    return getVault().passkeyRequestInfo(r.passkeyRequest, r.mode === 'passkey-create');
  } catch {
    return undefined;
  }
}

/**
 * Who's asking for the passkey, as Android reported it. An app also brings the site's asset links
 * (which apps the site says are its own), and whether the person confirmed it here.
 */
const caller = (r: AutofillRequest, assetLinks?: string, confirmed = false): PasskeyCaller => ({
  origin: r.origin ?? '',
  clientDataHash: r.clientDataHash ?? undefined,
  packageName: r.packageName,
  assetLinks,
  confirmed,
});

const isApp = (r: AutofillRequest) => (r.origin ?? '').startsWith('android:apk-key-hash:');

/** The sites' asset links fetched in this run (a site's list rarely changes in minutes). */
const linksCache = new Map<string, string>();

/**
 * The site's Digital Asset Links (https://<site>/.well-known/assetlinks.json): the apps it says are
 * its own. Undefined when it has none or can't be reached in a few seconds.
 */
async function assetLinks(rpId: string): Promise<string | undefined> {
  const cached = linksCache.get(rpId);
  if (cached !== undefined) return cached;
  const url = `https://${rpId}/.well-known/assetlinks.json`;
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 5000);
  try {
    const r = await fetch(url, { signal: abort.signal, headers: { Accept: 'application/json' } });
    // Served from the site itself: no redirect elsewhere.
    if (!r.ok || (r.url && r.url !== url)) return undefined;
    const text = await r.text();
    if (text.length > 512 * 1024) return undefined;
    linksCache.set(rpId, text);
    return text;
  } catch {
    return undefined;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Whether the app asking may use this site's passkeys: a website always is (Rust checks it's the
 * site); an app when the site's asset links list it, or the person confirmed it for the site before.
 * "ask": Keylo can't tell, so the person decides.
 */
function usePasskeyTrust(request: AutofillRequest, rpId: string | undefined) {
  const [state, setState] = useState<{ status: 'checking' | 'trusted' | 'ask'; links?: string; confirmed: boolean }>(
    () => ({ status: isApp(request) ? 'checking' : 'trusted', confirmed: false }),
  );
  useEffect(() => {
    if (!isApp(request) || !rpId) return;
    let live = true;
    void (async () => {
      const links = await assetLinks(rpId);
      let trusted = false;
      try {
        trusted = getVault().passkeyCallerTrusted(rpId, caller(request, links));
      } catch {
        trusted = false;
      }
      if (live) setState({ status: trusted ? 'trusted' : 'ask', links, confirmed: false });
    })();
    return () => {
      live = false;
    };
  }, [request, rpId]);
  return {
    ...state,
    caller: () => caller(request, state.links, state.confirmed),
    confirm: () => setState((s) => ({ ...s, status: 'trusted', confirmed: true })),
  };
}

/**
 * An app the site doesn't list as its own: the person says whether it's really the site's app. A
 * look-alike app could otherwise sign in to your account with your passkey.
 */
function ConfirmApp({ request, site, onYes, onNo }: { request: AutofillRequest; site: string; onYes: () => void; onNo: () => void }) {
  const t = useTheme();
  return (
    <View style={{ padding: 16, gap: 12 }}>
      <Icon name="warning" size={32} color={t.danger} />
      <Text style={[styles.body, { color: t.text, textAlign: 'left' }]}>
        Keylo can’t confirm that {request.appLabel} belongs to {site}. The site doesn’t list it as its own app.
      </Text>
      <Text style={[styles.body, { color: t.muted, textAlign: 'left' }]}>
        Go on only if you got this app from {site} and trust it. A fake app could use your passkey to sign in to your account. Keylo remembers your answer for this app and site.
      </Text>
      <Button title="It’s the real app" kind="secondary" onPress={onYes} />
      <Button title="Cancel" onPress={onNo} />
    </View>
  );
}

/** The screen's title and the prompt's reason. */
function heading(r: AutofillRequest, site?: string): string {
  switch (r.mode) {
    case 'save':
      return 'Save to Keylo';
    case 'card':
      return 'Fill a card';
    case 'passkey-create':
      return site ? `Create a passkey for ${site}` : 'Create a passkey';
    case 'passkey-get':
      return site ? `Sign in to ${site}` : 'Sign in with a passkey';
    case 'export':
      return `Send your logins to ${r.appLabel}`;
    case 'profile':
      return 'Fill a profile';
    case 'code':
      return 'Fill a one-time code';
    default:
      return 'Fill with Keylo';
  }
}

/**
 * When the person last confirmed it's them for a fill. Module-level, not component state: one
 * confirmation covers this fill even if the screen re-mounts (a reload in development).
 */
let confirmedAt = 0;
const confirmedRecently = () => Date.now() - confirmedAt < 60_000;

/** The usual lock time, in seconds (0: immediately). */
function lockAfter(): number {
  try {
    return getVault().settings().lockAfterSeconds;
  } catch {
    return 0;
  }
}

/** Keylo is unlocked and was in use within its lock time: a fill needn't ask again. */
function ridesUnlock(): boolean {
  const secs = lockAfter();
  return secs > 0 && getVault().status().unlocked && Date.now() - lastUsedAt() < secs * 1000;
}

// The lock this screen arms (see close) locks here too, whether or not the main app runs in this
// process. Registered once, for the life of the process.
onBackgroundLockDue(() => {
  if (AppState.currentState === 'active') return;
  try {
    if (getVault().status().unlocked) lockVault();
  } catch {
    // Already locked.
  }
});

/** What the locked screen says it's waiting for: "Keylo is locked. Unlock it to see your logins for github.com." */
function lockedText(r: AutofillRequest, locked: boolean): string {
  const what = r.mode === 'fill' ? `your logins for ${asking(r)}`
    : r.mode === 'card' ? 'your cards'
      : r.mode === 'profile' ? 'your profiles'
        : r.mode === 'code' ? `your one-time codes for ${asking(r)}`
          : undefined;
  const lead = locked ? 'Keylo is locked. Unlock it' : 'Confirm it’s you';
  return what ? `${lead} to see ${what}.` : `${lead} to go on.`;
}

function AutofillScreen() {
  const t = useTheme();
  const words = useDeviceWords();
  const [request] = useState(() => KeyloAutofill?.request() ?? null);
  const [site] = useState(() => (request && isPasskey(request) ? passkeySite(request)?.rpId : undefined));
  // Whether the vault was locked when this opened. It stays unlocked afterwards for the app's usual
  // lock time, so opening Keylo right after doesn't ask again; with "lock immediately" it locks.
  const wasLocked = useRef(!getVault().status().unlocked);
  /** Confirmed it's the person for this fill, and the vault is unlocked: the one prompt is done. */
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  // A login tapped by name: fill it without showing this screen, unless something needs the person.
  const quietFill = !!request && request.mode === 'fill' && !!request.name && getVault().status().exists;
  const [shown, setShown] = useState(!quietFill);
  /** Why a quiet fill needed the person, for the list that shows instead. */
  const [quietProblem, setQuietProblem] = useState<string>();
  const showFromQuiet = useCallback((problem?: string) => {
    setQuietProblem(problem);
    setShown(true);
  }, []);

  const close = useCallback((how: 'cancel' | 'done') => {
    // The next fill decides afresh (ridesUnlock).
    confirmedAt = 0;
    const secs = lockAfter();
    if (secs === 0 && wasLocked.current) {
      try {
        lockVault();
      } catch {
        // Already locked.
      }
    } else if (secs > 0 && getVault().status().unlocked) {
      // A fill is using Keylo: its lock time starts again now, and Keylo locks when it runs out.
      if (how === 'done') markUsed();
      scheduleBackgroundLock(Math.max(1, Math.ceil((lastUsedAt() + secs * 1000 - Date.now()) / 1000)));
    }
    if (how === 'done') KeyloAutofill?.done();
    else KeyloAutofill?.cancel();
  }, []);

  /** The one prompt: unlocks Keylo if it's locked, else just confirms it's the person. */
  const confirm = useCallback(async () => {
    setBusy(true);
    setError(undefined);
    const reason = !request ? 'Keylo' : request.mode === 'fill' ? `Fill ${asking(request)} with Keylo` : heading(request, site);
    const r = getVault().status().unlocked ? await authenticate(reason) : await unlockVault(reason);
    setBusy(false);
    if (r.ok) {
      confirmedAt = Date.now();
      setReady(true);
    } else if (r.canceled && quietFill) close('cancel');
    else {
      if (!r.canceled) setError(r.message);
      setShown(true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [request, site]);

  // Ask at once: that's why the person tapped the suggestion. Unless Keylo is unlocked and in use.
  useEffect(() => {
    if (!request || !getVault().status().exists) return;
    if ((confirmedRecently() && getVault().status().unlocked) || ridesUnlock()) {
      confirmedAt = Date.now();
      setReady(true);
    } else void confirm();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (!request) {
    return (
      <SafeAreaView style={[styles.center, { backgroundColor: t.bg }]}>
        <Text style={{ color: t.muted }}>{isPasskey(request) ? 'This device can’t use Keylo for passkeys.' : 'Nothing to fill.'}</Text>
        <Button title="Close" kind="secondary" onPress={() => close('cancel')} />
      </SafeAreaView>
    );
  }

  if (!shown && request.mode === 'fill') {
    // See-through: only the prompt (if any) shows, over the app being filled.
    return ready ? <PickLogin request={request} hidden onShow={showFromQuiet} onFilled={() => close('done')} /> : null;
  }

  return (
    <SafeAreaView style={{ flex: 1, backgroundColor: t.bg }}>
      <View style={[styles.header, { borderBottomColor: t.border }]}>
        <View style={{ flex: 1 }}>
          <Text style={[styles.title, { color: t.text }]} numberOfLines={2} accessibilityRole="header">{heading(request, site)}</Text>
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
              <Text style={[styles.body, { color: t.text }]} accessibilityRole="header">{lockedText(request, wasLocked.current)}</Text>
              {error && <Text style={[styles.body, { color: t.danger }]} accessibilityLiveRegion="polite">{error}</Text>}
              <Button title={wasLocked.current ? 'Unlock Keylo' : 'Confirm it’s you'} icon={words.icon} onPress={() => void confirm()} />
            </>
          )}
        </View>
      ) : request.mode === 'card' ? (
        <PickCard request={request} onFilled={() => close('done')} />
      ) : request.mode === 'profile' ? (
        <PickProfile request={request} onFilled={() => close('done')} />
      ) : request.mode === 'export' ? (
        <SendLogins request={request} onDone={() => close('done')} onCancel={() => close('cancel')} />
      ) : request.mode === 'passkey-create' ? (
        <CreatePasskey request={request} onDone={() => close('done')} />
      ) : request.mode === 'passkey-get' ? (
        <UsePasskey request={request} onDone={() => close('done')} />
      ) : request.mode === 'code' ? (
        <PickCode request={request} onFilled={() => close('done')} />
      ) : request.mode === 'save' ? (
        <SaveLogin request={request} onDone={() => close('done')} />
      ) : (
        <PickLogin request={request} onShow={showFromQuiet} onFilled={() => close('done')} fromQuiet={quietFill} problem={quietProblem} />
      )}
    </SafeAreaView>
  );
}

function PickLogin({ request, onFilled, hidden, onShow, fromQuiet, problem }: {
  request: AutofillRequest;
  onFilled: () => void;
  /** Filling a login tapped by name without showing anything; onShow when the person is needed. */
  hidden?: boolean;
  onShow: (problem?: string) => void;
  /** Shown after a quiet fill needed the person: don't try the tapped login again. */
  fromQuiet?: boolean;
  problem?: string;
}) {
  const t = useTheme();
  const [query, setQuery] = useState('');
  const [error, setError] = useState<string | undefined>(problem);
  // Filling quietly (hidden): anything that needs the person shows the screen, with what went wrong.
  useEffect(() => {
    if (hidden && error) onShow(error);
  }, [hidden, error, onShow]);
  const matches = useMemo<AutofillMatch[]>(() => {
    try {
      return getVault().autofillMatches(request.webDomain ?? undefined, request.packageName, request.appCert ?? undefined);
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
  // Nothing saved for this app or site: the logins closest to it by name, instead of an empty list.
  const closest = useMemo<SecretSummary[]>(() => {
    if (matches.length) return [];
    try {
      return getVault().autofillClosest(request.webDomain ?? undefined, request.packageName, request.appLabel);
    } catch {
      return [];
    }
  }, [matches, request]);
  // A login picked from the closest matches or a search, on a website: offer to save the site to it
  // so it's offered here next time. (An app's pick is remembered for that app already.)
  const [offer, setOffer] = useState<SecretSummary>();
  /** Making a new login for this site or app, from the fill screen. */
  const [making, setMaking] = useState(false);
  const fits = (s: SecretSummary) => matches.some((m) => m.summary.name === s.name);
  const choose = (s: SecretSummary) => {
    if (request.webDomain && !fits(s)) setOffer(s);
    else void pick(s);
  };

  const pick = async (s: SecretSummary, saveSite = false) => {
    setError(undefined);
    // Confirmed when the screen opened; ask again only if that was a while ago.
    if (!confirmedRecently()) {
      const auth = await authenticate(`Fill ${asking(request)} with Keylo`);
      if (!auth.ok) {
        if (!auth.canceled) setError(auth.message);
        else if (hidden) onShow();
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
      if (saveSite && request.webDomain) {
        try {
          getVault().autofillAddSite(s.name, request.webDomain, undefined);
        } catch {
          // Not worth failing the fill over: it's remembered for this site below anyway.
        }
      }
      getVault().autofillRemember(s.name, request.webDomain ?? undefined, request.packageName, request.appCert ?? undefined);
      refreshAutofillIndex();
      if (saveSite) vaultChangedElsewhere();
      KeyloAutofill?.fill(s.title, v.username ?? null, v.password ?? null);
      onFilled();
    } catch (e) {
      setError(errorText(e));
    }
  };

  // The person tapped a login by name under the form: fill it straight away, without the list.
  const direct = useRef(fromQuiet ? undefined : request.name ?? undefined);
  useEffect(() => {
    const name = direct.current;
    direct.current = undefined;
    if (!name) return;
    const match = matches.find((m) => m.summary.name.toLowerCase() === name.toLowerCase());
    // Only guessed from the app's package name, which any app can take: the person looks first.
    if (match && isPossible(match)) {
      setError(`Check that ${request.appLabel} is the real app before you fill.`);
      return;
    }
    const target = match?.summary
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

  if (hidden) return null;

  const row = (s: SecretSummary, sub?: string, warn?: boolean) => (
    <Pressable key={s.name} accessibilityRole="button" accessibilityLabel={`Fill ${s.title}`} onPress={() => choose(s)}
      style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.accentSoft : t.surface }]}>
      <SecretIcon icon={s.icon} color={s.color} />
      <View style={{ flex: 1 }}>
        <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>{s.title}</Text>
        <Text style={{ color: warn ? t.danger : t.muted, fontSize: 13 }} numberOfLines={2}>{[s.username, sub ?? s.folder].filter(Boolean).join('  ·  ')}</Text>
      </View>
    </Pressable>
  );

  const searching = !!query.trim();
  const list = searching
    ? results.map((s) => ({ s, sub: undefined as string | undefined, warn: false }))
    : matches.length
      ? matches.map((m) => ({ s: m.summary, sub: m.reason, warn: isPossible(m) }))
      : closest.map((s) => ({ s, sub: undefined as string | undefined, warn: false }));
  if (making) {
    return <NewLogin request={request} onBack={() => setMaking(false)} onFilled={onFilled} />;
  }
  if (offer) {
    const site = request.webDomain ?? '';
    return (
      <View style={{ flex: 1, padding: 16, gap: 12 }}>
        <Text style={[styles.rowTitle, { color: t.text }]}>Save {site} to {offer.title}?</Text>
        <Text style={[styles.body, { color: t.muted }]}>
          Then Keylo offers {offer.title} on {site} next time, right under the sign-in form.
        </Text>
        {error && <Text style={[styles.body, { color: t.danger }]}>{error}</Text>}
        <Button title="Save and fill" icon="check" onPress={() => void pick(offer, true)} />
        <Button title="Just fill" kind="secondary" onPress={() => void pick(offer)} />
        <Button title="Back" kind="secondary" onPress={() => setOffer(undefined)} />
      </View>
    );
  }
  return (
    <View style={{ flex: 1 }}>
      <View style={[styles.search, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name="search" size={18} color={t.muted} />
        <TextInput value={query} onChangeText={setQuery} placeholder="Search all secrets" placeholderTextColor={t.muted}
          autoCapitalize="none" autoCorrect={false} style={{ flex: 1, color: t.text, fontSize: 16, paddingVertical: 0 }}
          importantForAutofill="no" accessibilityLabel="Search all secrets" />
      </View>
      {error && <Text style={[styles.body, { color: t.danger, marginHorizontal: 16 }]}>{error}</Text>}
      {!searching && !matches.length && (
        <Button title={`New login for ${asking(request)}`} icon="add" kind="secondary" onPress={() => setMaking(true)}
          style={{ marginHorizontal: 16, marginTop: 12 }} testID="autofill-new-login" />
      )}
      <Text style={[styles.group, { color: t.muted }]}>
        {searching ? 'RESULTS' : matches.length ? `FOR ${asking(request).toUpperCase()}` : closest.length ? 'NO SAVED LOGIN FOR THIS. CLOSEST MATCHES' : 'NO SAVED LOGIN FOR THIS'}
      </Text>
      <FlatList
        data={list}
        keyExtractor={(x) => x.s.name}
        keyboardShouldPersistTaps="handled"
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: t.border, marginLeft: 70 }} />}
        renderItem={({ item }) => row(item.s, item.sub, item.warn)}
        ListEmptyComponent={
          <Text style={[styles.body, { color: t.muted, marginHorizontal: 16 }]}>
            {searching ? 'Nothing matches.' : 'Search for the login to use, or make a new one. Keylo remembers your choice for next time.'}
          </Text>
        }
      />
    </View>
  );
}

/**
 * A new login for the site or app being filled, made here and filled at once: a name, a username and
 * a password (one Keylo makes, or your own). It's saved for this site or app, so it's offered next time.
 */
function NewLogin({ request, onBack, onFilled }: { request: AutofillRequest; onBack: () => void; onFilled: () => void }) {
  const t = useTheme();
  const [title, setTitle] = useState(asking(request));
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState(() => generatePassword(20, true));
  const [shown, setShown] = useState(false);
  const [folder, setFolder] = useState('');
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const site = request.pageAddress ?? request.webDomain ?? undefined;

  const save = () => {
    if (busy) return;
    if (!title.trim()) return setError('Give it a name.');
    if (!password) return setError('Enter a password, or make one.');
    setError(undefined);
    setBusy(true);
    try {
      const saved = getVault().autofillSave(title.trim(), username || undefined, password, site, request.packageName, request.appCert ?? undefined, folder || undefined);
      getVault().autofillRemember(saved.name, request.webDomain ?? undefined, request.packageName, request.appCert ?? undefined);
      refreshAutofillIndex();
      vaultChangedElsewhere();
      KeyloAutofill?.fill(saved.title, username || null, password);
      onFilled();
    } catch (e) {
      setBusy(false);
      setError(errorText(e));
    }
  };

  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];
  return (
    <FormScroll contentContainerStyle={{ padding: 16, gap: 8 }}>
      <Text style={[styles.rowTitle, { color: t.text }]} accessibilityRole="header">New login for {asking(request)}</Text>
      <Text style={[styles.label, { color: t.muted }]}>Name</Text>
      <TextInput style={input} value={title} onChangeText={setTitle} importantForAutofill="no" autoCorrect={false} accessibilityLabel="Name" />
      <Text style={[styles.label, { color: t.muted }]}>Username</Text>
      <TextInput style={input} value={username} onChangeText={setUsername} autoCapitalize="none" autoCorrect={false} spellCheck={false}
        keyboardType={Platform.OS === 'android' ? 'visible-password' : 'default'} importantForAutofill="no" accessibilityLabel="Username" />
      <Text style={[styles.label, { color: t.muted }]}>Password</Text>
      <View style={{ flexDirection: 'row', alignItems: 'center', gap: 4 }}>
        <TextInput style={[input, { flex: 1 }]} value={password} onChangeText={setPassword} secureTextEntry={!shown} autoCapitalize="none" autoCorrect={false}
          spellCheck={false} importantForAutofill="no" accessibilityLabel="Password" />
        <IconButton name={shown ? 'eyeOff' : 'eye'} label={shown ? 'Hide password' : 'Show password'} color={t.muted} onPress={() => setShown(!shown)} />
        <IconButton name="dice" label="Make a new password" color={t.accent} onPress={() => setPassword(generatePassword(20, true))} />
      </View>
      <Text style={[styles.label, { color: t.muted }]}>Folder</Text>
      <FolderField value={folder} onChange={setFolder} />
      {error && <Text style={[styles.body, { color: t.danger }]} accessibilityLiveRegion="polite">{error}</Text>}
      <Button title="Save and fill" icon="check" busy={busy} onPress={save} style={{ marginTop: 8 }} testID="autofill-new-save" />
      <Button title="Back" kind="secondary" onPress={onBack} />
    </FormScroll>
  );
}

/** A match guessed from the app's package name: shown, but never taken for the site. */
const isPossible = (m: AutofillMatch) => m.reason.startsWith('Possible match');

/**
 * Web profiles for a contact or address form in an app Keylo can't vouch for (not a verified
 * browser, and no login filled there from Keylo before): the person picks one after unlocking.
 */
function PickProfile({ request, onFilled }: { request: AutofillRequest; onFilled: () => void }) {
  const t = useTheme();
  const profiles = useMemo(() => KeyloAutofill?.profiles?.() ?? [], []);
  return (
    <View style={{ flex: 1 }}>
      <Text style={[styles.group, { color: t.muted }]}>{`YOUR PROFILES, FOR ${request.appLabel.toUpperCase()}`}</Text>
      <FlatList
        data={profiles}
        keyExtractor={(p) => p.name}
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: t.border, marginLeft: 16 }} />}
        renderItem={({ item: p }) => (
          <Pressable accessibilityRole="button" accessibilityLabel={`Fill ${p.title}`}
            onPress={() => {
              KeyloAutofill?.fillProfile?.(p.name);
              onFilled();
            }}
            style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.accentSoft : t.surface }]}>
            <View style={{ flex: 1 }}>
              <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>{p.title}</Text>
              {!!p.detail && <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>{p.detail}</Text>}
            </View>
          </Pressable>
        )}
        ListEmptyComponent={
          <Text style={[styles.body, { color: t.muted, marginHorizontal: 16 }]}>No Web profiles to fill. Add one in Keylo, and turn on “Show matching logins”.</Text>
        }
      />
    </View>
  );
}

/** Cards for a payment form: the person's cards, by name, brand and last four digits. */
function PickCard({ request, onFilled }: { request: AutofillRequest; onFilled: () => void }) {
  const t = useTheme();
  const [query, setQuery] = useState('');
  const [error, setError] = useState<string>();
  const cards = useMemo<AutofillCardChoice[]>(() => {
    try {
      return getVault().autofillCards(query.trim() || undefined);
    } catch (e) {
      setError(errorText(e));
      return [];
    }
  }, [query]);

  const pick = async (c: AutofillCardChoice) => {
    setError(undefined);
    if (!confirmedRecently()) {
      const auth = await authenticate(`Fill a card in ${asking(request)}`);
      if (!auth.ok) {
        if (!auth.canceled) setError(auth.message);
        return;
      }
      confirmedAt = Date.now();
    }
    try {
      const v = getVault().autofillCard(c.summary.name);
      KeyloAutofill?.fillCard(c.summary.title, v.number, v.cardholder ?? null, v.expiryMonth ?? null, v.expiryYear ?? null, v.securityCode ?? null);
      onFilled();
    } catch (e) {
      setError(errorText(e));
    }
  };

  return (
    <View style={{ flex: 1 }}>
      <View style={[styles.search, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name="search" size={18} color={t.muted} />
        <TextInput value={query} onChangeText={setQuery} placeholder="Search cards" placeholderTextColor={t.muted}
          autoCapitalize="none" autoCorrect={false} style={{ flex: 1, color: t.text, fontSize: 16, paddingVertical: 0 }}
          importantForAutofill="no" accessibilityLabel="Search cards" />
      </View>
      {error && <Text style={[styles.body, { color: t.danger, marginHorizontal: 16 }]}>{error}</Text>}
      <Text style={[styles.group, { color: t.muted }]}>YOUR CARDS</Text>
      <FlatList
        data={cards}
        keyExtractor={(c) => c.summary.name}
        keyboardShouldPersistTaps="handled"
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: t.border, marginLeft: 70 }} />}
        renderItem={({ item: c }) => (
          <Pressable accessibilityRole="button" accessibilityLabel={`Fill ${c.summary.title}`} onPress={() => void pick(c)}
            style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.accentSoft : t.surface }]}>
            <SecretIcon icon={c.summary.icon} color={c.summary.color} />
            <View style={{ flex: 1 }}>
              <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>{c.summary.title}</Text>
              <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>
                {[c.brand, c.last4 && `•••• ${c.last4}`, c.summary.folder].filter(Boolean).join('  ·  ')}
              </Text>
            </View>
          </Pressable>
        )}
        ListEmptyComponent={
          <Text style={[styles.body, { color: t.muted, marginHorizontal: 16 }]}>
            {query.trim() ? 'Nothing matches.' : 'No cards in Keylo yet. Add one with + in Keylo, as a Credit card.'}
          </Text>
        }
      />
    </View>
  );
}

/** Sends Android the reply, or why there's none, then closes. */
function answer(onDone: () => void, reply: () => void) {
  reply();
  onDone();
}

function CreatePasskey({ request, onDone }: { request: AutofillRequest; onDone: () => void }) {
  const t = useTheme();
  const info = useMemo(() => passkeySite(request), [request]);
  const [folder, setFolder] = useState('Passkeys');
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const trust = usePasskeyTrust(request, info?.rpId);

  const save = () => {
    setError(undefined);
    setBusy(true);
    try {
      const made = getVault().passkeyCreate(request.passkeyRequest ?? '', trust.caller(), folder.trim() || undefined);
      refreshAutofillIndex();
      vaultChangedElsewhere();
      answer(onDone, () => KeyloAutofill?.passkeyCreated(made.responseJson));
    } catch (e) {
      setBusy(false);
      setError(errorText(e));
    }
  };

  if (!info) {
    return <Failed message="Keylo can’t read this passkey request." onDone={onDone} />;
  }
  if (trust.status === 'checking') {
    return (
      <View style={styles.center}>
        <ActivityIndicator color={t.accent} size="large" />
      </View>
    );
  }
  if (trust.status === 'ask') {
    return <ConfirmApp request={request} site={info.rpId} onYes={trust.confirm} onNo={() => answer(onDone, () => KeyloAutofill?.passkeyFailed(`Keylo can’t confirm this app belongs to ${info.rpId}.`))} />;
  }
  const who = info.displayName && info.displayName !== info.userName ? `${info.displayName} (${info.userName})` : info.userName;
  return (
    <View style={{ padding: 16, gap: 8 }}>
      <Text style={[styles.body, { color: t.text, textAlign: 'left' }]}>
        {who ? `Keylo will keep a passkey for ${who} on ${info.rpId}.` : `Keylo will keep a passkey for ${info.rpId}.`}
      </Text>
      <Text style={[styles.label, { color: t.muted }]}>Folder</Text>
      <FolderField value={folder} onChange={setFolder} />
      <Text style={[styles.body, { color: t.muted, textAlign: 'left' }]}>
        Only Keylo can use it: never an agent or the command line. It syncs if you sync.
      </Text>
      {error && <Text style={[styles.body, { color: t.danger }]}>{error}</Text>}
      <Button title="Save passkey" icon="fingerprint" busy={busy} onPress={save} style={{ marginTop: 8 }} />
      {error && <Button title="Close" kind="secondary" onPress={() => answer(onDone, () => KeyloAutofill?.passkeyFailed(error))} />}
    </View>
  );
}

/**
 * Another password manager asked for Keylo's logins: say what goes, then hand it over. Keylo keeps
 * its copy; nothing else leaves (cards, keys and the other types stay).
 */
function SendLogins({ request, onDone, onCancel }: { request: AutofillRequest; onDone: () => void; onCancel: () => void }) {
  const t = useTheme();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const counts = useMemo(() => {
    try {
      const e = getVault().exchangeExport();
      return { logins: e.logins, passkeys: e.passkeys, notes: e.notes, leftOut: e.leftOut };
    } catch (e) {
      setError(errorText(e));
      return undefined;
    }
  }, []);

  const send = () => {
    setError(undefined);
    setBusy(true);
    try {
      // Made again here rather than kept from the count, so the JSON lives only as long as the send.
      const json = getVault().exchangeExport().json;
      answer(onDone, () => KeyloAutofill?.exportSend?.(json));
    } catch (e) {
      setBusy(false);
      setError(errorText(e));
    }
  };

  const total = counts ? counts.logins + counts.passkeys + counts.notes : 0;
  const note = counts && leftOutText(counts.leftOut);
  return (
    <View style={{ padding: 16, gap: 12 }}>
      {counts && (
        <Text style={[styles.body, { color: t.text, textAlign: 'left' }]}>
          {total === 0 ? 'Keylo has no logins, passkeys or notes to send.' : `${request.appLabel} gets a copy of ${exportSummary(counts)}. They stay in Keylo too.`}
        </Text>
      )}
      {note && <Text style={[styles.body, { color: t.muted, textAlign: 'left' }]}>{note}</Text>}
      {error && <Text style={[styles.body, { color: t.danger }]}>{error}</Text>}
      {total > 0 && <Button title={`Send to ${request.appLabel}`} icon="fingerprint" busy={busy} onPress={send} style={{ marginTop: 8 }} />}
      <Button title="Cancel" kind="secondary" onPress={onCancel} />
    </View>
  );
}

/** Signs in with the passkey the person picked in Android's sheet: nothing to choose, so it answers at once. */
function UsePasskey({ request, onDone }: { request: AutofillRequest; onDone: () => void }) {
  const t = useTheme();
  const [error, setError] = useState<string>();
  const site = useMemo(() => passkeySite(request)?.rpId, [request]);
  const trust = usePasskeyTrust(request, site);
  const signed = useRef(false);
  useEffect(() => {
    if (trust.status !== 'trusted' || signed.current) return;
    signed.current = true;
    try {
      if (!request.name) throw new Error('Choose a passkey in the list first.');
      const reply = getVault().passkeyGet(request.name, request.passkeyRequest ?? '', trust.caller());
      answer(onDone, () => KeyloAutofill?.passkeySigned(reply));
    } catch (e) {
      setError(errorText(e));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trust.status]);
  if (!error && trust.status === 'ask' && site) {
    return <ConfirmApp request={request} site={site} onYes={trust.confirm} onNo={() => answer(onDone, () => KeyloAutofill?.passkeyFailed(`Keylo can’t confirm this app belongs to ${site}.`))} />;
  }
  return error ? <Failed message={error} onDone={onDone} /> : (
    <View style={styles.center}>
      <ActivityIndicator color={t.accent} size="large" />
    </View>
  );
}

function Failed({ message, onDone }: { message: string; onDone: () => void }) {
  const t = useTheme();
  return (
    <View style={styles.center}>
      <Text style={[styles.body, { color: t.danger }]}>{message}</Text>
      <Button title="Close" kind="secondary" onPress={() => answer(onDone, () => KeyloAutofill?.passkeyFailed(message))} />
    </View>
  );
}

/** Names for people: “GitHub” or “GitHub and Work GitHub”, or “3 logins”. */
function loginNames(list: SecretSummary[]): string {
  if (list.length === 1) return `“${list[0].title}”`;
  if (list.length === 2) return `“${list[0].title}” and “${list[1].title}”`;
  return `${list.length} logins`;
}

/**
 * After a sign-in: keep the login. When Keylo already has a login for this site and username with
 * another password, the password goes into it (the old one to its password history), as the desktop
 * and the browser extension do; a new login is the other choice. The same password: nothing to do.
 */
function SaveLogin({ request, onDone }: { request: AutofillRequest; onDone: () => void }) {
  const t = useTheme();
  const [title, setTitle] = useState(asking(request));
  const [username, setUsername] = useState(request.username ?? '');
  const [folder, setFolder] = useState('');
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  // The site's address, with http kept for a page on your own network (a router).
  const site = request.pageAddress ?? request.webDomain ?? undefined;
  const offer = useMemo<AutofillSaveOffer | undefined>(() => {
    try {
      return getVault().autofillSaveOffer(request.username ?? undefined, request.password ?? '', site, request.packageName, request.appCert ?? undefined);
    } catch {
      return undefined;
    }
  }, [request, site]);
  const [newLogin, setNewLogin] = useState(false);
  const [target, setTarget] = useState<string | undefined>(() => offer?.logins[0]?.name);

  const finish = () => {
    refreshAutofillIndex();
    vaultChangedElsewhere();
    onDone();
  };

  const save = () => {
    if (busy) return;
    setError(undefined);
    setBusy(true);
    try {
      getVault().autofillSave(title, username || undefined, request.password ?? '', site, request.packageName, request.appCert ?? undefined, folder || undefined);
      finish();
    } catch (e) {
      setBusy(false);
      setError(errorText(e));
    }
  };

  const update = () => {
    if (busy || !target) return;
    setError(undefined);
    setBusy(true);
    try {
      getVault().autofillUpdate(target, request.username ?? undefined, request.password ?? '', site, request.packageName, request.appCert ?? undefined);
      finish();
    } catch (e) {
      setBusy(false);
      setError(errorText(e));
    }
  };

  if (offer?.kind === 'same' && offer.same) {
    return (
      <View style={{ padding: 16, gap: 12 }}>
        <Text style={[styles.body, { color: t.text, textAlign: 'left' }]}>
          This password is already saved in “{offer.same.title}”. Nothing to change.
        </Text>
        <Button title="Done" onPress={onDone} />
      </View>
    );
  }

  if (offer?.kind === 'update' && offer.logins.length > 0 && !newLogin) {
    const several = offer.logins.length > 1;
    const chosen = offer.logins.find((l) => l.name === target) ?? offer.logins[0];
    return (
      <View style={{ flex: 1, padding: 16, gap: 10 }}>
        <Text style={[styles.body, { color: t.text, textAlign: 'left' }]}>
          {several
            ? `You have ${loginNames(offer.logins)} for ${request.username ? request.username : 'this site'} here, with another password. Choose the one to update.`
            : `You have “${chosen.title}” for ${request.username ? request.username : 'this site'} here, with another password.`}
        </Text>
        {several && offer.logins.map((l) => {
          const on = l.name === chosen.name;
          return (
            <Pressable key={l.name} accessibilityRole="radio" accessibilityState={{ checked: on }} onPress={() => setTarget(l.name)}
              style={({ pressed }) => [styles.choice, { borderColor: on ? t.accent : t.border, backgroundColor: pressed ? t.accentSoft : t.surface }]}>
              <SecretIcon icon={l.icon} color={l.color} />
              <View style={{ flex: 1 }}>
                <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>{l.title}</Text>
                <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>{[l.username, l.folder].filter(Boolean).join('  ·  ')}</Text>
              </View>
              {on && <Icon name="check" size={20} color={t.accent} />}
            </Pressable>
          );
        })}
        <Text style={[styles.body, { color: t.muted, textAlign: 'left' }]}>
          The new password goes into {several ? 'it' : `“${chosen.title}”`}. The old one stays in its password history.
        </Text>
        {error && <Text style={[styles.body, { color: t.danger }]}>{error}</Text>}
        <Button title="Update password" icon="check" busy={busy} onPress={update} style={{ marginTop: 8 }} testID="autofill-update" />
        <Button title="Save as a new login" kind="secondary" onPress={() => setNewLogin(true)} testID="autofill-save-new" />
      </View>
    );
  }

  const input = [styles.input, { color: t.text, backgroundColor: t.surface, borderColor: t.border }];
  return (
    <View style={{ padding: 16, gap: 8 }}>
      <Text style={[styles.label, { color: t.muted }]}>Name</Text>
      <TextInput style={input} value={title} onChangeText={setTitle} importantForAutofill="no" autoCorrect={false} />
      <Text style={[styles.label, { color: t.muted }]}>Username</Text>
      <TextInput style={input} value={username} onChangeText={setUsername} autoCapitalize="none" autoCorrect={false} spellCheck={false}
        keyboardType={Platform.OS === 'android' ? 'visible-password' : 'default'} importantForAutofill="no" />
      <Text style={[styles.label, { color: t.muted }]}>Folder</Text>
      <FolderField value={folder} onChange={setFolder} />
      <Text style={[styles.body, { color: t.muted }]}>The password you just used is saved too. It stays on this device, and syncs if you sync.</Text>
      {error && <Text style={[styles.body, { color: t.danger }]}>{error}</Text>}
      <Button title={newLogin ? 'Save as a new login' : 'Save'} busy={busy} onPress={save} style={{ marginTop: 8 }} />
      {newLogin && <Button title="Back" kind="secondary" onPress={() => setNewLogin(false)} />}
    </View>
  );
}

/**
 * A one-time code field (a sign-in's second step): the logins for this site that have a code. The
 * code is made only once the person picks one and has confirmed it's them.
 */
function PickCode({ request, onFilled }: { request: AutofillRequest; onFilled: () => void }) {
  const t = useTheme();
  const [query, setQuery] = useState('');
  const [error, setError] = useState<string>();
  const matches = useMemo<SecretSummary[]>(() => {
    try {
      return getVault().autofillMatches(request.webDomain ?? undefined, request.packageName, request.appCert ?? undefined)
        .filter((m) => !isPossible(m) && m.summary.hasTotp).map((m) => m.summary);
    } catch (e) {
      setError(errorText(e));
      return [];
    }
  }, [request]);
  const results = useMemo<SecretSummary[]>(() => {
    if (!query.trim()) return [];
    try {
      return getVault().autofillSearch(query.trim()).filter((s) => s.hasTotp).slice(0, 40);
    } catch {
      return [];
    }
  }, [query]);

  const pick = async (s: SecretSummary) => {
    setError(undefined);
    if (!confirmedRecently()) {
      const auth = await authenticate(`Fill a code in ${asking(request)}`);
      if (!auth.ok) {
        if (!auth.canceled) setError(auth.message);
        return;
      }
      confirmedAt = Date.now();
    }
    try {
      const code = getVault().autofillCode(s.name);
      KeyloAutofill?.fillCode?.(s.title, code.code);
      onFilled();
    } catch (e) {
      setError(errorText(e));
    }
  };

  // The person tapped a login's code under the field: fill it straight away.
  const direct = useRef(request.name ?? undefined);
  useEffect(() => {
    const name = direct.current;
    direct.current = undefined;
    if (!name) return;
    const target = matches.find((m) => m.name.toLowerCase() === name.toLowerCase());
    if (target) void pick(target);
    else setError('That login isn’t here any more, or has no code. Choose another.');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const searching = !!query.trim();
  const list = searching ? results : matches;
  return (
    <View style={{ flex: 1 }}>
      <View style={[styles.search, { backgroundColor: t.surface, borderColor: t.border }]}>
        <Icon name="search" size={18} color={t.muted} />
        <TextInput value={query} onChangeText={setQuery} placeholder="Search logins with a code" placeholderTextColor={t.muted}
          autoCapitalize="none" autoCorrect={false} style={{ flex: 1, color: t.text, fontSize: 16, paddingVertical: 0 }}
          importantForAutofill="no" accessibilityLabel="Search logins with a code" />
      </View>
      {error && <Text style={[styles.body, { color: t.danger, marginHorizontal: 16 }]}>{error}</Text>}
      <Text style={[styles.group, { color: t.muted }]}>
        {searching ? 'RESULTS' : matches.length ? `CODES FOR ${asking(request).toUpperCase()}` : 'NO LOGIN WITH A CODE FOR THIS'}
      </Text>
      <FlatList
        data={list}
        keyExtractor={(s) => s.name}
        keyboardShouldPersistTaps="handled"
        ItemSeparatorComponent={() => <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: t.border, marginLeft: 70 }} />}
        renderItem={({ item: s }) => (
          <Pressable accessibilityRole="button" accessibilityLabel={`Fill the code for ${s.title}`} onPress={() => void pick(s)}
            style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.accentSoft : t.surface }]}>
            <SecretIcon icon={s.icon} color={s.color} />
            <View style={{ flex: 1 }}>
              <Text style={[styles.rowTitle, { color: t.text }]} numberOfLines={1}>{s.title}</Text>
              <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={1}>{[s.username, s.folder].filter(Boolean).join('  ·  ')}</Text>
            </View>
          </Pressable>
        )}
        ListEmptyComponent={
          <Text style={[styles.body, { color: t.muted, marginHorizontal: 16 }]}>
            {searching ? 'No login with a code matches.' : 'Search for the login whose code to fill.'}
          </Text>
        }
      />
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
  choice: { flexDirection: 'row', alignItems: 'center', gap: 12, padding: 12, borderRadius: 12, borderWidth: 1 },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, paddingVertical: 12, fontSize: 16 },
});
