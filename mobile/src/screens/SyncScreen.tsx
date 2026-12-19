/**
 * Settings → Sync: syncing this device with your other devices, through a folder in Google Drive or
 * iCloud Drive. Optional: Keylo works without it.
 *
 * Not set up: join devices that already sync (scan the QR code or enter the code another
 * device shows, choose the same folder), or start syncing here (choose an empty folder), so someone
 * with only phones can sync. Joined: waiting until a device that already syncs approves this one.
 * Set up: how the last sync went, Sync now, the mass-deletion guard's review, looser rules held for
 * review, the devices (approve or turn down one asking to join, remove one), a join code and QR code
 * to add a device, the backup password, and stopping. While a code is showing, or this device waits
 * for approval, the screen checks the folder every few seconds, and asks to approve a device that joins.
 */
import { CameraView, useCameraPermissions } from 'expo-camera';
import { useIsFocused, useNavigation, useRoute, type RouteProp } from '@react-navigation/native';
import type { NativeStackNavigationProp } from '@react-navigation/native-stack';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ActivityIndicator, Linking, Modal, Platform, Pressable, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { useSafeAreaInsets } from 'react-native-safe-area-context';
import { syncCodeFromText, type SyncDevice, type SyncPendingDeletions, type SyncReport } from 'keylo-rn';

import { authenticate, copySecret, errorText, getVault } from '../keylo';
import type { Routes } from '../navigation';
import { useSession } from '../session';
import { DRIVE_NOT_CONFIGURED, driveConfigured } from '../sync/config';
import { browseDrive, DriveApi, DriveError, type DriveLocation } from '../sync/drive';
import * as engine from '../sync/engine';
import { pickFilesFolder } from '../sync/files';
import { useTheme, type Theme } from '../theme';
import { Button, Icon } from '../ui';
import { showAlert } from '../Dialog';
import { heldCount } from './HeldChangesScreen';
import { JoinQr } from '../JoinQr';
import { deviceWords } from '../deviceWords';

// --------------------------------------------------------------------------- small pieces

/** How often the screen looks at the folder while it waits on another device. */
const CHECK_EVERY_MS = 4_000;

function Card({ title, footer, children }: { title?: string; footer?: string; children: React.ReactNode }) {
  const t = useTheme();
  return (
    <View style={{ gap: 6 }}>
      {title && <Text style={[styles.groupTitle, { color: t.muted }]}>{title}</Text>}
      <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>{children}</View>
      {footer && <Text style={[styles.footer, { color: t.muted }]}>{footer}</Text>}
    </View>
  );
}

function Row({ label, value, first, onPress }: { label: string; value?: string; first?: boolean; onPress?: () => void }) {
  const t = useTheme();
  return (
    <Pressable
      disabled={!onPress}
      onPress={onPress}
      style={({ pressed }) => [styles.row, !first && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }]}
    >
      <Text style={{ color: t.text, fontSize: 16, marginRight: 12 }}>{label}</Text>
      <Text style={{ flex: 1, textAlign: 'right', color: onPress ? t.accent : t.muted, fontSize: 15 }} numberOfLines={2}>
        {value}
      </Text>
    </Pressable>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  const t = useTheme();
  return (
    <View style={{ flexDirection: 'row', gap: 12, padding: 14 }}>
      <View style={[styles.stepDot, { backgroundColor: t.accentSoft }]}>
        <Text style={{ color: t.accent, fontWeight: '700' }}>{n}</Text>
      </View>
      <View style={{ flex: 1, gap: 4 }}>
        <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }}>{title}</Text>
        {children}
      </View>
    </View>
  );
}

function Para({ children, t, small }: { children: React.ReactNode; t: Theme; small?: boolean }) {
  return <Text style={{ color: t.muted, fontSize: small ? 13 : 15, lineHeight: small ? 18 : 21 }}>{children}</Text>;
}

function Notice({ text, kind = 'info' }: { text: string; kind?: 'info' | 'danger' }) {
  const t = useTheme();
  const color = kind === 'danger' ? t.danger : t.muted;
  return <Text style={{ color, fontSize: 14, lineHeight: 20, marginHorizontal: 4 }}>{text}</Text>;
}

function ago(ms: number): string {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 45) return 'just now';
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} hour${h === 1 ? '' : 's'} ago`;
  const d = Math.round(h / 24);
  return `${d} day${d === 1 ? '' : 's'} ago`;
}

const DEFAULT_NAME = Platform.OS === 'ios' ? (Platform.isPad ? 'iPad' : 'iPhone') : 'Android phone';
/** What this device is, in a sentence ("approve this phone"). */
const THIS_KIND = deviceWords().device;
/** The cloud drives this device can reach: Android only Google Drive; iOS whatever the Files app shows. */
const DRIVES = Platform.OS === 'ios' ? 'iCloud Drive or Google Drive' : 'Google Drive';

function day(ms: number): string {
  return new Date(ms).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

/** A device's line in the list: where it stands, and when it last synced. */
function deviceLine(d: SyncDevice): string {
  if (d.standing === 'waiting') return d.thisDevice ? 'Waiting for approval' : 'Asks to join';
  if (d.standing === 'removed') return 'Removed';
  const when = Number(d.syncedAtMs);
  const parts = [d.platform, d.stale ? `hasn't synced since ${day(when)}` : ago(when)].filter(Boolean);
  return parts.join(', ');
}

// --------------------------------------------------------------------------- the screen

export default function SyncScreen() {
  const t = useTheme();
  const session = useSession();
  const route = useRoute<RouteProp<Routes, 'Sync'>>();
  const [state, setState] = useState(() => engine.syncState());
  const [, tickClock] = useState(0);

  const reload = useCallback(() => setState(engine.syncState()), []);
  useEffect(() => engine.onSynced(() => reload()), [reload]);
  useEffect(() => {
    const i = setInterval(() => tickClock((n) => n + 1), 30_000);
    return () => clearInterval(i);
  }, []);

  return (
    <ScrollView style={{ backgroundColor: 'transparent' }} contentInsetAdjustmentBehavior="automatic" automaticallyAdjustKeyboardInsets contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
      {state.status ? (
        <Synced state={state} reload={reload} changed={session.changed} />
      ) : (
        <SetUp initialCode={route.params?.code} onJoined={() => { reload(); session.changed(); }} />
      )}
    </ScrollView>
  );
}

// --------------------------------------------------------------------------- not set up

/** How this device starts syncing: join devices that already sync, or be the first one. */
type Mode = 'join' | 'start';

function Choice({ title, detail, selected, first, onPress, testID }: { title: string; detail: string; selected: boolean; first?: boolean; onPress: () => void; testID?: string }) {
  const t = useTheme();
  return (
    <Pressable
      onPress={onPress}
      accessibilityRole="radio"
      accessibilityState={{ selected }}
      testID={testID}
      style={({ pressed }) => [
        { flexDirection: 'row', alignItems: 'center', gap: 12, padding: 14 },
        !first && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border },
        pressed && { backgroundColor: t.accentSoft },
      ]}
    >
      <View style={{ flex: 1, gap: 2 }}>
        <Text style={{ color: t.text, fontSize: 16, fontWeight: '600' }}>{title}</Text>
        <Para t={t} small>{detail}</Para>
      </View>
      <View style={[styles.radio, { borderColor: selected ? t.accent : t.border }]}>{selected && <View style={[styles.radioDot, { backgroundColor: t.accent }]} />}</View>
    </Pressable>
  );
}

function SetUp({ initialCode, onJoined }: { initialCode?: string; onJoined: () => void }) {
  const t = useTheme();
  const [mode, setMode] = useState<Mode | undefined>(initialCode ? 'join' : undefined);
  const [code, setCode] = useState(initialCode ?? '');
  const [codeError, setCodeError] = useState<string>();
  const [loc, setLoc] = useState<engine.SyncLocation>();
  const [name, setName] = useState(DEFAULT_NAME);
  const [scanning, setScanning] = useState(false);
  const [browsing, setBrowsing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [folderNote, setFolderNote] = useState<string>();

  useEffect(() => {
    if (initialCode) {
      setCode(initialCode);
      setMode('join');
    }
  }, [initialCode]);

  const validCode = (() => {
    try {
      return code.trim() ? syncCodeFromText(code) : undefined;
    } catch {
      return undefined;
    }
  })();

  const checkCode = () => {
    if (!code.trim()) return setCodeError(undefined);
    try {
      syncCodeFromText(code);
      setCodeError(undefined);
    } catch (e) {
      setCodeError(errorText(e));
    }
  };

  const choose = (m: Mode) => {
    setMode(m);
    setError(undefined);
  };

  const chooseFolder = async () => {
    setError(undefined);
    setFolderNote(undefined);
    if (Platform.OS === 'ios') {
      try {
        setLoc(await pickFilesFolder());
      } catch (e) {
        if ((e as { code?: string }).code !== 'E_SYNC_CANCELED') setError(errorText(e));
      }
      return;
    }
    if (!driveConfigured()) {
      setFolderNote(DRIVE_NOT_CONFIGURED);
      return;
    }
    setBrowsing(true);
  };

  const ready = mode === 'start' ? !!loc : !!validCode && !!loc;

  const go = async () => {
    if (!ready || !loc) return;
    setBusy(true);
    setError(undefined);
    try {
      const deviceName = name.trim() || DEFAULT_NAME;
      if (mode === 'start') await engine.create(loc, deviceName);
      else await engine.join(loc, validCode!, deviceName);
      onJoined();
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(false);
  };

  const where = Platform.OS === 'ios' ? 'in the Files app' : 'in Google Drive';

  return (
    <>
      <View style={{ gap: 6 }}>
        <Text style={{ color: t.text, fontSize: 22, fontWeight: '700' }}>Sync your devices</Text>
        <Para t={t}>
          Optional: Keylo works on its own. Sync shares your secrets between your phones, tablets and computers, through a folder in {DRIVES}.
          Everything in it is encrypted; only your devices can read it.
        </Para>
      </View>

      <Card title="HOW TO START">
        <Choice
          first
          title="Join my other devices"
          detail="Keylo on another device already syncs."
          selected={mode === 'join'}
          onPress={() => choose('join')}
          testID="sync-mode-join"
        />
        <Choice
          title="Start syncing here"
          detail={`This ${THIS_KIND} is the first. You add your other devices later.`}
          selected={mode === 'start'}
          onPress={() => choose('start')}
          testID="sync-mode-start"
        />
      </Card>

      {mode === 'join' && (
        <>
          <Card>
            <Step n={1} title="On a device that syncs: show a code">
              <Para t={t} small>
                In Keylo, open Settings → Sync → Add a device. It shows a QR code and a code.
              </Para>
              <Para t={t} small>
                This {THIS_KIND} can only reach a folder in {DRIVES}. If your devices sync through a folder somewhere else, this one can't join it.
              </Para>
            </Step>
            <View style={{ height: StyleSheet.hairlineWidth, backgroundColor: t.border }} />
            <Step n={2} title="On this device: enter the code, then choose the folder">
              <Para t={t} small>
                {Platform.OS === 'ios'
                  ? 'Scan the QR code, or type or paste the code. Then pick the same folder in the Files picker. If it\'s in Google Drive, install the Google Drive app first so the folder shows up in Files.'
                  : 'Scan the QR code, or type or paste the code. Then sign in with Google and pick the same folder.'}
              </Para>
            </Step>
          </Card>

          <Card title="JOIN CODE">
            <View style={{ padding: 14, gap: 10 }}>
              <Button title={validCode ? 'Scan again' : 'Scan the QR code'} icon="qr" onPress={() => setScanning(true)} kind={validCode ? 'secondary' : 'primary'} />
              <TextInput
                value={code}
                onChangeText={(v) => {
                  setCode(v);
                  setCodeError(undefined);
                }}
                onBlur={checkCode}
                placeholder="Or type the code: ABCD-EFGH-…"
                placeholderTextColor={t.muted}
                autoCapitalize="characters"
                autoCorrect={false}
                style={[styles.input, { color: t.text, borderColor: t.border, backgroundColor: t.bg }]}
                accessibilityLabel="Join code"
                testID="sync-code"
              />
              {validCode && <Text style={{ color: t.accent, fontSize: 14 }}>✓ Code accepted</Text>}
              {codeError && <Notice text={codeError} kind="danger" />}
            </View>
          </Card>
        </>
      )}

      {mode && (
        <>
          <Card
            title="THE FOLDER"
            footer={
              mode === 'join'
                ? `The folder your other devices sync through, ${where}.`
                : `An empty folder ${where}, for Keylo's sync files. Your other devices join through it later.`
            }
          >
            <Row first label="Folder" value={loc ? engine.locationLabel(loc) : Platform.OS === 'ios' ? 'Choose in Files…' : 'Choose in Google Drive…'} onPress={chooseFolder} />
            {__DEV__ && Platform.OS === 'android' && (
              <Row label="Debug: folder on this device" value="sync-test" onPress={() => setLoc(engine.phoneTestFolder())} />
            )}
          </Card>
          {folderNote && <Notice text={folderNote} />}

          <Card title="THIS DEVICE'S NAME" footer="How your other devices list this device.">
            <TextInput
              value={name}
              onChangeText={setName}
              maxLength={40}
              style={[styles.row, { color: t.text, fontSize: 16 }]}
              accessibilityLabel="This device's name"
            />
          </Card>

          {mode === 'join' ? (
            <Para t={t} small>
              After you join, approve this {THIS_KIND} on the device that showed the code (Settings → Sync). Then secrets already on this device are kept and sent to
              your other devices. If another device has a different secret with the same name, both are kept: this {THIS_KIND}'s gets "(conflict)" added to its name.
            </Para>
          ) : (
            <Para t={t} small>
              Keylo starts syncing in this folder, with this {THIS_KIND} as the first device. To add another device, come back here and tap Add a device.
            </Para>
          )}
          {error && <Notice text={error} kind="danger" />}
          <Button
            title={mode === 'join' ? 'Join' : 'Start syncing'}
            icon="sync"
            onPress={go}
            busy={busy}
            testID={mode === 'join' ? 'sync-join' : 'sync-start'}
            disabled={!ready}
            disabledReason={mode === 'join' && !validCode ? 'Enter the code first.' : !loc ? 'Choose the folder first.' : undefined}
          />
        </>
      )}

      <Scanner
        visible={scanning}
        onClose={() => setScanning(false)}
        onCode={(c) => {
          setCode(c);
          setCodeError(undefined);
          setScanning(false);
        }}
      />
      {browsing && (
        <DriveBrowser
          purpose={mode ?? 'join'}
          onClose={() => setBrowsing(false)}
          onPick={(l) => {
            setLoc(l);
            setBrowsing(false);
          }}
        />
      )}
    </>
  );
}

// --------------------------------------------------------------------------- set up

function Synced({ state, reload, changed }: { state: engine.PhoneSyncState; reload: () => void; changed: () => void }) {
  const t = useTheme();
  const status = state.status!;
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<string>();
  const [report, setReport] = useState<SyncReport>();
  const [review, setReview] = useState<SyncPendingDeletions>();
  const [name, setName] = useState(status.deviceName);
  const [browsing, setBrowsing] = useState(false);
  const [backupPassword, setBackupPassword] = useState<string>();
  const [joinCode, setJoinCode] = useState<string>();
  const nav = useNavigation<NativeStackNavigationProp<Routes>>();
  const session = useSession();
  const held = heldCount();

  useEffect(() => engine.onSynced((r) => r && setReport(r)), []);
  useEffect(() => setName(status.deviceName), [status.deviceName]);
  // Hidden again when you leave or Keylo locks.
  useEffect(() => {
    if (!session.unlocked) {
      setBackupPassword(undefined);
      setJoinCode(undefined);
    }
  }, [session.unlocked]);

  /** The sync backup password, after checking it's you (as on the desktop). */
  const showBackupPassword = async () => {
    const auth = await authenticate('Show the password for copies of deleted secrets');
    if (!auth.ok) {
      if (!auth.canceled) setError(auth.message);
      return;
    }
    try {
      setBackupPassword(getVault().syncBackupPassword());
    } catch (e) {
      setError(errorText(e));
    }
  };

  /** A join code for one more device, after checking it's you (as on the desktop). */
  const showJoinCode = async () => {
    const auth = await authenticate('Show a code to add a device to sync');
    if (!auth.ok) {
      if (!auth.canceled) setError(auth.message);
      return;
    }
    await act('code', async () => setJoinCode(await engine.joinCode()));
  };

  const act = async (what: string, f: () => Promise<unknown>) => {
    setBusy(what);
    setError(undefined);
    try {
      await f();
    } catch (e) {
      setError(errorText(e));
    }
    setBusy(undefined);
    reload();
    changed();
  };

  const last = status.last;
  const blocked = last && !last.ok && last.pendingDeletions != null ? last.pendingDeletions : undefined;
  const lastLine = !last ? 'Not synced yet' : `${last.ok ? 'Synced' : 'Last try failed'} ${ago(Number(last.atMs))}`;

  const reconnect = async () => {
    const loc = state.location;
    if (Platform.OS === 'ios') {
      return act('reconnect', async () => {
        const fresh = await pickFilesFolder();
        engine.reconnect(fresh);
        await engine.syncNow();
      });
    }
    if (loc?.kind === 'google-drive') {
      if (!driveConfigured()) return setError(DRIVE_NOT_CONFIGURED);
      return act('reconnect', async () => {
        await new DriveApi(true).sharedDrives().catch((e) => {
          if (e instanceof DriveError && e.code !== 'E_DRIVE_FAILED') throw e;
        });
        engine.reconnect();
        await engine.syncNow();
      });
    }
    setBrowsing(true);
  };

  const confirmDelete = async (count: number) => {
    const auth = await authenticate(`Delete ${count} secret${count === 1 ? '' : 's'} on every device`);
    if (!auth.ok) {
      if (!auth.canceled) setError(auth.message);
      return;
    }
    await act('delete', async () => {
      await engine.deleteMissing(count);
      setReview(undefined);
    });
  };

  /** Approve, turn down or remove another device: asks, then checks it's you. */
  const approveDevice = (d: SyncDevice) =>
    showAlert(`Approve ${d.name}?`, 'Approve only a device you just set up yourself. It gets all your synced secrets.', [
      { text: 'Approve', onPress: () => void confirmed(`Approve ${d.name}`, 'approve', () => engine.approve(d.id)) },
      { text: 'Cancel', style: 'cancel' },
    ]);

  const turnDown = (d: SyncDevice) =>
    showAlert(`Turn down ${d.name}?`, "It won't sync. To try again, it needs a new code from a device that already syncs.", [
      { text: 'Turn down', style: 'destructive', onPress: () => void confirmed(`Turn down ${d.name}`, 'remove', () => engine.removeDevice(d.id)) },
      { text: 'Cancel', style: 'cancel' },
    ]);

  const removeDevice = (d: SyncDevice) =>
    showAlert(
      `Remove ${d.name}?`,
      `Keylo makes a new key for your synced secrets and gives it only to your other devices. ${d.name} keeps what it already has, but can't read anything new.`,
      [
        { text: 'Remove', style: 'destructive', onPress: () => void confirmed(`Remove ${d.name} from sync`, 'remove', () => engine.removeDevice(d.id)) },
        { text: 'Cancel', style: 'cancel' },
      ],
    );

  const confirmed = async (reason: string, what: string, f: () => Promise<SyncReport>) => {
    const auth = await authenticate(reason);
    if (!auth.ok) {
      if (!auth.canceled) setError(auth.message);
      return;
    }
    await act(what, async () => setReport(await f()));
  };

  const stop = () =>
    showAlert('Stop syncing on this device?', "This device's secrets stay here, and stay on your other devices. Changes stop going between them.", [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Stop syncing', style: 'destructive', onPress: () => void act('leave', engine.leave) },
    ]);

  const waiting = status.standing === 'waiting';
  const removed = status.standing === 'removed';
  const trusted = status.standing === 'trusted';
  const others = status.devices.filter((d) => !d.thisDevice);
  const asking = others.filter((d) => d.standing === 'waiting');
  const focused = useIsFocused();

  // While a code is showing (a device may join any moment), or this device waits for approval,
  // look at the folder every few seconds: the background check runs only every 30 seconds.
  const expecting = trusted && !!joinCode;
  useEffect(() => {
    if (!focused || !(expecting || waiting)) return;
    const timer = setInterval(() => void engine.checkFolder(), CHECK_EVERY_MS);
    return () => clearInterval(timer);
  }, [focused, expecting, waiting]);

  // A device that joined with a code from this one: ask to approve it right away, once each, so
  // nobody has to find the Approve button (or tap Sync now) first. The code is used, so it goes.
  const prompted = useRef(new Set<string>());
  const toApprove = trusted && focused ? asking.find((d) => d.canApprove && !prompted.current.has(d.id)) : undefined;
  useEffect(() => {
    if (!toApprove) return;
    prompted.current.add(toApprove.id);
    if (toApprove.joinedWith !== 'key') setJoinCode(undefined);
    approveDevice(toApprove);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [toApprove?.id]);

  return (
    <>
      <Card title="SYNC">
        <Row first label="Folder" value={state.location ? engine.locationLabel(state.location) : status.location} />
        <Row label="Status" value={waiting ? 'Waiting for approval' : removed ? 'Removed' : lastLine} />
        {last && !waiting && !removed && <View style={{ paddingHorizontal: 16, paddingBottom: 12 }}><Para t={t} small>{last.summary}</Para></View>}
      </Card>

      {waiting && (
        <Card title="WAITING FOR APPROVAL">
          <View style={{ padding: 14, gap: 8 }}>
            <Para t={t}>Waiting for approval. On a device that already syncs, open Settings → Sync and approve this {THIS_KIND}.</Para>
            <Para t={t} small>Nothing syncs until then. This screen updates by itself once it's approved.</Para>
          </View>
        </Card>
      )}
      {removed && (
        <Card title="REMOVED FROM SYNC">
          <View style={{ padding: 14, gap: 8 }}>
            <Para t={t}>
              This {THIS_KIND} was removed on another device. It keeps the secrets it already has, but it gets nothing new and can't send changes.
            </Para>
            <Para t={t} small>To sync again, stop syncing here, then join with a new code from a device that still syncs.</Para>
          </View>
        </Card>
      )}
      {trusted && status.waitingForKey && (
        <Notice text="A device was removed, so your synced secrets have a new key. This device gets it the next time one of your other devices syncs." />
      )}

      {report && report.rolledBack.length > 0 && (
        <Notice
          kind="danger"
          text={`Ignored an older copy of ${report.rolledBack.join(', ')}'s file in the sync folder, so nothing from it was used. This clears up when that device syncs again.`}
        />
      )}
      {report && report.held.length > 0 && held === 0 && (
        <Notice
          text={`Another device loosened the rules for ${report.held.join(', ')}. This device keeps the stricter rules for now.`}
        />
      )}
      {held > 0 && (
        <Card
          title="RULE CHANGES TO REVIEW"
          footer="Another device made some rules looser. This device keeps the stricter rules until you review each change."
        >
          <Row first label="Review" value={held === 1 ? '1 change' : `${held} changes`} onPress={() => nav.navigate('HeldChanges')} />
        </Card>
      )}
      {trusted && report && report.requests > 0 && asking.some((d) => d.canApprove) && (
        <Notice text={report.requests === 1 ? 'A device asks to join. You can approve it below.' : `${report.requests} devices ask to join. You can approve them below.`} />
      )}

      {report && report.moved.length > 0 && (
        <Card title="MOVED ON ANOTHER DEVICE">
          {report.moved.slice(0, 8).map((m, i) => (
            <Row key={m.from} first={i === 0} label={m.from} value={`→ ${m.to}`} />
          ))}
        </Card>
      )}
      {report && report.conflicts.length > 0 && (
        <View style={{ gap: 8 }}>
          <Notice text={`Changed in two places, so both were kept: ${report.conflicts.join(', ')}`} />
          <Button title="Choose which to keep" kind="secondary" icon="merge" onPress={() => nav.navigate('Conflicts')} />
        </View>
      )}

      {state.problem && (
        <View style={{ gap: 8 }}>
          <Notice text={state.problem.message} kind="danger" />
          {(state.problem.signIn || !state.location) && <Button title="Reconnect" kind="secondary" onPress={reconnect} busy={busy === 'reconnect'} />}
        </View>
      )}
      {!state.location && !state.problem && (
        <View style={{ gap: 8 }}>
          <Notice text="Choose the sync folder again to carry on syncing." kind="danger" />
          <Button title="Choose the folder" kind="secondary" onPress={reconnect} busy={busy === 'reconnect'} />
        </View>
      )}

      {blocked != null && (
        <Card title="NOT SYNCED: SECRETS MISSING">
          <View style={{ padding: 14, gap: 10 }}>
            <Para t={t}>
              {blocked === 1 ? '1 secret that was synced is' : `${blocked} secrets that were synced are`} missing on this device, so Keylo didn't sync (that would delete them on every device). If you deleted them, review and
              confirm. If they went missing by mistake, bring them back.
            </Para>
            {review ? (
              <>
                {review.folders.map((f) => (
                  <Text key={f.folder} style={{ color: t.text, fontSize: 14 }}>
                    {f.folder || '(no folder)'}: {f.count} — {f.names.slice(0, 5).join(', ')}
                    {f.names.length > 5 ? '…' : ''}
                  </Text>
                ))}
                <Button title={`Delete ${review.count} on every device`} kind="danger" onPress={() => void confirmDelete(review.count)} busy={busy === 'delete'} />
              </>
            ) : (
              <Button title="Review" kind="secondary" onPress={() => void act('review', async () => setReview(await engine.pendingDeletions()))} busy={busy === 'review'} />
            )}
            <Button title="Restore them" onPress={() => void act('restore', engine.restoreMissing)} busy={busy === 'restore'} />
          </View>
        </Card>
      )}

      {error && <Notice text={error} kind="danger" />}
      <Button title="Sync now" icon="sync" onPress={() => void act('sync', engine.syncNow)} busy={busy === 'sync'} testID="sync-now" />

      {status.devices.length > 0 && (
        <Card
          title="DEVICES"
          footer={trusted && others.some((d) => d.standing === 'trusted') ? 'Tap a device to remove it.' : undefined}
        >
          {status.devices.map((d, i) => (
            <View key={d.id} style={i > 0 ? { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border } : undefined}>
              <Row
                first
                label={d.thisDevice ? `${d.name} (this device)` : d.name}
                value={deviceLine(d)}
                onPress={trusted && !d.thisDevice && d.standing === 'trusted' ? () => removeDevice(d) : undefined}
              />
              {d.rolledBack && (
                <View style={{ paddingHorizontal: 16, paddingBottom: 10 }}>
                  <Text style={{ color: t.danger, fontSize: 13 }}>Its file in the folder is older than one Keylo already read, so it was ignored until it syncs again.</Text>
                </View>
              )}
              {trusted && d.stale && !d.rolledBack && (
                <View style={{ paddingHorizontal: 16, paddingBottom: 10 }}>
                  <Para t={t} small>Not in use any more? Remove it.</Para>
                </View>
              )}
              {trusted && !d.thisDevice && d.standing === 'waiting' && (
                <View style={{ paddingHorizontal: 14, paddingBottom: 14, gap: 8 }}>
                  {d.canApprove ? (
                    <Para t={t} small>
                      {d.joinedWith === 'key'
                        ? 'It synced before devices needed approval. Approve it if it is yours.'
                        : 'It joined with a code from this device. Approve it if you just set it up.'}
                    </Para>
                  ) : (
                    <Para t={t} small>Approve it on the device that showed its code.</Para>
                  )}
                  {d.canApprove && <Button title="Approve" onPress={() => approveDevice(d)} busy={busy === 'approve'} />}
                  <Button title="Turn down" kind="danger" onPress={() => turnDown(d)} busy={busy === 'remove'} />
                </View>
              )}
            </View>
          ))}
        </Card>
      )}

      {trusted && (
        <Card
          title="ADD A DEVICE"
          footer={`The code works for one device, for a day. The device that uses it waits until you approve it here. Anyone with the code still needs your approval.`}
        >
          {joinCode ? (
            <View style={{ padding: 14, gap: 10 }}>
              <Para t={t} small>
                On the other device, open Keylo's sync settings and choose to join. Scan this QR code, or type the code (or copy it here), and choose the same folder:{' '}
                {state.location ? engine.locationLabel(state.location) : status.location}. Keylo asks you here to approve the device as soon as it joins.
              </Para>
              <View style={{ alignItems: 'center', paddingVertical: 4 }}>
                <JoinQr code={joinCode} />
              </View>
              <Text selectable={false} style={[styles.code, { color: t.text }]} accessibilityLabel={`Join code ${joinCode}`} testID="sync-join-code">
                {joinCode}
              </Text>
              <View style={{ flexDirection: 'row', gap: 10 }}>
                <Button title="Copy" icon="copy" kind="secondary" style={{ flex: 1 }} onPress={() => copySecret(joinCode, session.settings.clipboardClearSeconds)} />
                <Button title="Hide" icon="eyeOff" kind="secondary" style={{ flex: 1 }} onPress={() => setJoinCode(undefined)} />
              </View>
            </View>
          ) : (
            <Row first label="Join code" value={busy === 'code' ? 'Making…' : 'Show…'} onPress={() => void showJoinCode()} />
          )}
        </Card>
      )}

      {trusted && (
        <Card
          title="COPIES OF DELETED SECRETS"
          footer="Before sync deletes secrets on every device, Keylo saves a copy of them. This password opens those copies. It's the same on all your devices, and it changes when a device is removed."
        >
          {backupPassword ? (
            <View style={{ padding: 14, gap: 10 }}>
              <Text selectable={false} style={[styles.code, { color: t.text }]} accessibilityLabel={`Password for copies of deleted secrets ${backupPassword}`}>
                {backupPassword}
              </Text>
              <View style={{ flexDirection: 'row', gap: 10 }}>
                <Button
                  title="Copy"
                  icon="copy"
                  kind="secondary"
                  style={{ flex: 1 }}
                  onPress={() => copySecret(backupPassword, session.settings.clipboardClearSeconds)}
                />
                <Button title="Hide" icon="eyeOff" kind="secondary" style={{ flex: 1 }} onPress={() => setBackupPassword(undefined)} />
              </View>
            </View>
          ) : (
            <Row first label="Password" value="Show…" onPress={() => void showBackupPassword()} />
          )}
        </Card>
      )}

      <Card title="THIS DEVICE'S NAME">
        <View style={[styles.row, { gap: 8 }]}>
          <TextInput value={name} onChangeText={setName} maxLength={40} style={{ flex: 1, color: t.text, fontSize: 16 }} accessibilityLabel="This device's name" />
          {name.trim() !== status.deviceName && (
            <Pressable onPress={() => void act('rename', async () => getVault().syncRenameDevice(name.trim()))}>
              <Text style={{ color: t.accent, fontSize: 16, fontWeight: '600' }}>Save</Text>
            </Pressable>
          )}
        </View>
      </Card>

      <Button title="Stop syncing on this device" kind="danger" onPress={stop} busy={busy === 'leave'} />

      {browsing && (
        <DriveBrowser
          onClose={() => setBrowsing(false)}
          onPick={(l) => {
            setBrowsing(false);
            void act('reconnect', async () => {
              engine.reconnect(l);
              await engine.syncNow();
            });
          }}
        />
      )}
    </>
  );
}

// --------------------------------------------------------------------------- scanning the QR code

function Scanner({ visible, onClose, onCode }: { visible: boolean; onClose: () => void; onCode: (code: string) => void }) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const [permission, requestPermission] = useCameraPermissions();
  const [problem, setProblem] = useState<string>();
  const [done, setDone] = useState(false);

  useEffect(() => {
    if (visible) {
      setDone(false);
      setProblem(undefined);
      if (permission && !permission.granted && permission.canAskAgain) void requestPermission();
    }
  }, [visible, permission, requestPermission]);

  return (
    <Modal visible={visible} animationType="slide" onRequestClose={onClose} presentationStyle="fullScreen">
      <View style={{ flex: 1, backgroundColor: '#000' }}>
        {permission?.granted ? (
          <CameraView
            style={StyleSheet.absoluteFill}
            facing="back"
            barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
            onBarcodeScanned={
              done
                ? undefined
                : ({ data }) => {
                    try {
                      const code = syncCodeFromText(data);
                      setDone(true);
                      onCode(code);
                    } catch (e) {
                      setProblem(errorText(e));
                    }
                  }
            }
          />
        ) : (
          <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center', padding: 32, gap: 16 }}>
            <Text style={{ color: '#fff', fontSize: 16, textAlign: 'center' }}>
              {permission && !permission.canAskAgain
                ? "Keylo can't use the camera. Allow it in the device's Settings, or paste the code instead."
                : 'Keylo needs the camera to scan the QR code. It reads only the code.'}
            </Text>
            {permission && permission.canAskAgain && <Button title="Allow the camera" onPress={() => void requestPermission()} />}
            {/* Asked before and refused: only the system's Settings can allow it now. */}
            {permission && !permission.canAskAgain && <Button title="Open Settings" icon="settings" onPress={() => void Linking.openSettings()} testID="sync-scan-settings" />}
          </View>
        )}
        <View style={{ position: 'absolute', left: 16, right: 16, bottom: insets.bottom + 24, gap: 12 }}>
          <Text style={{ color: '#fff', fontSize: 15, textAlign: 'center' }}>
            {problem ?? 'Point the camera at the QR code in Keylo on your computer: Settings → Sync → Add a device.'}
          </Text>
          <Button title="Cancel" kind="secondary" onPress={onClose} style={{ backgroundColor: t.surface }} />
        </View>
      </View>
    </Modal>
  );
}

// --------------------------------------------------------------------------- choosing a Drive folder

interface Level {
  id: string;
  name: string;
  driveId?: string;
}

/** The new folder "Make a folder here" makes: "Keylo", or "Keylo 2"… when that's taken. */
function newFolderName(taken: Level[]): string {
  const names = new Set(taken.map((f) => f.name.toLowerCase()));
  for (let n = 1; ; n++) {
    const name = n === 1 ? 'Keylo' : `Keylo ${n}`;
    if (!names.has(name.toLowerCase())) return name;
  }
}

/** `purpose`: "join" looks for a folder your devices sync through; "start" for one to start in. */
function DriveBrowser({ purpose = 'join', onClose, onPick }: { purpose?: Mode; onClose: () => void; onPick: (loc: DriveLocation) => void }) {
  const t = useTheme();
  const insets = useSafeAreaInsets();
  const [api] = useState(() => new DriveApi(true));
  const [path, setPath] = useState<Level[]>([]);
  const [items, setItems] = useState<Level[]>();
  const [isSyncFolder, setIsSyncFolder] = useState(false);
  const [error, setError] = useState<string>();
  const [making, setMaking] = useState(false);

  const here = path[path.length - 1];

  const makeFolder = async () => {
    if (!here || !items) return;
    setMaking(true);
    setError(undefined);
    try {
      const made = await api.makeFolder(here.id, newFolderName(items));
      setPath([...path, { id: made.id, name: made.name, driveId: here.driveId }]);
    } catch (e) {
      setError(errorText(e));
    }
    setMaking(false);
  };

  useEffect(() => {
    let live = true;
    setItems(undefined);
    setError(undefined);
    (async () => {
      if (!here) {
        // The top: My Drive and the shared drives.
        const drives = await api.sharedDrives().catch(() => []);
        return { folders: [{ id: 'root', name: 'My Drive' }, ...drives.map((d) => ({ id: d.id, name: d.name, driveId: d.id }))], isSyncFolder: false };
      }
      const r = await browseDrive(api, here.id, here.driveId);
      return { folders: r.folders.map((f) => ({ ...f, driveId: here.driveId })), isSyncFolder: r.isSyncFolder };
    })()
      .then((r) => {
        if (!live) return;
        setItems(r.folders);
        setIsSyncFolder(r.isSyncFolder);
      })
      .catch((e) => {
        if (!live) return;
        if (e instanceof DriveError && e.code === 'E_DRIVE_CANCELED') return onClose();
        setError(errorText(e));
        setItems([]);
      });
    return () => {
      live = false;
    };
  }, [api, here, onClose]);

  return (
    <Modal visible animationType="slide" onRequestClose={() => (path.length ? setPath(path.slice(0, -1)) : onClose())} presentationStyle="pageSheet">
      <View style={{ flex: 1, backgroundColor: t.bg, paddingTop: Platform.OS === 'android' ? insets.top + 8 : 16 }}>
        <View style={{ flexDirection: 'row', alignItems: 'center', paddingHorizontal: 16, gap: 12, marginBottom: 8 }}>
          <Pressable onPress={() => (path.length ? setPath(path.slice(0, -1)) : onClose())} hitSlop={10}>
            <Text style={{ color: t.accent, fontSize: 16 }}>{path.length ? '‹ Back' : 'Cancel'}</Text>
          </Pressable>
          <Text style={{ flex: 1, color: t.text, fontSize: 17, fontWeight: '600' }} numberOfLines={1}>
            {here ? here.name : 'Google Drive'}
          </Text>
        </View>
        <ScrollView contentContainerStyle={{ padding: 16, gap: 12, paddingBottom: insets.bottom + 24 }}>
          {error && <Notice text={error} kind="danger" />}
          {!items && !error && <ActivityIndicator color={t.accent} style={{ marginTop: 24 }} />}
          {here && items && purpose === 'join' && (
            <View style={{ gap: 8 }}>
              <Notice
                text={
                  isSyncFolder
                    ? '✓ This folder holds Keylo\'s sync files.'
                    : 'This folder has no Keylo sync files. Pick the folder your other devices sync through (it holds a file named keylo-sync.json).'
                }
              />
              <Button
                title="Use this folder"
                kind={isSyncFolder ? 'primary' : 'secondary'}
                onPress={() => onPick({ kind: 'google-drive', folderId: here.id, name: here.name, driveId: here.driveId })}
                testID="drive-use-folder"
              />
            </View>
          )}
          {here && items && purpose === 'start' && (
            <View style={{ gap: 8 }}>
              {isSyncFolder ? (
                <Notice text="This folder already holds Keylo's sync files. To use it, go back and choose Join my other devices. Or pick another folder." />
              ) : (
                <>
                  <Notice text={items.length ? 'Keylo keeps its sync files in this folder. An empty folder is best.' : 'Keylo keeps its sync files in this folder.'} />
                  <Button
                    title="Use this folder"
                    onPress={() => onPick({ kind: 'google-drive', folderId: here.id, name: here.name, driveId: here.driveId })}
                    testID="drive-use-folder"
                  />
                </>
              )}
              <Button title={`Make a folder here: ${newFolderName(items)}`} icon="add" kind="secondary" onPress={() => void makeFolder()} busy={making} />
            </View>
          )}
          {items && items.length > 0 && (
            <Card>
              {items.map((f, i) => (
                <Pressable
                  key={f.id}
                  onPress={() => setPath([...path, f])}
                  style={({ pressed }) => [styles.row, i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }, pressed && { backgroundColor: t.accentSoft }, { gap: 12 }]}
                >
                  <Icon name="folder" color={t.muted} />
                  <Text style={{ flex: 1, color: t.text, fontSize: 16 }} numberOfLines={1}>
                    {f.name}
                  </Text>
                  <Text style={{ color: t.muted, fontSize: 18 }}>›</Text>
                </Pressable>
              ))}
            </Card>
          )}
          {here && items && items.length === 0 && !error && <Notice text="No folders in here." />}
        </ScrollView>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, gap: 20, paddingBottom: 48 },
  groupTitle: { fontSize: 13, marginLeft: 16 },
  footer: { fontSize: 13, marginHorizontal: 16, lineHeight: 18 },
  card: { borderRadius: 14, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  row: { flexDirection: 'row', alignItems: 'center', paddingHorizontal: 16, minHeight: 50 },
  code: { fontSize: 17, lineHeight: 26, letterSpacing: 0.5, fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace' },
  radio: { width: 22, height: 22, borderRadius: 11, borderWidth: 2, alignItems: 'center', justifyContent: 'center' },
  radioDot: { width: 12, height: 12, borderRadius: 6 },
  stepDot: { width: 28, height: 28, borderRadius: 14, alignItems: 'center', justifyContent: 'center' },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 10, paddingHorizontal: 12, minHeight: 46, fontSize: 15, fontFamily: Platform.OS === 'ios' ? 'Menlo' : 'monospace' },
});
