/**
 * Sync now, beside Settings: an icon in the phone's header, a labelled button in the tablet's top bar
 * (as on the desktop). Shown only when this device syncs. It spins while a sync runs (this one or
 * the background one), shows a check for a moment when it's done, and tells a screen reader what the
 * sync did. A sync that fails says why.
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AccessibilityInfo, ActivityIndicator, Pressable, StyleSheet, View } from 'react-native';

import * as engine from './sync/engine';
import { showAlert } from './Dialog';
import { useTheme } from './theme';
import { Icon, TextButton } from './ui';
import type { SyncReport } from 'keylo-rn';

/** What a sync did, in one sentence (the desktop's words). */
function reportText(r: SyncReport): string {
  if (r.waiting) return 'Waiting for approval. On a device that already syncs, open Settings, then Sync, and approve this one.';
  const n = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;
  const parts = [r.received === 0 ? 'nothing new from other devices' : `${n(r.received, 'change', 'changes')} received`];
  if (r.sent) parts.push(`${n(r.sent, 'change', 'changes')} sent`);
  if (r.conflicts.length) parts.push(`${n(r.conflicts.length, 'conflict copy', 'conflict copies')} kept`);
  if (r.errors.length) parts.push(`${r.errors.length} couldn't be applied`);
  const s = parts.join(', ');
  return `Synced: ${s}.`;
}

function useSync() {
  const syncs = () => { try { const s = engine.syncState(); return !!s.location && !!s.status; } catch { return false; } };
  const [on, setOn] = useState(syncs);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => {
    const off = engine.onSynced(() => setOn(syncs()));
    return () => { off(); clearTimeout(timer.current); };
  }, []);
  const run = useCallback(async () => {
    if (busy) return;
    setBusy(true);
    try {
      const r = await engine.syncNow();
      AccessibilityInfo.announceForAccessibility(reportText(r));
      setDone(true);
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setDone(false), 2000);
    } catch (e) {
      showAlert("Couldn't sync", e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [busy]);
  return { on, busy, done, run };
}

/** The phone's header: an icon button before Settings. */
export function SyncIconButton() {
  const t = useTheme();
  const { on, busy, done, run } = useSync();
  if (!on) return null;
  return (
    <Pressable accessibilityRole="button" accessibilityLabel={busy ? 'Syncing' : 'Sync now'} accessibilityState={{ busy, disabled: busy }}
      disabled={busy} onPress={() => void run()} hitSlop={4} testID="sync-now-top"
      style={({ pressed }) => [styles.icon, { opacity: pressed ? 0.5 : 1 }]}>
      {busy ? <ActivityIndicator size="small" color={t.accent} /> : <Icon name={done ? 'check' : 'sync'} color={done ? t.accent : undefined} />}
    </Pressable>
  );
}

/** The tablet's top bar: Sync, with its label, before Settings. */
export function SyncTextButton() {
  const { on, busy, done, run } = useSync();
  if (!on) return null;
  return (
    <View>
      <TextButton title={busy ? 'Syncing' : done ? 'Synced' : 'Sync'} icon={done ? 'check' : 'sync'} quiet disabled={busy}
        label={busy ? 'Syncing' : 'Sync now'} onPress={() => void run()} testID="top-sync" />
    </View>
  );
}

const styles = StyleSheet.create({
  icon: { minWidth: 44, minHeight: 44, alignItems: 'center', justifyContent: 'center' },
});
