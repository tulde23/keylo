/**
 * Activity: what happened on this phone, newest first (its own audit log: every change to the vault,
 * names only), and with sync, on your other devices too (All devices: what they shared,
 * as the last sync read it; see keylo-core sync/activity.rs). Alerts about the other devices show on
 * top: a burst of reads, or reads at hours that device doesn't usually use. At the bottom, with sync,
 * the switch that keeps this phone's activity to itself.
 */
import type { ActivityAlert, ActivityEntry } from 'keylo-rn';
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshControl, ScrollView, SectionList, StyleSheet, Text, View } from 'react-native';

import { errorText, getVault, isLockedError } from '../keylo';
import { useSession } from '../session';
import { useTheme } from '../theme';
import { Group, Icon, Para, Row, Segmented } from '../ui';
import { showAlert } from '../Dialog';
import { useLayout } from '../layout';
import { actorName, folderOf, isYou, parse, WideActivity } from '../WideActivity';
import { useDeviceWords } from '../deviceWords';

/** A field's id as words: "address_line1" → "Address line 1", "cvv" → "CVV". Keylo's own fields (_…) aren't shown. */
const ACRONYMS = new Set(['cvv', 'ssn', 'url', 'pin', 'id', 'api', 'ip', 'otp', 'puk', 'iban', 'bic', 'ssh']);
const fieldWords = (id: string) => {
  const w = id.replace(/_/g, ' ').replace(/([a-z])(\d)/gi, '$1 $2').trim()
    .split(' ').map((x) => (ACRONYMS.has(x.toLowerCase()) ? x.toUpperCase() : x)).join(' ');
  return w.charAt(0).toUpperCase() + w.slice(1);
};

/** One entry as a sentence ("You added personal/home") and a second line (fields, time, device). */
export function sentence(entry: ActivityEntry): { line: string; sub: string[] } {
  const x = parse(entry);
  const who = isYou(x.actor) ? 'You' : actorName(x.actor).replace(/^./, (c) => c.toUpperCase());
  const names = x.subjects.map((n) => folderOf(n) ?? n);
  const more = x.count && x.count > names.length ? ` and ${x.count - names.length} more` : '';
  const verb = x.verb === x.op ? x.op : x.verb.charAt(0).toLowerCase() + x.verb.slice(1);
  const line = `${who} ${verb}${names.length ? ` ${names.join(', ')}` : ''}${more}`;
  const fields = x.fields.filter((f) => !f.startsWith('_')).map(fieldWords);
  return { line, sub: fields.length ? [fields.join(', ')] : [] };
}

type Where = 'phone' | 'all';

/** How many entries the screen loads. */
const LIMIT = 500;

function day(time: string): string {
  const d = new Date(time);
  if (Number.isNaN(d.getTime())) return 'Earlier';
  const today = new Date();
  const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
  if (d.toDateString() === today.toDateString()) return 'Today';
  if (d.toDateString() === yesterday.toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' });
}

function clock(time: string): string {
  const d = new Date(time);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}

export default function ActivityScreen() {
  const t = useTheme();
  const session = useSession();
  const vault = getVault();
  const { wide } = useLayout();
  const words = useDeviceWords();
  const syncing = useMemo(() => {
    try {
      return !!vault.syncStatus();
    } catch {
      return false;
    }
  }, [vault]);
  const [where, setWhere] = useState<Where>('all');
  const [shared, setShared] = useState(false);
  const [entries, setEntries] = useState<ActivityEntry[]>([]);
  const [alerts, setAlerts] = useState<ActivityAlert[]>([]);
  const [localOnly, setLocalOnly] = useState(() => vault.activityLocalOnly());
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string>();

  const load = useCallback(() => {
    try {
      const has = syncing && vault.hasSharedActivity();
      setShared(has);
      setEntries(vault.activity(LIMIT, has && where === 'all'));
      setAlerts(has ? vault.activityAlerts() : []);
      setError(undefined);
    } catch (e) {
      if (isLockedError(e)) session.lock();
      else setError(errorText(e));
    }
  }, [vault, syncing, where, session]);

  useEffect(load, [load]);

  const refresh = () => {
    setRefreshing(true);
    load();
    setRefreshing(false);
  };

  const sections = useMemo(() => {
    const out: { title: string; data: ActivityEntry[] }[] = [];
    for (const e of entries) {
      const title = day(e.time);
      const last = out[out.length - 1];
      if (last && last.title === title) last.data.push(e);
      else out.push({ title, data: [e] });
    }
    return out;
  }, [entries]);

  const toggleLocalOnly = () => {
    const next = !localOnly;
    try {
      vault.setActivityLocalOnly(next);
      setLocalOnly(next);
      if (next) showAlert('Activity', `Your other devices won’t see what happens on this ${words.device}. What it already shared is taken out of the sync folder at the next sync.`);
    } catch (e) {
      showAlert('Activity', errorText(e));
    }
  };

  const header = (
    <View style={styles.header}>
      {shared && (
        <Segmented<Where>
          value={where}
          onChange={setWhere}
          options={[{ value: 'phone', label: `This ${words.device}` }, { value: 'all', label: 'All devices' }]}
        />
      )}
      {alerts.map((a) => (
        <View key={`${a.device}-${a.kind}`} style={[styles.alert, { backgroundColor: t.surface, borderColor: t.danger }]} testID="activity-alert">
          <Icon name="warning" size={18} color={t.danger} />
          <Text style={{ flex: 1, color: t.text, fontSize: 14, lineHeight: 19 }}>{a.message}</Text>
        </View>
      ))}
      {error && <Para danger>{error}</Para>}
    </View>
  );

  const footer = syncing ? (
    <View style={{ marginTop: 24 }}>
      <Group
        title="SHARING"
        footer={localOnly
          ? `Your other devices don’t see what happens on this ${words.device}. It still shows theirs.`
          : `When you sync, your other devices see this ${words.device}’s activity under All devices, encrypted so only your devices can read it.`}
      >
        <Row first icon="shield" label={`Keep activity on this ${words.device}`} checked={localOnly} onPress={toggleLocalOnly} testID="activity-local-only" />
      </Group>
    </View>
  ) : null;

  if (wide) {
    return (
      <ScrollView style={{ backgroundColor: 'transparent' }} contentContainerStyle={styles.wide}
        refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} />}>
        <WideActivity entries={entries} alerts={alerts} shared={shared} where={where} onWhere={setWhere} onRefresh={refresh} error={error} footer={footer} />
      </ScrollView>
    );
  }

  return (
    <SectionList
      style={{ backgroundColor: 'transparent' }}
      contentContainerStyle={styles.content}
      contentInsetAdjustmentBehavior="automatic"
      sections={sections}
      keyExtractor={(e, i) => `${e.time}-${i}`}
      refreshControl={<RefreshControl refreshing={refreshing} onRefresh={refresh} />}
      ListHeaderComponent={header}
      ListFooterComponent={footer}
      ListEmptyComponent={!error ? <Para>Nothing yet. Each time you add, change or delete a secret, it shows here.</Para> : null}
      stickySectionHeadersEnabled={false}
      renderSectionHeader={({ section }) => <Text style={[styles.day, { color: t.muted }]}>{section.title}</Text>}
      renderItem={({ item, index, section }) => {
        const { line, sub } = sentence(item);
        const from = item.device ? `${item.device}${item.deviceRemoved ? ' (removed)' : ''}` : undefined;
        return (
        <View
          style={[styles.row, { backgroundColor: t.surface, borderColor: t.border },
            index === 0 && styles.top, index === section.data.length - 1 && styles.bottom, index > 0 && { borderTopWidth: StyleSheet.hairlineWidth }]}
          testID="activity-row"
        >
          <Icon name={item.kind === 'change' ? 'edit' : 'key'} size={18} color={t.muted} />
          <View style={{ flex: 1, gap: 2 }}>
            <Text style={{ color: t.text, fontSize: 15 }} numberOfLines={3}>{line}</Text>
            <Text style={{ color: t.muted, fontSize: 13 }} numberOfLines={2}>
              {[clock(item.time), ...sub, from].filter(Boolean).join(' · ')}
            </Text>
          </View>
        </View>
        );
      }}
    />
  );
}

const styles = StyleSheet.create({
  content: { padding: 16, paddingBottom: 48 },
  wide: { padding: 24, paddingBottom: 48 },
  header: { gap: 12, marginBottom: 8 },
  alert: { flexDirection: 'row', gap: 10, alignItems: 'flex-start', padding: 12, borderRadius: 12, borderWidth: 1 },
  day: { fontSize: 13, marginLeft: 16, marginTop: 16, marginBottom: 6 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 16, paddingVertical: 10, borderLeftWidth: StyleSheet.hairlineWidth, borderRightWidth: StyleSheet.hairlineWidth },
  top: { borderTopLeftRadius: 14, borderTopRightRadius: 14, borderTopWidth: StyleSheet.hairlineWidth },
  bottom: { borderBottomLeftRadius: 14, borderBottomRightRadius: 14, borderBottomWidth: StyleSheet.hairlineWidth },
});
