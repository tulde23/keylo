/**
 * Activity on a tablet, laid out as the desktop's Activity page: a toolbar (search, what, when,
 * devices, group by), a summary with uses per day, then the entries in one card, grouped by day,
 * secret or who. A row opens to show the whole entry.
 */
import type { ActivityAlert, ActivityEntry } from 'keylo-rn';
import React, { useMemo, useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';

import { useTheme } from './theme';
import { Icon, IconButton, Segmented, TextButton } from './ui';

type What = 'all' | 'uses' | 'changes';
type Range = '1' | '7' | '30' | 'all';
type Where = 'phone' | 'all';
type GroupBy = 'day' | 'secret' | 'who';

/** The desktop's words for each action (VERBS in app/src/components/ActivityView.tsx). */
const VERBS: Record<string, string> = {
  get: 'Used', fill: 'Filled in', run: 'Ran a command with', call: 'Called an API with',
  'refused run': 'Refused a command with', 'refused call': 'Refused an API call with',
  add: 'Added', update: 'Edited', delete: 'Deleted', move: 'Moved', import: 'Imported', restore: 'Restored',
  'sync-apply': 'Synced', 'policy-update': 'Changed the rules of', 'policy-accept': 'Accepted the rules of',
  'policy-discard': 'Discarded an outside change to', 'policy-sandbox': 'Changed sandbox profiles',
  'folder-create': 'Created folder', 'folder-delete': 'Deleted folder', 'folder-rename': 'Renamed folder',
  'folder-style': 'Restyled folder', 'folder-pin': 'Pinned or unpinned folder', 'folder-description': 'Described folder',
  'folder-policy': 'Changed the rules of folder', 'key-create': 'Created access key', 'key-update': 'Changed access key',
  'key-grant': 'Granted access key', 'key-revoke': 'Revoked access key', settings: 'Changed settings', types: 'Changed types',
  'app-add': 'Added app', 'app-update': 'Changed app', 'app-remove': 'Removed app', 'app-shortcuts': 'Pointed shortcuts back at Keylo for', launch: 'Started',
  'headless-add': 'Added to the headless set', 'headless-remove': 'Removed from the headless set', 'headless-target': 'Headless vault moved to',
};

export interface Entry {
  e: ActivityEntry;
  t: number;
  change: boolean;
  op: string;
  verb: string;
  count?: number;
  subjects: string[];
  fields: string[];
  actor: string;
  agent?: string;
}

/** Splits the core's one-line description ("get (2): a, b [field] — via (key) · agent"). */
export function parse(e: ActivityEntry): Entry {
  let head = e.text;
  let actor = '';
  let agent: string | undefined;
  const dash = head.lastIndexOf(' — ');
  if (dash >= 0) {
    actor = head.slice(dash + 3);
    head = head.slice(0, dash);
    const dot = actor.indexOf(' · ');
    if (dot >= 0) {
      agent = actor.slice(dot + 3);
      actor = actor.slice(0, dot);
    }
  }
  let fields: string[] = [];
  const f = head.match(/ \[([^\]]*)\]$/);
  if (f) {
    // Keylo's own bookkeeping fields (_fields_hash…) aren't anything you changed.
    fields = f[1].split(', ').filter((x) => x && !x.startsWith('_'));
    head = head.slice(0, f.index);
  }
  const colon = head.indexOf(': ');
  let op = (colon >= 0 ? head.slice(0, colon) : head).trim();
  let count: number | undefined;
  const c = op.match(/^(.*) \((\d+)\)$/);
  if (c) {
    op = c[1];
    count = Number(c[2]);
  }
  const what = colon >= 0 ? head.slice(colon + 2).replace(/ \+\d+ more$/, '').split(', ').filter(Boolean) : [];
  const t = new Date(e.time).getTime();
  return {
    e, t: Number.isNaN(t) ? 0 : t, change: e.kind === 'change', op, verb: VERBS[op] ?? op, count,
    subjects: e.secrets.length ? e.secrets : what, fields, actor: actor || 'Unknown', agent,
  };
}

/** You, on this device or another: the app, the phone, the command line as you. */
export const isYou = (actor: string) => /^(you|phone|app|cli)\b/i.test(actor);
/** What the row calls who did it: this phone or tablet's own actions are "you", as on the desktop. */
export const actorName = (actor: string) => (/^phone$/i.test(actor) ? 'you' : actor);
/** "folder work" (a folder the change touched) shows as "work/", as on the desktop. */
export const folderOf = (s: string) => (s.startsWith('folder ') ? `${s.slice(7)}/` : undefined);

function dayLabel(t: number): string {
  const d = new Date(t);
  const today = new Date();
  const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
  if (d.toDateString() === today.toDateString()) return 'Today';
  if (d.toDateString() === yesterday.toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' });
}

export function WideActivity({ entries: raw, alerts, shared, where, onWhere, onRefresh, error, footer }: {
  entries: ActivityEntry[];
  alerts: ActivityAlert[];
  /** Another device shares its activity: offer This phone / All devices. */
  shared: boolean;
  where: Where;
  onWhere: (w: Where) => void;
  onRefresh: () => void;
  error?: string;
  footer?: React.ReactNode;
}) {
  const t = useTheme();
  const [q, setQ] = useState('');
  const [what, setWhat] = useState<What>('all');
  const [range, setRange] = useState<Range>('all');
  const [group, setGroup] = useState<GroupBy>('day');
  const [actor, setActor] = useState('');

  const entries = useMemo(() => raw.map(parse), [raw]);
  const shown = useMemo(() => {
    const since = range === 'all' ? 0 : Date.now() - Number(range) * 86_400_000;
    const needle = q.trim().toLowerCase();
    return entries.filter((x) =>
      x.t >= since
      && (what === 'all' || (what === 'changes') === x.change)
      && (!actor || x.actor === actor)
      && (!needle || [x.e.text, x.verb, x.e.device ?? ''].some((s) => s.toLowerCase().includes(needle))));
  }, [entries, q, what, range, actor]);
  const filtered = q.trim() !== '' || what !== 'all' || range !== 'all' || !!actor;
  const clear = () => { setQ(''); setWhat('all'); setRange('all'); setActor(''); };

  return (
    <View style={{ gap: 14 }}>
      <Text style={{ color: t.muted, fontSize: 14, lineHeight: 20 }}>
        Every use of a secret (by you, by an agent through its access key, or with your approval) and every change to your vault.
      </Text>

      {entries.length > 0 && (
        <View style={styles.toolbar}>
          <View style={[styles.search, { borderColor: t.border, backgroundColor: t.surface }]}>
            <Icon name="search" size={15} color={t.muted} />
            <TextInput value={q} onChangeText={setQ} placeholder="Search secrets, apps, programs…" placeholderTextColor={t.muted}
              autoCapitalize="none" autoCorrect={false} accessibilityLabel="Search activity" testID="activity-search"
              style={{ flex: 1, color: t.text, fontSize: 14, paddingVertical: 0 }} />
            {!!q && <IconButton name="close" label="Clear search" onPress={() => setQ('')} color={t.muted} />}
          </View>
          <Segmented<What> compact label="What" value={what} onChange={setWhat}
            options={[{ value: 'all', label: 'All' }, { value: 'uses', label: 'Uses' }, { value: 'changes', label: 'Changes' }]} />
          <Segmented<Range> compact label="When" value={range} onChange={setRange}
            options={[{ value: '1', label: '24 h' }, { value: '7', label: '7 days' }, { value: '30', label: '30 days' }, { value: 'all', label: 'All' }]} />
          {shared && (
            <Segmented<Where> compact label="Devices" value={where} onChange={onWhere}
              options={[{ value: 'phone', label: 'This device' }, { value: 'all', label: 'All devices' }]} />
          )}
          <View style={{ flex: 1 }} />
          <Text style={{ color: t.muted, fontSize: 12 }}>Group by</Text>
          <Segmented<GroupBy> compact label="Group by" value={group} onChange={setGroup}
            options={[{ value: 'day', label: 'Day' }, { value: 'secret', label: 'Secret' }, { value: 'who', label: 'Who' }]} />
          <IconButton name="sync" label="Refresh" onPress={onRefresh} color={t.muted} testID="activity-refresh" />
        </View>
      )}

      {alerts.map((a) => (
        <View key={`${a.device}-${a.kind}`} style={[styles.banner, { backgroundColor: t.surface, borderColor: t.danger }]} testID="activity-alert">
          <Icon name="warning" size={16} color={t.danger} />
          <Text style={{ flex: 1, color: t.text, fontSize: 14 }}>{a.message}</Text>
          <TextButton title="Show the week" onPress={() => { onWhere('all'); setQ(''); setActor(''); setRange('7'); setGroup('day'); }} />
        </View>
      ))}
      {!!error && <Text style={{ color: t.danger, fontSize: 14 }}>{error}</Text>}

      {entries.length > 0 && <Summary entries={shown} range={range} />}

      {actor !== '' && (
        <View style={[styles.banner, { backgroundColor: t.surface, borderColor: t.border }]}>
          <Icon name="user" size={16} color={t.muted} />
          <Text style={{ flex: 1, color: t.text, fontSize: 14 }}>Showing only <Text style={{ fontWeight: '700' }}>{actorName(actor)}</Text>.</Text>
        </View>
      )}
      {filtered && (
        <View style={{ flexDirection: 'row', alignItems: 'center', gap: 10 }}>
          <Text style={{ color: t.muted, fontSize: 13 }}>{shown.length} of {entries.length} entries match.</Text>
          <Pressable accessibilityRole="button" onPress={clear} testID="activity-clear">
            <Text style={{ color: t.accent, fontSize: 13 }}>Clear filters</Text>
          </Pressable>
        </View>
      )}

      {entries.length === 0 ? (
        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, padding: 18 }]}>
          <Text style={{ color: t.muted, fontSize: 14 }}>Nothing yet. Uses of your secrets and changes to your vault show up here as they happen.</Text>
        </View>
      ) : shown.length === 0 ? (
        <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, padding: 18 }]}>
          <Text style={{ color: t.muted, fontSize: 14 }}>Nothing matches these filters.</Text>
        </View>
      ) : (
        <Timeline entries={shown} group={group} onSecret={setQ} onActor={setActor} />
      )}
      {footer}
    </View>
  );
}

/** Counts, and a bar per day (per hour for the last 24 hours), as at the top of the desktop's page. */
function Summary({ entries, range }: { entries: Entry[]; range: Range }) {
  const t = useTheme();
  const uses = entries.filter((x) => !x.change);
  const secrets = new Set(uses.flatMap((x) => x.subjects)).size;
  const byYou = uses.filter((x) => isYou(x.actor)).length;
  const agents = new Set(uses.filter((x) => !isYou(x.actor)).map((x) => x.actor)).size;
  const hours = range === '1';
  const n = hours ? 24 : range === 'all' ? 30 : Number(range);
  const unit = hours ? 3_600_000 : 86_400_000;
  const now = Date.now();
  const bins = new Array(n).fill(0) as number[];
  for (const x of uses) {
    const i = n - 1 - Math.floor((now - x.t) / unit);
    if (i >= 0 && i < n) bins[i] += 1;
  }
  const max = Math.max(1, ...bins);
  const stat = (value: number, label: string) => (
    <View key={label} style={{ gap: 1 }}>
      <Text style={{ color: t.text, fontSize: 22, fontWeight: '600' }}>{value}</Text>
      <Text style={{ color: t.muted, fontSize: 12 }}>{label}</Text>
    </View>
  );
  return (
    <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border, padding: 16, gap: 14 }]} testID="activity-summary">
      <View style={{ flexDirection: 'row', flexWrap: 'wrap', columnGap: 36, rowGap: 10 }}>
        {stat(uses.length, 'uses')}
        {stat(secrets, 'secrets')}
        {stat(uses.length - byYou, `by ${agents} agent${agents === 1 ? '' : 's'}`)}
        {stat(byYou, 'by you')}
        {stat(entries.length - uses.length, entries.length - uses.length === 1 ? 'change' : 'changes')}
      </View>
      <View style={{ gap: 6 }}>
        <Text style={{ color: t.muted, fontSize: 12 }}>{hours ? 'Uses per hour · last 24 hours' : `Uses per day · last ${n} days`}</Text>
        <View style={[styles.chart, { borderBottomColor: t.border }]}
          accessible accessibilityLabel={`${uses.length} uses in the last ${hours ? '24 hours' : `${n} days`}`}>
          {bins.map((v, i) => (
            <View key={i} style={{ flex: 1, height: v ? Math.max(4, (v / max) * 56) : 0, backgroundColor: t.accent, borderTopLeftRadius: 3, borderTopRightRadius: 3 }} />
          ))}
        </View>
      </View>
    </View>
  );
}

function Timeline({ entries, group, onSecret, onActor }: { entries: Entry[]; group: GroupBy; onSecret: (s: string) => void; onActor: (a: string) => void }) {
  const t = useTheme();
  const buckets = useMemo(() => {
    const out = new Map<string, Entry[]>();
    for (const x of entries) {
      const keys = group === 'day' ? [dayLabel(x.t)] : group === 'who' ? [actorName(x.actor)] : (x.subjects.length ? x.subjects : ['(nothing named)']);
      for (const k of keys) out.set(k, [...(out.get(k) ?? []), x]);
    }
    const list = [...out.entries()].map(([label, list]) => ({ label, entries: list }));
    // Days stay newest first; a secret or who, the busiest first.
    return group === 'day' ? list : list.sort((a, b) => b.entries.length - a.entries.length);
  }, [entries, group]);
  return (
    <View style={[styles.card, { backgroundColor: t.surface, borderColor: t.border }]}>
      {buckets.map((b, i) => (
        <View key={b.label} style={i > 0 && { borderTopWidth: StyleSheet.hairlineWidth, borderTopColor: t.border }}>
          <View style={styles.dayHead}>
            <Text style={{ color: t.text, fontSize: 13, fontWeight: '600' }} numberOfLines={1}>{b.label}</Text>
            <Text style={{ color: t.muted, fontSize: 12 }}>{b.entries.length === 1 ? '1 entry' : `${b.entries.length} entries`}</Text>
          </View>
          {b.entries.map((x, j) => <Row key={`${x.e.time}-${j}`} x={x} showDate={group !== 'day'} onSecret={onSecret} onActor={onActor} />)}
        </View>
      ))}
    </View>
  );
}

function Row({ x, showDate, onSecret, onActor }: { x: Entry; showDate: boolean; onSecret: (s: string) => void; onActor: (a: string) => void }) {
  const t = useTheme();
  const [open, setOpen] = useState(false);
  const d = new Date(x.t);
  const when = showDate
    ? d.toLocaleString([], { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' })
    : d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const you = isYou(x.actor);
  const more = (x.count ?? x.subjects.length) - Math.min(3, x.subjects.length);
  return (
    <View style={{ backgroundColor: open ? t.accentSoft : 'transparent' }}>
      <Pressable accessibilityRole="button" accessibilityState={{ expanded: open }} onPress={() => setOpen(!open)} testID="activity-row"
        style={({ pressed }) => [styles.row, { backgroundColor: pressed ? t.border : 'transparent' }]}>
        <Text style={{ width: showDate ? 110 : 74, color: t.muted, fontSize: 12, fontVariant: ['tabular-nums'] }}>{when}</Text>
        <Pressable accessibilityRole="button" accessibilityLabel={`Show only ${actorName(x.actor)}`} onPress={() => onActor(x.actor)}
          style={[styles.actor, { backgroundColor: t.border }]}>
          <Icon name={you ? 'user' : 'bot'} size={13} color={t.text} />
          <Text style={{ color: t.text, fontSize: 12 }} numberOfLines={1}>{actorName(x.actor)}</Text>
        </Pressable>
        <View style={styles.what}>
          {!!x.agent && <Text style={{ color: t.muted, fontSize: 12 }}>{x.agent}</Text>}
          {!!x.e.device && (
            <View style={styles.inline}>
              <Icon name="laptop" size={12} color={t.muted} />
              <Text style={{ color: t.muted, fontSize: 12 }}>{x.e.device}{x.e.deviceRemoved ? ' (removed)' : ''}</Text>
            </View>
          )}
          {x.change && <Text style={[styles.badge, { color: t.accent, borderColor: t.accent }]}>change</Text>}
          <Text style={{ color: t.muted, fontSize: 13 }}>{x.verb}{x.count != null ? ` ${x.count}` : ''}</Text>
          {x.subjects.slice(0, 3).map((s) => (
            <Pressable key={s} accessibilityRole="button" accessibilityLabel={`Search for ${s}`} onPress={() => onSecret(folderOf(s)?.slice(0, -1) ?? s)}
              style={[styles.secret, { borderColor: t.border }]}>
              <Icon name={folderOf(s) ? 'folder' : 'key'} size={11} color={t.muted} />
              <Text style={{ color: t.text, fontSize: 12, fontFamily: 'monospace' }} numberOfLines={1}>{folderOf(s) ?? s}</Text>
            </Pressable>
          ))}
          {more > 0 && <Text style={{ color: t.muted, fontSize: 12 }}>+{more} more</Text>}
          {x.change && x.fields.length > 0 && (
            <Text style={{ color: t.muted, fontSize: 12 }}>({x.fields.slice(0, 4).join(', ')}{x.fields.length > 4 ? '…' : ''})</Text>
          )}
        </View>
        <Icon name={open ? 'chevronDown' : 'chevronRight'} size={14} color={t.muted} />
      </Pressable>
      {open && (
        <View style={styles.detail}>
          {[
            ['When', d.toLocaleString()],
            ['Who', x.actor],
            ['What', x.verb],
            x.fields.length ? ['Fields', x.fields.join(', ')] : undefined,
            x.subjects.length ? [x.change ? 'What it touched' : 'Secrets', x.subjects.join(', ')] : undefined,
            x.agent ? ['Agent', `${x.agent} (from the programs that asked: a strong hint, not proof)`] : undefined,
            ['Device', x.e.device ? `${x.e.device}${x.e.deviceRemoved ? ' (removed from sync)' : ''}` : 'This device'],
          ].filter((r): r is string[] => !!r).map(([k, v]) => (
            <View key={k} style={{ flexDirection: 'row', gap: 12 }}>
              <Text style={{ width: 120, color: t.muted, fontSize: 13 }}>{k}</Text>
              <Text selectable style={{ flex: 1, color: t.text, fontSize: 13 }}>{v}</Text>
            </View>
          ))}
        </View>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  toolbar: { flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', gap: 8 },
  search: { flexGrow: 1, flexBasis: 260, flexDirection: 'row', alignItems: 'center', gap: 8, height: 36, paddingLeft: 10, borderWidth: 1, borderRadius: 8 },
  banner: { flexDirection: 'row', alignItems: 'center', gap: 10, padding: 12, borderRadius: 10, borderWidth: 1 },
  card: { borderRadius: 10, borderWidth: StyleSheet.hairlineWidth, overflow: 'hidden' },
  chart: { flexDirection: 'row', alignItems: 'flex-end', gap: 2, height: 58, borderBottomWidth: StyleSheet.hairlineWidth },
  dayHead: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'baseline', paddingHorizontal: 16, paddingTop: 10, paddingBottom: 6 },
  row: { flexDirection: 'row', alignItems: 'center', gap: 12, paddingHorizontal: 16, paddingVertical: 8, minHeight: 44 },
  actor: { flexDirection: 'row', alignItems: 'center', gap: 5, maxWidth: 190, paddingHorizontal: 8, paddingVertical: 3, borderRadius: 999 },
  what: { flex: 1, flexDirection: 'row', flexWrap: 'wrap', alignItems: 'center', gap: 6 },
  inline: { flexDirection: 'row', alignItems: 'center', gap: 4 },
  badge: { fontSize: 11, paddingHorizontal: 6, paddingVertical: 1, borderRadius: 5, borderWidth: 1, overflow: 'hidden' },
  secret: { flexDirection: 'row', alignItems: 'center', gap: 4, maxWidth: 280, paddingHorizontal: 7, paddingVertical: 2, borderRadius: 6, borderWidth: 1 },
  detail: { gap: 6, paddingLeft: 102, paddingRight: 16, paddingBottom: 12 },
});
