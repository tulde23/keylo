import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, AlertTriangle, Ban, Bot, ChevronDown, ChevronRight, KeyRound, Laptop, MinusCircle, RefreshCw, Search, ShieldCheck, Terminal, User, X } from "lucide-react";
import InfoTip from "./InfoTip";
import { api, type AccessKey, type ActivityAlert, type AuditProcess, type AuditRow, type McpClient } from "../api";
import type { Run } from "../App";
import UsesChart from "./UsesChart";
import { useToast } from "./ui";

/** Cutting an agent off from the log: revoke its key, or take one secret out of it. */
interface Actions {
  /** The live key behind a use; "revoked" if it's gone; null for your own uses. */
  keyOf: (e: Entry) => AccessKey | "revoked" | null;
  revoke: (k: AccessKey) => Promise<void>;
  drop: (k: AccessKey, secret: string) => Promise<void>;
}

type Who = "all" | "you" | "agents" | "approved";
type What = "all" | "uses" | "changes";
type Range = "1" | "7" | "30" | "all";
type Group = "day" | "secret" | "who" | "program";
type Where = "this" | "all";

/** A log line, with the things people filter and group by worked out once. */
export interface Entry {
  i: number;
  row: AuditRow;
  t: number;
  /** "you", "agent" (its access key), "approved" (an agent, with your approval), or "other" (a
   *  change from a sync, the phone, Keylo itself). */
  kind: "you" | "agent" | "approved" | "other";
  /** A change to the vault rather than a use of a secret. */
  change: boolean;
  /** Who, for people: "You · Keylo app", the key's name, the agent ("Claude Code"), "A tool". */
  actor: string;
  /** The AI agent among the programs that asked, when it adds to the actor (a key's name, you). */
  agent: string | null;
  /** The program that asked: the first process in the chain, without its pid. */
  program: string;
  verb: string;
  /** Changes of the same kind to the same thing, by the same one, within a minute, shown as one row;
   *  or SSH signatures by one program with one key, a few minutes apart at most (a build's). */
  times?: number;
  /** For a merged row: when its oldest entry was. */
  burstStart?: number;
}

/**
 * Rows in a day read better without a run of near-identical changes ("Changed the rules of X" four
 * times in a minute as you added sites one by one): those become one row that says how many.
 */
export function mergeBursts(entries: Entry[]): Entry[] {
  const out: Entry[] = [];
  // A build signs over SSH dozens of times: one row for the run, at its newest time.
  const signatures = (a: Entry, b: Entry) => a.row.operation === "ssh" && b.row.operation === "ssh" && a.row.via === b.row.via
    && a.row.secrets.join("\n") === b.row.secrets.join("\n");
  const same = (a: Entry, b: Entry) => a.change && b.change && a.row.operation === b.row.operation && a.actor === b.actor
    && a.row.secrets.join("\n") === b.row.secrets.join("\n") && a.row.folders.join("\n") === b.row.folders.join("\n")
    && a.row.count == null && b.row.count == null;
  for (const e of entries) {
    const last = out[out.length - 1];
    // Within a minute of the burst's newest row (they come newest first).
    if (last && signatures(last, e) && Math.abs((last.burstStart ?? last.t) - e.t) <= 5 * 60_000) {
      out[out.length - 1] = { ...last, times: (last.times ?? 1) + 1, burstStart: e.t };
    } else if (last && same(last, e) && Math.abs(last.t - e.t) <= 60_000) {
      const fields = [...new Set([...last.row.fields, ...e.row.fields])];
      out[out.length - 1] = { ...last, times: (last.times ?? 1) + 1, burstStart: e.t, row: { ...last.row, fields } };
    } else out.push(e);
  }
  return out;
}

const VERBS: Record<string, string> = {
  get: "Used", fill: "Filled in your browser", run: "Ran a command with", call: "Called an API with",
  "refused run": "Refused a command with", "refused call": "Refused an API call with",
  add: "Added", update: "Edited", delete: "Deleted", move: "Moved", import: "Imported", restore: "Restored",
  "sync-apply": "Synced", "policy-update": "Changed the rules of", "policy-accept": "Accepted the rules of",
  "policy-discard": "Discarded an outside change to", "policy-sandbox": "Changed sandbox profiles",
  "folder-create": "Created folder", "folder-delete": "Deleted folder", "folder-rename": "Renamed folder",
  "folder-style": "Restyled folder", "folder-pin": "Pinned or unpinned folder", "folder-description": "Described folder",
  "folder-policy": "Changed the rules of folder", "key-create": "Created access key", "key-update": "Changed access key",
  "key-grant": "Granted access key", "key-revoke": "Revoked access key", settings: "Changed settings", types: "Changed types",
  "app-add": "Added app", "app-update": "Changed app", "app-remove": "Removed app", "app-shortcuts": "Pointed shortcuts back at Keylo for", launch: "Started",
  ssh: "Signed with SSH key", "refused ssh": "Refused an SSH signature with", "ssh-agent": "Changed the SSH agent",
  "headless-add": "Added to the headless set", "headless-remove": "Removed from the headless set", "headless-target": "Headless vault moved to",
};

/** What a change touched, for chips: secrets (or a move's new path), folders, then anything else. */
function subjectsOf(row: AuditRow): string[] {
  const moved = new Set(row.moves.flat());
  return [
    ...row.secrets.filter((s) => !moved.has(s)),
    ...row.moves.map(([a, b]) => `${a} → ${b}`),
    ...row.folders.map((f) => `${f}/`),
    ...(row.target ? [row.target] : []),
  ];
}

export function toEntry(row: AuditRow, i: number): Entry {
  const via = row.via.toLowerCase();
  const change = row.kind === "change";
  const kind: Entry["kind"] = via.startsWith("you") ? "you" : via.startsWith("approved") ? "approved" : change && !row.key ? "other" : "agent";
  // "you (browser: Google Chrome)": a fill from the browser extension.
  const browser = /^you \(browser: (.+)\)$/i.exec(row.via)?.[1];
  const actor = kind === "you" ? (browser ? `You · ${browser}` : via.includes("app") ? "You · Keylo app" : via.includes("cli") ? "You · command line" : "You")
    : kind === "other" ? (via === "phone" ? "Phone" : row.via || "Keylo")
    : row.key || row.agent || "A tool";
  // The agent beside the actor, unless the actor already says it (a key named after its agent).
  const agent = row.agent && !actor.toLowerCase().includes(row.agent.toLowerCase()) ? row.agent : null;
  const program = row.processes?.[0]?.name ?? (row.chain[0] ?? "").replace(/\(\d+\)$/, "").trim();
  // "refused: agents off (passwords)": a try that "How will you use Keylo?" leaves out.
  const refused = /^refused: (.+) off \((\w+)\)$/.exec(row.operation);
  const verb = refused ? `Refused, since ${refused[1]} ${refused[1].startsWith("the ") ? "is" : "are"} turned off:` : VERBS[row.operation] ?? row.operation;
  return { i, row, t: new Date(row.time).getTime(), kind, change, actor, agent, program, verb };
}

/** Loads the other synced devices' activity (as the last sync read it) and any alerts about it. */
function fetchShared(setRemote: (f: (prev: AuditRow[]) => AuditRow[]) => void, setAlerts: (a: ActivityAlert[]) => void) {
  api.sharedActivity(SHARED_ROWS).then((r) => setRemote((prev) => (prev.length === r.length && prev[0]?.time === r[0]?.time ? prev : r))).catch(() => {});
  api.activityAlerts().then(setAlerts).catch(() => {});
}

/** How many of this device's rows, and of the other devices', the view loads. */
const OWN_ROWS = 2000;
const SHARED_ROWS = 5000;

/**
 * This device's rows and, for "All devices", the other synced devices' too, newest first. When
 * either list was cut short, the merged list stops where the shorter one does, so older rows from
 * one side don't show without the other side's from the same time.
 */
function merged(rows: AuditRow[], remote: AuditRow[], where: Where): AuditRow[] {
  if (where === "this" || remote.length === 0) return rows;
  const oldest = (list: AuditRow[], full: number) => (list.length >= full ? new Date(list[list.length - 1].time).getTime() : -Infinity);
  const from = Math.max(oldest(rows, OWN_ROWS), oldest(remote, SHARED_ROWS));
  return [...rows, ...remote]
    .filter((r) => new Date(r.time).getTime() >= from)
    .sort((a, b) => new Date(b.time).getTime() - new Date(a.time).getTime());
}

/**
 * Activity: every use of a secret — by you, by an agent through its access key, or with your
 * approval. Filter by who, which app or key, what it did and when, search everything, and group by
 * day, secret, who or program. With sync, This device or All devices (what the others shared).
 */
export default function ActivityView({ run, version, search }: { run: Run; version: number; search?: { q: string; nonce: number } | null }) {
  const toast = useToast();
  const [rows, setRows] = useState<AuditRow[] | null>(null);
  // The other synced devices' activity, as the last sync read it.
  const [remote, setRemote] = useState<AuditRow[]>([]);
  const [alerts, setAlerts] = useState<ActivityAlert[]>([]);
  const [where, setWhere] = useState<Where>("all");
  // Whether this device syncs: the device switch shows whenever it does, even before another
  // device has shared anything (All devices then says why it's empty).
  const [syncing, setSyncing] = useState(false);
  useEffect(() => {
    api.syncStatus().then((s) => setSyncing(!!s)).catch(() => setSyncing(false));
  }, [version]);
  const [keys, setKeys] = useState<AccessKey[]>([]);
  const [clients, setClients] = useState<McpClient[]>([]);
  const [q, setQ] = useState("");
  const [who, setWho] = useState<Who>("all");
  const [what, setWhat] = useState<What>("all");
  const [actor, setActor] = useState("");
  const [op, setOp] = useState("");
  const [range, setRange] = useState<Range>("all");
  const [group, setGroup] = useState<Group>("day");
  // Opened from another page for one thing (an app on the Apps page): start with it searched.
  useEffect(() => {
    if (search) { setQ(search.q); setWho("all"); setWhat("all"); setActor(""); setOp(""); setRange("all"); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search?.nonce]);

  useEffect(() => {
    run(() => api.audit(OWN_ROWS)).then((r) => setRows(r ?? []));
    api.keys().then(setKeys).catch(() => {});
    api.mcpClients().then(setClients).catch(() => {});
    fetchShared(setRemote, setAlerts);
  }, [run]);
  // Agents write the log from their own process: pick up new lines while the page is in view.
  const refresh = useCallback(() => {
    if (document.visibilityState !== "visible") return;
    api.audit(OWN_ROWS).then((a) => setRows((prev) => (prev && prev.length === a.length && prev[0]?.time === a[0]?.time ? prev : a))).catch(() => {});
    api.keys().then(setKeys).catch(() => {});
    fetchShared(setRemote, setAlerts);
  }, []);
  // The Refresh button: always reloads, and a locked session shows the lock screen (the quiet
  // refresh above can't, so a page left open past the session would just stop updating).
  const [refreshing, setRefreshing] = useState(false);
  const refreshNow = async () => {
    setRefreshing(true);
    const a = await run(() => api.audit(OWN_ROWS));
    if (a) setRows(a);
    api.keys().then(setKeys).catch(() => {});
    fetchShared(setRemote, setAlerts);
    window.setTimeout(() => setRefreshing(false), 400);
  };

  const actions: Actions = useMemo(() => ({
    keyOf: (e) => {
      // Another device's keys aren't this device's to revoke.
      if (e.kind === "you" || !e.row.keyId || e.row.device) return null;
      return keys.find((k) => k.id === e.row.keyId) ?? "revoked";
    },
    // Revoking an app's key also takes Keylo out of that app's settings, so it stops offering the tools.
    revoke: async (k) => {
      const ok = await run(async () => { await api.revokeKey(k.id); return true; });
      if (!ok) return;
      const app = clients.find((c) => c.registered && c.keyId === k.id);
      if (app) await run(() => api.disconnectMcpClient(app.id));
      toast(app ? `${app.name} is disconnected and its key revoked.` : `'${k.name}' can no longer use your secrets.`);
      api.keys().then(setKeys).catch(() => {});
    },
    drop: async (k, secret) => {
      const ok = await run(async () => {
        await api.updateKey(k.id, { name: k.name, scope: k.scope, categories: k.categories, secrets: k.secrets.filter((x) => x !== secret), expiresDays: null, changes: k.changes });
        return true;
      });
      if (!ok) return;
      toast(`'${k.name}' can no longer use ${secret} without asking.`);
      api.keys().then(setKeys).catch(() => {});
    },
  }), [keys, clients, run, toast]);
  useEffect(() => { if (version > 0) refresh(); }, [version, refresh]);
  useEffect(() => {
    const t = setInterval(refresh, 4000);
    window.addEventListener("focus", refresh);
    return () => { clearInterval(t); window.removeEventListener("focus", refresh); };
  }, [refresh]);

  const entries = useMemo(() => merged(rows ?? [], remote, where).map(toEntry), [rows, remote, where]);
  const actors = useMemo(() => [...new Set(entries.map((e) => e.actor))].sort(), [entries]);
  const ops = useMemo(() => [...new Set(entries.map((e) => e.row.operation))].sort(), [entries]);

  const shown = useMemo(() => {
    const since = range === "all" ? 0 : Date.now() - Number(range) * 86_400_000;
    const needle = q.trim().toLowerCase();
    return entries.filter((e) =>
      e.t >= since
      && (what === "all" || (what === "changes") === e.change)
      && (who === "all" || (who === "you" ? e.kind === "you" : who === "agents" ? e.kind === "agent" || e.kind === "approved" : e.kind === "approved"))
      && (!actor || e.actor === actor)
      && (!op || e.row.operation === op)
      && (!needle || [e.actor, e.program, e.verb, e.row.operation, e.row.via, e.row.key ?? "", ...subjectsOf(e.row), ...e.row.fields, ...e.row.chain, e.agent ?? "", ...(e.row.processes ?? []).flatMap((p) => [p.name, p.path ?? "", p.script ?? ""])].some((s) => s.toLowerCase().includes(needle))));
  }, [entries, q, what, who, actor, op, range]);

  const filtered = q.trim() !== "" || what !== "all" || who !== "all" || !!actor || !!op || range !== "all";
  const clear = () => { setQ(""); setWhat("all"); setWho("all"); setActor(""); setOp(""); setRange("all"); };
  const synced = syncing || remote.length > 0;

  return (
    <main className="page wide activity-page">
      <h1 className="page-title">
        <Activity size={22} /> Activity <InfoTip topic="security.activity" />
        <button className="icon-button page-refresh" onClick={refreshNow} disabled={refreshing}
          aria-label="Refresh" title="Refresh (F5). The page also updates by itself every few seconds.">
          <RefreshCw size={16} className={refreshing ? "spin" : undefined} />
        </button>
      </h1>
      <p className="muted activity-lede">Every use of a secret (by you, by an agent through its access key, or with your approval) and every change to your vault.</p>

      {rows !== null && rows.length > 0 && (
        <>
          <div className="activity-toolbar">
            <label className="activity-search">
              <Search size={15} className="muted" />
              <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search secrets, apps, programs…" spellCheck={false} aria-label="Search activity" />
              {q && <button className="icon-button small" onClick={() => setQ("")} aria-label="Clear search"><X size={14} /></button>}
            </label>
            <Segmented label="What" value={what} onChange={setWhat} options={[["all", "All"], ["uses", "Uses"], ["changes", "Changes"]]} />
            <Segmented label="Who" value={who} onChange={setWho} options={[["all", "Everyone"], ["you", "You"], ["agents", "Agents"], ["approved", "Approved"]]} />
            <select className="activity-select" value={actor} onChange={(e) => setActor(e.target.value)} aria-label="App or key">
              <option value="">Any app or key</option>
              {actors.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
            <select className="activity-select" value={op} onChange={(e) => setOp(e.target.value)} aria-label="Action">
              <option value="">Any action</option>
              {ops.map((o) => <option key={o} value={o}>{VERBS[o] ?? o}</option>)}
            </select>
            <Segmented label="When" value={range} onChange={setRange} options={[["1", "24 h"], ["7", "7 days"], ["30", "30 days"], ["all", "All"]]} />
            {synced && <Segmented label="Devices" value={where} onChange={setWhere} options={[["this", "This device"], ["all", "All devices"]]} />}
            {synced && where === "all" && remote.length === 0 && (
              <p className="muted small-text">Your other devices haven't shared any activity yet. It arrives when they sync. Phones share the changes made on them.</p>
            )}
            <div className="activity-toolbar-end">
              <label className="activity-group">
                <span className="muted small-text">Group by</span>
                <select className="activity-select" value={group} onChange={(e) => setGroup(e.target.value as Group)}>
                  <option value="day">Day</option>
                  <option value="secret">Secret</option>
                  <option value="who">Who</option>
                  <option value="program">Program</option>
                </select>
              </label>
            </div>
          </div>

          {alerts.length > 0 && (
            <div className="activity-alerts">
              {alerts.map((a) => (
                <div key={`${a.deviceId}-${a.kind}`} className="activity-banner warning">
                  <AlertTriangle size={16} />
                  <span>{a.message} <span className="muted small-text">{new Date(a.at).toLocaleString()}</span></span>
                  <button className="link-button" onClick={() => { setWhere("all"); setQ(""); setActor(""); setRange("7"); setGroup("day"); }}>Show the week</button>
                </div>
              ))}
            </div>
          )}

          <Summary entries={shown} range={range} />

          {actor && (() => {
            const k = keys.find((x) => x.name === actor && !x.sandboxed && !x.app);
            return k ? (
              <div className="activity-banner">
                <Bot size={16} />
                <span>Showing only <strong>{actor}</strong>. It can use {k.scope === "all" ? "every secret" : `${k.categories.length + k.secrets.length} item${k.categories.length + k.secrets.length === 1 ? "" : "s"}`} without asking.</span>
                <RevokeButton k={k} onRevoke={actions.revoke} />
              </div>
            ) : null;
          })()}

          {filtered && (
            <div className="activity-filtered small-text">
              <span>{shown.length} of {entries.length} entries match.</span>
              <button className="link-button" onClick={clear}>Clear filters</button>
            </div>
          )}
        </>
      )}

      {rows === null ? null : rows.length === 0 ? (
        <div className="card"><p className="muted">Nothing yet. Uses of your secrets and changes to your vault show up here as they happen.</p></div>
      ) : shown.length === 0 ? (
        <div className="card"><p className="muted">Nothing matches these filters.</p></div>
      ) : (
        <Timeline entries={shown} group={group} actions={actions} onSecret={(s) => setQ(s)} onActor={(a) => setActor(a)} />
      )}
    </main>
  );
}

function Segmented<T extends string>({ label, value, onChange, options }: { label: string; value: T; onChange: (v: T) => void; options: [T, string][] }) {
  return (
    <div className="segmented" role="radiogroup" aria-label={label}>
      {options.map(([v, text]) => (
        <button key={v} role="radio" aria-checked={value === v} className={value === v ? "active" : ""} onClick={() => onChange(v)}>{text}</button>
      ))}
    </div>
  );
}

/** Totals for what's shown, and its uses per day. */
function Summary({ entries, range }: { entries: Entry[]; range: Range }) {
  const uses = useMemo(() => entries.filter((e) => !e.change), [entries]);
  const s = useMemo(() => {
    const secrets = new Set(uses.flatMap((e) => e.row.secrets));
    const agents = new Set(uses.filter((e) => e.kind !== "you").map((e) => e.actor));
    const byYou = uses.filter((e) => e.kind === "you").length;
    return { secrets: secrets.size, agents: agents.size, byYou, byAgents: uses.length - byYou, changes: entries.length - uses.length };
  }, [entries, uses]);
  const days = range === "all" ? 30 : Number(range);
  const times = useMemo(() => uses.map((e) => e.t), [uses]);
  return (
    <div className="activity-summary">
      <div className="activity-stats">
      <div className="activity-stat"><span className="activity-stat-value">{uses.length}</span><span className="muted small-text">uses</span></div>
      <div className="activity-stat"><span className="activity-stat-value">{s.secrets}</span><span className="muted small-text">secrets</span></div>
      <div className="activity-stat"><span className="activity-stat-value">{s.byAgents}</span><span className="muted small-text">by {s.agents} agent{s.agents === 1 ? "" : "s"}</span></div>
      <div className="activity-stat"><span className="activity-stat-value">{s.byYou}</span><span className="muted small-text">by you</span></div>
      <div className="activity-stat"><span className="activity-stat-value">{s.changes}</span><span className="muted small-text">change{s.changes === 1 ? "" : "s"}</span></div>
      </div>
      <UsesChart times={times} days={days} title={days === 1 ? "Uses per hour · last 24 hours" : `Uses per day · last ${days} days`} />
    </div>
  );
}

interface Bucket { key: string; label: string; entries: Entry[] }

function dayLabel(t: number) {
  const d = new Date(t); d.setHours(0, 0, 0, 0);
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const diff = Math.round((today.getTime() - d.getTime()) / 86_400_000);
  if (diff === 0) return "Today";
  if (diff === 1) return "Yesterday";
  return d.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric", year: d.getFullYear() === today.getFullYear() ? undefined : "numeric" });
}

function bucketsOf(entries: Entry[], group: Group): Bucket[] {
  const m = new Map<string, Bucket>();
  const add = (key: string, label: string, e: Entry) => {
    const b = m.get(key) ?? { key, label, entries: [] };
    b.entries.push(e);
    m.set(key, b);
  };
  for (const e of entries) {
    if (group === "day") { const l = dayLabel(e.t); add(l, l, e); }
    else if (group === "who") add(e.actor, e.actor, e);
    else if (group === "program") add(e.program || "-", e.program || "Unknown program", e);
    else for (const s of new Set(e.change ? [...e.row.secrets, ...e.row.folders.map((f) => `${f}/`)] : e.row.secrets)) add(s, s, e); // one touching several counts in each
  }
  const list = [...m.values()];
  // Days stay in time order; the rest go busiest first.
  return group === "day" ? list : list.sort((a, b) => b.entries.length - a.entries.length || b.entries[0].t - a.entries[0].t);
}

const PAGE = 150;

function Timeline({ entries, group, actions, onSecret, onActor }: { entries: Entry[]; group: Group; actions: Actions; onSecret: (s: string) => void; onActor: (a: string) => void }) {
  const [limit, setLimit] = useState(PAGE);
  const [open, setOpen] = useState<Set<string>>(new Set());
  useEffect(() => { setLimit(PAGE); setOpen(new Set()); }, [group, entries.length]);

  if (group === "day") {
    const buckets = bucketsOf(entries.slice(0, limit), "day");
    return (
      <div className="card activity-list">
        {buckets.map((b) => (
          <section key={b.key} className="activity-day">
            <h2 className="activity-day-head"><span>{b.label}</span><span className="muted small-text">{b.entries.length} entr{b.entries.length === 1 ? "y" : "ies"}</span></h2>
            {mergeBursts(b.entries).map((e) => <Row key={e.i} e={e} actions={actions} onSecret={onSecret} onActor={onActor} />)}
          </section>
        ))}
        {entries.length > limit && <button className="button activity-more" onClick={() => setLimit((l) => l + PAGE)}>Show {Math.min(PAGE, entries.length - limit)} more</button>}
      </div>
    );
  }

  const buckets = bucketsOf(entries, group);
  const toggle = (k: string) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  const max = Math.max(1, ...buckets.map((b) => b.entries.length));
  return (
    <div className="card activity-list">
      <div className="activity-groups-head small-text muted">
        <span>{buckets.length} {group === "secret" ? "secrets" : group === "who" ? "apps and people" : "programs"}</span>
        <button className="link-button" onClick={() => setOpen(open.size ? new Set() : new Set(buckets.map((b) => b.key)))}>{open.size ? "Collapse all" : "Expand all"}</button>
      </div>
      {buckets.map((b) => {
        const isOpen = open.has(b.key);
        const actors = new Set(b.entries.map((e) => e.actor)).size;
        return (
          <section key={b.key} className="activity-bucket">
            <button className="activity-bucket-head" onClick={() => toggle(b.key)} aria-expanded={isOpen}>
              {isOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
              <span className={`activity-bucket-name${group === "secret" ? " mono" : ""}`} title={b.label}>{b.label}</span>
              <span className="activity-bucket-bar" aria-hidden="true"><span style={{ width: `${Math.max(3, (b.entries.length / max) * 100)}%` }} /></span>
              <span className="muted small-text activity-bucket-meta">
                {b.entries.length} entr{b.entries.length === 1 ? "y" : "ies"}
                {group !== "who" && ` · ${actors} ${actors === 1 ? "user" : "users"}`} · last {ago(b.entries[0].t)}
              </span>
            </button>
            {isOpen && (
              <div className="activity-bucket-body">
                {b.entries.slice(0, 100).map((e) => <Row key={e.i} e={e} actions={actions} onSecret={onSecret} onActor={onActor} showDate />)}
                {b.entries.length > 100 && <p className="muted small-text activity-bucket-more">and {b.entries.length - 100} older. Narrow the filters to see them.</p>}
              </div>
            )}
          </section>
        );
      })}
    </div>
  );
}

function Row({ e, actions, onSecret, onActor, showDate }: { e: Entry; actions: Actions; onSecret: (s: string) => void; onActor: (a: string) => void; showDate?: boolean }) {
  const [open, setOpen] = useState(false);
  const key = actions.keyOf(e);
  const d = new Date(e.t);
  const when = showDate ? d.toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const icon = e.kind === "you" ? (e.actor.includes("app") ? <User size={14} /> : <Terminal size={14} />) : e.kind === "approved" ? <ShieldCheck size={14} /> : e.kind === "other" ? <RefreshCw size={14} /> : <Bot size={14} />;
  const subjects = e.change ? subjectsOf(e.row) : e.row.secrets;
  const more = (e.row.count ?? subjects.length) - Math.min(3, subjects.length);
  return (
    <div className={`activity-row${open ? " open" : ""}`}>
      <button className="activity-row-main" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className="activity-time muted small-text">{when}</span>
        <span className={`activity-actor ${e.kind}`} onClick={(ev) => { ev.stopPropagation(); onActor(e.actor); }} title={`Show only ${e.actor}`}>
          {icon}<span>{e.actor}</span>
        </span>
        <span className="activity-what">
          {e.agent && <span className="activity-agent small-text" title="The AI agent among the programs that asked. A strong hint, not proof."><Bot size={12} />{e.agent}</span>}
          {e.row.device && (
            <span className={`activity-device small-text${e.row.device.removed ? " removed" : ""}`} title={e.row.device.removed ? `${e.row.device.name} was removed from sync` : `On ${e.row.device.name}`}>
              <Laptop size={12} />{e.row.device.name}{e.row.device.removed ? " (removed)" : ""}
            </span>
          )}
          {e.change && <span className="activity-change small-text">change</span>}
          <span className="muted">{e.verb}{e.row.count != null ? ` ${e.row.count}` : ""}</span>
          {subjects.slice(0, 3).map((s) => (
            <span key={s} className="activity-secret mono" onClick={(ev) => { ev.stopPropagation(); onSecret(s); }} title={`Search for ${s}`}><KeyRound size={12} />{s}</span>
          ))}
          {more > 0 && <span className="muted small-text">+{more} more</span>}
          {e.change && e.row.fields.length > 0 && <span className="muted small-text">({e.row.fields.slice(0, 4).join(", ")}{e.row.fields.length > 4 ? "…" : ""})</span>}
          {e.times && <span className="muted small-text">· {e.row.operation === "ssh"
            ? `${e.times} signatures since ${new Date(e.burstStart ?? e.t).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}`
            : `${e.times} changes in a minute`}</span>}
        </span>
        <span className="activity-program muted small-text" title={(e.row.processes?.length ? e.row.processes.map((p) => p.name) : e.row.chain).join(" ← ")}>
          {key === "revoked" && <span className="activity-revoked" title="This key has since been revoked">revoked</span>}
          <span className="mono">{e.program}</span>
        </span>
        {open ? <ChevronDown size={14} className="muted" /> : <ChevronRight size={14} className="muted" />}
      </button>
      {open && (
        <dl className="activity-detail small-text">
          <dt>{e.times ? "Latest" : "When"}</dt><dd>{d.toLocaleString([], { dateStyle: "full", timeStyle: "medium" })}</dd>
          {e.times && (
            <><dt>{e.row.operation === "ssh" ? "Signatures" : "Changes"}</dt>
            <dd>{e.times}, the first at {new Date(e.burstStart ?? e.t).toLocaleTimeString([], { timeStyle: "medium" })}</dd></>
          )}
          <dt>Device</dt><dd>{e.row.device ? `${e.row.device.name}${e.row.device.removed ? " (removed from sync; its entries stay)" : ""}` : "This device"}</dd>
          <dt>{e.change ? "By" : e.row.operation.startsWith("refused") ? "Why" : "Allowed by"}</dt><dd>{e.row.via}{e.row.key ? ` (key '${e.row.key}')` : ""}</dd>
          {e.change && e.row.count != null && (
            <><dt>How many</dt><dd>{e.row.count}{Object.keys(e.row.counts).length > 0 && ` (${Object.entries(e.row.counts).map(([o, n]) => `${n} ${VERBS[o]?.toLowerCase() ?? o}`).join(", ")})`}{e.row.topFolders.length > 0 && ` in ${e.row.topFolders.join(", ")}`}</dd></>
          )}
          {e.change && e.row.fields.length > 0 && <><dt>Fields</dt><dd className="mono">{e.row.fields.join(", ")}</dd></>}
          {subjects.length > 0 && <><dt>{e.change ? "What" : "Secrets"}</dt><dd className="mono">{subjects.join(", ")}{e.row.truncated ? ` and ${e.row.truncated} more` : ""}</dd></>}
          {(e.row.agent || e.kind !== "you") && <><dt>Agent</dt><dd>{e.row.agent ? <>{e.row.agent} <span className="muted">(from the programs below: a strong hint, not proof)</span></> : <span className="muted">None Keylo knows</span>}</dd></>}
          <dt>Started from</dt><dd><ProcessList row={e.row} /></dd>
          {key && (
            <>
              <dt>Access now</dt>
              <dd>
                {key === "revoked" ? <span className="muted">Its key has been revoked; it can't use anything.</span> : (
                  <div className="activity-actions">
                    <RevokeButton k={key} onRevoke={actions.revoke} />
                    {e.row.secrets.filter((x) => key.secrets.includes(x)).map((x) => (
                      <button key={x} className="button small" onClick={() => actions.drop(key, x)} title={`Take ${x} out of '${key.name}' (it would then ask you to use it)`}>
                        <MinusCircle size={14} /> Stop it using <span className="mono">{x}</span>
                      </button>
                    ))}
                  </div>
                )}
              </dd>
            </>
          )}
        </dl>
      )}
    </div>
  );
}

/** The programs that asked, nearest first: each one's name, process id and path (older entries and
 *  other devices' entries have no paths). */
function ProcessList({ row }: { row: AuditRow }) {
  const list = row.processes?.length ? row.processes : row.chain.map((c) => {
    const m = /^(.*)\((\d+)\)$/.exec(c);
    return { name: m ? m[1] : c, pid: m ? Number(m[2]) : 0 } as AuditProcess;
  });
  if (list.length === 0) return <span className="muted">Not recorded</span>;
  return (
    <ol className="activity-processes">
      {list.map((p, i) => (
        <li key={`${p.pid}-${i}`}>
          <span className="mono">{p.name}</span>
          {p.pid > 0 && <span className="muted"> · pid {p.pid}</span>}
          {p.path && <div className="mono muted activity-process-path" title={p.path}>{p.path}</div>}
          {p.script && <div className="mono muted activity-process-path" title={p.script}>running {p.script}</div>}
        </li>
      ))}
    </ol>
  );
}

/** Revoke, after a second click: it ends the app's access at once. */
function RevokeButton({ k, onRevoke }: { k: AccessKey; onRevoke: (k: AccessKey) => Promise<void> }) {
  const [sure, setSure] = useState(false);
  return sure ? (
    <span className="activity-confirm">
      <button className="button small danger-fill" onClick={() => onRevoke(k)}><Ban size={14} /> Revoke '{k.name}'</button>
      <button className="button small" onClick={() => setSure(false)}>Keep</button>
    </span>
  ) : (
    <button className="button small" onClick={() => setSure(true)} title={`'${k.name}' loses all access at once`}><Ban size={14} /> Revoke key</button>
  );
}

function ago(t: number) {
  const min = Math.round((Date.now() - t) / 60_000);
  if (min < 1) return "just now";
  if (min < 60) return `${min} min ago`;
  const h = Math.round(min / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(h / 24);
  return d === 1 ? "yesterday" : `${d} days ago`;
}
