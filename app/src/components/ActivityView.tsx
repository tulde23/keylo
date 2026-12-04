import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, Ban, Bot, ChevronDown, ChevronRight, KeyRound, MinusCircle, Search, ShieldCheck, Terminal, User, X } from "lucide-react";
import { api, type AccessKey, type AuditRow, type McpClient } from "../api";
import type { Run } from "../App";
import { useToast } from "./ui";

/** Cutting an agent off from the log: revoke its key, or take one secret out of it. */
interface Actions {
  /** The live key behind a use; "revoked" if it's gone; null for your own uses. */
  keyOf: (e: Entry) => AccessKey | "revoked" | null;
  revoke: (k: AccessKey) => Promise<void>;
  drop: (k: AccessKey, secret: string) => Promise<void>;
}

type Who = "all" | "you" | "agents" | "approved";
type Range = "1" | "7" | "30" | "all";
type Group = "day" | "secret" | "who" | "program";

/** A log line, with the things people filter and group by worked out once. */
interface Entry {
  i: number;
  row: AuditRow;
  t: number;
  /** "you", "agent" (its access key) or "approved" (an agent, with your approval). */
  kind: "you" | "agent" | "approved";
  /** Who, for people: "You · Keylo app", the key's name, "A tool". */
  actor: string;
  /** The program that asked: the first process in the chain, without its pid. */
  program: string;
  verb: string;
}

const VERBS: Record<string, string> = { get: "Used", run: "Ran a command with", call: "Called an API with" };

function toEntry(row: AuditRow, i: number): Entry {
  const via = row.via.toLowerCase();
  const kind: Entry["kind"] = via.startsWith("you") ? "you" : via.startsWith("approved") ? "approved" : "agent";
  const actor = kind === "you" ? (via.includes("app") ? "You · Keylo app" : "You · command line") : row.key ?? "A tool";
  const program = (row.chain[0] ?? "").replace(/\(\d+\)$/, "").trim();
  const verb = VERBS[row.operation] ?? row.operation;
  return { i, row, t: new Date(row.time).getTime(), kind, actor, program, verb };
}

/**
 * Activity: every use of a secret — by you, by an agent through its access key, or with your
 * approval. Filter by who, which app or key, what it did and when, search everything, and group by
 * day, secret, who or program.
 */
export default function ActivityView({ run, version }: { run: Run; version: number }) {
  const toast = useToast();
  const [rows, setRows] = useState<AuditRow[] | null>(null);
  const [keys, setKeys] = useState<AccessKey[]>([]);
  const [clients, setClients] = useState<McpClient[]>([]);
  const [q, setQ] = useState("");
  const [who, setWho] = useState<Who>("all");
  const [actor, setActor] = useState("");
  const [op, setOp] = useState("");
  const [range, setRange] = useState<Range>("all");
  const [group, setGroup] = useState<Group>("day");

  useEffect(() => {
    run(() => api.audit(2000)).then((r) => setRows(r ?? []));
    api.keys().then(setKeys).catch(() => {});
    api.mcpClients().then(setClients).catch(() => {});
  }, [run]);
  // Agents write the log from their own process: pick up new lines while the page is in view.
  const refresh = useCallback(() => {
    if (document.visibilityState !== "visible") return;
    api.audit(2000).then((a) => setRows((prev) => (prev && prev.length === a.length && prev[0]?.time === a[0]?.time ? prev : a))).catch(() => {});
    api.keys().then(setKeys).catch(() => {});
  }, []);

  const actions: Actions = useMemo(() => ({
    keyOf: (e) => {
      if (e.kind === "you" || !e.row.keyId) return null;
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
        await api.updateKey(k.id, { name: k.name, scope: k.scope, categories: k.categories, secrets: k.secrets.filter((x) => x !== secret), expiresDays: null });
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

  const entries = useMemo(() => (rows ?? []).map(toEntry), [rows]);
  const actors = useMemo(() => [...new Set(entries.map((e) => e.actor))].sort(), [entries]);
  const ops = useMemo(() => [...new Set(entries.map((e) => e.row.operation))].sort(), [entries]);

  const shown = useMemo(() => {
    const since = range === "all" ? 0 : Date.now() - Number(range) * 86_400_000;
    const needle = q.trim().toLowerCase();
    return entries.filter((e) =>
      e.t >= since
      && (who === "all" || (who === "you" ? e.kind === "you" : who === "agents" ? e.kind !== "you" : e.kind === "approved"))
      && (!actor || e.actor === actor)
      && (!op || e.row.operation === op)
      && (!needle || [e.actor, e.program, e.verb, e.row.operation, e.row.via, ...e.row.secrets, ...e.row.chain].some((s) => s.toLowerCase().includes(needle))));
  }, [entries, q, who, actor, op, range]);

  const filtered = q.trim() !== "" || who !== "all" || !!actor || !!op || range !== "all";
  const clear = () => { setQ(""); setWho("all"); setActor(""); setOp(""); setRange("all"); };

  return (
    <main className="page wide activity-page">
      <h1 className="page-title"><Activity size={22} /> Activity</h1>
      <p className="muted activity-lede">Every use of a secret: by you, by an agent through its access key, or with your approval.</p>

      {rows !== null && rows.length > 0 && (
        <>
          <div className="activity-toolbar">
            <label className="activity-search">
              <Search size={15} className="muted" />
              <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search secrets, apps, programs…" spellCheck={false} aria-label="Search activity" />
              {q && <button className="icon-button small" onClick={() => setQ("")} aria-label="Clear search"><X size={14} /></button>}
            </label>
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

          <Summary entries={shown} range={range} />

          {actor && (() => {
            const k = keys.find((x) => x.name === actor && !x.sandboxed);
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
              <span>{shown.length} of {entries.length} uses match.</span>
              <button className="link-button" onClick={clear}>Clear filters</button>
            </div>
          )}
        </>
      )}

      {rows === null ? null : rows.length === 0 ? (
        <div className="card"><p className="muted">Nothing yet. Uses of your secrets show up here as they happen.</p></div>
      ) : shown.length === 0 ? (
        <div className="card"><p className="muted">No uses match these filters.</p></div>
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
  const s = useMemo(() => {
    const secrets = new Set(entries.flatMap((e) => e.row.secrets));
    const agents = new Set(entries.filter((e) => e.kind !== "you").map((e) => e.actor));
    const byYou = entries.filter((e) => e.kind === "you").length;
    return { secrets: secrets.size, agents: agents.size, byYou, byAgents: entries.length - byYou };
  }, [entries]);
  const days = range === "all" || range === "30" ? 30 : Number(range) === 7 ? 7 : 1;
  return (
    <div className="activity-summary">
      <div className="activity-stat"><span className="activity-stat-value">{entries.length}</span><span className="muted small-text">uses</span></div>
      <div className="activity-stat"><span className="activity-stat-value">{s.secrets}</span><span className="muted small-text">secrets</span></div>
      <div className="activity-stat"><span className="activity-stat-value">{s.byAgents}</span><span className="muted small-text">by {s.agents} agent{s.agents === 1 ? "" : "s"}</span></div>
      <div className="activity-stat"><span className="activity-stat-value">{s.byYou}</span><span className="muted small-text">by you</span></div>
      {days > 1 && <PerDay entries={entries} days={days} />}
    </div>
  );
}

/** One series (uses per day): no legend; each bar names its day and count on hover or focus. */
function PerDay({ entries, days }: { entries: Entry[]; days: number }) {
  const bars = useMemo(() => {
    const start = new Date(); start.setHours(0, 0, 0, 0);
    const out = Array.from({ length: days }, (_, i) => { const d = new Date(start); d.setDate(d.getDate() - (days - 1 - i)); return { d, n: 0 }; });
    for (const e of entries) {
      const t = new Date(e.t); t.setHours(0, 0, 0, 0);
      const i = Math.round((t.getTime() - out[0].d.getTime()) / 86_400_000);
      if (i >= 0 && i < days) out[i].n += 1;
    }
    return out;
  }, [entries, days]);
  const max = Math.max(1, ...bars.map((b) => b.n));
  const fmt = (d: Date) => d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  return (
    <figure className="day-bars activity-chart" aria-label={`Uses per day, last ${days} days`}>
      <div className="day-bars-plot" style={{ gridTemplateColumns: `repeat(${days}, minmax(0, 1fr))` }}>
        {bars.map(({ d, n }) => (
          <div key={d.toISOString()} className="day-bar" tabIndex={0} aria-label={`${fmt(d)}: ${n} use${n === 1 ? "" : "s"}`}>
            <span className={`day-bar-fill${n ? "" : " zero"}`} style={{ height: n ? `${Math.max(8, (n / max) * 100)}%` : undefined }} />
            <span className="day-bar-tip">{fmt(d)} · {n} use{n === 1 ? "" : "s"}</span>
          </div>
        ))}
      </div>
      <figcaption className="day-bars-axis muted small-text"><span>{fmt(bars[0].d)}</span><span>Today</span></figcaption>
    </figure>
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
    else for (const s of new Set(e.row.secrets)) add(s, s, e); // a use of several secrets counts in each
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
            <h2 className="activity-day-head"><span>{b.label}</span><span className="muted small-text">{b.entries.length} use{b.entries.length === 1 ? "" : "s"}</span></h2>
            {b.entries.map((e) => <Row key={e.i} e={e} actions={actions} onSecret={onSecret} onActor={onActor} />)}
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
                {b.entries.length} use{b.entries.length === 1 ? "" : "s"}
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
  const icon = e.kind === "you" ? (e.actor.includes("app") ? <User size={14} /> : <Terminal size={14} />) : e.kind === "approved" ? <ShieldCheck size={14} /> : <Bot size={14} />;
  return (
    <div className={`activity-row${open ? " open" : ""}`}>
      <button className="activity-row-main" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span className="activity-time muted small-text">{when}</span>
        <span className={`activity-actor ${e.kind}`} onClick={(ev) => { ev.stopPropagation(); onActor(e.actor); }} title={`Show only ${e.actor}`}>
          {icon}<span>{e.actor}</span>
        </span>
        <span className="activity-what">
          <span className="muted">{e.verb}</span>
          {e.row.secrets.slice(0, 3).map((s) => (
            <span key={s} className="activity-secret mono" onClick={(ev) => { ev.stopPropagation(); onSecret(s); }} title={`Search for ${s}`}><KeyRound size={12} />{s}</span>
          ))}
          {e.row.secrets.length > 3 && <span className="muted small-text">+{e.row.secrets.length - 3} more</span>}
        </span>
        <span className="activity-program muted small-text" title={e.row.chain.join(" ← ")}>
          {key === "revoked" && <span className="activity-revoked" title="This key has since been revoked">revoked</span>}
          <span className="mono">{e.program}</span>
        </span>
        {open ? <ChevronDown size={14} className="muted" /> : <ChevronRight size={14} className="muted" />}
      </button>
      {open && (
        <dl className="activity-detail small-text">
          <dt>When</dt><dd>{d.toLocaleString([], { dateStyle: "full", timeStyle: "medium" })}</dd>
          <dt>Allowed by</dt><dd>{e.row.via}{e.row.key ? ` (key '${e.row.key}')` : ""}</dd>
          <dt>Secrets</dt><dd className="mono">{e.row.secrets.join(", ")}</dd>
          <dt>Started from</dt><dd className="mono">{e.row.chain.length ? e.row.chain.join("  ←  ") : "Not recorded"}</dd>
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
