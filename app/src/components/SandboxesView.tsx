import { useCallback, useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Ban, Bookmark, Clock, FileLock2, Globe, KeyRound, Pencil, Play, Square, SquareTerminal, Trash2, Variable, X } from "lucide-react";
import { api, timeAgo, type AuditRow, type CategorySummary, type SandboxDefaults, type SandboxEvent, type SandboxProfile, type SandboxSummary, type Secret } from "../api";
import { agentHosts, egressOf } from "./SandboxLauncher";
import type { Run } from "../App";
import SandboxTerminal from "./SandboxTerminal";
import { useToast } from "./ui";

/** A request to open the launcher (from the command palette), with settings to start from. */
export interface LaunchRequest {
  nonce: number;
  initial: Partial<SandboxProfile> | null;
}

const startOf = (s: SandboxSummary) => s.events.find((e) => e.event === "start");

/**
 * A sandbox's detail on the Agents page. Coding agents run from a terminal (Claude Code, Codex…) run
 * inside `keylo shell` — in your own terminal, or inside Keylo — as their own lesser principal. Shows
 * its boundary: the secrets it may use (and each use), where its network may go (and what was
 * refused), which files are hidden or read-only, and which credential variables were removed.
 */
export function SandboxDetail({ s, run, onRemoved }: { s: SandboxSummary; run: Run; onRemoved: () => void }) {
  const toast = useToast();
  const stop = async () => {
    await run(() => api.sandboxStop(s.id));
    toast(`Stopped '${s.title}'. Its access is revoked.`);
  };
  const dismiss = async () => {
    await run(() => api.sandboxDismiss(s.id));
    onRemoved();
  };
  return (
    <>
      <header className="sandbox-head">
        <div className="sandbox-head-title">
          <span className={`sandbox-dot${s.running ? " on" : ""}`} aria-hidden="true" />
          <div>
            <h3>{s.title}</h3>
            <div className="muted small-text mono">{s.folder} · {s.command.join(" ")}</div>
          </div>
        </div>
        {s.running ? (
          <button className="button" onClick={stop}><Square size={14} /> Stop</button>
        ) : (
          <div className="sandbox-head-actions">
            <span className="muted small-text">Ended · access revoked</span>
            <button className="button" onClick={dismiss}><X size={14} /> Remove</button>
          </div>
        )}
      </header>
      <div className={`sandbox-body${s.mode === "terminal" ? " no-stage" : ""}`}>
        {s.mode === "app" ? (
          <div className="sandbox-stage">
            <SandboxTerminal key={s.id} id={s.id} running={s.running} />
          </div>
        ) : null}
        <Boundary s={s} run={run} />
      </div>
    </>
  );
}

/** A saved sandbox in the list. */
export function SandboxProfileRow({ p, active, onClick }: { p: SandboxProfile; active: boolean; onClick: () => void }) {
  return (
    <button className={`sandbox-item${active ? " active" : ""}`} onClick={onClick} aria-current={active ? "true" : undefined}>
      <span className="agents-row-icon"><Bookmark size={15} /></span>
      <span className="sandbox-item-text">
        <span className="sandbox-item-title">{p.name}</span>
        <span className="muted small-text">{(p.command[0] ?? "claude")} · {p.secrets.length} secret{p.secrets.length === 1 ? "" : "s"} · saved</span>
      </span>
    </button>
  );
}

/** Starts a saved sandbox as it is, without the launcher. */
export async function startProfile(p: SandboxProfile, inTerminal: boolean, home: string, run: Run) {
  const pane = document.querySelector(".sandbox-detail");
  const cols = pane ? Math.max(40, Math.floor((pane.clientWidth - 312) / 8.2)) : 120;
  const rows = pane ? Math.max(10, Math.floor((pane.clientHeight - 70) / 17)) : 32;
  return run(() => api.sandboxStart({
    secrets: p.secrets,
    categories: p.categories,
    isolateFs: p.isolateFs,
    isolateNet: p.isolateNet,
    allowHosts: p.isolateNet ? p.allowHosts : [],
    shares: p.shares,
    folder: p.folder ?? home,
    command: p.command.length ? p.command : ["claude"],
    inTerminal,
    title: p.name,
    expiresDays: p.expiresDays ?? null,
    cols,
    rows,
  }));
}

/** A saved sandbox's details: what it would run with, and Start / Edit / Delete. */
export function ProfileDetail({ p, defaults, secrets, categoryOf, verifier, onStart, onEdit, onDelete }: {
  p: SandboxProfile;
  defaults: SandboxDefaults;
  secrets: Secret[];
  categoryOf: (s: Secret) => CategorySummary | undefined;
  verifier: string;
  onStart: (inTerminal: boolean) => Promise<void>;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const command = p.command.length ? p.command : ["claude"];
  const byName = new Map(secrets.map((s) => [s.name, s]));
  const missing = p.secrets.filter((n) => !byName.has(n));
  const hosts = [...new Set([
    ...p.secrets.flatMap((n) => { const s = byName.get(n); return s ? egressOf(s, categoryOf).map((h) => h.split("/")[0]) : []; }),
    ...agentHosts(command[0] ?? ""),
    ...p.allowHosts,
  ])];
  const unbounded = p.secrets.filter((n) => { const s = byName.get(n); return s && egressOf(s, categoryOf).length === 0; });
  // `keylo shell` fails closed: a secret with no list of sites just can't be sent from the sandbox.
  const limited = p.isolateNet;
  const go = async (inTerminal: boolean) => { setBusy(true); try { await onStart(inTerminal); } finally { setBusy(false); } };

  return (
    <>
      <header className="sandbox-head">
        <div className="sandbox-head-title">
          <span className="agents-row-icon"><Bookmark size={15} /></span>
          <div>
            <h3>{p.name}</h3>
            <div className="muted small-text mono">{p.folder ?? defaults.home} · {command.join(" ")}</div>
          </div>
        </div>
        <div className="sandbox-head-actions">
          <button className="button" onClick={onEdit}><Pencil size={14} /> Edit</button>
          {confirming ? (
            <>
              <button className="button danger-fill" onClick={onDelete}><Trash2 size={14} /> Delete it</button>
              <button className="button" onClick={() => setConfirming(false)}>Keep</button>
            </>
          ) : (
            <button className="button" onClick={() => setConfirming(true)}><Trash2 size={14} /> Delete</button>
          )}
        </div>
      </header>
      <div className="profile-detail">
        <div className="profile-start">
          <button className="button primary" disabled={busy || missing.length > 0} onClick={() => go(true)}><Play size={14} /> Start in {defaults.terminalName}</button>
          <button className="button" disabled={busy || missing.length > 0} onClick={() => go(false)}><SquareTerminal size={14} /> Start inside Keylo</button>
          <span className="muted small-text">{busy ? "Starting…" : `Asks for ${verifier}.`}</span>
        </div>
        {missing.length > 0 && <p className="warning small-text">{missing.join(", ")} {missing.length === 1 ? "no longer exists" : "no longer exist"}. Edit the sandbox to choose again.</p>}

        <Section icon={<KeyRound size={15} />} title="Secrets it may use">
          <ul className="boundary-list">
            {p.secrets.map((n) => <li key={n}><span className="mono">{n}</span>{!byName.has(n) && <span className="chip">missing</span>}</li>)}
            {p.categories.map((c) => <li key={c}><span className="mono">{c}/</span></li>)}
          </ul>
        </Section>
        <Section icon={<Globe size={15} />} title="Network" note={limited ? (hosts.length ? "Limited" : "No way out") : "Not limited"} warn={!limited}>
          {limited && hosts.length > 0 && <ul className="boundary-list">{hosts.map((h) => <li key={h} className="mono">{h}</li>)}</ul>}
          {limited && unbounded.length > 0 && <p className="muted small-text">{unbounded.join(", ")} {unbounded.length === 1 ? "has" : "have"} no list of sites, so the sandbox can't send {unbounded.length === 1 ? "it" : "them"} anywhere.</p>}
        </Section>
        <Section icon={<FileLock2 size={15} />} title="Files" note={p.isolateFs && defaults.filesSupported ? "Protected" : "Not protected"} warn={!p.isolateFs || !defaults.filesSupported}>
          {p.isolateFs && !defaults.filesSupported && <p className="muted small-text">{defaults.filesNote}</p>}
        </Section>
      </div>
    </>
  );
}

/** Keeps the sandbox list live: the shell's events and its exit. */
export function useSandboxes() {
  const [list, setList] = useState<SandboxSummary[]>([]);
  useEffect(() => {
    api.sandboxes().then(setList).catch(() => {});
    const ev = listen<{ id: number; event: SandboxEvent }>("keylo://sandbox-event", (e) => {
      setList((l) => l.map((s) => (s.id === e.payload.id ? { ...s, events: [...s.events, e.payload.event] } : s)));
    });
    const exit = listen<{ id: number; code: number | null }>("keylo://sandbox-exit", (e) => {
      setList((l) => l.map((s) => (s.id === e.payload.id ? { ...s, running: false, exitCode: e.payload.code } : s)));
    });
    return () => { ev.then((f) => f()); exit.then((f) => f()); };
  }, []);
  return [list, setList] as const;
}

export function SandboxItem({ s, active, onClick }: { s: SandboxSummary; active: boolean; onClick: () => void }) {
  const blocked = s.events.filter((e) => e.event === "blocked").length;
  return (
    <button className={`sandbox-item${active ? " active" : ""}`} onClick={onClick} aria-current={active ? "true" : undefined}>
      <span className={`sandbox-dot${s.running ? " on" : ""}`} aria-hidden="true" />
      <span className="sandbox-item-text">
        <span className="sandbox-item-title">{s.title}</span>
        <span className="muted small-text">
          {s.running ? `started ${timeAgo(s.started)}` : "ended"}
          {blocked > 0 && <> · <span className="sandbox-blocked-count">{blocked} blocked</span></>}
        </span>
      </span>
      {s.running && <span className="security-nav-badge strong">Running</span>}
    </button>
  );
}

/** The sandbox's boundary, from its start event, plus what happened at it. */
function Boundary({ s, run }: { s: SandboxSummary; run: Run }) {
  const start = startOf(s);
  const [uses, setUses] = useState<AuditRow[]>([]);
  const load = useCallback(() => {
    api.audit(1000).then((rows) => setUses(rows.filter((r) => r.keyId === s.keyId))).catch(() => {});
  }, [s.keyId]);
  useEffect(() => {
    load();
    if (!s.running) return;
    const t = setInterval(load, 3000);
    return () => clearInterval(t);
  }, [load, s.running, run]);

  const blocked = useMemo(() => {
    const m = new Map<string, { n: number; last: string }>();
    for (const e of s.events) if (e.event === "blocked" && e.host) {
      const x = m.get(e.host) ?? { n: 0, last: e.time };
      m.set(e.host, { n: x.n + 1, last: e.time });
    }
    return [...m.entries()].sort((a, b) => b[1].last.localeCompare(a[1].last));
  }, [s.events]);

  if (!start) {
    return (
      <aside className="sandbox-boundary">
        <p className="muted small-text">{s.running ? "Waiting for the sandbox to start (it may be asking for your presence)…" : s.mode === "terminal" ? "It hasn't started, or it didn't: check its terminal window." : "The sandbox didn't start. Its output is on the left."}</p>
      </aside>
    );
  }
  const net = start.net ?? "off";
  const netLabel = net === "kernel" ? "Limited · enforced by the OS" : net === "proxy" ? "Limited · HTTP(S) proxy" : net === "unbounded" ? "Not limited · a secret may go anywhere" : "Not limited";

  return (
    <aside className="sandbox-boundary" aria-label="Boundary">
      <Section icon={<KeyRound size={15} />} title="Secrets it may use">
        <ul className="boundary-list">
          {(start.secrets ?? []).map((n) => {
            const k = uses.filter((u) => u.secrets.some((x) => x === n || x.startsWith(`${n}@`) || x.startsWith(`${n}:`))).length;
            return <li key={n}><span className="mono">{n}</span>{k > 0 && <span className="chip">{k} use{k === 1 ? "" : "s"}</span>}</li>;
          })}
          {(start.categories ?? []).map((c) => <li key={c}><span className="mono">{c}/</span></li>)}
        </ul>
      </Section>

      <Section icon={<Globe size={15} />} title="Network" note={netLabel} warn={net === "unbounded" || net === "off"}>
        {(start.hosts ?? []).length > 0 && <ul className="boundary-list">{start.hosts!.map((h) => <li key={h} className="mono">{h}</li>)}</ul>}
        {blocked.length > 0 && (
          <>
            <div className="boundary-sub"><Ban size={13} /> Refused</div>
            <ul className="boundary-list">
              {blocked.map(([h, x]) => <li key={h} className="boundary-blocked"><span className="mono">{h}</span><span className="muted small-text">{x.n > 1 ? `${x.n}× · ` : ""}{timeAgo(x.last)}</span></li>)}
            </ul>
          </>
        )}
      </Section>

      <Section icon={<FileLock2 size={15} />} title="Files" note={start.isolateFs ? "Protected" : "Not protected"} warn={!start.isolateFs}>
        {start.isolateFs && (
          <>
            <div className="boundary-sub">Hidden</div>
            <div className="boundary-paths mono">{(start.hidden ?? []).join("  ")}</div>
            {(start.readOnly ?? []).length > 0 && (
              <>
                <div className="boundary-sub">Read-only</div>
                <div className="boundary-paths mono">{start.readOnly!.join("  ")}</div>
              </>
            )}
            <div className="boundary-sub">Writable</div>
            <div className="boundary-paths mono">{s.folder}</div>
          </>
        )}
      </Section>

      <Section icon={<Variable size={15} />} title="Environment" note={start.shield ? "Cloud logins shielded" : undefined}>
        {(start.scrubbed ?? []).length > 0
          ? <div className="boundary-paths mono">Removed: {start.scrubbed!.join("  ")}</div>
          : <p className="muted small-text">No credential variables to remove.</p>}
      </Section>

      <Section icon={<Clock size={15} />} title="Secret uses">
        {uses.length === 0 ? <p className="muted small-text">None yet.</p> : (
          <ul className="boundary-list">
            {uses.slice(0, 30).map((u, i) => (
              <li key={i}><span>{u.operation} <span className="mono">{u.secrets.join(", ")}</span></span><span className="muted small-text">{timeAgo(u.time)}</span></li>
            ))}
          </ul>
        )}
      </Section>
    </aside>
  );
}

function Section({ icon, title, note, warn, children }: { icon: React.ReactNode; title: string; note?: string; warn?: boolean; children?: React.ReactNode }) {
  return (
    <section className="boundary-section">
      <h3>{icon} {title}{note && <span className={`boundary-note${warn ? " warn" : ""}`}>{note}</span>}</h3>
      {children}
    </section>
  );
}
