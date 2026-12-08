import { useCallback, useEffect, useState } from "react";
import { AppWindow, Box, CircleStop, ClipboardX, Cpu, Lock, Plug, RefreshCw, ShieldCheck, Terminal } from "lucide-react";
import { api, timeAgo, type KeyloProcess } from "../api";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";

/** How often the list refreshes while it's on screen. */
const REFRESH_MS = 3000;

/** What a process is, in a few words. */
export function roleLabel(p: KeyloProcess): string {
  switch (p.role.kind) {
    case "mcp": return "MCP server for agents";
    case "sandbox": return "Sandbox";
    case "cli": return p.role.command ? `keylo ${p.role.command}` : "keylo command";
    case "helper": return "Clipboard clearer";
    case "approval": return "Approval window";
    case "app": return "Keylo app, another window";
  }
}

function RoleIcon({ p }: { p: KeyloProcess }) {
  const size = 15;
  switch (p.role.kind) {
    case "mcp": return <Plug size={size} />;
    case "sandbox": return <Box size={size} />;
    case "cli": return <Terminal size={size} />;
    case "helper": return <ClipboardX size={size} />;
    case "approval": return <ShieldCheck size={size} />;
    case "app": return <AppWindow size={size} />;
  }
}

type Confirm = { kind: "one"; p: KeyloProcess } | { kind: "all" };

/**
 * "Lock and disconnect agents": asks first, then locks Keylo and stops every MCP server (the
 * Running now page, and the Connected now strip on Agents).
 */
export function LockDisconnect({ run, onLock, servers, disabled, primary }: {
  run: Run;
  onLock: () => Promise<void>;
  /** MCP servers running now, for the question. */
  servers: number;
  disabled?: boolean;
  primary?: boolean;
}) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setOpen(false);
    setBusy(true);
    try {
      const r = await run(() => api.lockAndDisconnectAgents());
      if (r) {
        if (r.failed.length) toast(r.failed.join(" "), true);
        else toast(r.stopped === 0 ? "Nothing needed stopping." : `Stopped ${r.stopped}.`);
        await onLock();
      }
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <button className={`button small${primary ? " primary" : " lock-disconnect"}`} onClick={() => setOpen(true)} disabled={disabled || busy}
        title="Lock Keylo, then stop every MCP server"><Lock size={14} /> Lock and disconnect agents</button>
      {open && (
        <Modal title="Lock Keylo and disconnect agents?" onClose={() => setOpen(false)}
          footer={<>
            <button className="button" onClick={() => setOpen(false)}>Cancel</button>
            <button className="button danger-fill" onClick={go} autoFocus>Lock and disconnect</button>
          </>}>
          <p>
            Keylo locks, then every MCP server stops{servers ? ` (${servers} running now)` : ""}. Agents can't use your
            secrets until you unlock Keylo and they start Keylo again.
          </p>
        </Modal>
      )}
    </>
  );
}

/**
 * Agents → Running on this computer: the Keylo programs running as you (agents' MCP servers, keylo
 * commands, sandboxes, other Keylo windows), what started each, and Stop. Refreshes while it's open.
 * The backend checks each one again right before stopping it, so only Keylo's own programs are hit.
 */
export default function RunningProcesses({ run, onLock }: { run: Run; onLock: () => Promise<void> }) {
  const toast = useToast();
  const [list, setList] = useState<KeyloProcess[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<Confirm | null>(null);

  const load = useCallback(() => api.keyloProcesses().then(setList), []);
  useEffect(() => {
    run(load);
    const tick = () => { if (document.visibilityState === "visible") load().catch(() => {}); };
    const t = setInterval(tick, REFRESH_MS);
    window.addEventListener("focus", tick);
    return () => { clearInterval(t); window.removeEventListener("focus", tick); };
  }, [run, load]);

  const servers = (list ?? []).filter((p) => p.role.kind === "mcp");

  const report = (r: { stopped: number; failed: string[] }) => {
    if (r.failed.length) toast(r.failed.join(" "), true);
    else toast(r.stopped === 0 ? "Nothing needed stopping." : `Stopped ${r.stopped}.`);
  };

  const stop = async (targets: KeyloProcess[]) => {
    setConfirm(null);
    setBusy(true);
    try {
      const r = await run(() => api.stopKeyloProcesses(targets.map((p) => ({ pid: p.pid, startedMs: p.startedMs }))));
      if (r) report(r);
      await load().catch(() => {});
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="agent-detail">
      <header className="agent-head">
        <span className="connect-icon"><Cpu size={20} /></span>
        <div className="agent-title">
          <strong>Running on this computer</strong>
          <span className="muted small-text">The Keylo programs running as you, besides this window. Updates every few seconds.</span>
        </div>
        <div className="agent-actions">
          <button className="button small" onClick={() => run(load)} disabled={busy} title="Refresh the list"><RefreshCw size={14} /> Refresh</button>
          <button className="button small" onClick={() => setConfirm({ kind: "all" })} disabled={busy || !list?.length}><CircleStop size={14} /> Stop all</button>
          <LockDisconnect run={run} onLock={onLock} servers={servers.length} disabled={busy} primary />
        </div>
      </header>

      {list === null ? (
        <p className="muted small-text">Looking…</p>
      ) : list.length === 0 ? (
        <p className="muted small-text">Nothing else from Keylo is running. Agents start their own MCP server when they need Keylo.</p>
      ) : (
        <ul className="process-list" aria-label="Running Keylo programs">
          {list.map((p) => (
            <li key={p.pid} className="process-row">
              <span className="agents-row-icon"><RoleIcon p={p} /></span>
              <span className="process-text">
                <span className="process-title">
                  {roleLabel(p)} <span className="muted small-text mono process-pid">PID {p.pid}</span>
                </span>
                <span className="muted small-text">
                  <span title={new Date(p.startedMs).toLocaleString()}>Started {timeAgo(new Date(p.startedMs).toISOString())}</span>
                  {" · "}
                  {p.parent ? <>by {p.parent}</> : <>the app that started it has closed</>}
                </span>
              </span>
              <button className="button small" disabled={busy} onClick={() => setConfirm({ kind: "one", p })}><CircleStop size={14} /> Stop</button>
            </li>
          ))}
        </ul>
      )}
      <p className="muted small-text">
        Stopping an MCP server cuts that agent off from Keylo until the agent starts it again (usually when you restart the agent).
      </p>

      {confirm?.kind === "one" && (
        <Modal title={`Stop ${roleLabel(confirm.p)}?`} onClose={() => setConfirm(null)}
          footer={<>
            <button className="button" onClick={() => setConfirm(null)}>Cancel</button>
            <button className="button danger-fill" onClick={() => stop([confirm.p])} autoFocus>Stop</button>
          </>}>
          <p>
            {confirm.p.role.kind === "mcp"
              ? `${confirm.p.parent ?? "The agent that uses it"} loses Keylo's tools until it starts the server again.`
              : "It stops right away. Anything it was doing is cut off."}
          </p>
          <p className="muted small-text">PID {confirm.p.pid}{confirm.p.parent ? `, started by ${confirm.p.parent}` : ""}.</p>
        </Modal>
      )}
      {confirm?.kind === "all" && list && (
        <Modal title={`Stop all ${list.length} Keylo program${list.length === 1 ? "" : "s"}?`} onClose={() => setConfirm(null)}
          footer={<>
            <button className="button" onClick={() => setConfirm(null)}>Cancel</button>
            <button className="button danger-fill" onClick={() => stop(list)} autoFocus>Stop all</button>
          </>}>
          <p>Every program in the list stops right away. This window stays open.</p>
          <ul className="process-confirm-list small-text">
            {list.map((p) => <li key={p.pid}>{roleLabel(p)}{p.parent ? `, by ${p.parent}` : ""} <span className="muted mono">PID {p.pid}</span></li>)}
          </ul>
        </Modal>
      )}
    </div>
  );
}
