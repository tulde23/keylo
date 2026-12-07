import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, AppWindow, Blocks, Bot, Check, Code2, Copy, Cpu, Folder, KeyRound, MessageSquare, Plug, Plus, RefreshCw, SlidersHorizontal, SquareTerminal, Trash2, Unplug } from "lucide-react";
import { isUnder } from "../categoryTree";
import { api, timeAgo, type AccessKey, type AppInfo, type AuditRow, type ConnectedApp, type CategorySummary, type ClaudeStatus, type McpClient, type SandboxDefaults, type SandboxProfile, type SandboxSummary, type Secret, type SecretType } from "../api";
import type { Run } from "../App";
import RunningProcesses from "./RunningProcesses";
import SandboxLauncher from "./SandboxLauncher";
import { ProfileDetail, SandboxDetail, SandboxItem, SandboxProfileRow, startProfile, useSandboxes, type LaunchRequest } from "./SandboxesView";
import { KeyEditor } from "./SettingsView";
import { AppDetail, AppEditor, AppItem } from "./AppEditor";
import UsesChart from "./UsesChart";
import { Modal, useToast } from "./ui";

type Connect = { kind: "code" | "other"; existing: null } | { kind: "client"; client: McpClient; existing: null } | { kind: "change"; existing: AccessKey };

type Selection = { kind: "key"; id: string } | { kind: "app"; id: string } | { kind: "sandbox"; id: number } | { kind: "profile"; id: string } | { kind: "connect" } | { kind: "processes" };

/**
 * Agents: every app or AI tool that can use your secrets through Keylo, as one list beside the
 * selected one's details — what it may use, what it has used lately, and how to change or end its
 * access. Apps connect from the "Connect an app" row; coding agents run in a terminal show up as
 * sandboxes in the same list (that group appears once one is installed, or a sandbox exists). "Running now"
 * lists Keylo's own processes on this computer (agents' MCP servers, keylo commands) and stops them.
 */
export default function AgentsView(props: {
  info: AppInfo;
  secrets: Secret[];
  types: SecretType[];
  categories: CategorySummary[];
  categoryOf: (s: Secret) => CategorySummary | undefined;
  run: Run;
  version: number;
  launch: LaunchRequest | null;
  /** Locks Keylo (the app's lock flow), after "Lock and disconnect agents". */
  onLock: () => Promise<void>;
}) {
  const { run } = props;
  const toast = useToast();
  const [keys, setKeys] = useState<AccessKey[] | null>(null);
  const [audit, setAudit] = useState<AuditRow[]>([]);
  const [code, setCode] = useState<ClaudeStatus | null>(null);
  const [clients, setClients] = useState<McpClient[]>([]);
  const [defaults, setDefaults] = useState<SandboxDefaults | null>(null);
  const [profiles, setProfiles] = useState<SandboxProfile[]>([]);
  const [sandboxes, setSandboxes] = useSandboxes();
  const [selected, setSelected] = useState<Selection | null>(null);
  const [launcher, setLauncher] = useState<{ initial: Partial<SandboxProfile> | null; edit?: boolean } | null>(null);
  const [editing, setEditing] = useState<Connect | null>(null);
  const [snippet, setSnippet] = useState<{ name: string; token: string } | null>(null);
  const [apps, setApps] = useState<ConnectedApp[]>([]);
  const [appEditor, setAppEditor] = useState<{ existing: ConnectedApp | null } | null>(null);

  const load = useCallback(async () => {
    const [k, a, c, d, p] = await Promise.all([
      api.keys(), api.audit(2000), api.claudeStatus().catch(() => null), api.mcpClients().catch(() => [] as McpClient[]),
      api.connectedApps().catch(() => [] as ConnectedApp[]),
    ]);
    setKeys(k); setAudit(a); setCode(c); setClients(d); setApps(p);
  }, []);
  useEffect(() => { run(load); }, [run, load, props.version]);
  // Apps use secrets through their own `keylo mcp` process, which only writes the audit log: nothing
  // tells this window. So while the page is open, pick up new uses (and keys) every few seconds, and
  // reload everything (connections included) when Keylo comes back to the front.
  useEffect(() => {
    const quick = () => {
      if (document.visibilityState !== "visible") return;
      Promise.all([api.keys(), api.audit(2000), api.connectedApps().catch(() => null)]).then(([k, a, p]) => {
        setKeys(k);
        if (p) setApps(p);
        setAudit((prev) => (prev.length === a.length && prev[0]?.time === a[0]?.time ? prev : a));
      }).catch(() => {});
    };
    const t = setInterval(quick, 4000);
    const focus = () => { load().catch(() => {}); };
    window.addEventListener("focus", focus);
    return () => { clearInterval(t); window.removeEventListener("focus", focus); };
  }, [load]);
  useEffect(() => {
    api.sandboxDefaults().then(setDefaults).catch(() => {});
    api.sandboxProfiles().then(setProfiles).catch(() => {});
  }, []);
  useEffect(() => {
    if (props.launch) setLauncher({ initial: props.launch.initial });
  }, [props.launch]);

  // The apps: your access keys, but not sandboxes' short-lived ones (those are the sandboxes).
  const agents = useMemo(() => (keys ?? []).filter((k) => !k.sandboxed && !k.app && !/^keylo (shell|sandbox) /.test(k.name)), [keys]);
  // An app's uses are logged under its name, by the keys of its runs (not a standing key's).
  const appUses = (a: ConnectedApp) => audit.filter((r) => r.key === a.name && !agents.some((k) => k.id === r.keyId));
  const kindOf = (k: AccessKey): Kind =>
    clients.find((c) => c.registered && c.keyId === k.id) ?? (code?.keyId === k.id ? "code" : "key");
  const usesOf = (k: AccessKey) => audit.filter((r) => r.keyId === k.id);
  const canSandbox = !!defaults && defaults.agentsInstalled.length > 0;
  const showSandboxes = canSandbox || profiles.length > 0 || sandboxes.length > 0;

  // Start on something useful: a running sandbox, else the first app, else how to connect one.
  useEffect(() => {
    if (keys === null) return;
    const gone = selected === null
      || (selected.kind === "key" && !agents.some((k) => k.id === selected.id))
      || (selected.kind === "app" && !apps.some((a) => a.id === selected.id))
      || (selected.kind === "sandbox" && !sandboxes.some((s) => s.id === selected.id))
      || (selected.kind === "profile" && !profiles.some((p) => p.name === selected.id));
    if (!gone) return;
    const live = sandboxes.find((s) => s.running);
    setSelected(live ? { kind: "sandbox", id: live.id } : agents[0] ? { kind: "key", id: agents[0].id } : { kind: "connect" });
  }, [keys, agents, apps, sandboxes, profiles, selected]);

  const revoke = async (k: AccessKey) => {
    const kind = kindOf(k);
    const ok = await run(async () => { await api.revokeKey(k.id); return true; });
    if (!ok) return;
    if (typeof kind === "object") await run(() => api.disconnectMcpClient(kind.id));
    toast(typeof kind === "object" ? `${kind.name} is disconnected. Restart it to drop Keylo's tools.` : `'${k.name}' can no longer use your secrets.`);
    setSelected(null);
    run(load);
  };
  /** Points a connected app at this Keylo: a new key with the same scope, then the old one revoked. */
  const reconnect = async (k: AccessKey) => {
    const kind = kindOf(k);
    const days = k.expires ? Math.max(1, Math.ceil((new Date(k.expires).getTime() - Date.now()) / 86_400_000)) : null;
    const token = await run(() => api.createKey({ name: k.name, scope: k.scope, categories: k.categories, secrets: k.secrets, expiresDays: days, changes: k.changes }));
    if (!token) return;
    const ok = await run(async () => { if (typeof kind === "object") await api.connectMcpClient(kind.id, token); else await api.addToClaude(token); return true; });
    if (!ok) return;
    await run(() => api.revokeKey(k.id));
    toast(typeof kind === "object" ? `Reconnected. ${kind.reload}` : "Reconnected. Restart Claude Code (or run /mcp) to use it.");
    setSelected(null);
    run(load);
  };
  const removeProfile = async (name: string) => {
    const p = await run(() => api.deleteSandboxProfile(name));
    if (p) { setProfiles(p); toast(`Deleted '${name}'.`); }
  };

  const codeConnected = !!code?.registered && !!code.keyName;
  // Whether the app's settings still point at this Keylo (null: not an app Keylo connected).
  const staleOf = (k: AccessKey) => { const w = kindOf(k); return typeof w === "object" ? w : w === "code" ? code : null; };
  const isSel = (s: Selection) => !!selected && selected.kind === s.kind && (s.kind === "connect" || s.kind === "processes" || (selected as { id: unknown }).id === (s as { id: unknown }).id);
  const currentKey = selected?.kind === "key" ? agents.find((k) => k.id === selected.id) ?? null : null;
  const currentApp = selected?.kind === "app" ? apps.find((a) => a.id === selected.id) ?? null : null;
  const launchApp = async (a: ConnectedApp) => {
    const ok = await run(async () => { await api.launchApp(a.id); return true; });
    if (ok) toast(`Starting ${a.name}. Approve it with ${props.info.verifierName}.`);
    setTimeout(() => run(load), 4000);
  };
  const removeApp = async (a: ConnectedApp) => {
    const problems = await run(() => api.removeApp(a.id));
    if (!problems) return;
    toast(`Removed ${a.name}. It can't use your secrets any more.`);
    if (problems.length) toast(problems.join(" "), true);
    setSelected(null);
    run(load);
  };
  const currentProfile = selected?.kind === "profile" ? profiles.find((p) => p.name === selected.id) ?? null : null;
  const started = (s: SandboxSummary) => { setSandboxes((l) => [...l, s]); setSelected({ kind: "sandbox", id: s.id }); };
  const currentSandbox = selected?.kind === "sandbox" ? sandboxes.find((s) => s.id === selected.id) ?? null : null;
  const running = sandboxes.filter((s) => s.running);
  const ended = sandboxes.filter((s) => !s.running);

  return (
    <main className="agents-view">
      <div className="sandboxes agents-shell">
        <aside className="sandbox-list security-nav agents-nav" aria-label="Agents">
          <h2 className="security-nav-title"><Bot size={18} aria-hidden /> Agents</h2>
          <div className="sandbox-group">Apps</div>
          {keys !== null && agents.length === 0 && <div className="agents-empty muted small-text">None connected yet.</div>}
          {agents.map((k) => (
            <AppRow key={k.id} k={k} kind={kindOf(k)} uses={usesOf(k)} active={isSel({ kind: "key", id: k.id })}
              reconnect={(() => { const s = staleOf(k); return !!s && s.registered && !s.pointsAt; })()}
              onClick={() => setSelected({ kind: "key", id: k.id })} />
          ))}
          <button className={`sandbox-item agents-add${isSel({ kind: "connect" }) ? " active" : ""}`} onClick={() => setSelected({ kind: "connect" })}>
            <span className="agents-row-icon"><Plus size={15} /></span> <span>Connect an app</span>
          </button>

          <div className="sandbox-group">Launched by Keylo</div>
          {apps.map((a) => (
            <AppItem key={a.id} a={a} uses={appUses(a)} active={isSel({ kind: "app", id: a.id })} onClick={() => setSelected({ kind: "app", id: a.id })} />
          ))}
          <button className="sandbox-item agents-add" onClick={() => setAppEditor({ existing: null })}>
            <span className="agents-row-icon"><Plus size={15} /></span> <span>Add an app</span>
          </button>

          {showSandboxes && (
            <>
              <div className="sandbox-group">Sandboxes</div>
              {running.map((s) => <SandboxItem key={s.id} s={s} active={isSel({ kind: "sandbox", id: s.id })} onClick={() => setSelected({ kind: "sandbox", id: s.id })} />)}
              {ended.map((s) => <SandboxItem key={s.id} s={s} active={isSel({ kind: "sandbox", id: s.id })} onClick={() => setSelected({ kind: "sandbox", id: s.id })} />)}
              {profiles.map((p) => (
                <SandboxProfileRow key={p.name} p={p} active={isSel({ kind: "profile", id: p.name })} onClick={() => setSelected({ kind: "profile", id: p.name })} />
              ))}
              {canSandbox && (
                <button className="sandbox-item agents-add" onClick={() => setLauncher({ initial: null })}>
                  <span className="agents-row-icon"><Plus size={15} /></span> <span>New sandbox</span>
                </button>
              )}
            </>
          )}

          <div className="sandbox-group">This computer</div>
          <button className={`sandbox-item${isSel({ kind: "processes" }) ? " active" : ""}`} onClick={() => setSelected({ kind: "processes" })}
            aria-current={isSel({ kind: "processes" }) ? "true" : undefined}>
            <span className="agents-row-icon"><Cpu size={15} /></span>
            <span className="sandbox-item-text">
              <span className="sandbox-item-title">Running now</span>
              <span className="muted small-text">MCP servers and other Keylo programs</span>
            </span>
          </button>
        </aside>

        <section className="sandbox-detail">
          {selected?.kind === "processes" ? (
            <RunningProcesses run={run} onLock={props.onLock} />
          ) : currentSandbox ? (
            <SandboxDetail s={currentSandbox} run={run} onRemoved={() => { setSandboxes((l) => l.filter((x) => x.id !== currentSandbox.id)); setSelected(null); }} />
          ) : currentProfile && defaults ? (
            <ProfileDetail p={currentProfile} defaults={defaults} secrets={props.secrets} categoryOf={props.categoryOf} verifier={props.info.verifierName}
              onStart={async (inTerminal) => { const s = await startProfile(currentProfile, inTerminal, defaults.home, run); if (s) started(s); }}
              onEdit={() => setLauncher({ initial: currentProfile, edit: true })}
              onDelete={() => removeProfile(currentProfile.name)} />
          ) : currentApp ? (
            <AppDetail a={currentApp} uses={appUses(currentApp)} secrets={props.secrets} verifier={props.info.verifierName}
              onLaunch={() => launchApp(currentApp)}
              onChange={() => setAppEditor({ existing: currentApp })}
              onRemove={() => removeApp(currentApp)} />
          ) : currentKey ? (
            <AgentDetail k={currentKey} kind={kindOf(currentKey)} uses={usesOf(currentKey)}
              stale={staleOf(currentKey)}
              secrets={props.secrets}
              onChange={() => setEditing({ kind: "change", existing: currentKey })}
              onRevoke={() => revoke(currentKey)}
              onReconnect={() => reconnect(currentKey)} />
          ) : selected?.kind === "connect" ? (
            <div className="agents-connect">
              <h3>Connect an app</h3>
              <p className="muted small-text">Each app gets its own key: it can use only the secrets you choose, never sees their values, and can't change anything.</p>
              <ConnectCard icon={<Code2 size={20} />} title="Claude Code" done={codeConnected}
                text={code?.cliInstalled === false ? "Claude Code ('claude') isn't installed." : "Let Claude Code use the secrets you choose, in every project."}
                disabled={code?.cliInstalled === false}
                onConnect={() => setEditing({ kind: "code", existing: null })} />
              {clients.filter((c) => c.installed).map((c) => (
                <ConnectCard key={c.id} icon={groupIcon(c.group, 20)} title={c.name} done={c.registered && !!c.keyName}
                  text={`Let ${c.name} use the secrets you choose.`}
                  onConnect={() => setEditing({ kind: "client", client: c, existing: null })} />
              ))}
              <ConnectCard icon={<AppWindow size={20} />} title="An app on this computer" action="Add an app"
                text="A program that signs in with your credentials, such as a trading tool. Keylo starts it with the secrets you pick, for that run only."
                onConnect={() => setAppEditor({ existing: null })} />
              <ConnectCard icon={<Blocks size={20} />} title="Another app"
                text="Zed, Goose, opencode, Cline or any other app that runs MCP servers: get the settings to paste into it."
                onConnect={() => setEditing({ kind: "other", existing: null })} />
              {clients.some((c) => !c.installed) && (
                <p className="muted small-text agents-missing">
                  Not found on this computer: {clients.filter((c) => !c.installed).map((c) => c.name).join(", ")}. Install one and open it once, and it shows up here.
                </p>
              )}
              {canSandbox && (
                <ConnectCard icon={<SquareTerminal size={20} />} title="A coding agent, in a sandbox" action="New sandbox"
                  text="Run Claude Code (or another agent) from a terminal with only the secrets you pick, kept away from your other logins."
                  onConnect={() => setLauncher({ initial: null })} />
              )}
            </div>
          ) : (
            <div className="sandbox-pick agents-welcome">
              <span className="agents-welcome-icon"><Bot size={26} aria-hidden /></span>
              <h2>Agents use your secrets without seeing them</h2>
              <p className="muted">
                Apps and AI tools reach your secrets through Keylo, and only the ones you allow. Pick one on the left to see what it
                can use and what it's done, or connect a new one.
              </p>
              <button className="button primary" onClick={() => setSelected({ kind: "connect" })}><Plus size={16} /> Connect an app</button>
            </div>
          )}
        </section>
      </div>

      {launcher && defaults && (
        <SandboxLauncher
          info={props.info}
          defaults={defaults}
          secrets={props.secrets}
          categoryOf={props.categoryOf}
          profiles={profiles}
          initial={launcher.initial}
          editing={launcher.edit ? launcher.initial?.name ?? null : null}
          run={run}
          onProfiles={setProfiles}
          onClose={() => setLauncher(null)}
          onStarted={(s) => { setLauncher(null); started(s); }}
          onSaved={(name) => { setLauncher(null); setSelected({ kind: "profile", id: name }); toast(`Saved '${name}'.`); }}
        />
      )}

      {editing && (
        <KeyEditor
          existing={editing.kind === "change" ? editing.existing : null}
          defaultName={editing.kind === "client" ? editing.client.name : editing.kind === "other" ? "" : "Claude Code"}
          intro={editing.kind === "client" || editing.kind === "code"
            ? `Choose what ${editing.kind === "client" ? editing.client.name : "Claude Code"} may use. It can use these without asking you, never see their values, and can't change anything.`
            : editing.kind === "other" ? "Name it after the app (e.g. Zed) and choose what it may use. Next you'll get the settings to paste into the app." : undefined}
          categories={props.categories}
          secrets={props.secrets}
          types={props.types}
          run={run}
          onClose={() => setEditing(null)}
          onSaved={async (created) => {
            const kind = editing.kind;
            const client = editing.kind === "client" ? editing.client : null;
            setEditing(null);
            if (created && client) {
              const ok = await run(async () => { await api.connectMcpClient(client.id, created.token); return true; });
              if (ok) toast(`${client.name} is connected. ${client.reload}`);
            } else if (created && kind === "other") {
              setSnippet(created);
            } else if (created && kind === "code") {
              const ok = await run(async () => { await api.addToClaude(created.token); return true; });
              if (ok) toast("Claude Code is connected. Restart it (or run /mcp) to load Keylo's tools.");
            } else {
              toast("Saved.");
            }
            run(load);
          }}
        />
      )}

      {appEditor && (
        <AppEditor existing={appEditor.existing} categories={props.categories} secrets={props.secrets} types={props.types}
          verifier={props.info.verifierName} run={run}
          onClose={() => setAppEditor(null)}
          onSaved={(id) => { setAppEditor(null); setSelected({ kind: "app", id }); run(load); }} />
      )}

      {snippet && <SnippetDialog info={props.info} name={snippet.name} token={snippet.token} onClose={() => { setSnippet(null); run(load); }} />}
    </main>
  );
}

function ConnectCard({ icon, title, text, disabled, done, action, onConnect }: { icon: React.ReactNode; title: string; text: string; disabled?: boolean; done?: boolean; action?: string; onConnect: () => void }) {
  return (
    <div className="card connect-card">
      <span className="connect-icon">{icon}</span>
      <div className="connect-text">
        <strong>{title}</strong>
        <span className="muted small-text">{done ? "Connected. It's in the list on the left." : text}</span>
      </div>
      {done ? <span className="chip chip-soft"><Check size={13} /> Connected</span> : (
        <button className="button primary small" disabled={disabled} onClick={onConnect}>{action ? <Plus size={14} /> : <Plug size={14} />} {action ?? "Connect"}</button>
      )}
    </div>
  );
}

/** What an access key belongs to: an app Keylo connected (by its settings file), Claude Code, or neither. */
type Kind = McpClient | "code" | "key";
const groupIcon = (group: McpClient["group"], size: number) =>
  group === "chat" ? <MessageSquare size={size} /> : group === "editor" ? <Code2 size={size} /> : <SquareTerminal size={size} />;
const iconOf = (kind: Kind, size: number) =>
  typeof kind === "object" ? groupIcon(kind.group, size) : kind === "code" ? <Code2 size={size} /> : <KeyRound size={size} />;
const thisWeek = (uses: AuditRow[]) => { const week = Date.now() - 7 * 86_400_000; return uses.filter((u) => new Date(u.time).getTime() >= week).length; };

/** An app in the list: whether it's been busy this week, at a glance. */
function AppRow({ k, kind, uses, active, reconnect, onClick }: { k: AccessKey; kind: Kind; uses: AuditRow[]; active: boolean; reconnect: boolean; onClick: () => void }) {
  const recent = thisWeek(uses);
  const days = k.expires ? Math.ceil((new Date(k.expires).getTime() - Date.now()) / 86_400_000) : null;
  const badge = k.expired ? { text: "Expired", tone: "consider" }
    : reconnect ? { text: "Reconnect", tone: "consider" }
    : days !== null && days <= 7 ? { text: days <= 1 ? "Ends today" : `${days} days left`, tone: "reasonable" }
    : k.scope === "all" ? { text: "Every secret", tone: "reasonable" }
    : null;
  return (
    <button className={`sandbox-item${active ? " active" : ""}`} onClick={onClick} aria-current={active ? "true" : undefined}>
      <span className="agents-row-icon">{iconOf(kind, 16)}</span>
      <span className="sandbox-item-text">
        <span className="sandbox-item-title">{k.name}</span>
        <span className="muted small-text">
          {k.expired ? "expired" : recent > 0 ? `${recent} use${recent === 1 ? "" : "s"} this week` : uses.length ? `last used ${timeAgo(uses[0].time)}` : "never used"}
        </span>
      </span>
      {badge && <span className={`security-nav-badge ${badge.tone}`}>{badge.text}</span>}
    </button>
  );
}

function AgentDetail({ k, kind, uses, stale, secrets, onChange, onRevoke, onReconnect }: {
  k: AccessKey;
  kind: Kind;
  uses: AuditRow[];
  stale: { registered: boolean; pointsAt: boolean; command: string | null } | null;
  secrets: Secret[];
  onChange: () => void;
  onRevoke: () => void;
  onReconnect: () => void;
}) {
  const recent = thisWeek(uses);
  const how = typeof kind === "object" ? `${kind.name}, ${kind.group === "chat" ? "chat app" : kind.group === "editor" ? "editor" : "command line"}` : kind === "code" ? "Claude Code, every project" : "MCP access key";
  const otherKeylo = stale && stale.registered && !stale.pointsAt;

  // What the key reaches: a folder covers its whole subtree; a secret, itself.
  const inFolder = (c: string) => secrets.filter((s) => !!s.category && isUnder(s.category, c)).length;
  const reach = k.scope === "all" ? secrets.length
    : secrets.filter((s) => (s.category && k.categories.some((c) => isUnder(s.category!, c))) || k.secrets.includes(s.name)).length;

  // Uses grouped by secret (newest first), so one busy secret is one row, not fifteen.
  const bySecret = useMemo(() => {
    const m = new Map<string, { n: number; last: string; op: string }>();
    for (const u of uses) for (const n of u.secrets) {
      const x = m.get(n);
      if (x) x.n += 1; else m.set(n, { n: 1, last: u.time, op: u.operation });
    }
    return [...m.entries()].sort((a, b) => b[1].n - a[1].n || b[1].last.localeCompare(a[1].last));
  }, [uses]);

  return (
    <div className="agent-detail">
      <header className="agent-head">
        <span className="connect-icon">{iconOf(kind, 20)}</span>
        <div className="agent-title">
          <strong>{k.name}</strong>
          <span className="muted small-text">{how} · connected {new Date(k.created).toLocaleDateString()}</span>
        </div>
        <div className="agent-actions">
          <button className="button small" onClick={onChange}><SlidersHorizontal size={14} /> Change what it can use</button>
          <button className="button small" onClick={onRevoke} title={typeof kind === "object" ? `Revoke its key and remove Keylo from ${kind.name}'s settings` : "Revoke its key"}>
            {typeof kind === "object" ? <><Unplug size={14} /> Disconnect</> : <><Trash2 size={14} /> Revoke</>}
          </button>
        </div>
      </header>

      {otherKeylo && (
        <div className="agent-callout" role="status">
          <AlertTriangle size={18} />
          <div>
            <strong>It's set up with a different copy of Keylo</strong>
            <span className="muted small-text mono">{stale.command}</span>
          </div>
          <button className="button small primary" onClick={onReconnect}><RefreshCw size={14} /> Reconnect to this one</button>
        </div>
      )}

      <div className="agent-stats">
        <Stat label="Uses this week" value={String(recent)} />
        <Stat label="Last used" value={uses.length ? timeAgo(uses[0].time) : "Never"} />
        <Stat label="Can reach" value={`${reach} secret${reach === 1 ? "" : "s"}`} />
        <Stat label="Key expires" value={k.expired ? "Expired" : k.expires ? new Date(k.expires).toLocaleDateString() : "Never"} warn={k.expired} />
      </div>

      <div className="agent-panels">
        <section className="agent-panel">
          <h3 className="agent-label">Can use without asking</h3>
          {k.scope === "all" ? (
            <p className="small-text">Every secret in your vault ({secrets.length}).</p>
          ) : k.categories.length + k.secrets.length === 0 ? (
            <p className="muted small-text">Nothing; it asks you each time.</p>
          ) : (
            <ul className="agent-reach">
              {k.categories.map((c) => {
                const n = inFolder(c);
                return <li key={`c:${c}`}><Folder size={14} /><span className="mono" title={c}>{c}/</span><span className="muted small-text">{n} secret{n === 1 ? "" : "s"}</span></li>;
              })}
              {k.secrets.map((n) => <li key={`s:${n}`}><KeyRound size={14} /><span className="mono" title={n}>{n}</span></li>)}
            </ul>
          )}
          <h3 className="agent-label agent-label-gap">API calls that change something</h3>
          <p className="small-text">
            {k.changes === "ask" ? "Asks you each time, showing the whole request."
              : k.changes === "block" ? "Blocked. It's read-only: only GET and HEAD requests go through."
              : <span className="muted">Allowed, like reads.</span>}
          </p>
        </section>

        <section className="agent-panel">
          <h3 className="agent-label">Activity · last 14 days</h3>
          <UsesChart times={uses.map((u) => new Date(u.time).getTime())} days={14} />
          {bySecret.length === 0 ? <p className="muted small-text">Hasn't used anything yet.</p> : (
            <>
              <h3 className="agent-label agent-label-gap">Most used</h3>
              <ul className="agent-reach">
                {bySecret.slice(0, 6).map(([n, x]) => (
                  <li key={n}><KeyRound size={14} /><span className="mono" title={n}>{n}</span><span className="muted small-text">{x.n} use{x.n === 1 ? "" : "s"} · {timeAgo(x.last)}</span></li>
                ))}
              </ul>
              {bySecret.length > 6 && <p className="muted small-text">and {bySecret.length - 6} more in Activity.</p>}
            </>
          )}
        </section>
      </div>
    </div>
  );
}

function Stat({ label, value, warn }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className={`agent-stat${warn ? " warn" : ""}`}>
      <span className="agent-stat-value">{value}</span>
      <span className="muted small-text">{label}</span>
    </div>
  );
}

/** The MCP settings to paste into another app: Keylo's server, sealed, with the key just created. */
function SnippetDialog({ info, name, token, onClose }: { info: AppInfo; name: string; token: string; onClose: () => void }) {
  const toast = useToast();
  const json = JSON.stringify({ mcpServers: { keylo: { command: info.keyloPath, args: ["mcp"], env: { KEYLO_ACCESS_KEY: token, KEYLO_NO_AMBIENT: "1" } } } }, null, 2);
  return (
    <Modal title={`Connect ${name}`} onClose={onClose} wide footer={<button className="button primary" onClick={onClose}>Done</button>}>
      <p>Add this to {name}'s MCP settings (often a file called <code>mcp.json</code>; some apps call the list <code>servers</code> instead of <code>mcpServers</code>). Then restart {name}.</p>
      <div className="code-line snippet">
        <pre className="mono">{json}</pre>
        <button className="icon-button small" aria-label="Copy settings" onClick={() => navigator.clipboard.writeText(json).then(() => toast("Copied."))}><Copy size={15} /></button>
      </div>
      <p className="muted small-text">This is the only time the key is shown. Keep it in {name}'s user settings, never in a project file that could be committed.</p>
    </Modal>
  );
}