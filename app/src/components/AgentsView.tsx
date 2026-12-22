import { useCallback, useEffect, useMemo, useState } from "react";
import { PAGE_PURPOSE } from "./TopBar";
import { AlertTriangle, AppWindow, Blocks, Bot, Check, Code2, Copy, Cpu, Folder, KeyRound, Lock, MessageSquare, Plug, Plus, RefreshCw, SlidersHorizontal, SquareTerminal, Trash2, Unplug } from "lucide-react";
import { isUnder } from "../categoryTree";
import { api, timeAgo, type AccessKey, type AppInfo, type AuditRow, type CategorySummary, type ClaudeStatus, type KeyloProcess, type McpClient, type SandboxDefaults, type SandboxProfile, type SandboxSummary, type Secret, type SecretType } from "../api";
import type { Run } from "../App";
import { clock, liveAgents, programIdOf, type AgentKind, type Live } from "../agentsLive";
import { AgentIconTile, LetteredTile, useAgentIcon, AppIconTile } from "./AppIcon";
import RunningProcesses, { LockDisconnect, ServerFacts, serverTitle } from "./RunningProcesses";
import SandboxLauncher from "./SandboxLauncher";
import { ProfileDetail, SandboxDetail, SandboxItem, SandboxProfileRow, startProfile, useSandboxes, type LaunchRequest } from "./SandboxesView";
import { KeyEditor } from "./SettingsView";
import InfoTip from "./InfoTip";
import UsesChart from "./UsesChart";
import { Modal, useToast } from "./ui";

type Connect = { kind: "code" | "other"; existing: null } | { kind: "client"; client: McpClient; existing: null } | { kind: "change"; existing: AccessKey };

type Selection = { kind: "key"; id: string } | { kind: "sandbox"; id: number } | { kind: "profile"; id: string } | { kind: "connect" } | { kind: "processes" };

/**
 * Agents: every AI app or coding agent that can use your secrets through Keylo, as one list beside the
 * selected one's details — what it may use, what it has used lately, and how to change or end its
 * access. Everything is added from the one "Add" row at the top; coding agents run in a terminal show up as
 * sandboxes in the same list (that group appears once one is installed, or a sandbox exists). "Running now"
 * lists Keylo's own processes on this computer (agents' MCP servers, keylo commands) and stops them.
 * Programs that sign in with your secrets (apps Keylo starts) have their own page: Apps.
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
  /** Opens the Apps page, for programs that sign in with your secrets. */
  onApps: () => void;
  /** Locks Keylo (the app's lock flow), after "Lock and disconnect agents". */
  onLock: () => Promise<void>;
  /** Open on this key, with its editor (from Security → Score). */
  focus?: { keyId: string; nonce: number } | null;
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
  const [processes, setProcesses] = useState<KeyloProcess[]>([]);

  const load = useCallback(async () => {
    const [k, a, c, d] = await Promise.all([
      api.keys(), api.audit(2000), api.claudeStatus().catch(() => null), api.mcpClients().catch(() => [] as McpClient[]),
    ]);
    setKeys(k); setAudit(a); setCode(c); setClients(d);
    api.keyloProcesses().then(setProcesses).catch(() => {});
  }, []);
  useEffect(() => { run(load); }, [run, load, props.version]);
  // Apps use secrets through their own `keylo mcp` process, which only writes the audit log: nothing
  // tells this window. So while the page is open, pick up new uses (and keys) every few seconds, and
  // reload everything (connections included) when Keylo comes back to the front.
  useEffect(() => {
    const quick = () => {
      if (document.visibilityState !== "visible") return;
      Promise.all([api.keys(), api.audit(2000)]).then(([k, a]) => {
        setKeys(k);
        setAudit((prev) => (prev.length === a.length && prev[0]?.time === a[0]?.time ? prev : a));
      }).catch(() => {});
      // Which agents are connected: their MCP servers running now.
      api.keyloProcesses().then(setProcesses).catch(() => {});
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
  // Sent here to change one key: select it and open its editor, once the keys are in.
  const [focused, setFocused] = useState<number | null>(null);
  useEffect(() => {
    const f = props.focus;
    if (!f || focused === f.nonce || keys === null) return;
    setFocused(f.nonce);
    const k = keys.find((x) => x.id === f.keyId);
    if (!k) return;
    setSelected({ kind: "key", id: k.id });
    setEditing({ kind: "change", existing: k });
  }, [props.focus, keys, focused]);

  // The apps: your access keys, but not sandboxes' short-lived ones (those are the sandboxes).
  const agents = useMemo(() => (keys ?? []).filter((k) => !k.sandboxed && !k.app && !/^keylo (shell|sandbox) /.test(k.name)), [keys]);
  const kindOf = (k: AccessKey): Kind =>
    clients.find((c) => c.registered && c.keyId === k.id) ?? (code?.keyId === k.id ? "code" : "key");
  const usesOf = (k: AccessKey) => audit.filter((r) => r.keyId === k.id);
  const canSandbox = !!defaults && defaults.agentsInstalled.length > 0;
  const live = useMemo(() => liveAgents(agents, kindOf, audit, processes),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [agents, clients, code, audit, processes]);

  // Start on something useful: a running sandbox, else the first app, else how to connect one.
  useEffect(() => {
    if (keys === null) return;
    const gone = selected === null
      || (selected.kind === "key" && !agents.some((k) => k.id === selected.id))
      || (selected.kind === "sandbox" && !sandboxes.some((s) => s.id === selected.id))
      || (selected.kind === "profile" && !profiles.some((p) => p.name === selected.id));
    if (!gone) return;
    const live = sandboxes.find((s) => s.running);
    setSelected(live ? { kind: "sandbox", id: live.id } : agents[0] ? { kind: "key", id: agents[0].id } : { kind: "connect" });
  }, [keys, agents, sandboxes, profiles, selected]);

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
  const currentProfile = selected?.kind === "profile" ? profiles.find((p) => p.name === selected.id) ?? null : null;
  const started = (s: SandboxSummary) => { setSandboxes((l) => [...l, s]); setSelected({ kind: "sandbox", id: s.id }); };
  const currentSandbox = selected?.kind === "sandbox" ? sandboxes.find((s) => s.id === selected.id) ?? null : null;
  const running = sandboxes.filter((s) => s.running);
  const ended = sandboxes.filter((s) => !s.running);

  return (
    <main className="agents-view">
      <div className="sandboxes agents-shell">
        <aside className="sandbox-list security-nav agents-nav" aria-label="Agents">
          <h2 className="security-nav-title"><Bot size={18} aria-hidden /> Agents <InfoTip topic="agents" /></h2>
          <p className="page-purpose">{PAGE_PURPOSE.agents}</p>
          {/* One way in: "Add" opens a page that asks what you're adding. */}
          <button className={`sandbox-item agents-add${isSel({ kind: "connect" }) ? " active" : ""}`} onClick={() => setSelected({ kind: "connect" })}>
            <span className="agents-row-icon"><Plus size={15} /></span> <span>Add</span>
          </button>
          {keys !== null && agents.length === 0 && sandboxes.length === 0 && profiles.length === 0 && (
            <div className="agents-empty muted small-text">Nothing added yet.</div>
          )}

          {agents.length > 0 && (
            <>
              <div className="sandbox-group">AI apps <InfoTip topic="agents.ai" /></div>
              {agents.map((k) => (
                <AppRow key={k.id} k={k} kind={kindOf(k)} uses={usesOf(k)} live={live.get(k.id)} active={isSel({ kind: "key", id: k.id })}
                  reconnect={(() => { const s = staleOf(k); return !!s && s.registered && !s.pointsAt; })()}
                  onClick={() => setSelected({ kind: "key", id: k.id })} />
              ))}
            </>
          )}


          {(sandboxes.length > 0 || profiles.length > 0) && (
            <>
              <div className="sandbox-group">Sandboxes <InfoTip topic="agents.sandboxes" /></div>
              {running.map((s) => <SandboxItem key={s.id} s={s} active={isSel({ kind: "sandbox", id: s.id })} onClick={() => setSelected({ kind: "sandbox", id: s.id })} />)}
              {ended.map((s) => <SandboxItem key={s.id} s={s} active={isSel({ kind: "sandbox", id: s.id })} onClick={() => setSelected({ kind: "sandbox", id: s.id })} />)}
              {profiles.map((p) => (
                <SandboxProfileRow key={p.name} p={p} active={isSel({ kind: "profile", id: p.name })} onClick={() => setSelected({ kind: "profile", id: p.name })} />
              ))}
            </>
          )}

          <div className="sandbox-group">This computer <InfoTip topic="agents.running" /></div>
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
          {selected?.kind !== "processes" && keys !== null && (
            <ConnectedNow run={run} onLock={props.onLock} servers={processes.filter((p) => p.role.kind === "mcp").length}
              agents={agents.filter((k) => live.has(k.id)).map((k) => ({ k, kind: kindOf(k), live: live.get(k.id)! }))}
              sandboxes={running}
              onSelect={setSelected} />
          )}
          {selected?.kind === "processes" ? (
            <RunningProcesses run={run} onLock={props.onLock} />
          ) : currentSandbox ? (
            <SandboxDetail s={currentSandbox} run={run} onRemoved={() => { setSandboxes((l) => l.filter((x) => x.id !== currentSandbox.id)); setSelected(null); }} />
          ) : currentProfile && defaults ? (
            <ProfileDetail p={currentProfile} defaults={defaults} secrets={props.secrets} categoryOf={props.categoryOf} verifier={props.info.verifierName}
              onStart={async (inTerminal) => { const s = await startProfile(currentProfile, inTerminal, defaults.home, run); if (s) started(s); }}
              onEdit={() => setLauncher({ initial: currentProfile, edit: true })}
              onDelete={() => removeProfile(currentProfile.name)} />
          ) : currentKey ? (
            <AgentDetail k={currentKey} kind={kindOf(currentKey)} uses={usesOf(currentKey)} live={live.get(currentKey.id)}
              stale={staleOf(currentKey)}
              secrets={props.secrets}
              onChange={() => setEditing({ kind: "change", existing: currentKey })}
              onRevoke={() => revoke(currentKey)}
              onReconnect={() => reconnect(currentKey)} />
          ) : selected?.kind === "connect" ? (
            <div className="agents-connect">
              <h3>What do you want to add?</h3>

              <h4 className="agents-connect-kind">An AI app or agent</h4>
              <p className="muted small-text">It gets its own key: it can use only the secrets you choose, and never sees their values.</p>
              <ConnectCard icon={<Code2 size={20} />} title="Claude Code" done={codeConnected}
                text={code?.cliInstalled === false ? "Claude Code ('claude') isn't installed." : "Let Claude Code use the secrets you choose, in every project."}
                disabled={code?.cliInstalled === false}
                onConnect={() => setEditing({ kind: "code", existing: null })} />
              {clients.filter((c) => c.installed).map((c) => (
                <ConnectCard key={c.id} icon={groupIcon(c.group, 20)} title={c.name} done={c.registered && !!c.keyName}
                  text={`Let ${c.name} use the secrets you choose.`}
                  onConnect={() => setEditing({ kind: "client", client: c, existing: null })} />
              ))}
              <ConnectCard icon={<Blocks size={20} />} title="Another AI app"
                text="Zed, Goose, opencode, Cline or any other app that runs MCP servers: get the settings to paste into it."
                onConnect={() => setEditing({ kind: "other", existing: null })} />
              {clients.some((c) => !c.installed) && (
                <p className="muted small-text agents-missing">
                  Not found on this computer: {clients.filter((c) => !c.installed).map((c) => c.name).join(", ")}. Install one and open it once, and it shows up here.
                </p>
              )}

              {canSandbox && (
                <>
                  <h4 className="agents-connect-kind">A coding agent in a sandbox</h4>
                  <ConnectCard icon={<SquareTerminal size={20} />} title="New sandbox" action="Set up"
                    text="Run Claude Code (or another agent) from a terminal with only the secrets you pick, kept away from your other logins."
                    onConnect={() => setLauncher({ initial: null })} />
                </>
              )}

              <p className="muted small-text agents-elsewhere">
                <AppWindow size={14} aria-hidden /> Want a program to sign in with your passwords or one-time codes?{" "}
                <button type="button" className="link-button" onClick={props.onApps}>Add it in Apps</button>.
              </p>
            </div>
          ) : (
            <div className="sandbox-pick agents-welcome">
              <span className="agents-welcome-icon"><Bot size={26} aria-hidden /></span>
              <h2>AI agents use your secrets without seeing them</h2>
              <p className="muted">
                AI apps and coding agents reach your secrets through Keylo, and only the ones you allow. Pick one on the left to see what it
                can use and what it's done, or add a new one.
              </p>
              <button className="button primary" onClick={() => setSelected({ kind: "connect" })}><Plus size={16} /> Add</button>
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
type Kind = AgentKind;
const groupIcon = (group: McpClient["group"], size: number) =>
  group === "chat" ? <MessageSquare size={size} /> : group === "editor" ? <Code2 size={size} /> : <SquareTerminal size={size} />;
const thisWeek = (uses: AuditRow[]) => { const week = Date.now() - 7 * 86_400_000; return uses.filter((u) => new Date(u.time).getTime() >= week).length; };

/** An app in the list: whether it's been busy this week, at a glance. */
function AppRow({ k, kind, uses, live, active, reconnect, onClick }: { k: AccessKey; kind: Kind; uses: AuditRow[]; live?: Live; active: boolean; reconnect: boolean; onClick: () => void }) {
  const days = k.expires ? Math.ceil((new Date(k.expires).getTime() - Date.now()) / 86_400_000) : null;
  const badge = k.expired ? { text: "Expired", tone: "consider" }
    : reconnect ? { text: "Reconnect", tone: "consider" }
    : days !== null && days <= 7 ? { text: days <= 1 ? "Ends today" : `${days} days left`, tone: "reasonable" }
    : k.scope === "all" ? { text: "Every secret", tone: "reasonable" }
    : null;
  return (
    <button className={`sandbox-item${active ? " active" : ""}`} onClick={onClick} aria-current={active ? "true" : undefined}>
      <AgentIconTile programId={programIdOf(kind)} name={k.name} livePath={live?.parentPath} size={32} live={!!live} />
      <span className="sandbox-item-text">
        <span className="sandbox-item-title">{k.name}</span>
        <span className={`small-text ${live ? "agent-live-text" : "muted"}`}>
          {k.expired ? "Expired" : live ? `Connected since ${clock(live.since)}` : uses.length ? `Last used ${timeAgo(uses[0].time)}` : "Never used"}
        </span>
      </span>
      {badge && <span className={`security-nav-badge ${badge.tone}`}>{badge.text}</span>}
    </button>
  );
}

function AgentDetail({ k, kind, uses, live, stale, secrets, onChange, onRevoke, onReconnect }: {
  k: AccessKey;
  kind: Kind;
  uses: AuditRow[];
  live?: Live;
  stale: { registered: boolean; pointsAt: boolean; command: string | null } | null;
  secrets: Secret[];
  onChange: () => void;
  onRevoke: () => void;
  onReconnect: () => void;
}) {
  const recent = thisWeek(uses);
  const how = typeof kind === "object" ? `${kind.name}, ${kind.group === "chat" ? "chat app" : kind.group === "editor" ? "editor" : "command line"}` : kind === "code" ? "Claude Code, every project" : "MCP access key";
  const otherKeylo = stale && stale.registered && !stale.pointsAt;
  const programId = programIdOf(kind);
  const { icon, found } = useAgentIcon(programId, k.name, live?.parentPath ?? null);
  const iconLine = icon ? `Icon from ${icon.source}`
    : icon === null ? (found || programId ? `Keylo couldn't find ${typeof kind === "object" ? kind.name : k.name} on this computer, so it draws a lettered tile` : "No program behind this key, so Keylo draws a lettered tile")
    : "";
  const status = live ? `Connected now, since ${clock(live.since)}` : `Not connected. ${uses.length ? `Last used ${timeAgo(uses[0].time)}` : "Never used"}`;
  const daysLeft = k.expires && !k.expired ? Math.ceil((new Date(k.expires).getTime() - Date.now()) / 86_400_000) : null;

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
        <span className="agent-tile"><AppIconTile name={k.name} icon={icon} size={44} />{live && <span className="agent-live-dot" aria-hidden />}</span>
        <div className="agent-title">
          <strong>{k.name}</strong>
          <span className={`agent-status small-text${live ? " live" : ""}`}><span className="agent-status-dot" aria-hidden />{status}</span>
          <span className="muted small-text">{how} · added {new Date(k.created).toLocaleDateString()}</span>
        </div>
        <div className="agent-actions">
          <button className="button small" onClick={onChange}><SlidersHorizontal size={14} /> Change what it can use</button>
          <button className="button small" onClick={onRevoke} title={typeof kind === "object" ? `Revoke its key and remove Keylo from ${kind.name}'s settings` : "Revoke its key"}>
            {typeof kind === "object" ? <><Unplug size={14} /> Disconnect</> : <><Trash2 size={14} /> Revoke</>}
          </button>
        </div>
      </header>

      {iconLine && <p className="muted small-text agent-icon-from">{iconLine}</p>}

      {daysLeft !== null && daysLeft <= 7 && (
        <div className="agent-callout" role="status">
          <AlertTriangle size={18} />
          <div>
            <strong>{daysLeft <= 1 ? "This key expires today" : `This key expires in ${daysLeft} days`}</strong>
            <span className="muted small-text">After that, {k.name} can't use your secrets. Choose Change what it can use to give it more time.</span>
          </div>
        </div>
      )}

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

      {live && (
        <section className="agent-panel agent-servers">
          <h3 className="agent-label">Connected now{live.servers.length > 1 ? ` · ${live.servers.length}` : ""}</h3>
          <ul className="process-list" aria-label="Connections">
            {[...live.servers].sort((a, b) => (b.note?.lastRequestMs ?? b.startedMs) - (a.note?.lastRequestMs ?? a.startedMs)).map((p) => (
              <li key={p.pid} className="process-row">
                <span className="agents-row-icon"><Plug size={15} /></span>
                <span className="process-text">
                  <span className="process-title">{serverTitle(p)}</span>
                  <ServerFacts p={p} showKey={false} />
                </span>
              </li>
            ))}
          </ul>
          <p className="muted small-text">One for each window or session of the agent. Stop one under Running now.</p>
        </section>
      )}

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
    <Modal icon={Plug} title={`Connect ${name}`} onClose={onClose} wide footer={<button className="button primary" onClick={onClose}>Done</button>}>
      <p>Add this to {name}'s MCP settings (often a file called <code>mcp.json</code>; some apps call the list <code>servers</code> instead of <code>mcpServers</code>). Then restart {name}.</p>
      <div className="code-line snippet">
        <pre className="mono">{json}</pre>
        <button className="icon-button small" aria-label="Copy settings" onClick={() => navigator.clipboard.writeText(json).then(() => toast("Copied."))}><Copy size={15} /></button>
      </div>
      <p className="muted small-text">This is the only time the key is shown. Keep it in {name}'s user settings, never in a project file that could be committed.</p>
    </Modal>
  );
}
/** The strip at the top of Agents: who's connected right now, and the way to cut them all off. */
function ConnectedNow({ run, onLock, servers, agents, sandboxes, onSelect }: {
  run: Run;
  onLock: () => Promise<void>;
  servers: number;
  agents: { k: AccessKey; kind: Kind; live: Live }[];
  sandboxes: SandboxSummary[];
  onSelect: (s: Selection) => void;
}) {
  const any = agents.length + sandboxes.length > 0;
  return (
    <section className="agents-now" aria-label="Connected now">
      <span className={`agents-now-title${any ? "" : " idle"}`}><span className="agents-now-dot" aria-hidden />{any ? "Connected now" : "Nothing connected"}</span>
      <div className="agents-now-chips">
        {agents.map(({ k, kind, live }) => (
          <button key={k.id} type="button" className="agents-now-chip" onClick={() => onSelect({ kind: "key", id: k.id })}
            title={`Connected since ${clock(live.since)}`}>
            <AgentIconTile programId={programIdOf(kind)} name={k.name} livePath={live.parentPath} size={22} />{k.name}
          </button>
        ))}
        {sandboxes.map((s) => (
          <button key={s.id} type="button" className="agents-now-chip" onClick={() => onSelect({ kind: "sandbox", id: s.id })}>
            <LetteredTile name={s.title} size={22} />{s.title}
          </button>
        ))}
      </div>
      {/* Cutting agents off matters only while one is connected; otherwise a quiet lock is enough. */}
      {any || servers > 0
        ? <LockDisconnect run={run} onLock={onLock} servers={servers} />
        : <button type="button" className="button small ghost" onClick={() => { onLock().catch(() => {}); }}><Lock size={14} /> Lock</button>}
    </section>
  );
}
