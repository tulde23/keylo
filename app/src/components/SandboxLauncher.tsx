import { useMemo, useState } from "react";
import { AlertTriangle, Bot, FolderOpen, Search, SquareTerminal, TerminalSquare } from "lucide-react";
import { api, type AppInfo, type CategorySummary, type SandboxDefaults, type SandboxProfile, type SandboxSummary, type Secret } from "../api";
import type { Run } from "../App";
import { Modal } from "./ui";

type Agent = "claude" | "shell" | "other";

/** The hosts a known agent needs for its own model API (matches keylo-core's agent_hosts). */
export function agentHosts(program: string): string[] {
  const file = (program.split(/[\\/]/).pop() ?? "").toLowerCase().replace(/\.(exe|cmd)$/, "");
  if (file === "claude") return ["api.anthropic.com"];
  if (file === "codex") return ["api.openai.com", "chatgpt.com"];
  if (file === "gemini") return ["generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com", "oauth2.googleapis.com"];
  return [];
}

/** Where a secret may be sent: its own egress rules plus its folder's floor (empty = anywhere). */
export function egressOf(s: Secret, categoryOf: (s: Secret) => CategorySummary | undefined): string[] {
  const floor = categoryOf(s)?.inheritedEgress ?? [];
  return [...new Set([...s.egress, ...floor])];
}

const hostOf = (rule: string) => rule.replace(/^[a-z]+:\/\//i, "").split(/[/\s]/)[0];

/** Splits a typed command line into words, keeping "quoted parts" together. */
function words(line: string): string[] {
  return (line.match(/"[^"]*"|'[^']*'|\S+/g) ?? []).map((w) => w.replace(/^(["'])(.*)\1$/, "$2"));
}

const quote = (w: string) => (/^[\w@%+=:,./~-]+$/.test(w) ? w : `'${w.replace(/'/g, "'\\''")}'`);

/**
 * "New sandbox": pick what runs, where, and which secrets it may use; protect your files and limit its
 * network. It shows the `keylo shell` command it amounts to, and can save the settings as a profile
 * (then `keylo shell --profile NAME`, or a plain `keylo shell` in that folder, starts the same thing).
 */
export default function SandboxLauncher(props: {
  info: AppInfo;
  defaults: SandboxDefaults;
  secrets: Secret[];
  categoryOf: (s: Secret) => CategorySummary | undefined;
  profiles: SandboxProfile[];
  /** Start from these settings (a profile, or a palette command). */
  initial?: Partial<SandboxProfile> | null;
  /** Editing this saved sandbox: save it (or save and start); renaming replaces it. */
  editing?: string | null;
  run: Run;
  onStarted: (s: SandboxSummary) => void;
  onSaved?: (name: string) => void;
  onProfiles: (p: SandboxProfile[]) => void;
  onClose: () => void;
}) {
  const { defaults } = props;
  const init = props.initial ?? null;
  const initAgent = (cmd: string[] | undefined): Agent =>
    !cmd || cmd.length === 0 || (cmd.length === 1 && /(^|[\\/])claude(\.exe|\.cmd)?$/i.test(cmd[0])) ? "claude" : cmd.length === 1 && cmd[0] === defaults.shell ? "shell" : "other";

  const [agent, setAgent] = useState<Agent>(initAgent(init?.command));
  const [other, setOther] = useState(init?.command && initAgent(init.command) === "other" ? init.command.join(" ") : "");
  const [folder, setFolder] = useState(init?.folder ?? defaults.home);
  const [picked, setPicked] = useState<string[]>(init?.secrets ?? []);
  const [filter, setFilter] = useState("");
  const [protectFiles, setProtectFiles] = useState(defaults.filesSupported && (init?.isolateFs ?? true));
  const [limitNet, setLimitNet] = useState(init?.isolateNet ?? true);
  const [extraHosts, setExtraHosts] = useState((init?.allowHosts ?? []).join(" "));
  const [save, setSave] = useState(!!init?.name);
  const [profileName, setProfileName] = useState(init?.name ?? "");
  const [busy, setBusy] = useState(false);
  const [where, setWhere] = useState<"terminal" | "app">("terminal");

  const command = agent === "claude" ? ["claude"] : agent === "shell" ? [defaults.shell] : words(other);
  const program = command[0] ?? "";
  const byName = useMemo(() => new Map(props.secrets.map((s) => [s.name, s])), [props.secrets]);
  const chosen = picked.map((n) => byName.get(n)).filter((s): s is Secret => !!s);
  const unbounded = chosen.filter((s) => egressOf(s, props.categoryOf).length === 0);
  const extra = extraHosts.split(/[\s,]+/).filter(Boolean);
  const netHosts = [...new Set([...chosen.flatMap((s) => egressOf(s, props.categoryOf).map(hostOf)), ...agentHosts(program), ...extra])];

  const list = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const all = [...props.secrets].sort((a, b) => a.name.localeCompare(b.name));
    return q ? all.filter((s) => s.name.toLowerCase().includes(q) || (s.category ?? "").toLowerCase().includes(q)) : all;
  }, [props.secrets, filter]);

  const toggle = (name: string) => setPicked((p) => (p.includes(name) ? p.filter((x) => x !== name) : [...p, name]));

  const cli = [
    "keylo shell",
    ...picked.map((n) => `--secret ${quote(n)}`),
    defaults.filesSupported && !protectFiles ? "--no-isolate-fs" : "",
    limitNet ? "" : "--no-isolate-net",
    ...(limitNet ? extra.map((h) => `--allow-host ${quote(h)}`) : []),
    save && profileName.trim() ? `--save-profile ${quote(profileName.trim())}` : "",
    "--",
    ...command.map(quote),
  ].filter(Boolean).join(" ");

  const loadProfile = (p: SandboxProfile) => {
    setAgent(initAgent(p.command));
    setOther(initAgent(p.command) === "other" ? p.command.join(" ") : "");
    setFolder(p.folder ?? defaults.home);
    setPicked(p.secrets);
    setProtectFiles(defaults.filesSupported && p.isolateFs);
    setLimitNet(p.isolateNet);
    setExtraHosts(p.allowHosts.join(" "));
    setSave(true);
    setProfileName(p.name);
  };

  const start = async () => {
    setBusy(true);
    const host = document.querySelector(".sandbox-stage");
    const cols = host ? Math.max(40, Math.floor(host.clientWidth / 8.2)) : 120;
    const rows = host ? Math.max(10, Math.floor(host.clientHeight / 17)) : 32;
    const s = await props.run(() => api.sandboxStart({
      secrets: picked,
      categories: init?.categories ?? [],
      isolateFs: protectFiles,
      isolateNet: limitNet,
      allowHosts: limitNet ? extra : [],
      shares: init?.shares ?? [],
      folder,
      command,
      inTerminal: where === "terminal",
      title: save && profileName.trim() ? profileName.trim() : null,
      saveAs: save && profileName.trim() ? profileName.trim() : null,
      cols,
      rows,
    }));
    setBusy(false);
    if (!s) return;
    if (save && profileName.trim()) api.sandboxProfiles().then(props.onProfiles).catch(() => {});
    props.onStarted(s);
  };

  const canStart = picked.length > 0 && folder.trim() !== "" && program !== "" && !busy && (!save || profileName.trim() !== "");
  const editing = props.editing ?? null;

  /** Saves the edited sandbox, keeping what this form doesn't show (folders of secrets, shares, expiry). */
  const saveOnly = async () => {
    const name = profileName.trim();
    setBusy(true);
    const profile: SandboxProfile = {
      categories: [], all: false, shares: [], expiresDays: null,
      ...init,
      name,
      secrets: picked,
      isolateFs: protectFiles,
      isolateNet: limitNet,
      allowHosts: limitNet ? extra : [],
      folder,
      command,
    };
    let list = await props.run(() => api.saveSandboxProfile(profile));
    if (list && editing && editing.toLowerCase() !== name.toLowerCase()) list = await props.run(() => api.deleteSandboxProfile(editing));
    setBusy(false);
    if (!list) return;
    props.onProfiles(list);
    props.onSaved?.(name);
  };
  const saveAndStart = async () => {
    if (editing && editing.toLowerCase() !== profileName.trim().toLowerCase()) {
      const list = await props.run(() => api.deleteSandboxProfile(editing));
      if (list) props.onProfiles(list);
    }
    await start();
  };

  return (
    <Modal icon={SquareTerminal} title={editing ? `Edit '${editing}'` : "New sandbox"} onClose={props.onClose} wide footer={
      <>
        <span className="muted small-text launcher-footnote">Starting asks for {props.info.verifierName}.</span>
        <button className="button" onClick={props.onClose}>Cancel</button>
        {editing ? (
          <>
            <button className="button" disabled={!canStart} onClick={saveAndStart}>Save and start</button>
            <button className="button primary" disabled={!canStart} onClick={saveOnly}>{busy ? "Saving…" : "Save"}</button>
          </>
        ) : (
          <button className="button primary" disabled={!canStart} onClick={start}>{busy ? "Starting…" : "Start sandbox"}</button>
        )}
      </>
    }>
      <div className="launcher">
        {!editing && props.profiles.length > 0 && (
          <div className="form-row">
            <span>Start from a saved profile</span>
            <div className="chip-picker">
              {props.profiles.map((p) => (
                <button key={p.name} className={`pick-chip${profileName === p.name && save ? " active" : ""}`} onClick={() => loadProfile(p)}>{p.name}</button>
              ))}
            </div>
          </div>
        )}

        <div className="form-row">
          <span>What runs</span>
          <div className="type-picker" role="radiogroup" aria-label="What runs">
            <button role="radio" aria-checked={agent === "claude"} className={`type-option${agent === "claude" ? " active" : ""}`} onClick={() => setAgent("claude")}><Bot size={15} /> Claude Code</button>
            <button role="radio" aria-checked={agent === "shell"} className={`type-option${agent === "shell" ? " active" : ""}`} onClick={() => setAgent("shell")}><SquareTerminal size={15} /> Shell</button>
            <button role="radio" aria-checked={agent === "other"} className={`type-option${agent === "other" ? " active" : ""}`} onClick={() => setAgent("other")}><TerminalSquare size={15} /> Another command</button>
          </div>
          {agent === "other" && (
            <input className="mono" value={other} onChange={(e) => setOther(e.target.value)} placeholder="codex, npm run deploy, …" spellCheck={false} autoFocus />
          )}
          {agent === "claude" && <small className="muted">Claude Code reaches Keylo through the sandbox's own MCP server, limited to the secrets below.</small>}
        </div>

        <div className="form-row">
          <span>Where it runs</span>
          <div className="type-picker" role="radiogroup" aria-label="Where it runs">
            <button role="radio" aria-checked={where === "terminal"} className={`type-option${where === "terminal" ? " active" : ""}`} onClick={() => setWhere("terminal")}>In {defaults.terminalName}</button>
            <button role="radio" aria-checked={where === "app"} className={`type-option${where === "app" ? " active" : ""}`} onClick={() => setWhere("app")}>Inside Keylo</button>
          </div>
          <small className="muted">{where === "terminal" ? `A new ${defaults.terminalName === "Terminal" ? "Terminal" : "terminal"} window opens with the sandbox; Keylo shows what it uses and what's blocked.` : "Keylo shows the terminal next to what it uses and what's blocked."}</small>
        </div>

        <div className="form-row">
          <span>Working folder</span>
          <div className="input-group">
            <input className="mono" value={folder} onChange={(e) => setFolder(e.target.value)} spellCheck={false} />
            <button className="button" onClick={async () => { const f = await props.run(() => api.sandboxPickFolder()); if (f) setFolder(f); }}><FolderOpen size={15} /> Browse</button>
          </div>
        </div>

        <div className="form-row">
          <span>Secrets it may use <span className="muted">({picked.length} chosen)</span></span>
          <div className="launcher-search">
            <Search size={14} className="muted" />
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter secrets" spellCheck={false} />
          </div>
          <div className="launcher-secrets" role="group" aria-label="Secrets">
            {list.map((s) => {
              const eg = egressOf(s, props.categoryOf);
              return (
                <label key={s.name} className="launcher-secret">
                  <input type="checkbox" checked={picked.includes(s.name)} onChange={() => toggle(s.name)} />
                  <span className="launcher-secret-name mono">{s.name}</span>
                  <span className={`launcher-tag${eg.length ? " limited" : ""}`} title={eg.length ? `May only be sent to ${eg.join(", ")}` : "No limit on where it may be sent"}>
                    {eg.length ? `Only ${eg.map(hostOf).slice(0, 2).join(", ")}${eg.length > 2 ? "…" : ""}` : "Anywhere"}
                  </span>
                </label>
              );
            })}
            {list.length === 0 && <p className="muted small-text">No secrets match.</p>}
          </div>
        </div>

        <div className="launcher-toggles">
          <label className={`launcher-toggle${defaults.filesSupported ? "" : " disabled"}`}>
            <input type="checkbox" checked={protectFiles} disabled={!defaults.filesSupported} onChange={(e) => setProtectFiles(e.target.checked)} />
            <span>
              <b>Hide my logins</b>
              <small className="muted">
                {defaults.filesSupported
                  ? "Hides ~/.ssh, ~/.aws and your other logins. Either way, Keylo's settings, shell startup files, agent settings and git hooks are read-only, and the working folder stays writable."
                  : defaults.filesNote}
              </small>
            </span>
          </label>
          <label className="launcher-toggle">
            <input type="checkbox" checked={limitNet} onChange={(e) => setLimitNet(e.target.checked)} />
            <span>
              <b>Only let it reach the sites these secrets are for</b>
              <small className="muted">
                {defaults.network === "kernel"
                  ? "Only the hosts below are reachable; the operating system refuses everything else."
                  : "HTTP(S) traffic may only reach the hosts below (a program that ignores the proxy isn't held to it on Windows)."}
              </small>
              {limitNet && (
                <>
                  <span className="launcher-hosts mono">{netHosts.length ? netHosts.join("  ·  ") : "No hosts yet"}</span>
                  <input className="mono" value={extraHosts} onChange={(e) => setExtraHosts(e.target.value)} placeholder="More hosts, e.g. registry.npmjs.org" spellCheck={false} />
                </>
              )}
            </span>
          </label>
          {limitNet && unbounded.length > 0 && (
            <p className="warning small-text launcher-warning">
              <AlertTriangle size={14} /> {unbounded.map((s) => s.name).join(", ")} {unbounded.length === 1 ? "has" : "have"} no list of sites, so the sandbox can't send {unbounded.length === 1 ? "it" : "them"} anywhere. Allow a site first (Command palette: allow NAME HOST), or add one above.
            </p>
          )}
        </div>

        <div className="form-row">
          {editing ? <span>Name</span> : (
            <label className="check">
              <input type="checkbox" checked={save} onChange={(e) => setSave(e.target.checked)} />
              <span>Save as a profile</span>
            </label>
          )}
          {save && <input value={profileName} onChange={(e) => setProfileName(e.target.value)} placeholder="site" spellCheck={false} />}
        </div>

        <div className="launcher-cli">
          <div className="muted small-text">The same from a terminal</div>
          <code className="mono">{cli}</code>
          {save && profileName.trim() && <code className="mono muted">next time: keylo shell --profile {quote(profileName.trim())}</code>}
        </div>
      </div>
    </Modal>
  );
}
