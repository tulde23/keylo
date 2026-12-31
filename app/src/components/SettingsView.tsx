import { useEffect, useRef, useState } from "react";
import { transition } from "../transition";
import { PAGE_PURPOSE } from "./TopBar";
import { ShieldHalf, LockKeyhole, Check, Images, Clock, Fingerprint, Folder, FolderSync, Globe, KeySquare, Search, Copy, HelpCircle, Info, KeyRound, Link2, Palette, Settings2, Shapes, ShieldCheck, ShieldOff, Stethoscope, Terminal, TerminalSquare, type LucideIcon } from "lucide-react";
import InfoTip from "./InfoTip";
import { api, type SecurityProfile, type CategorySummary, type ClaudeStatus, type AccessKey, type AppInfo, type ChangePolicy, type KeyInput, type KeyScope, type Secret, type SecretType, type Settings } from "../api";
import { buildCategoryTree, isUnder, visibleNodes } from "../categoryTree";
import TypesSection from "./TypesSection";
import BackupSection from "./BackupSection";
import SyncSection from "./SyncSection";
import HeadlessSection from "./HeadlessSection";
import BrowserSection from "./BrowserSection";
import EmailAliasSection from "./EmailAliasSection";
import SshAgentSection from "./SshAgentSection";
import VaultsSection from "./VaultsSection";
import VaultSecuritySection from "./VaultSecuritySection";
import HelpSection from "./HelpSection";
import AppearanceSection from "./AppearanceSection";
import WebsiteIconsSection from "./WebsiteIconsSection";
import DiagnosticsSection from "./DiagnosticsSection";
import AccessKeysSection from "./AccessKeysSection";
import AboutSection from "./AboutSection";
import CommandLineSection from "./CommandLineSection";
import SecurityProfileSection from "./SecurityProfileSection";
import { risksOf, showsAgents, showsDeveloper } from "../profile";
import type { Run } from "../App";
import { Drawer, IconTile, Modal, NumberTile, SecretIcon, useToast } from "./ui";
import Select from "./Select";

type Tab = "profile" | "general" | "appearance" | "icons" | "agents" | "types" | "vaults" | "browser" | "ssh" | "sync" | "headless" | "command" | "backup" | "diagnostics" | "help" | "about";

/** Settings' sections, in small groups so the list reads at a glance. */
const GROUPS = ["You", "Data", "Connections", "Help"] as const;
const TABS: { id: Tab; label: string; icon: LucideIcon; group: (typeof GROUPS)[number] }[] = [
  { id: "profile", label: "Security profile", icon: ShieldHalf, group: "You" },
  { id: "general", label: "Passphrase & unlock", icon: LockKeyhole, group: "You" },
  { id: "appearance", label: "Appearance", icon: Palette, group: "You" },
  { id: "icons", label: "Website icons", icon: Images, group: "You" },
  { id: "types", label: "Secret types", icon: Shapes, group: "Data" },
  { id: "backup", label: "Backup & import", icon: ShieldCheck, group: "Data" },
  { id: "sync", label: "Sync", icon: FolderSync, group: "Data" },
  { id: "vaults", label: "Vault providers", icon: Link2, group: "Data" },
  { id: "agents", label: "Access keys", icon: KeyRound, group: "Connections" },
  { id: "browser", label: "Browser", icon: Globe, group: "Connections" },
  { id: "ssh", label: "SSH agent", icon: KeySquare, group: "Connections" },
  { id: "headless", label: "Headless access", icon: TerminalSquare, group: "Connections" },
  { id: "command", label: "Command line", icon: Terminal, group: "Connections" },
  { id: "diagnostics", label: "Diagnostics", icon: Stethoscope, group: "Help" },
  { id: "help", label: "Help", icon: HelpCircle, group: "Help" },
  { id: "about", label: "About", icon: Info, group: "Help" },
];

/** What the looser settings chosen above open you up to, before they're saved. Nothing when there are none. */
function RiskNote({ risks }: { risks: ReturnType<typeof risksOf> }) {
  return (
    <div role="status">
      {risks.length > 0 && (
        <div className="critical-note risk-note">
          <strong>What this opens you up to</strong>
          <ul>{risks.map((r) => <li key={r.id}><b>{r.title}.</b> {r.text}</li>)}</ul>
          <button type="button" className="link-button" onClick={() => void api.openDocs("fewer-prompts")}>Ways to see fewer prompts, and what each one costs</button>
        </div>
      )}
    </div>
  );
}

/**
 * Settings, as a dialog with a tab for each area. Esc or a click outside closes
 * it; drawers and dialogs opened from it (key editor, new key) sit on top and close first.
 */
export default function SettingsView(props: {
  info: AppInfo;
  secrets: Secret[];
  types: SecretType[];
  onTypes: (types: SecretType[]) => void;
  categories: CategorySummary[];
  run: Run;
  onSettingsSaved: () => Promise<void>;
  onDataChanged: () => void;
  onClose: () => void;
  /** Opens the Agents page (linked from Access keys). */
  onOpenAgents?: () => void;
  /** Opens a secret's Rules tab (an SSH key's hosts, offer and Git signing). */
  onOpenRules?: (name: string) => void;
  /** Bumped when Keylo's data changed outside the window: keys, settings and Claude Code's status reload. */
  version: number;
  /** Which section to open first (e.g. "about" when arriving from the version number). */
  initialTab?: Tab;
  /** Bumped when the app asks for `initialTab` again (switches even while Settings is open). */
  tabAsk?: number;
  /** An import finished here (Backup & import): the app may offer website icons for what it added. */
  onImported?: () => void;
  /** Website icons for just these secrets, or null for all; and how to go back to all. */
  iconScope?: string[] | null;
  onClearIconScope?: () => void;
}) {
  const { info, run } = props;
  // Command line is macOS's: elsewhere the installer puts keylo on your PATH.
  // "How will you use Keylo?" leaves out what it refuses: access keys without agents; vault links,
  // headless access and the command line without developer keys.
  const [profile, setProfile] = useState<SecurityProfile | null>(null);
  const [score, setScore] = useState<number | null>(null);
  const usage = profile?.usage ?? "all";
  // Passphrase & unlock: the master passphrase exists on Windows and macOS only.
  const onPlatform = TABS.filter((t) => (t.id !== "command" || info.platform === "macOS")
    && (t.id !== "general" || info.platform === "Windows" || info.platform === "macOS"));
  const tabs = onPlatform.filter((t) => (t.id !== "agents" || showsAgents(usage))
    && (!["vaults", "headless", "command", "ssh"].includes(t.id) || showsDeveloper(usage)));
  const hiddenTabs = onPlatform.length - tabs.length;
  const [tab, setTabNow] = useState<Tab>(props.initialTab ?? "profile");
  // Changing section fades the pane from one to the next (the list of sections stays put).
  const setTab = (t: Tab) => { if (t !== tab) transition(() => setTabNow(t)); };
  useEffect(() => { if (props.tabAsk && props.initialTab) setTab(props.initialTab); }, [props.tabAsk]); // eslint-disable-line react-hooks/exhaustive-deps
  const loadProfile = () => {
    api.securityProfile().then(setProfile).catch(() => {});
    api.securityPosture().then((r) => setScore(r.score)).catch(() => {});
  };
  const toast = useToast();
  const [saved, setSaved] = useState<Settings | null>(null);
  const [draft, setDraft] = useState<Settings | null>(null);
  const [keys, setKeys] = useState<AccessKey[]>([]);
  const [keyEditor, setKeyEditor] = useState<AccessKey | "new" | null>(null);
  const [token, setToken] = useState<{ name: string; token: string } | null>(null);
  const [claude, setClaude] = useState<ClaudeStatus | null>(null);
  const [adding, setAdding] = useState(false);
  const loadClaude = () => api.claudeStatus().then(setClaude).catch(() => {});

  const loadKeys = () => run(api.keys).then((k) => k && setKeys(k));
  useEffect(() => {
    run(api.settings).then((s) => { if (s) { setSaved(s); setDraft(s); } });
    loadProfile();
    loadKeys();
    loadClaude();
  }, []);

  const dirty = saved && draft && JSON.stringify(saved) !== JSON.stringify(draft);

  // Changed outside the window (keylo keys create, keylo config…): reload, keeping unsaved edits.
  const dirtyNow = useRef(false);
  dirtyNow.current = !!dirty;
  useEffect(() => {
    if (props.version === 0) return;
    api.keys().then(setKeys).catch(() => {});
    loadClaude();
    api.settings().then((s) => { if (!dirtyNow.current) { setSaved(s); setDraft(s); } }).catch(() => {});
    loadProfile();
  }, [props.version]); // eslint-disable-line react-hooks/exhaustive-deps
  const saveSettings = async () => {
    if (!draft) return;
    const s = await run(() => api.saveSettings(draft));
    if (s) {
      setSaved(s);
      setDraft(s);
      toast("Settings saved.");
      loadProfile();
      await props.onSettingsSaved();
    }
  };

  const revoke = async (k: AccessKey) => {
    const done = await run(async () => { await api.revokeKey(k.id); return true; });
    if (done) {
      toast(`Revoked '${k.name}'.`);
      loadKeys();
    }
  };

  const claudeCommand = (t: string) =>
    `claude mcp add keylo --scope user --env KEYLO_ACCESS_KEY=${t} -- "${info.keyloPath}" mcp`;

  return (
    <>
    <div className="settings-view" role="region" aria-label="Settings">
      <nav className="settings-tabs" aria-label="Settings sections">
        <h2><Settings2 size={18} /> Settings</h2>
        <p className="page-purpose">{PAGE_PURPOSE.settings}</p>
        {GROUPS.map((g) => {
          const inGroup = tabs.filter((t) => t.group === g);
          if (inGroup.length === 0) return null;
          return (
            <div key={g} className="settings-group" role="group" aria-labelledby={`settings-group-${g}`}>
              <h3 id={`settings-group-${g}`} className="settings-group-title">{g}</h3>
              {inGroup.map((t) => (
                <button key={t.id} aria-current={tab === t.id ? "page" : undefined} className={`settings-tab${tab === t.id ? " active" : ""}`}
                  onClick={() => setTab(t.id)}>
                  <t.icon size={16} /> {t.label}
                </button>
              ))}
            </div>
          );
        })}
        {hiddenTabs > 0 && <p className="muted small-text settings-hidden-note">{hiddenTabs === 1 ? "1 section is" : `${hiddenTabs} sections are`} left out by "How will you use Keylo?"</p>}
      </nav>
      <div className="settings-main">
      <header className="settings-header">
        {(() => {
          const current = TABS.find((t) => t.id === tab);
          const Icon = current?.icon;
          return <h1>{Icon && <Icon size={18} className="settings-header-icon" aria-hidden />}{current?.label} <InfoTip topic={`settings.${tab}`} /></h1>;
        })()}
      </header>
      <div className="settings-content" role="region" aria-label={TABS.find((t) => t.id === tab)?.label}>

      {tab === "profile" && (
        <SecurityProfileSection profile={profile} verifierName={info.verifierName} score={score} run={run}
          onChanged={async (p) => {
            setProfile(p);
            const s = await api.settings().catch(() => null);
            if (s) { setSaved(s); setDraft(s); }
            api.securityPosture().then((r) => setScore(r.score)).catch(() => {});
            await props.onSettingsSaved();
          }} />
      )}
      {tab === "general" && <VaultSecuritySection run={run} platform={info.platform} verifierName={info.verifierName} />}
      {tab === "profile" && (
      <section className="card critical">
        <h2 className="critical-title"><Fingerprint size={18} aria-hidden /> Fine-tune: identity check</h2>
        <p className="muted">When Keylo asks for {info.verifierName}. Changing these asks for it too, and makes your profile Custom.</p>
        {draft && (
          <div className="form">
            <fieldset className="choice-tiles">
              <legend>Ask for {info.verifierName}</legend>
              {([
                ["session", Clock, "Once per session", "Keylo stays unlocked while you use it. The app and the keylo command share the session."],
                ["always", ShieldCheck, "Every time", "Each time a value is shown, copied or used. Browsing stays unlocked after the first check."],
                ["never", ShieldOff, "Never", `Rely on your ${info.platform} sign-in alone. Agents with a shell could then read values with keylo get.`],
              ] as const).map(([mode, Icon, label, help]) => (
                <label key={mode} className={`choice-tile${draft.hello === mode ? " selected" : ""}${mode === "never" ? " risky" : ""}`}>
                  <input type="radio" name="hello" checked={draft.hello === mode} onChange={() => setDraft({ ...draft, hello: mode })} />
                  <span className="choice-tile-top">
                    <Icon size={20} aria-hidden />
                    {draft.hello === mode && <Check size={16} className="choice-tile-check" aria-hidden />}
                  </span>
                  <strong>{label}</strong>
                  <small className="muted">{help}</small>
                </label>
              ))}
            </fieldset>
            <div className="number-tiles">
              <NumberTile label="Session length" value={draft.sessionMinutes} min={1} max={1440} step={5}
                unit={(n) => (n === 1 ? "minute" : "minutes")} disabled={draft.hello !== "session"}
                note={draft.hello !== "session" ? "Only for “Once per session”" : "1 minute to 24 hours"}
                onChange={(n) => setDraft({ ...draft, sessionMinutes: n })} />
              <NumberTile label="Changes without asking" value={draft.changeWindowMinutes ?? 1} min={0} max={60} step={1}
                zeroLabel="Always ask" unit={(n) => (n === 1 ? "minute" : "minutes")} disabled={draft.hello !== "session"}
                note={draft.hello !== "session" ? "Only for “Once per session”" : "For the keylo command, after you approve one. 0 always asks; up to 1 hour"}
                onChange={(n) => setDraft({ ...draft, changeWindowMinutes: n })} />
              <NumberTile label="Remember an approval for a program" value={draft.programReadMinutes ?? 0} min={0} max={15} step={5}
                zeroLabel="Off" unit={(n) => (n === 1 ? "minute" : "minutes")} disabled={draft.hello !== "session"}
                note={draft.hello !== "session" ? "Only for “Once per session”" : "For apps not started from Keylo. Same program, same secrets; up to 15 minutes"}
                onChange={(n) => setDraft({ ...draft, programReadMinutes: n })} />
              <NumberTile label="Clear the clipboard" value={draft.clipboardSeconds} min={5} max={600} step={5}
                unit={(n) => (n === 1 ? "second after copying" : "seconds after copying")} note="5 seconds to 10 minutes"
                onChange={(n) => setDraft({ ...draft, clipboardSeconds: n })} />
              <NumberTile label="Keep the activity log" value={draft.auditRetentionDays} min={0} max={3650} step={30}
                zeroLabel="Forever" unit={(n) => (n === 1 ? "day" : "days")} note="0 keeps it forever; up to 10 years"
                onChange={(n) => setDraft({ ...draft, auditRetentionDays: n })} />
            </div>
            <label className="switch-row">
              <span className="switch-text">
                <strong>Shortcuts start apps without asking</strong>
                <small className="muted">
                  {draft.shortcutsStartWithoutAsking
                    ? "While Keylo is unlocked, any program on this computer can start your apps this way. Each app still gets only its own secrets."
                    : `Apps you start in Keylo never ask. A shortcut asks for ${info.verifierName} first.`}
                </small>
              </span>
              <input type="checkbox" role="switch" className="switch" checked={!!draft.shortcutsStartWithoutAsking}
                onChange={(e) => setDraft({ ...draft, shortcutsStartWithoutAsking: e.target.checked })} />
            </label>
            <RiskNote risks={risksOf({ hello: draft.hello, sessionMinutes: draft.sessionMinutes, shortcutsStartWithoutAsking: !!draft.shortcutsStartWithoutAsking, programReadMinutes: draft.programReadMinutes ?? 0 }, info.verifierName)} />
            <div className="form-actions">
              <button className="button" disabled={!dirty} onClick={() => setDraft(saved)}>Undo</button>
              <button className="button primary" disabled={!dirty} onClick={saveSettings}>Save</button>
            </div>
          </div>
        )}
      </section>
      )}

      {tab === "appearance" && <AppearanceSection run={run} />}

      {tab === "icons" && <WebsiteIconsSection secrets={props.secrets} types={props.types} run={run} onDataChanged={props.onDataChanged}
        only={props.iconScope} onShowAll={props.onClearIconScope} />}

      {tab === "agents" && (
        <AccessKeysSection keys={keys} claude={claude} platform={info.platform} verifierName={info.verifierName}
          onNew={() => setKeyEditor("new")} onEdit={(k) => setKeyEditor(k)} onRevoke={revoke} onOpenAgents={props.onOpenAgents} />
      )}

      {tab === "types" && <TypesSection types={props.types} secrets={props.secrets} run={run} onTypes={props.onTypes} />}

      {tab === "vaults" && <VaultsSection run={run} verifierName={info.verifierName} />}

      {tab === "browser" && <BrowserSection run={run} verifierName={info.verifierName} />}
      {tab === "browser" && <EmailAliasSection run={run} secrets={props.secrets} onDataChanged={props.onDataChanged} />}
      {tab === "ssh" && <SshAgentSection run={run} verifierName={info.verifierName} onOpenKey={props.onOpenRules} />}

      {tab === "sync" && <SyncSection run={run} verifierName={info.verifierName} />}
      {tab === "sync" && draft && (
        <section className="card" aria-label="Shared activity">
          <div className="form">
            <label className="switch-row">
              <span className="switch-text">
                <strong>Keep activity on this device</strong>
                <small className="muted">
                  {draft.activityLocalOnly
                    ? "Your other devices don't see what happens here, and what this device already shared is taken out of the sync folder. It still shows theirs."
                    : "When you sync, your other devices see this device's activity under All devices, encrypted so only your devices can read it."}
                </small>
              </span>
              <input type="checkbox" role="switch" className="switch" checked={!!draft.activityLocalOnly}
                onChange={(e) => setDraft({ ...draft, activityLocalOnly: e.target.checked })} />
            </label>
            <div className="form-actions">
              <button className="button" disabled={!dirty} onClick={() => setDraft(saved)}>Undo</button>
              <button className="button primary" disabled={!dirty} onClick={saveSettings}>Save</button>
            </div>
          </div>
        </section>
      )}

      {tab === "headless" && <HeadlessSection run={run} secrets={props.secrets} verifierName={info.verifierName} />}

      {tab === "command" && <CommandLineSection run={run} />}

      {tab === "backup" && <BackupSection run={run} verifierName={info.verifierName} categories={props.categories} onRestored={props.onDataChanged}
        onImported={props.onImported ?? props.onDataChanged} />}

      {tab === "diagnostics" && <DiagnosticsSection run={run} />}

      {tab === "help" && <HelpSection info={info} onGo={setTab} />}

      {tab === "about" && <AboutSection info={info} />}
      </div>
      </div>
    </div>

      {keyEditor && (
        <KeyEditor
          existing={keyEditor === "new" ? null : keyEditor}
          categories={props.categories}
          secrets={props.secrets}
          types={props.types}
          run={run}
          onClose={() => setKeyEditor(null)}
          onSaved={(result) => {
            setKeyEditor(null);
            loadKeys();
            if (result) setToken(result);
            else toast("Key updated.");
          }}
        />
      )}

      {token && (
        <Modal icon={KeyRound} title={`Key '${token.name}' created`} onClose={() => setToken(null)} wide
          footer={<button className="button primary" onClick={() => setToken(null)}>Done</button>}>
          <p>This is the only time the key is shown.</p>
          <div className="form-actions start">
            <button className="button primary" disabled={adding || claude?.cliInstalled === false}
              title={claude?.cliInstalled === false ? "Claude Code ('claude') wasn't found on PATH." : undefined}
              onClick={async () => {
                setAdding(true);
                const done = await run(async () => { await api.addToClaude(token.token); return true; });
                setAdding(false);
                if (done) {
                  toast("Added. Restart Claude Code (or run /mcp) to load the Keylo tools.");
                  loadClaude();
                  setToken(null);
                }
              }}>
              {adding ? "Adding…" : "Add to Claude Code"}
            </button>
            <span className="muted small-text">Replaces any Keylo server Claude Code has (user scope).</span>
          </div>
          <p>Or run this in a terminal:</p>
          <div className="code-line">
            <code>{claudeCommand(token.token)}</code>
            <button className="icon-button small" aria-label="Copy command"
              onClick={() => navigator.clipboard.writeText(claudeCommand(token.token)).then(() => toast("Copied."))}>
              <Copy size={15} />
            </button>
          </div>
          <p className="muted">Keep it in your user settings: never put it in a project's .mcp.json, where it could be committed.</p>
        </Modal>
      )}
    </>
  );
}

export function KeyEditor(props: {
  existing: AccessKey | null;
  /** The name a new key starts with. */
  defaultName?: string;
  /** The new key's purpose, shown at the top (e.g. connecting Claude Desktop). */
  intro?: string;
  categories: CategorySummary[];
  secrets: Secret[];
  types: SecretType[];
  run: Run;
  onClose: () => void;
  onSaved: (created: { name: string; token: string } | null) => void;
}) {
  const e = props.existing;
  const [name, setName] = useState(e?.name ?? props.defaultName ?? "Claude Code");
  const [scope, setScope] = useState(e?.scope ?? "selected");
  const [cats, setCats] = useState<string[]>(e?.categories ?? []);
  const [names, setNames] = useState<string[]>(e?.secrets ?? []);
  const [expires, setExpires] = useState<string>("");
  const [changes, setChanges] = useState<ChangePolicy>(e?.changes ?? "allow");
  const [codes, setCodes] = useState<string[]>(e?.codes ?? []);
  // A new key starts from the security profile's defaults for new keys.
  useEffect(() => {
    if (e) return;
    api.securityProfile().then((p) => {
      setChanges(p.current.newKeyChanges);
      if (p.current.newKeyExpiryDays) setExpires(String(p.current.newKeyExpiryDays));
    }).catch(() => {});
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const save = async () => {
    const input: KeyInput = { name, scope, categories: cats, secrets: names, expiresDays: expires ? Number(expires) : null, changes, codes };
    if (e) {
      const ok = await props.run(async () => { await api.updateKey(e.id, input); return true; });
      if (ok) props.onSaved(null);
    } else {
      const token = await props.run(() => api.createKey(input));
      if (token) props.onSaved({ name, token });
    }
  };

  return (
    <Drawer icon={KeyRound} title={e ? `Change ${e.name}` : "New access key"} onClose={props.onClose}
      dirty={!!e && (scope !== e.scope || changes !== e.changes || JSON.stringify(cats) !== JSON.stringify(e.categories) || JSON.stringify(names) !== JSON.stringify(e.secrets) || JSON.stringify(codes) !== JSON.stringify(e.codes))}
      footer={<>
        <button className="button" onClick={props.onClose}>Cancel</button>
        <button className="button primary" onClick={save} disabled={!name.trim()}>{e ? "Save" : "Create key"}</button>
      </>}>
      <div className="form">
        {props.intro && <p className="notice small-text">{props.intro}</p>}
        {!e && (
          <label className="form-row">
            <span>Name</span>
            <input value={name} onChange={(ev) => setName(ev.target.value)} />
          </label>
        )}
        <ScopePicker scope={scope} setScope={setScope} cats={cats} setCats={setCats} names={names} setNames={setNames}
          categories={props.categories} secrets={props.secrets} types={props.types} />
        <ChangesPicker changes={changes} setChanges={setChanges} />
        <CodesPicker codes={codes} setCodes={setCodes} secrets={props.secrets} types={props.types} />
        {!e && (
          <label className="form-row">
            <span>Expires after (days, empty = never)</span>
            <input type="number" min={1} value={expires} onChange={(ev) => setExpires(ev.target.value)} />
          </label>
        )}
      </div>
    </Drawer>
  );
}

/** The 2FA codes a key may ask for: each allowed by name, apart from the login, and each use asks. */
function CodesPicker({ codes, setCodes, secrets, types }: { codes: string[]; setCodes: (c: string[]) => void; secrets: Secret[]; types: SecretType[] }) {
  const same = (a: string, b: string) => a.localeCompare(b, undefined, { sensitivity: "base" }) === 0;
  const withCode = secrets.filter((s) => {
    const t = types.find((t) => t.id === s.type);
    return !!t && t.fields.some((f) => f.kind === "Totp" && s.fields[f.id] === "on");
  });
  const addable = withCode.filter((s) => !codes.some((c) => same(c, s.name)));
  return (
    <fieldset className="form-row">
      <legend>2FA codes</legend>
      <p className="muted small-text">
        A login's one-time code isn't covered by the secrets above. Allow one here (or when the agent asks), and Keylo still asks
        you each time the agent uses it. The agent gets the current code, never the setup key.
      </p>
      {codes.length > 0 && (
        <span className="key-card-items">
          {codes.map((c) => (
            <span key={c} className="chip chip-soft">
              {c}
              <button type="button" className="link-button" aria-label={`Remove the 2FA code of ${c}`} onClick={() => setCodes(codes.filter((x) => x !== c))}>×</button>
            </span>
          ))}
        </span>
      )}
      {addable.length > 0 && (
        <Select value="" ariaLabel="Allow a login's 2FA code" onChange={(v) => v && setCodes([...codes, v])}
          options={[{ value: "", label: "Allow a login's 2FA code…", disabled: true }, ...addable.map((s) => ({ value: s.name, label: s.name }))]} />
      )}
    </fieldset>
  );
}

/** What a key or an app may use without asking: everything, or chosen folders and secrets. */
export function ScopePicker(props: {
  scope: KeyScope; setScope: (s: KeyScope) => void;
  cats: string[]; setCats: (c: string[]) => void;
  names: string[]; setNames: (n: string[]) => void;
  categories: CategorySummary[]; secrets: Secret[]; types: SecretType[];
  legend?: string;
}) {
  const { scope, setScope, cats, setCats, names, setNames } = props;
  const [query, setQuery] = useState("");
  const same = (a: string, b: string) => a.localeCompare(b, undefined, { sensitivity: "base" }) === 0;
  const toggle = (list: string[], set: (l: string[]) => void, v: string) =>
    set(list.some((x) => same(x, v)) ? list.filter((x) => !same(x, v)) : [...list, v]);
  // What it covers, as Keylo decides it: a chosen category (or any ancestor of it), or the secret by
  // name. A category covers its whole subtree, so picking "Product Development" covers
  // "Product Development/AWS".
  const viaCategory = (s: Secret) => (s.category ? cats.find((c) => isUnder(s.category!, c)) : undefined);
  const covered = props.secrets.filter((s) => viaCategory(s) || names.some((n) => same(n, s.name)));
  const shown = props.secrets.filter((s) => {
    const q = query.trim().toLowerCase();
    return !q || s.name.toLowerCase().includes(q) || (s.category ?? "").toLowerCase().includes(q);
  });
  const typeOf = (s: Secret) => props.types.find((t) => t.id === s.type);
  const categoryOf = (s: Secret) => props.categories.find((c) => s.category && same(c.name, s.category));
  return (
    <>
        <fieldset className="radio-group">
          <legend>{props.legend ?? "It can use, without asking"}</legend>
          <label className="radio">
            <input type="radio" checked={scope === "selected"} onChange={() => setScope("selected")} />
            <span><strong>Selected folders and secrets</strong><small className="muted">Anything else asks you first.</small></span>
          </label>
          <label className="radio">
            <input type="radio" checked={scope === "all"} onChange={() => setScope("all")} />
            <span><strong>Every secret</strong><small className="muted">Including ones added later.</small></span>
          </label>
        </fieldset>

        {scope === "selected" && (
          <>
            <p className="scope-summary">
              Covers <strong>{covered.length}</strong> of {props.secrets.length} secret{props.secrets.length === 1 ? "" : "s"} without asking.
            </p>

            <div className="scope-section">
              <div className="scope-head">
                <h4>Folders</h4>
                <span className="muted small-text">Every secret in them, including ones added later</span>
              </div>
              {props.categories.length === 0 ? <p className="muted small-text">No folders yet.</p> : (
                <ul className="pick-list">
                  {visibleNodes(buildCategoryTree(props.categories), () => true).map((node) => {
                    const on = cats.some((x) => same(x, node.path));
                    // A chosen ancestor already covers this one (picking a parent covers the subtree).
                    const viaParent = cats.find((c) => !same(c, node.path) && isUnder(node.path, c));
                    return (
                      <li key={node.path}>
                        <label className={`pick-row${on ? " on" : ""}${viaParent ? " via" : ""}`}
                          style={{ paddingLeft: 8 + (node.depth - 1) * 18 }}
                          title={viaParent ? `Covered by the ${viaParent} folder` : node.path}>
                          <input type="checkbox" checked={on || !!viaParent} disabled={!!viaParent}
                            onChange={() => toggle(cats, setCats, node.path)} />
                          <IconTile icon={node.icon} color={node.color} size={22} fallback={Folder} />
                          <span className="pick-name">{node.name}</span>
                          {viaParent
                            ? <small className="pick-via">via {viaParent}</small>
                            : <small className="muted">{node.total} secret{node.total === 1 ? "" : "s"}</small>}
                        </label>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>

            <div className="scope-section">
              <div className="scope-head">
                <h4>Secrets</h4>
                <span className="muted small-text">One by one</span>
              </div>
              <div className="pick-search">
                <Search size={14} className="muted" />
                <input value={query} onChange={(ev) => setQuery(ev.target.value)} placeholder="Filter secrets" aria-label="Filter secrets" spellCheck={false} />
              </div>
              <ul className="pick-list scroll">
                {shown.map((s) => {
                  const via = viaCategory(s);
                  const on = !!via || names.some((n) => same(n, s.name));
                  return (
                    <li key={s.name}>
                      <label className={`pick-row${on ? " on" : ""}${via ? " via" : ""}`} title={via ? `Included through the ${via} folder` : undefined}>
                        <input type="checkbox" checked={on} disabled={!!via} onChange={() => toggle(names, setNames, s.name)} />
                        <SecretIcon secret={s} type={typeOf(s)} category={categoryOf(s)} size={22} />
                        <span className="pick-name">{s.name}</span>
                        {via ? <small className="pick-via">via {via}</small> : s.category && <small className="muted">{s.category}</small>}
                      </label>
                    </li>
                  );
                })}
                {shown.length === 0 && <li className="muted small-text pick-empty">No secrets match.</li>}
              </ul>
            </div>
          </>
        )}
    </>
  );
}

/** What happens to an API call that changes something: allow, ask or block. */
export function ChangesPicker({ changes, setChanges }: { changes: ChangePolicy; setChanges: (c: ChangePolicy) => void }) {
  return (
        <fieldset className="radio-group">
          <legend>When it calls an API to change something</legend>
          <label className="radio">
            <input type="radio" checked={changes === "allow"} onChange={() => setChanges("allow")} />
            <span><strong>Allow</strong><small className="muted">Changes work like reads, within what it can use.</small></span>
          </label>
          <label className="radio">
            <input type="radio" checked={changes === "ask"} onChange={() => setChanges("ask")} />
            <span><strong>Ask me each time</strong><small className="muted">You see the whole request and allow it once. Reads don't ask.</small></span>
          </label>
          <label className="radio">
            <input type="radio" checked={changes === "block"} onChange={() => setChanges("block")} />
            <span><strong>Block (read-only)</strong><small className="muted">Only GET and HEAD requests go through.</small></span>
          </label>
          <small className="muted">A change is any request but GET or HEAD. This covers API calls Keylo makes. It can't see inside commands, so limit those with a command allowlist.</small>
        </fieldset>
  );
}

/** Settings → About: check now, and whether Keylo checks by itself. */
