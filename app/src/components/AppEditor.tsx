import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, AppWindow, Check, Copy, FileSearch, Folder, KeyRound, Link2, Loader2, Play, Search, SlidersHorizontal, Trash2 } from "lucide-react";
import { api, timeAgo, type AppPlan, type AuditRow, type CategorySummary, type ChangePolicy, type ConnectedApp, type InstalledApp, type KeyScope, type Secret, type SecretType } from "../api";
import { isUnder } from "../categoryTree";
import type { Run } from "../App";
import { ChangesPicker, ScopePicker } from "./SettingsView";
import UsesChart from "./UsesChart";
import { ConnectedAppIcon } from "./AppIcon";
import { Drawer, useToast } from "./ui";

/** The file name of a program path, for people. */
const fileOf = (p: string) => p.split(/[\\/]/).pop() ?? p;

/**
 * Add (or change) an app Keylo launches, on one screen: the app from the installed list (with a
 * filter), what it may use, what happens to API calls that change something, its command rules and
 * its shortcuts. One approval saves it all.
 */
export function AppEditor(props: {
  existing: ConnectedApp | null;
  categories: CategorySummary[];
  secrets: Secret[];
  types: SecretType[];
  verifier: string;
  run: Run;
  /** A new app's program, chosen before the editor opened (the empty Apps page's suggestions). */
  initial?: { name: string; program: string } | null;
  onClose: () => void;
  onSaved: (id: string) => void;
}) {
  const e = props.existing;
  const toast = useToast();
  const [installed, setInstalled] = useState<InstalledApp[] | null>(null);
  const [filter, setFilter] = useState("");
  const [name, setName] = useState(e?.name ?? props.initial?.name ?? "");
  const [program, setProgram] = useState(e?.program ?? props.initial?.program ?? "");
  const [scope, setScope] = useState<KeyScope>(e?.scope ?? "selected");
  const [cats, setCats] = useState<string[]>(e?.categories ?? []);
  const [names, setNames] = useState<string[]>(e?.secrets ?? []);
  const [changes, setChanges] = useState<ChangePolicy>(e?.changes ?? "allow");
  const [plan, setPlan] = useState<AppPlan | null>(null);
  const [allowCommands, setAllowCommands] = useState(true);
  const [shortcuts, setShortcuts] = useState(e ? e.shortcuts.length > 0 : true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (e) return;
    api.installedApps().then(setInstalled).catch(() => setInstalled([]));
  }, [e]);

  const input = useMemo(() => ({
    id: e?.id ?? null, name: name.trim(), program, scope, categories: cats, secrets: names, changes, allowCommands, shortcuts,
  }), [e, name, program, scope, cats, names, changes, allowCommands, shortcuts]);

  // What saving would do (its shortcuts, the command rules that leave it out), as the choices change.
  useEffect(() => {
    if (!program) { setPlan(null); return; }
    const t = setTimeout(() => { api.appPlan(input).then(setPlan).catch(() => setPlan(null)); }, 250);
    return () => clearTimeout(t);
  }, [input, program]);

  const shown = useMemo(() => {
    const words = filter.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return (installed ?? []).filter((a) => {
      const hay = `${a.name} ${a.publisher ?? ""} ${a.program}`.toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }, [installed, filter]);

  const choose = (a: InstalledApp) => { setProgram(a.program); if (!name.trim() || (installed ?? []).some((x) => x.name === name)) setName(a.name); };
  const browse = async () => {
    const p = await props.run(() => api.pickProgram());
    if (p) { setProgram(p); if (!name.trim()) setName(fileOf(p).replace(/\.(exe|cmd|bat)$/i, "")); }
  };

  const save = async () => {
    setSaving(true);
    const report = await props.run(() => api.saveApp(input));
    setSaving(false);
    if (!report) return;
    const bits = [e ? "Saved." : `Added ${input.name}.`];
    if (report.rulesAdded.length) bits.push(`Its command rules now list ${plan?.commandRule ?? "it"}.`);
    if (report.shortcutsChanged.length) bits.push(`${report.shortcutsChanged.length} shortcut${report.shortcutsChanged.length === 1 ? "" : "s"} now start it through Keylo.`);
    toast(bits.join(" "));
    if (report.problems.length) toast(report.problems.join(" "), true);
    props.onSaved(report.id);
  };

  const pending = (plan?.shortcuts ?? []).filter((s) => !s.throughKeylo);
  const blocked = plan?.blockedByCommands ?? [];

  return (
    <Drawer title={e ? `Change ${e.name}` : "Add an app"} onClose={props.onClose} dirty={!e && !!program}
      footer={<>
        <button className="button" onClick={props.onClose}>Cancel</button>
        <button className="button primary" onClick={save} disabled={!name.trim() || !program || saving}>
          {saving ? <Loader2 size={15} className="spin" /> : null} {e ? "Save" : "Add app"}
        </button>
      </>}>
      <div className="form">
        {!e && (
          <p className="notice small-text">
            Keylo starts the app with a key for that run only, so it can use the secrets you pick here while it runs. You approve
            each start with {props.verifier}, and the key ends when the app closes.
          </p>
        )}

        <div className="scope-section">
          <div className="scope-head">
            <h4>App</h4>
            {program && <span className="muted small-text mono" title={program}>{fileOf(program)}</span>}
          </div>
          {!e && (
            <>
              <div className="pick-search">
                <Search size={14} className="muted" />
                <input value={filter} onChange={(ev) => setFilter(ev.target.value)} placeholder="Filter installed apps" aria-label="Filter installed apps" spellCheck={false} />
              </div>
              <ul className="pick-list scroll app-pick">
                {installed === null && <li className="muted small-text pick-empty"><Loader2 size={14} className="spin" /> Reading the apps installed on this computer…</li>}
                {shown.slice(0, 200).map((a) => {
                  const on = program === a.program;
                  return (
                    <li key={a.program}>
                      <button type="button" className={`pick-row app-row${on ? " on" : ""}`} onClick={() => choose(a)} title={a.program} aria-pressed={on}>
                        <AppWindow size={18} className="muted" />
                        <span className="pick-name">{a.name}</span>
                        <small className="muted">{a.publisher ?? fileOf(a.program)}</small>
                        {on && <Check size={15} />}
                      </button>
                    </li>
                  );
                })}
                {installed !== null && shown.length === 0 && <li className="muted small-text pick-empty">No installed app matches.</li>}
              </ul>
            </>
          )}
          <div className="app-pick-foot">
            {program ? <span className="small-text mono app-path" title={program}>{program}</span> : <span className="muted small-text">Not in the list?</span>}
            <button type="button" className="button small" onClick={browse}><FileSearch size={14} /> {e ? "Change program…" : "Choose the program file…"}</button>
          </div>
        </div>

        <label className="form-row">
          <span>Name</span>
          <input value={name} onChange={(ev) => setName(ev.target.value)} placeholder="e.g. Doughjo" />
          <small className="muted">Used to start it: <code>keylo launch "{name.trim() || "Name"}"</code></small>
        </label>

        <ScopePicker scope={scope} setScope={setScope} cats={cats} setCats={setCats} names={names} setNames={setNames}
          categories={props.categories} secrets={props.secrets} types={props.types} legend="It can use, while it runs" />
        <p className="muted small-text">
          It can read these values itself (<code>keylo get</code>, <code>keylo otp</code>), hand them to other programs
          (<code>keylo run</code>) or have Keylo call an API with them (<code>keylo call</code>). Keylo refuses anything else.
        </p>

        <ChangesPicker changes={changes} setChanges={setChanges} />

        {blocked.length > 0 && (
          <div className="scope-section">
            <div className="scope-head"><h4>Command rules</h4></div>
            <p className="small-text">
              {blocked.length === 1 ? "This secret only goes" : "These secrets only go"} to programs on {blocked.length === 1 ? "its" : "their"} command
              list, and {plan?.commandRule} isn't on it: <span className="mono">{blocked.join(", ")}</span>.
            </p>
            <label className="check">
              <input type="checkbox" checked={allowCommands} onChange={(ev) => setAllowCommands(ev.target.checked)} />
              <span>Add <strong className="mono">{plan?.commandRule}</strong> to {blocked.length === 1 ? "its" : "their"} command {blocked.length === 1 ? "rule" : "rules"}</span>
            </label>
            {!allowCommands && <small className="muted">Then it can still hand {blocked.length === 1 ? "it" : "them"} to an allowed program, but can't read {blocked.length === 1 ? "it" : "them"} itself.</small>}
          </div>
        )}

        {plan?.shortcutsSupported && program && (
          <div className="scope-section">
            <div className="scope-head"><h4>Shortcuts</h4></div>
            {plan.shortcuts.length === 0 ? (
              <p className="muted small-text">No shortcuts start it. Start it from here, or with <code>keylo launch</code>.</p>
            ) : (
              <>
                <label className="check">
                  <input type="checkbox" checked={shortcuts} onChange={(ev) => setShortcuts(ev.target.checked)} />
                  <span>Start it through Keylo from its shortcuts{pending.length ? ` (${pending.length} to change)` : ""}</span>
                </label>
                <ul className="app-shortcuts">
                  {plan.shortcuts.map((s) => (
                    <li key={s.path} title={s.path}>
                      <Link2 size={13} className="muted" />
                      <span>{s.place}</span>
                      <span className="muted small-text mono">{fileOf(s.path)}</span>
                      {s.throughKeylo && <span className="chip chip-soft">through Keylo</span>}
                    </li>
                  ))}
                </ul>
                <small className="muted">They keep their icon and folder. Removing the app, or turning this off, puts them back.</small>
              </>
            )}
          </div>
        )}
      </div>
    </Drawer>
  );
}

/** An app in the Agents list. */
/** An update made the app's shortcuts anew and Keylo couldn't point them back at itself. */
export function resetShortcutsText(a: ConnectedApp): string {
  const n = a.shortcutsReset.length;
  return `An update probably reset ${n === 1 ? "a shortcut" : `${n} shortcuts`}, and Keylo couldn't change ${n === 1 ? "it" : "them"} back. Started that way, ${a.name} asks for every secret. Start it here instead, or choose Change and save to try again.`;
}

export function AppItem({ a, uses, active, onClick }: { a: ConnectedApp; uses: AuditRow[]; active: boolean; onClick: () => void }) {
  const badge = a.missing ? { text: "Missing", tone: "consider" } : a.changed ? { text: "Updated", tone: "reasonable" } : a.running ? { text: "Running", tone: "strong" } : null;
  return (
    <button className={`sandbox-item${active ? " active" : ""}`} onClick={onClick} aria-current={active ? "true" : undefined}>
      <ConnectedAppIcon a={a} size={28} />
      <span className="sandbox-item-text">
        <span className="sandbox-item-title">{a.name}</span>
        <span className="muted small-text">{uses.length ? `last used ${timeAgo(uses[0].time)}` : "never used"}</span>
      </span>
      {badge && <span className={`security-nav-badge ${badge.tone}`}>{badge.text}</span>}
    </button>
  );
}

/** An app's details: how it starts, what it may use, what it's done. */
export function AppDetail({ a, uses, secrets, verifier, onLaunch, onChange, onRemove }: {
  a: ConnectedApp;
  uses: AuditRow[];
  secrets: Secret[];
  verifier: string;
  onLaunch: () => void;
  onChange: () => void;
  onRemove: () => void;
}) {
  const toast = useToast();
  const command = `keylo launch "${a.name}"`;
  const inFolder = (c: string) => secrets.filter((s) => !!s.category && isUnder(s.category, c)).length;
  const week = Date.now() - 7 * 86_400_000;
  const recent = uses.filter((u) => new Date(u.time).getTime() >= week).length;
  return (
    <div className="agent-detail">
      <header className="agent-head">
        <ConnectedAppIcon a={a} size={38} />
        <div className="agent-title">
          <strong>{a.name}</strong>
          <span className="muted small-text mono" title={a.program}>{a.program}</span>
        </div>
        <div className="agent-actions">
          <button className="button small primary" onClick={onLaunch} disabled={a.missing}><Play size={14} /> {a.running > 0 ? "Start another" : "Start"}</button>
          <button className="button small" onClick={onChange}><SlidersHorizontal size={14} /> Change</button>
          <button className="button small" onClick={onRemove}><Trash2 size={14} /> Remove</button>
        </div>
      </header>

      {a.missing && (
        <div className="agent-callout" role="status">
          <AlertTriangle size={18} />
          <div><strong>The program isn't there any more</strong><span className="muted small-text">If it moved, choose Change and point Keylo at it.</span></div>
        </div>
      )}
      {a.changed && !a.missing && (
        <div className="agent-callout" role="status">
          <AlertTriangle size={18} />
          <div><strong>It changed since you approved it</strong><span className="muted small-text">Probably an update. The next start asks you to approve this version with {verifier}.</span></div>
        </div>
      )}

      {a.shortcutsReset.length > 0 && (
        <div className="agent-callout" role="status">
          <AlertTriangle size={18} />
          <div><strong>Some shortcuts start it directly</strong><span className="muted small-text">{resetShortcutsText(a)}</span></div>
        </div>
      )}

      <div className="agent-stats">
        <div className="agent-stat"><span className="agent-stat-value">{a.running ? "Running" : "Not running"}</span><span className="muted small-text">Now</span></div>
        <div className="agent-stat"><span className="agent-stat-value">{recent}</span><span className="muted small-text">Uses this week</span></div>
        <div className="agent-stat"><span className="agent-stat-value">{a.shortcuts.length - a.shortcutsReset.length}</span><span className="muted small-text">Shortcuts through Keylo</span></div>
      </div>

      <div className="agent-panels">
        <section className="agent-panel">
          <h3 className="agent-label">Can use while it runs</h3>
          {a.scope === "all" ? <p className="small-text">Every secret in your vault ({secrets.length}).</p>
            : a.categories.length + a.secrets.length === 0 ? <p className="muted small-text">Nothing. It can't use any secrets.</p> : (
              <ul className="agent-reach">
                {a.categories.map((c) => <li key={`c:${c}`}><Folder size={14} /><span className="mono" title={c}>{c}/</span><span className="muted small-text">{inFolder(c) === 1 ? "1 secret" : `${inFolder(c)} secrets`}</span></li>)}
                {a.secrets.map((n) => <li key={`s:${n}`}><KeyRound size={14} /><span className="mono" title={n}>{n}</span></li>)}
              </ul>
            )}
          <h3 className="agent-label agent-label-gap">API calls that change something</h3>
          <p className="small-text">
            {a.changes === "ask" ? "Asks you each time, showing the whole request." : a.changes === "block" ? "Blocked. Only GET and HEAD requests go through." : <span className="muted">Allowed, like reads.</span>}
          </p>
          <h3 className="agent-label agent-label-gap">Start it</h3>
          <div className="code-line">
            <code className="mono">{command}</code>
            <button className="icon-button small" aria-label="Copy the command" onClick={() => navigator.clipboard.writeText(command).then(() => toast("Copied."))}><Copy size={14} /></button>
          </div>
          <p className="muted small-text">Each start asks you with {verifier}. Its key lasts until the app closes.</p>
        </section>
        <section className="agent-panel">
          <h3 className="agent-label">Activity · last 14 days</h3>
          <UsesChart times={uses.map((u) => new Date(u.time).getTime())} days={14} />
          {uses.length === 0 ? <p className="muted small-text">Hasn't used anything yet.</p> : (
            <ul className="agent-reach">
              {uses.slice(0, 6).map((u, i) => (
                <li key={i}><KeyRound size={14} /><span className="mono">{u.secrets.join(", ") || u.operation}</span><span className="muted small-text">{u.operation} · {timeAgo(u.time)}</span></li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
