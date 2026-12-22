import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, BookOpen, Check, ChevronRight, CheckCircle2, KeyRound, Lock, Minus, RefreshCw, ShieldCheck, ListChecks } from "lucide-react";
import InfoTip from "./InfoTip";
import { api, bandClass, timeAgo, type AccessKey, type AuditRow, type ClaudeStatus, type HealthReport, type KeyloProcess, type McpClient, type PolicyStatus, type PostureCheck,
  type PostureReport, type SandboxSummary, type Secret, type Settings, type Status, type SyncStatus } from "../api";
import type { Run } from "../App";
import { clock, liveAgents, programIdOf, type AgentKind } from "../agentsLive";
import { AgentIconTile, LetteredTile } from "./AppIcon";
import { whenText } from "./AppDesktop";
import { Markdown } from "./SecuritySection";
import SlidePanel from "./SlidePanel";
import type { SecurityTab } from "./SecurityView";
import { useToast } from "./ui";
import { PLAIN_CHECK, scoreWords } from "../posture";
import Loading from "./Loading";

type SettingsTab = "general" | "about" | "sync" | "headless";

const PLAIN = PLAIN_CHECK;

/** What a "Fix it" button does: a setting changed in place, or the page where it's fixed. */
type Fix = { text: string; label: string; settings?: Partial<Settings>; settingsTab?: SettingsTab; tab?: SecurityTab };

function fixFor(c: PostureCheck): Fix {
  switch (c.id) {
    case "session-window": return { text: "Shorten it to 15 minutes. You'll unlock a little more often.", label: "Use 15 minutes", settings: { sessionMinutes: 15 } };
    case "presence-gate": return { text: "Turn the identity check back on, so using a secret asks it's you.", label: "Turn it on", settings: { hello: "session" } };
    case "program-reads": return { text: "Start the app from Keylo (the Apps page) so it has its own key, then ask for every use again.", label: "Turn it off", settings: { programReadMinutes: 0 } };
    case "ambient-unlock": return { text: "Ask each time a secret is used, instead of once per unlock. Agents keep working through their own keys.", label: "Ask every time", settings: { hello: "always" } };
    case "clipboard": return { text: "Clear copied values after 30 seconds.", label: "Use 30 seconds", settings: { clipboardSeconds: 30 } };
    case "audit-log": return { text: "Keep 90 days of activity, so you can look back when something seems off.", label: "Keep 90 days", settings: { auditRetentionDays: 90 } };
    case "access-keys": return { text: "Limit each key to the folders it needs, and give it an end date.", label: "" };
    case "agent-exposure": return { text: "Add the sites or programs each one is for. The password check lists them.", label: "See the secrets", tab: "passwords" };
    case "master-passphrase": return { text: "Add a passphrase. It's a second lock on top of your computer's login.", label: "Set a passphrase", settingsTab: "general" };
    case "headless": return { text: c.suggestion ?? "Publish only the secrets your servers need.", label: "Open headless settings", settingsTab: "headless" };
    default: return { text: c.suggestion ?? "See the details in Setup.", label: "Open Setup", tab: "setup" };
  }
}

const verbOf = (op: string) => (op === "run" ? "ran a command with" : op === "call" ? "called an API with" : "used");

/**
 * Security → Score: what's going on right now, the score, what to fix first (each opens a panel that
 * explains it, fixes it in one click where it can, and shows related activity), and what's already
 * protecting you.
 */
export default function ScoreTab({ report, health, checking, onCheck, onTab, run, secrets, onLock, onSettings, onActivityFor, onEditKey, onChanged }: {
  report: PostureReport | null;
  health: HealthReport | null;
  checking: boolean;
  onCheck: () => void;
  onTab: (tab: SecurityTab) => void;
  run: Run;
  secrets: Secret[];
  onLock: () => Promise<void>;
  onSettings: (tab: SettingsTab) => void;
  onActivityFor: (q: string) => void;
  onEditKey: (keyId: string) => void;
  /** A fix was applied: score again. */
  onChanged: () => void;
}) {
  const toast = useToast();
  const [status, setStatus] = useState<Status | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [keys, setKeys] = useState<AccessKey[]>([]);
  const [clients, setClients] = useState<McpClient[]>([]);
  const [code, setCode] = useState<ClaudeStatus | null>(null);
  const [audit, setAudit] = useState<AuditRow[]>([]);
  const [processes, setProcesses] = useState<KeyloProcess[]>([]);
  const [sandboxes, setSandboxes] = useState<SandboxSummary[]>([]);
  const [sync, setSync] = useState<SyncStatus | null>(null);
  const [policy, setPolicy] = useState<PolicyStatus | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [, tick] = useState(0);

  const load = useCallback(() => {
    api.status().then(setStatus).catch(() => {});
    api.settings().then(setSettings).catch(() => {});
    api.keys().then(setKeys).catch(() => {});
    api.audit(2000).then((a) => setAudit((prev) => (prev.length === a.length && prev[0]?.time === a[0]?.time ? prev : a))).catch(() => {});
    api.keyloProcesses().then(setProcesses).catch(() => {});
    api.sandboxes().then(setSandboxes).catch(() => {});
  }, []);
  useEffect(() => {
    load();
    api.mcpClients().then(setClients).catch(() => {});
    api.claudeStatus().then(setCode).catch(() => {});
    api.syncStatus().then(setSync).catch(() => {});
    api.policyStatus().then(setPolicy).catch(() => {});
    const quick = () => { if (document.visibilityState === "visible") { load(); tick((n) => n + 1); } };
    const t = setInterval(quick, 5000);
    window.addEventListener("focus", quick);
    return () => { clearInterval(t); window.removeEventListener("focus", quick); };
  }, [load]);

  const agents = useMemo(() => keys.filter((k) => !k.sandboxed && !k.app && !/^keylo (shell|sandbox) /.test(k.name)), [keys]);
  const kindOf = useCallback((k: AccessKey): AgentKind => clients.find((c) => c.registered && c.keyId === k.id) ?? (code?.keyId === k.id ? "code" : "key"), [clients, code]);
  const live = useMemo(() => liveAgents(agents, kindOf, audit, processes), [agents, kindOf, audit, processes]);
  const connected = agents.filter((k) => live.has(k.id));
  const runningBoxes = sandboxes.filter((s) => s.running);

  const fixes = useMemo(() => (report?.checks ?? []).filter((c) => c.level === "consider").sort((a, b) => b.points - a.points), [report]);
  const guards = (report?.checks ?? []).filter((c) => c.level !== "consider");
  const gain = fixes.reduce((n, c) => n + c.points, 0);
  const passwordFixes: { key: string; title: string; detail: string }[] = [];
  if (health) {
    const reused = health.reused.reduce((n, g) => n + g.length, 0);
    if (health.reachableDocuments.length) passwordFixes.push({ key: "docs", title: "ID documents agents can use", detail: `${count(health.reachableDocuments.length, "secret")}: set them to Keylo app only` });
    if (reused) passwordFixes.push({ key: "reused", title: "Reused passwords", detail: `${count(reused, "secret")} share a password` });
    if (health.leaked.length) passwordFixes.push({ key: "leaked", title: "Leaked passwords", detail: `${count(health.leaked.length, "password")} in known leaks` });
    if (health.weak.length) passwordFixes.push({ key: "weak", title: "Weak passwords", detail: count(health.weak.length, "password") });
    if (health.noCodes.length) passwordFixes.push({ key: "codes", title: "Logins without one-time codes", detail: count(health.noCodes.length, "login") });
    if (health.old.length) passwordFixes.push({ key: "old", title: "Old passwords", detail: `${count(health.old.length, "password")} not changed in over a year` });
  }
  const current = fixes.find((c) => c.id === open) ?? null;
  const close = useCallback(() => setOpen(null), []);

  // The session: when this unlock started, if Keylo unlocks for a while.
  const expires = status?.sessionExpires ? new Date(status.sessionExpires).getTime() : null;
  const unlockedSince = expires && settings ? expires - settings.sessionMinutes * 60_000 : null;
  const lockText = !status ? "" : !status.unlocked ? "Locked"
    : expires ? `Unlocked, locks in ${Math.max(1, Math.ceil((expires - Date.now()) / 60_000))} min`
    : status.mode === "always" ? "Unlocked, asks before each use" : "Unlocked";

  const policyText = !policy ? null
    : policy.tampered.length + policy.tamperedSecrets.length > 0 ? { text: "Rules changed outside Keylo", warn: true }
    : policy.documents.length > 0 && policy.documents.every((d) => d.status === "unprotected") ? { text: "Rules not signed", warn: true }
    : policy.strength === "presence" ? { text: `Rules signed with ${policy.protection}`, warn: false }
    : { text: "Rules signed on this device", warn: false };
  const devices = sync?.devices.filter((d) => d.standing === "trusted").length ?? 0;

  const apply = async (c: PostureCheck, f: Fix) => {
    if (f.settings) {
      const ok = await run(async () => { const s = await api.settings(); await api.saveSettings({ ...s, ...f.settings }); return true; });
      if (!ok) return;
      toast("Done. Your score is updated.");
      setOpen(null);
      load();
      onChanged();
    } else if (f.settingsTab) onSettings(f.settingsTab);
    else if (f.tab) { setOpen(null); onTab(f.tab); }
    void c;
  };

  const ring = report ? Math.round((report.score / 100) * 2 * Math.PI * 62) : 0;

  return (
    <main className="page wide security-page score-page">
      <div className="security-head">
        <h1 className="page-title"><ShieldCheck size={22} /> Score <InfoTip topic="security.score" /></h1>
        <p className="muted">How well Keylo is set up, how your passwords hold up, and what to fix first.</p>
      </div>

      <section className="score-now" aria-label="Right now">
        <span className="score-now-title">Right now</span>
        {status && (
          <span className={`score-pill ${status.unlocked ? "open" : "shut"}`}><span className="score-pill-dot" aria-hidden />{lockText}</span>
        )}
        <span className="score-pill plain" title={connected.map((k) => `${k.name}, since ${clock(live.get(k.id)!.since)}`).join("\n") || undefined}>
          {connected.length + runningBoxes.length > 0 && (
            <span className="score-stack" aria-hidden>
              {connected.slice(0, 3).map((k) => <AgentIconTile key={k.id} programId={programIdOf(kindOf(k))} name={k.name} livePath={live.get(k.id)!.parentPath} size={22} />)}
              {runningBoxes.slice(0, Math.max(0, 3 - connected.length)).map((s) => <LetteredTile key={s.id} name={s.title} size={22} />)}
            </span>
          )}
          {connected.length + runningBoxes.length === 0 ? "No agents connected" : count(connected.length + runningBoxes.length, "agent") + " connected"}
        </span>
        {sync && (
          <span className="score-pill plain"><RefreshCw size={14} aria-hidden />
            {sync.last ? `Synced ${timeAgo(sync.last.at)}` : "Not synced yet"}, {count(devices, "device")}
          </span>
        )}
        {policyText && (
          <span className={`score-pill plain${policyText.warn ? " warn" : ""}`}>{policyText.warn ? <AlertTriangle size={14} aria-hidden /> : <ShieldCheck size={14} aria-hidden />}{policyText.text}</span>
        )}
        <span className="score-now-gap" />
        <button className="button small" onClick={() => { onLock().catch(() => {}); }} disabled={!!status && !status.unlocked}><Lock size={14} /> Lock now</button>
      </section>

      <div className="score-top">
        <section className="card score-ring-card">
          {report ? (
            <>
              <div className={`score-ring ${bandClass(report.score)}`}>
                <svg width="148" height="148" viewBox="0 0 148 148" role="img" aria-label={`Setup score ${report.score} out of 100, ${scoreWords(report.score)}`}>
                  <circle cx="74" cy="74" r="62" className="score-ring-track" />
                  <circle cx="74" cy="74" r="62" className="score-ring-value" strokeDasharray={`${ring} 400`} transform="rotate(-90 74 74)" />
                </svg>
                <div className="score-ring-text"><strong>{report.score}</strong><span>{scoreWords(report.score)}</span></div>
              </div>
              {/* The score is how Keylo is set up. Passwords are checked apart (it reads them, so it asks first). */}
              <p className={`score-ring-pw${!health ? " unchecked" : passwordFixes.length ? " bad" : " ok"}`}>
                <KeyRound size={14} aria-hidden />
                {!health ? "Passwords not checked yet"
                  : passwordFixes.length ? `Passwords: ${count(passwordFixes.length, "problem")} to fix`
                  : "Passwords: nothing to fix"}
              </p>
              <p className="muted score-ring-line">
                {fixes.length === 0
                  ? (health && passwordFixes.length === 0 ? "Nothing urgent. Nice work." : "Your setup has nothing urgent.")
                  : <>Fix the {fixes.length === 1 ? "setting" : `${fixes.length} settings`} below to reach <strong>{Math.min(100, report.score + gain)}</strong>.</>}
              </p>
            </>
          ) : <Loading inline />}
        </section>

        <section className="card score-fixes">
          <h2><ListChecks size={18} aria-hidden /> Fix these first</h2>
          {fixes.length + passwordFixes.length === 0 ? (
            <p className="muted"><CheckCircle2 size={14} /> {health ? "Nothing urgent. Nice work." : "Nothing urgent in your setup. Check your passwords to see the rest."}</p>
          ) : (
            <ul className="score-fix-list">
              {fixes.map((c) => (
                <li key={c.id}>
                  <button className={`score-fix${open === c.id ? " on" : ""}`} onClick={() => setOpen(c.id)} aria-expanded={open === c.id}>
                    <span className="score-warn" aria-hidden><AlertTriangle size={18} /></span>
                    <span className="score-fix-text"><strong>{PLAIN_FIX[c.id] ?? c.title}</strong><small className="muted">{c.finding}</small></span>
                    {c.points > 0 && <span className="score-points">+{c.points} points</span>}
                    <ChevronRight size={16} aria-hidden className="muted" />
                  </button>
                </li>
              ))}
              {passwordFixes.map((f) => (
                <li key={f.key}>
                  <button className="score-fix" onClick={() => onTab("passwords")}>
                    <span className="score-warn" aria-hidden><KeyRound size={18} /></span>
                    <span className="score-fix-text"><strong>{f.title}</strong><small className="muted">{f.detail}</small></span>
                    <ChevronRight size={16} aria-hidden className="muted" />
                  </button>
                </li>
              ))}
            </ul>
          )}
          {!health && (
            <button className="button small score-check" disabled={checking} onClick={onCheck}><KeyRound size={14} /> {checking ? "Checking…" : "Check passwords"}</button>
          )}
        </section>
      </div>

      {guards.length > 0 && (
        <section className="card score-guards">
          <h2><ShieldCheck size={18} aria-hidden /> What's protecting you</h2>
          <div className="score-guard-grid">
            {guards.map((c) => (
              <div key={c.id} className={`score-guard ${c.level}`}>
                <span className="score-guard-mark" aria-hidden>{c.level === "strong" ? <Check size={15} /> : <Minus size={15} />}</span>
                <span className="score-guard-text"><strong>{PLAIN[c.id] ?? c.title}</strong><small className="muted">{c.finding}</small></span>
              </div>
            ))}
          </div>
        </section>
      )}

      {current && (
        <CheckPanel c={current} fix={fixFor(current)} audit={audit} agents={agents} kindOf={kindOf} secrets={secrets}
          unlockedSince={status?.unlocked ? unlockedSince : null}
          onClose={close} onApply={(f) => apply(current, f)} onEditKey={onEditKey}
          onActivity={(q) => (q ? onActivityFor(q) : onTab("activity"))} />
      )}
    </main>
  );
}

/** A finding's title, in plain words, for "Fix these first". */
const PLAIN_FIX: Record<string, string> = {
  "presence-gate": "The identity check is off",
  "session-window": "Long unlock window",
  "program-reads": "Approvals are remembered for programs",
  "at-rest": "Weak protection on disk",
  "access-keys": "An agent key can use everything",
  "ambient-unlock": "Secrets work without asking",
  clipboard: "Copied secrets linger",
  "audit-log": "Short activity history",
  environment: "Secrets in the environment",
  "prod-guard": "Production doesn't ask first",
  headless: "Headless copies stay in sync",
};

function CheckPanel({ c, fix, audit, agents, kindOf, secrets, unlockedSince, onClose, onApply, onEditKey, onActivity }: {
  c: PostureCheck;
  fix: Fix;
  audit: AuditRow[];
  agents: AccessKey[];
  kindOf: (k: AccessKey) => AgentKind;
  secrets: Secret[];
  unlockedSince: number | null;
  onClose: () => void;
  onApply: (f: Fix) => void;
  onEditKey: (keyId: string) => void;
  onActivity: (q: string) => void;
}) {
  const [help, setHelp] = useState<string | null>(null);
  const [showHelp, setShowHelp] = useState(false);
  useEffect(() => { setShowHelp(false); setHelp(null); }, [c.id]);
  const learn = () => {
    setShowHelp((v) => !v);
    if (help === null) api.securityHelp(c.helpTopic).then(setHelp).catch(() => setHelp("Couldn't load the help for this."));
  };
  const broad = agents.filter((k) => k.scope === "all" && !k.expired);

  // The activity that shows what this finding means in practice.
  const related = useMemo(() => {
    const uses = audit.filter((r) => r.kind === "use");
    const day = Date.now() - 86_400_000;
    switch (c.id) {
      case "access-keys": { const ids = new Set(broad.map((k) => k.id)); return uses.filter((r) => r.keyId && ids.has(r.keyId)); }
      case "session-window": case "presence-gate": case "ambient-unlock": {
        const since = unlockedSince ?? day;
        return uses.filter((r) => new Date(r.time).getTime() >= since);
      }
      case "agent-exposure": {
        const open = new Set(secrets.filter((s) => s.egress.length === 0 && s.commands.length === 0).map((s) => s.name));
        return uses.filter((r) => r.key && r.secrets.some((n) => open.has(n.split("@")[0].split(":")[0])));
      }
      case "prod-guard": return uses.filter((r) => r.secrets.some((n) => /@prod/i.test(n)));
      default: return [];
    }
  }, [c.id, audit, broad, secrets, unlockedSince]);
  const query = c.id === "access-keys" && broad.length === 1 ? broad[0].name : "";

  return (
    <SlidePanel label={c.title} onClose={onClose} title={PLAIN_FIX[c.id] ?? c.title}
      icon={<span className="score-warn big" aria-hidden><AlertTriangle size={20} /></span>}
      status={<span className="score-panel-status">Worth fixing{c.points > 0 ? ` · +${c.points} points` : ""}</span>}>
      <div>
        <div className="apps-info-label">What Keylo found</div>
        <p className="score-panel-p">{c.finding}</p>
      </div>
      <div>
        <div className="apps-info-label">Why it matters</div>
        <p className="score-panel-p">{c.tradeoff}</p>
      </div>
      <div className="score-howto">
        <div className="apps-info-label">How to fix it</div>
        <p className="score-panel-p">{fix.text}</p>
        <div className="score-howto-actions">
          {c.id === "access-keys"
            ? broad.slice(0, 3).map((k) => <button key={k.id} className="button small primary" onClick={() => onEditKey(k.id)}>Limit {k.name}</button>)
            : fix.label && <button className="button small primary" onClick={() => onApply(fix)}>{fix.label}</button>}
          <button type="button" className="link-button" onClick={learn} aria-expanded={showHelp}><BookOpen size={14} /> Learn more</button>
        </div>
        {showHelp && <div className="score-help">{help === null ? <Loading inline /> : <Markdown text={help} />}</div>}
      </div>
      {related.length > 0 && (
        <section className="apps-log" aria-label="Related activity">
          <div className="apps-log-head">
            <div className="apps-info-label">Related activity</div>
            <button type="button" className="link-button small-text" onClick={() => onActivity(query)}>Open in Activity</button>
          </div>
          <ol className="apps-log-list">
            {related.slice(0, 8).map((r, i) => {
              const k = r.keyId ? agents.find((x) => x.id === r.keyId) : undefined;
              const who = r.key ?? "You";
              return (
                <li key={`${r.time}:${i}`} className="score-log-row">
                  {k ? <AgentIconTile programId={programIdOf(kindOf(k))} name={k.name} size={24} />
                    : r.key ? <LetteredTile name={r.key} size={24} />
                    : <span className="score-you" aria-hidden><ShieldCheck size={14} /></span>}
                  <span className="apps-log-text">
                    <span>{who} {verbOf(r.operation)} {r.secrets.join(", ") || "a secret"}</span>
                    <time className="muted" dateTime={r.time} title={new Date(r.time).toLocaleString()}>{whenText(r.time)}</time>
                  </span>
                </li>
              );
            })}
          </ol>
        </section>
      )}
    </SlidePanel>
  );
}

function count(n: number, noun: string) {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}
