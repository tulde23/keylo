import { useEffect, useState, type ReactNode } from "react";
import { PAGE_PURPOSE } from "./TopBar";
import { Activity, AlertOctagon, Copy, Gauge, KeyRound, RefreshCw, ShieldCheck, Stethoscope, Wrench, ListChecks } from "lucide-react";
import InfoTip from "./InfoTip";
import { api, bandClass, type DoctorReport, type HealthFinding, type HealthReport, type PostureReport, type Secret, type Status } from "../api";
import type { Run } from "../App";
import SecuritySection from "./SecuritySection";
import ActivityView from "./ActivityView";
import ScoreTab from "./ScoreTab";
import DoctorTab from "./DoctorTab";
import PanicTab from "./PanicTab";
import { useToast } from "./ui";

export type SecurityTab = "score" | "setup" | "passwords" | "doctor" | "activity" | "tools" | "panic";

const TABS: { id: SecurityTab; label: string; hint: string; icon: typeof Gauge }[] = [
  { id: "score", label: "Score", hint: "What to fix first", icon: Gauge },
  { id: "setup", label: "Setup", hint: "How Keylo is protected", icon: ListChecks },
  { id: "passwords", label: "Passwords", hint: "Weak, reused and old", icon: KeyRound },
  { id: "doctor", label: "Doctor", hint: "Duplicates and stale copies", icon: Stethoscope },
  { id: "activity", label: "Activity", hint: "Every use and change", icon: Activity },
  { id: "tools", label: "Tools", hint: "Password generator", icon: Wrench },
  { id: "panic", label: "Panic button", hint: "Something was exposed", icon: AlertOctagon },
];

/**
 * Security, in one place: the score and what to fix first, how Keylo is set up, the password check,
 * every use of a secret (Activity), and tools such as the password generator.
 */
export default function SecurityView({ run, version, tab, activitySearch, onTab, onOpenSecret, secrets, onLock, onSettings, onActivityFor, onEditKey }: {
  run: Run;
  version: number;
  tab: SecurityTab;
  secrets: Secret[];
  status?: Status | null;
  onLock: () => Promise<void>;
  onSettings: (tab: "general" | "about" | "sync" | "headless") => void;
  onActivityFor: (q: string) => void;
  onEditKey: (keyId: string) => void;
  /** A search to start Activity with (from another page); a new nonce applies it again. */
  activitySearch?: { q: string; nonce: number } | null;
  onTab: (tab: SecurityTab) => void;
  onOpenSecret: (name: string) => void;
}) {
  // The password check reads every value (one identity check), so it runs when asked and is kept for
  // the visit.
  const [health, setHealth] = useState<HealthReport | null>(null);
  const [checking, setChecking] = useState(false);
  const checkPasswords = async () => {
    setChecking(true);
    try {
      const r = await run(api.passwordHealth);
      if (r) setHealth(r);
    } finally {
      setChecking(false);
    }
  };

  // Doctor compares every value too (one identity check), so it also runs when asked and is kept.
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const scanDoctor = async () => {
    setScanning(true);
    try {
      const r = await run(api.doctorScan);
      if (r) setDoctor(r);
    } finally {
      setScanning(false);
    }
  };

  // The score, for the side list's badges and the Score page (refreshed when the vault changes).
  const [report, setReport] = useState<PostureReport | null>(null);
  const [scored, setScored] = useState(0);
  useEffect(() => { run(api.securityPosture).then((r) => r && setReport(r)); }, [version, scored]); // eslint-disable-line react-hooks/exhaustive-deps

  const toFix = report?.checks.filter((c) => c.level === "consider").length ?? 0;
  const passwordIssues = health
    ? health.weak.length + health.reused.reduce((n, g) => n + g.length, 0) + health.old.length + health.noCodes.length + health.reachableDocuments.length
    : null;
  const badge = (id: SecurityTab): { text: string; tone: string } | null => {
    if (id === "score" && report) return { text: String(report.score), tone: bandClass(report.score) };
    if (id === "setup" && report) return toFix ? { text: `${toFix} to fix`, tone: "consider" } : { text: "Good", tone: "strong" };
    if (id === "passwords" && passwordIssues !== null) return passwordIssues ? { text: String(passwordIssues), tone: "consider" } : { text: "Good", tone: "strong" };
    if (id === "doctor" && doctor) return doctor.groups.length ? { text: String(doctor.groups.length), tone: "reasonable" } : { text: "Good", tone: "strong" };
    return null;
  };

  return (
    <div className="security-view">
      <nav className="security-nav" role="tablist" aria-label="Security" aria-orientation="vertical">
        <h2 className="security-nav-title"><ShieldCheck size={18} aria-hidden /> Security <InfoTip topic="security" /></h2>
        <p className="page-purpose">{PAGE_PURPOSE.security}</p>
        {TABS.map((t) => {
          const b = badge(t.id);
          return (
            <button key={t.id} role="tab" aria-selected={tab === t.id} className={`security-nav-item${tab === t.id ? " active" : ""}`} onClick={() => onTab(t.id)}>
              <t.icon size={17} aria-hidden />
              <span className="security-nav-text">
                <span>{t.label}</span>
                <small className="muted">{t.hint}</small>
              </span>
              {b && <span className={`security-nav-badge ${b.tone}`}>{b.text}</span>}
            </button>
          );
        })}
      </nav>
      {tab === "score" && (
        <ScoreTab report={report} health={health} checking={checking} onCheck={checkPasswords} onTab={onTab} run={run} secrets={secrets}
          onLock={onLock} onSettings={onSettings} onActivityFor={onActivityFor} onEditKey={onEditKey} onChanged={() => setScored((n) => n + 1)} />
      )}
      {tab === "setup" && <SecuritySection run={run} />}
      {tab === "passwords" && <PasswordsTab health={health} checking={checking} onCheck={checkPasswords} onOpenSecret={onOpenSecret} />}
      {tab === "doctor" && (
        <DoctorTab run={run} report={doctor} scanning={scanning} onScan={scanDoctor} onReport={setDoctor} onOpenSecret={onOpenSecret} />
      )}
      {tab === "activity" && <ActivityView run={run} version={version} search={activitySearch} />}
      {tab === "tools" && <ToolsTab />}
      {tab === "panic" && <PanicTab run={run} secrets={secrets} onLock={onLock} onOpenSecret={onOpenSecret} />}
    </div>
  );
}

// ---------------------------------------------------------------------------- Passwords

function PasswordsTab({ health, checking, onCheck, onOpenSecret }: {
  health: HealthReport | null;
  checking: boolean;
  onCheck: () => void;
  onOpenSecret: (name: string) => void;
}) {
  const name = (n: string) => <button className="link-button" onClick={() => onOpenSecret(n)}>{n}</button>;
  const findings = (list: HealthFinding[]) => list.map((f) => (
    <li key={`${f.name}:${f.field}`}>{name(f.name)}{f.note && <small className="muted"> · {f.note}</small>}</li>
  ));
  return (
    <main className="page wide security-page">
      <div className="card-header security-head">
        <div>
          <h1 className="page-title"><KeyRound size={22} /> Passwords <InfoTip topic="security.passwords" /></h1>
          <p className="muted">Checks every saved password for weak, reused and old ones, and which secrets agents can reach. It runs on this device; nothing is sent anywhere.</p>
        </div>
        <button className="button primary" disabled={checking} onClick={onCheck}>
          <RefreshCw size={16} /> {checking ? "Checking…" : health ? "Check again" : "Check passwords"}
        </button>
      </div>
      {!health ? (
        <p className="muted">Keylo asks you to confirm it's you first, because the check reads every password.</p>
      ) : (
        <>
          <p className="muted">{count(health.checked, "password")} checked.</p>
          <HealthCard title="ID documents agents can use" items={health.reachableDocuments.length}
            hint="Passports, licenses, cards and bank details are safest set to Keylo app only. Open each one and choose “Keylo app only”, or set it for the whole type in Settings → Secret types.">
            {health.reachableDocuments.map((n) => <li key={n}>{name(n)}</li>)}
          </HealthCard>
          <HealthCard title="Reused passwords" items={health.reused.length} hint="If one site leaks it, the others are exposed too. Give each a password of its own.">
            {health.reused.map((g, i) => <li key={i}>{g.map((f, j) => <span key={f.name}>{j > 0 && ", "}{name(f.name)}</span>)}</li>)}
          </HealthCard>
          <HealthCard title="Weak passwords" items={health.weak.length} hint="Use the generator in Tools for a long, random one.">
            {findings(health.weak)}
          </HealthCard>
          <HealthCard title="Logins without one-time codes" items={health.noCodes.length} hint="Where a site offers two-factor codes, add the setup key so Keylo can show the codes.">
            {health.noCodes.map((n) => <li key={n}>{name(n)}</li>)}
          </HealthCard>
          <HealthCard title="Old passwords" items={health.old.length} hint="Not changed in over a year. Change the ones that matter most.">
            {findings(health.old)}
          </HealthCard>
          <HealthCard title="Agents can use these with no limits" items={health.unlimited.length} soft
            hint="No limit on where they can be sent or which commands get them. Fine for some; for the rest, add a limit on the secret or its folder.">
            {health.unlimited.map((n) => <li key={n}>{name(n)}</li>)}
          </HealthCard>
          <HealthCard title="Not used in over a year" items={health.unused.length} soft
            hint="Keylo hasn't seen these used in a year. If you don't need one, delete it, so there's less to keep safe.">
            {findings(health.unused)}
          </HealthCard>
        </>
      )}
    </main>
  );
}

function HealthCard({ title, items, hint, soft, children }: { title: string; items: number; hint: string; soft?: boolean; children: ReactNode }) {
  const [all, setAll] = useState(false);
  const list = Array.isArray(children) ? children : [children];
  const shown = all ? list : list.slice(0, 8);
  return (
    <section className={`card health-card${items === 0 ? " ok" : soft ? " soft" : " bad"}`}>
      <div className="health-head">
        <h2>{title}</h2>
        <span className={`posture-chip ${items === 0 ? "strong" : soft ? "reasonable" : "consider"}`}>{items === 0 ? "None" : items}</span>
      </div>
      {items > 0 && (
        <>
          <p className="muted small-text">{hint}</p>
          <ul className="health-list">{shown}</ul>
          {list.length > 8 && <button className="link-button" onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show all ${list.length}`}</button>}
        </>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------- Tools

function ToolsTab() {
  return (
    <main className="page wide security-page">
      <div className="security-head">
        <h1 className="page-title"><Wrench size={22} /> Tools <InfoTip topic="security.tools" /></h1>
        <p className="muted">Make a strong password or passphrase. Nothing here is saved unless you paste it into a secret.</p>
      </div>
      <Generator kind="password" />
      <Generator kind="passphrase" />
    </main>
  );
}

function Generator({ kind }: { kind: "password" | "passphrase" }) {
  const toast = useToast();
  const isPassword = kind === "password";
  const [size, setSize] = useState(isPassword ? 20 : 5);
  const [symbols, setSymbols] = useState(true);
  const [value, setValue] = useState("");
  const make = async () => setValue(isPassword ? await api.generatePassword(size, symbols) : await api.generatePassphrase(size));
  useEffect(() => { make(); }, [size, symbols]); // eslint-disable-line react-hooks/exhaustive-deps
  const copy = async () => {
    await navigator.clipboard.writeText(value);
    toast(`Copied. Keylo doesn't keep a copy of it.`);
  };
  return (
    <section className="card generator">
      <h2>{isPassword ? "Password" : "Passphrase"}</h2>
      <p className="muted small-text">{isPassword ? "Random characters: best where you'll paste it." : "Random words: easier to type and remember, just as hard to guess when it's long."}</p>
      <div className="generator-value mono" aria-live="polite">{value}</div>
      <div className="generator-controls">
        <label className="generator-size">
          <span>{isPassword ? `${size} characters` : `${size} words`}</span>
          <input type="range" min={isPassword ? 8 : 3} max={isPassword ? 64 : 10} value={size} onChange={(e) => setSize(Number(e.target.value))} />
        </label>
        {isPassword && (
          <label className="generator-check"><input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} /> Symbols</label>
        )}
        <button className="button" onClick={make}><RefreshCw size={14} /> New</button>
        <button className="button primary" onClick={copy}><Copy size={14} /> Copy</button>
      </div>
    </section>
  );
}

function count(n: number, noun: string) {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}
