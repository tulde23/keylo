import { useEffect, useState } from "react";
import { PAGE_PURPOSE } from "./TopBar";
import { Activity, AlertOctagon, Copy, Gauge, KeyRound, RefreshCw, ShieldCheck, Stethoscope, Wrench, ListChecks, LockKeyhole } from "lucide-react";
import InfoTip from "./InfoTip";
import { api, bandClass, type DoctorReport, type HealthReport, type PostureReport, type Secret, type Status } from "../api";
import type { Run } from "../App";
import SecuritySection from "./SecuritySection";
import ActivityView from "./ActivityView";
import ScoreTab from "./ScoreTab";
import DoctorTab from "./DoctorTab";
import PanicTab from "./PanicTab";
import PasswordReview from "./PasswordReview";
import { useToast } from "./ui";

export type SecurityTab = "score" | "setup" | "passwords" | "doctor" | "activity" | "tools" | "panic";

const LEAKS_KEY = "keylo.checkLeakedPasswords";

const TABS: { id: SecurityTab; label: string; hint: string; icon: typeof Gauge }[] = [
  { id: "score", label: "Score", hint: "What to fix first", icon: Gauge },
  { id: "setup", label: "Setup", hint: "How Keylo is protected", icon: ListChecks },
  { id: "passwords", label: "Passwords", hint: "Weak, reused, old and leaked", icon: KeyRound },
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
  onSettings: (tab: "profile" | "general" | "about" | "sync" | "headless") => void;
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
  // Looking for leaked passwords goes online, so it's off until it's turned on here.
  const [leaks, setLeaks] = useState(() => { try { return localStorage.getItem(LEAKS_KEY) === "1"; } catch { return false; } });
  const chooseLeaks = (on: boolean) => {
    setLeaks(on);
    try { if (on) localStorage.setItem(LEAKS_KEY, "1"); else localStorage.removeItem(LEAKS_KEY); } catch { /* off again next time */ }
  };
  const checkPasswords = async () => {
    setChecking(true);
    try {
      const r = await run(() => api.passwordHealth(leaks));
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
    ? health.leaked.length + health.weak.length + health.reused.reduce((n, g) => n + g.length, 0) + health.old.length + health.noCodes.length + health.reachableDocuments.length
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
      {tab === "setup" && <SecuritySection run={run} onSettings={onSettings} />}
      {tab === "passwords" && <PasswordReview leaks={leaks} onLeaks={chooseLeaks} health={health} checking={checking} onCheck={checkPasswords} onOpenSecret={onOpenSecret} onHealth={setHealth} run={run} />}
      {tab === "doctor" && (
        <DoctorTab run={run} report={doctor} scanning={scanning} onScan={scanDoctor} onReport={setDoctor} onOpenSecret={onOpenSecret} />
      )}
      {tab === "activity" && <ActivityView run={run} version={version} search={activitySearch} />}
      {tab === "tools" && <ToolsTab />}
      {tab === "panic" && <PanicTab run={run} secrets={secrets} onLock={onLock} onOpenSecret={onOpenSecret} />}
    </div>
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
      <h2><LockKeyhole size={18} aria-hidden /> {isPassword ? "Password" : "Passphrase"}</h2>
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
