import { createElement, Fragment, useEffect, useState, type ReactNode } from "react";
import { Atom, Bot, BookOpen, ChevronLeft, Crosshair, Fingerprint, HardDrive, Share2, ShieldAlert, ShieldCheck, ShieldQuestion, type LucideIcon } from "lucide-react";
import InfoTip from "./InfoTip";
import { api, bandClass, message, type PolicyStatus, type PostureCheck, type PostureLevel, type PostureReport } from "../api";
import type { Run } from "../App";
import { openPolicyReview } from "./PolicyReview";
import { PLAIN_CHECK, scoreWords } from "../posture";
import Loading from "./Loading";

/** The "Settings protection" row: whether Keylo's signed policy is on, how strong, and any outside change. */
function protectionCheck(p: PolicyStatus): PostureCheck {
  const changed = p.tampered.length + p.tamperedSecrets.length > 0;
  const off = p.documents.length > 0 && p.documents.every((d) => d.status === "unprotected");
  const base = { id: "settings-protection", title: "Settings protection", helpTopic: "attack-vectors", suggestion: null, points: 0 };
  if (changed) {
    return { ...base, level: "consider", finding: "Changed outside Keylo — review",
      tradeoff: `Keylo is ignoring the change to ${[...p.tampered, ...p.tamperedSecrets.map((s) => `'${s}'`)].join(", ")} until you review it.` };
  }
  if (off) {
    return { ...base, level: "consider", finding: "Off",
      tradeoff: "Folder rules, access keys and sandbox profiles aren't signed, so a program running as you could change them unnoticed." };
  }
  if (p.strength === "presence") {
    return { ...base, level: "strong", finding: `${p.protection} (presence)`,
      tradeoff: "Changes to Keylo's settings are signed only after you approve them in person." };
  }
  return { ...base, level: "reasonable", finding: "Basic",
    tradeoff: `Settings are signed with a key on this device: ${p.protection}.` };
}

const LEVEL: Record<PostureLevel, { label: string; icon: LucideIcon }> = {
  strong: { label: "Strong", icon: ShieldCheck },
  reasonable: { label: "Worth a look", icon: ShieldQuestion },
  consider: { label: "Fix this", icon: ShieldAlert },
};

type SettingsTab = "profile" | "general" | "about" | "sync" | "headless";
/** Where each check's setting lives. */
const SETTING_OF: Record<string, SettingsTab> = {
  "presence-gate": "profile", "session-window": "profile", "program-reads": "profile", "ambient-unlock": "profile",
  clipboard: "profile", "audit-log": "profile", "master-passphrase": "general", "emergency-code": "general", headless: "headless", sync: "sync",
};

const TOPICS: { slug: string; label: string; desc: string; icon: LucideIcon }[] = [
  { slug: "overview", label: "Overview", desc: "The layers, together", icon: BookOpen },
  { slug: "at-rest", label: "At rest", desc: "Sealing a cold disk", icon: HardDrive },
  { slug: "presence-gate", label: "Identity check", desc: "Asking it's you", icon: Fingerprint },
  { slug: "agent-access", label: "Agent access", desc: "Keys, scopes, approvals", icon: Bot },
  { slug: "exposure", label: "Where secrets travel", desc: "Sync, headless, env", icon: Share2 },
  { slug: "attack-vectors", label: "Attack vectors", desc: "Threats & what stops them", icon: Crosshair },
  { slug: "quantum", label: "Quantum readiness", desc: "What a quantum computer could break", icon: Atom },
];

/**
 * The Security view (its own tab in the top bar): the install's security posture — the same score and
 * advisory findings as `keylo audit` — and, inline, the per-OS security help topics. Advisory, not a
 * verdict: Keylo's deliberate choices stay "Strong".
 */
export default function SecuritySection({ run, onSettings }: { run: Run; onSettings?: (tab: SettingsTab) => void }) {
  const [report, setReport] = useState<PostureReport | null>(null);
  const [topic, setTopic] = useState<string | null>(null);
  const [policy, setPolicy] = useState<PolicyStatus | null>(null);

  useEffect(() => {
    run(api.securityPosture).then((r) => r && setReport(r));
    api.policyStatus().then(setPolicy).catch(() => { /* row left out */ });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  if (topic) return <HelpReader topic={topic} onTopic={setTopic} onBack={() => setTopic(null)} />;

  return (
    <main className="page wide security-page">
      <div className="card-header security-head">
        <div>
          <h1 className="page-title"><ShieldCheck size={22} /> Setup <InfoTip topic="security.setup" /></h1>
          <p className="muted">
            How this install is set up, scored 0 to 100. It's advice, not a verdict: each choice here is a fair one.
            A lower score means more ways in for an attacker, not a mistake.
          </p>
        </div>
        <button className="button" onClick={() => setTopic("overview")}><BookOpen size={16} /> Security models</button>
      </div>

      {report ? (
        <>
          {(() => {
            // Every card counts, the rules card too, so the line matches what's listed.
            const all = [...(policy ? [protectionCheck(policy)] : []), ...report.checks];
            const n = (l: PostureLevel) => all.filter((c) => c.level === l).length;
            return (
              <div className={`posture-score ${bandClass(report.score)}`}>
                <div className="posture-number"><strong>{report.score}</strong><span>/100</span></div>
                <div className="posture-band">
                  <strong>{scoreWords(report.score)}</strong>
                  <small className="muted">{n("consider")} to fix · {n("reasonable")} worth a look · {n("strong")} strong</small>
                </div>
              </div>
            );
          })()}

          <ul className="posture-list">
            {policy && (() => {
              const c = protectionCheck(policy);
              const review = policy.tampered.length + policy.tamperedSecrets.length > 0;
              return <CheckRow key={c.id} check={c} onLearn={review ? () => openPolicyReview() : () => setTopic(c.helpTopic)} action={review ? "Review" : undefined} />;
            })()}
            {report.checks.map((c) => (
              <CheckRow key={c.id} check={c} onLearn={() => setTopic(c.helpTopic)}
                onFix={c.level !== "strong" && SETTING_OF[c.id] && onSettings ? () => onSettings(SETTING_OF[c.id]) : undefined} />
            ))}
          </ul>
        </>
      ) : (
        <Loading inline />
      )}
    </main>
  );
}

function CheckRow({ check, onLearn, action, onFix }: { check: PostureCheck; onLearn: () => void; action?: string; onFix?: () => void }) {
  const { label, icon: Icon } = LEVEL[check.level];
  // A command-line fix is for the terminal; here the button opens the setting instead.
  const suggestion = check.suggestion && !(onFix && /^keylo\s/.test(check.suggestion)) ? check.suggestion : null;
  return (
    <li className={`posture-check ${check.level}`}>
      <Icon size={18} className="posture-icon" aria-hidden />
      <div className="posture-text">
        <div className="posture-head">
          <strong>{PLAIN_CHECK[check.id] ?? check.title}</strong>
          <span className={`posture-chip ${check.level}`}>{label}</span>
        </div>
        <span className="posture-finding">{check.finding}</span>
        <small className="muted posture-tradeoff">{check.tradeoff}</small>
        {suggestion && (/^keylo\s/.test(suggestion) ? <code className="posture-suggestion">{suggestion}</code> : <small className="posture-tradeoff">{suggestion}</small>)}
      </div>
      <span className="posture-actions">
        {onFix && <button className="button small primary" onClick={onFix}>Open the setting</button>}
        <button className="button small posture-why" onClick={onLearn}>{action ?? "Learn more"}</button>
      </span>
    </li>
  );
}

/** The security-models help, rendered inline in the Security view (no modal): topic tabs + markdown. */
function HelpReader({ topic, onTopic, onBack }: { topic: string; onTopic: (t: string) => void; onBack: () => void }) {
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setText(null);
    setError(null);
    api.securityHelp(topic).then(setText).catch((e) => setError(message(e)));
  }, [topic]);

  return (
    <main className="page wide security-page help-page">
      <div className="help-page-head">
        <button className="button small" onClick={onBack}><ChevronLeft size={16} /> Back to Security</button>
        <h1>Security models</h1>
      </div>

      <nav className="help-tabs" role="tablist" aria-label="Security topics">
        {TOPICS.map((t) => (
          <button key={t.slug} role="tab" aria-selected={t.slug === topic}
            className={`help-tab${t.slug === topic ? " active" : ""}`} onClick={() => onTopic(t.slug)}>
            <t.icon size={16} aria-hidden /> {t.label}
          </button>
        ))}
      </nav>

      <div className="help-content posture-help" role="tabpanel">
        {error ? <p className="notice">{error}</p> : text === null ? <Loading inline /> : <Markdown text={text} />}
      </div>
    </main>
  );
}

// ---------------------------------------------------------------------------- a tiny markdown renderer

/** Just enough markdown for the help topics: headings, paragraphs, bullets, tables, **bold**, `code`. */
export function Markdown({ text }: { text: string }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: ReactNode[] = [];
  let i = 0;
  let key = 0;

  const flushParagraph = (buf: string[]) => {
    if (buf.length) blocks.push(<p key={key++}>{inline(buf.join(" "))}</p>);
  };

  while (i < lines.length) {
    const line = lines[i];

    if (line.trim() === "") { i++; continue; }

    const heading = /^(#{1,4})\s+(.*)$/.exec(line);
    if (heading) {
      const level = Math.min(heading[1].length + 1, 5);
      blocks.push(createElement(`h${level}`, { key: key++ }, inline(heading[2])));
      i++;
      continue;
    }

    // Table: consecutive lines starting with "|". The second row (---) is the separator.
    if (line.trim().startsWith("|")) {
      const rows: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) { rows.push(lines[i]); i++; }
      const cells = (r: string) => r.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const isSep = (r: string) => /^[\s|:-]+$/.test(r);
      const header = cells(rows[0]);
      const body = rows.slice(1).filter((r) => !isSep(r)).map(cells);
      blocks.push(
        <table key={key++} className="posture-table">
          <thead><tr>{header.map((h, j) => <th key={j}>{inline(h)}</th>)}</tr></thead>
          <tbody>{body.map((r, ri) => <tr key={ri}>{r.map((cstr, ci) => <td key={ci}>{inline(cstr)}</td>)}</tr>)}</tbody>
        </table>,
      );
      continue;
    }

    // Bullet list.
    if (/^\s*[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) { items.push(lines[i].replace(/^\s*[-*]\s+/, "")); i++; }
      blocks.push(<ul key={key++}>{items.map((it, j) => <li key={j}>{inline(it)}</li>)}</ul>);
      continue;
    }

    // Paragraph: gather until a blank line or a block starter.
    const buf: string[] = [];
    while (i < lines.length && lines[i].trim() !== "" && !/^(#{1,4}\s|\s*[-*]\s|\|)/.test(lines[i])) { buf.push(lines[i]); i++; }
    flushParagraph(buf);
  }

  return <>{blocks}</>;
}

/** Inline **bold**, *italic* and `code`; everything else is text. Bold is tried before italic. */
function inline(s: string): ReactNode {
  const parts: ReactNode[] = [];
  const re = /\*\*([^*]+)\*\*|\*([^*\n]+)\*|`([^`]+)`/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(s)) !== null) {
    if (m.index > last) parts.push(<Fragment key={k++}>{s.slice(last, m.index)}</Fragment>);
    if (m[1] !== undefined) parts.push(<strong key={k++}>{m[1]}</strong>);
    else if (m[2] !== undefined) parts.push(<em key={k++}>{m[2]}</em>);
    else parts.push(<code key={k++}>{m[3]}</code>);
    last = m.index + m[0].length;
  }
  if (last < s.length) parts.push(<Fragment key={k++}>{s.slice(last)}</Fragment>);
  return parts;
}
