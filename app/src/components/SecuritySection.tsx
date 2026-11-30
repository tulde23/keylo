import { createElement, Fragment, useEffect, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Bot, BookOpen, Crosshair, Fingerprint, HardDrive, Share2, ShieldAlert, ShieldCheck, ShieldQuestion, X, type LucideIcon } from "lucide-react";
import { api, bandClass, message, type PostureCheck, type PostureLevel, type PostureReport } from "../api";
import type { Run } from "../App";

const LEVEL: Record<PostureLevel, { label: string; icon: LucideIcon }> = {
  strong: { label: "Strong", icon: ShieldCheck },
  reasonable: { label: "Worth a look", icon: ShieldQuestion },
  consider: { label: "Consider", icon: ShieldAlert },
};

const TOPICS: { slug: string; label: string; desc: string; icon: LucideIcon }[] = [
  { slug: "overview", label: "Overview", desc: "The layers, together", icon: BookOpen },
  { slug: "at-rest", label: "At rest", desc: "Sealing a cold disk", icon: HardDrive },
  { slug: "presence-gate", label: "Presence gate", desc: "The identity check", icon: Fingerprint },
  { slug: "agent-access", label: "Agent access", desc: "Keys, scopes, approvals", icon: Bot },
  { slug: "exposure", label: "Where secrets travel", desc: "Sync, headless, env", icon: Share2 },
  { slug: "attack-vectors", label: "Attack vectors", desc: "Threats & what stops them", icon: Crosshair },
];

/**
 * Settings → Security: a read-out of the install's security posture (the same score and advisory
 * findings as `keylo audit`), each linking into the per-OS security help topics. Advisory, not a
 * verdict — Keylo's deliberate choices stay "Strong".
 */
export default function SecuritySection({ run }: { run: Run }) {
  const [report, setReport] = useState<PostureReport | null>(null);
  const [topic, setTopic] = useState<string | null>(null);

  useEffect(() => {
    run(api.securityPosture).then((r) => r && setReport(r));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <section className="card">
        <div className="card-header">
          <div>
            <h2>Security posture</h2>
            <p className="muted">
              How this install is set up, scored 0–100. Advice, not a verdict — Keylo's choices (OS‑key vs passphrase,
              the identity check vs always‑ask) are legitimate, so a lower score means a wider attack surface, not a mistake.
            </p>
          </div>
          <button className="button" onClick={() => setTopic("overview")}><BookOpen size={16} /> Security models</button>
        </div>

        {report && (
          <div className={`posture-score ${bandClass(report.score)}`}>
            <div className="posture-number"><strong>{report.score}</strong><span>/100</span></div>
            <div className="posture-band">
              <strong>{report.band}</strong>
              <small className="muted">
                {report.checks.filter((c) => c.level === "consider").length} to consider ·{" "}
                {report.checks.filter((c) => c.level === "reasonable").length} worth a look ·{" "}
                {report.checks.filter((c) => c.level === "strong").length} strong
              </small>
            </div>
          </div>
        )}

        {report && (
          <ul className="posture-list">
            {report.checks.map((c) => <CheckRow key={c.id} check={c} onLearn={() => setTopic(c.helpTopic)} />)}
          </ul>
        )}
      </section>

      {topic && <HelpDialog topic={topic} onTopic={setTopic} onClose={() => setTopic(null)} />}
    </>
  );
}

function CheckRow({ check, onLearn }: { check: PostureCheck; onLearn: () => void }) {
  const { label, icon: Icon } = LEVEL[check.level];
  return (
    <li className={`posture-check ${check.level}`}>
      <Icon size={18} className="posture-icon" aria-hidden />
      <div className="posture-text">
        <div className="posture-head">
          <strong>{check.title}</strong>
          <span className={`posture-chip ${check.level}`}>{label}</span>
        </div>
        <span className="posture-finding">{check.finding}</span>
        <small className="muted posture-tradeoff">{check.tradeoff}</small>
        {check.suggestion && <code className="posture-suggestion">{check.suggestion}</code>}
      </div>
      <button className="button small posture-why" onClick={onLearn}>Learn more</button>
    </li>
  );
}

function HelpDialog({ topic, onTopic, onClose }: { topic: string; onTopic: (t: string) => void; onClose: () => void }) {
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setText(null);
    setError(null);
    api.securityHelp(topic).then(setText).catch((e) => setError(message(e)));
  }, [topic]);

  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);

  const active = TOPICS.find((t) => t.slug === topic) ?? TOPICS[0];

  return createPortal(
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="help-dialog" role="dialog" aria-modal="true" aria-label="Security models">
        <aside className="help-rail">
          <div className="help-rail-head"><ShieldCheck size={18} /> <span>Security models</span></div>
          <nav role="tablist" aria-orientation="vertical">
            {TOPICS.map((t) => (
              <button key={t.slug} role="tab" aria-selected={t.slug === topic}
                className={`help-topic${t.slug === topic ? " active" : ""}`} onClick={() => onTopic(t.slug)}>
                <t.icon size={17} aria-hidden />
                <span><strong>{t.label}</strong><small>{t.desc}</small></span>
              </button>
            ))}
          </nav>
        </aside>
        <div className="help-main">
          <div className="help-hero">
            <active.icon size={20} aria-hidden /> <span>{active.label}</span>
            <button className="icon-button help-close" onClick={onClose} aria-label="Close"><X size={18} /></button>
          </div>
          <div className="help-content posture-help" role="tabpanel" aria-label={active.label}>
            {error ? <p className="notice">{error}</p> : text === null ? <p className="muted">Loading…</p> : <Markdown text={text} />}
          </div>
        </div>
      </div>
    </div>,
    document.body,
  );
}

// ---------------------------------------------------------------------------- a tiny markdown renderer

/** Just enough markdown for the help topics: headings, paragraphs, bullets, tables, **bold**, `code`. */
function Markdown({ text }: { text: string }) {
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

/** Inline **bold** and `code`; everything else is text. */
function inline(s: string): ReactNode {
  const parts: ReactNode[] = [];
  const re = /\*\*([^*]+)\*\*|`([^`]+)`/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(s)) !== null) {
    if (m.index > last) parts.push(<Fragment key={k++}>{s.slice(last, m.index)}</Fragment>);
    if (m[1] !== undefined) parts.push(<strong key={k++}>{m[1]}</strong>);
    else parts.push(<code key={k++}>{m[2]}</code>);
    last = m.index + m[0].length;
  }
  if (last < s.length) parts.push(<Fragment key={k++}>{s.slice(last)}</Fragment>);
  return parts;
}
